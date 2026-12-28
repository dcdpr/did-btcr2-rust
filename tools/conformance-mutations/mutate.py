"""Apply each source mutation in SPEC to an isolated copy of did-btcr2-rust, run the
row's cited tests, restore the copy, and append one JSON line per mutation to RESULTS.

Usage: python3 -I -B mutate.py SPEC.json RESULTS.jsonl
       python3 -I -B mutate.py --check SPEC.json
       python3 -I -B mutate.py --check-scratch
Env: SCR (holds did-btcr2-rust/ and target/), ORIG (the real did-btcr2-rust tree).
--check needs only ORIG.
SPEC: [{"row", "label", "desc", "edits": [{"file", "old", "new"}], "tests": [...]}]

The copy is SCR/did-btcr2-rust and the cargo target dir SCR/target. Before anything is
written, the run refuses (exit 2) a copy whose resolved path is the real tree, lies inside
it or contains it (every edit would land in the real tree, and the clean check would
compare the tree with itself), and a target dir that resolves to the real tree's (building
the copy there would overwrite the real tree's build fingerprints). --check-scratch makes
only these two checks: it prints nothing and exits 0 when both pass.

--check is read-only: it counts each edit's old snippet in ORIG/<file> (a missing file
counts as 0), prints "<row> <label> <file>: the old snippet occurs N times" for every
edit whose count is not 1, then "N of M mutations broken", and exits 1 when N > 0.

Every cargo and diff run has a TIMEOUT-second limit; on expiry the whole process group
is killed and the record says "timeout": true. Each red cited test gets its first panic
location, classified "own" (inside the test fn), "helper" (inside an allowlisted
assertion helper), "collateral" (anywhere else, with the enclosing fn) or "unlocated"
(no panic line). When every cited test stays green, the whole --lib suite runs once with
the mutation applied and "uncited_red" lists the tests that went red ([] = none). An edit
whose old snippet does not occur exactly once in its file, or whose file cannot be read,
makes the record carry "spec_error" and nothing runs for that mutation. If the
copy does not diff clean against the real tree, before the pass or after a revert, the
run prints the differing paths and stops without writing a record.
"""
import json, os, re, signal, subprocess, sys

TIMEOUT = 900
HELPERS = ["document::tests::invalid_did_update_detail", "resolver::tests::assert_invalid_did_update"]
FN_HEADER = re.compile(r"^( *)(?:pub(?:\((?:crate|super)\))? )?(?:const )?(?:async )?fn ([A-Za-z0-9_]+)[(<]")
# The conditions a cited test may be compiled under; TEST_CFGS in tests/conformance.rs.
TEST_CFGS = ["cfg(test)", 'cfg(any(test, feature = "test-support"))']
COPY = ORIG = ENV = None


def run(cmd, cwd=None):
    """(returncode, stdout, stderr, timed_out) of cmd, killed as a group after TIMEOUT s.
    subprocess.run's own timeout would kill cargo and leave a hung test binary running."""
    p = subprocess.Popen(cmd, cwd=cwd, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    try:
        out, err = p.communicate(timeout=TIMEOUT)
        return p.returncode, out, err, False
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, err = p.communicate()
        return p.returncode, out, err, True


def stop_if_dirty(when):
    code, out, _, timed_out = run(["diff", "-r", "-q", "-x", "target", "-x", ".git",
                                   "-x", "w3c-resolution-suite", ORIG, COPY])
    if code != 0 or timed_out:
        print(f"the copy differs from the real tree {when}; nothing recorded for it:", file=sys.stderr)
        print(out.strip() or "(diff timed out or failed)", file=sys.stderr)
        sys.exit(2)


def source_lines(rel):
    with open(os.path.join(COPY, rel), encoding="utf-8") as f:
        return f.read().split("\n")


def item_at(line, indent):
    """line's item text when it sits at exactly indent spaces, visibility stripped."""
    if not line.startswith(" " * indent) or line[indent:indent + 1] == " ":
        return None
    item = line[indent:]
    for vis in ("pub(crate) ", "pub(super) ", "pub "):
        if item.startswith(vis):
            return item[len(vis):]
    return item


def fn_span(lines, start, indent):
    """1-based inclusive span of the fn whose header is lines[start], by the guard's rule:
    the header ends at the first line ending in '{', '}' or ';' (';' = no body); the body
    ends at the first later line equal to indent spaces plus '}'."""
    for h in range(start, len(lines)):
        t = lines[h].rstrip()
        if t.endswith(";"):
            return None
        if t.endswith("}"):
            return (start + 1, h + 1)
        if t.endswith("{"):
            close = " " * indent + "}"
            end = next((e for e in range(h + 1, len(lines)) if lines[e] == close), None)
            return None if end is None else (start + 1, end + 1)
    return None


def without_comment(line):
    """line stripped, without a // comment. A // after an odd number of '"' is in a string."""
    for m in re.finditer("//", line):
        if line.count('"', 0, m.start()) % 2 == 0:
            return line[:m.start()].strip()
    return line.strip()


def attributes_above(above):
    """The outer attributes of the item just below the lines above, each without its "#[" and
    with its lines joined, by the guard's rule: the lines directly above the item, // comments
    dropped, up to a blank line or a line ending in '}', '{' or ';'."""
    attributes = []
    for line in reversed(above):
        code = without_comment(line)
        if not line.strip() or code.endswith(("}", "{", ";")):
            break
        attributes.insert(0, code)
    return "".join(attributes).split("#[")[1:]


def may_be_left_out(attributes):
    """Whether one of the attributes is a cfg not in TEST_CFGS, or a cfg_attr, so that the item
    under them may not be compiled."""
    def bare(s):
        return "".join(s.split())
    accepted = [bare(cfg) for cfg in TEST_CFGS]
    return any(a.strip().startswith("cfg") and bare(a).removesuffix("]") not in accepted
               for a in attributes)


def inner_attributes(lines, lo, hi, indent):
    """The inner attributes of the module whose body is lines[lo:hi], each without its "#![":
    rustfmt puts each on a line of its own at the indent of the items."""
    items = (item_at(line, indent) for line in lines[lo:hi])
    return [without_comment(item[3:]) for item in items if item and item.startswith("#![")]


def path_attribute(attributes):
    """(followed, value) of the #[path = "..."] among attributes, by the guard's rule. value is
    None without one. followed is False for a path in a cfg_attr and for a value that is
    absolute, empty or escaped."""
    for attribute in attributes:
        if attribute.startswith("cfg_attr") and "path" in attribute:
            return False, None
        if re.match(r"path\s*=", attribute):
            value = re.fullmatch(r'path\s*=\s*"([^"\\/][^"\\]*)"\]', attribute)
            return (True, value.group(1)) if value else (False, None)
    return True, None


def find_module(lines, lo, hi, indent, m):
    """How the first `mod m {` or `mod m;` at indent in lines[lo:hi] declares m: ("inline",
    (first body line, closing line)), ("file", its #[path] or None), or None when there is
    none, its body never closes, it carries a path the guard refuses, or its attributes,
    outer or inner, may leave it out."""
    for i in range(lo, hi):
        item = item_at(lines[i], indent)
        if item not in (f"mod {m} {{", f"mod {m};"):
            continue
        attributes = attributes_above(lines[lo:i])
        if may_be_left_out(attributes):
            return None
        if item == f"mod {m};":
            followed, path = path_attribute(attributes)
            return ("file", path) if followed and (path is None or indent == 0) else None
        end = next((j for j in range(i + 1, hi) if lines[j] == " " * indent + "}"), None)
        if end is None or may_be_left_out(inner_attributes(lines, i + 1, end, indent + 4)):
            return None
        return "inline", (i + 1, end)
    return None


def first_file(candidates):
    """The first candidate that is a file the guard reads: a .rs file under src/ or
    tests/vectors/."""
    return next((rel for rel in candidates if rel.startswith(("src/", "tests/vectors/"))
                 and rel.endswith(".rs")
                 and os.path.isfile(os.path.join(COPY, rel))), None)


def module_file(m, path, declaring, children):
    """(file, directory of its child modules) of `mod m;` declared in the file declaring,
    whose child modules are in children; None when the file does not exist or an inner
    attribute of it may leave it out."""
    if path is not None:
        rel = first_file([os.path.normpath(os.path.join(os.path.dirname(declaring), path))])
        children = rel and os.path.dirname(rel)
    else:
        rel = first_file([f"{children}/{m}.rs", f"{children}/{m}/mod.rs"])
        children = f"{children}/{m}"
    if rel is None:
        return None
    lines = source_lines(rel)
    return None if may_be_left_out(inner_attributes(lines, 0, len(lines), 0)) else (rel, children)


def top_module(top):
    """module_file of the `mod <top>;` in src/lib.rs. A file under src/ that no declaration
    leads to is not compiled, so it does not count."""
    if not first_file(["src/lib.rs"]):
        return None
    lines = source_lines("src/lib.rs")
    kind, path = find_module(lines, 0, len(lines), 0, top) or (None, None)
    return module_file(top, path, "src/lib.rs", "src") if kind == "file" else None


def locate(citation):
    """(crate-relative normalized file, 1-based span) of `top::mod::…::fn`, by the guard's
    rule (resolve_path in tests/conformance.rs); None when it does not resolve.

    The top segment is the first `mod <top>;` in src/lib.rs. Each next segment is the first
    `mod m {` or `mod m;` at the item indent. An inline module is descended into. `mod m;`,
    the top one included, is followed to its file: its #[path] from the directory of the
    declaring file, else m.rs or m/mod.rs in the directory of the declaring file's child
    modules. That is the file's own directory for a mod.rs, for lib.rs and for a file reached
    through #[path], and <dir>/<stem> otherwise, plus the name of each inline module around
    the declaration. A missing file, and a #[path] inside an inline module or in a cfg_attr,
    do not resolve. Neither does a test when it, a module or a module file on the way to it is
    under a cfg not in TEST_CFGS, or under a cfg_attr."""
    parts = citation.split("::")
    top, mods, name = parts[0], parts[1:-1], parts[-1]
    found = top_module(top)
    if not found:
        return None
    rel, children = found
    lines = source_lines(rel)
    lo, hi, indent = 0, len(lines), 0
    for m in mods:
        kind, where = find_module(lines, lo, hi, indent, m) or (None, None)
        if kind == "inline":
            (lo, hi), indent, children = where, indent + 4, f"{children}/{m}"
            continue
        found = module_file(m, where, rel, children) if kind == "file" else None
        if not found:
            return None
        rel, children = found
        lines = source_lines(rel)
        lo, hi, indent = 0, len(lines), 0
    for i in range(lo, hi):
        item = item_at(lines[i], indent)
        if item is not None and item.startswith(f"fn {name}("):
            if may_be_left_out(attributes_above(lines[lo:i])):
                return None
            span = fn_span(lines, i, indent)
            return (rel, span) if span else None
    return None


def enclosing_fn(rel, line):
    """Name of the innermost fn in rel whose span holds the 1-based line, or None."""
    lines, best = source_lines(rel), None
    for k, text in enumerate(lines):
        h = FN_HEADER.match(text)
        if h:
            span = fn_span(lines, k, len(h.group(1)))
            if span and span[0] <= line <= span[1] and (best is None or span[0] >= best[1][0]):
                best = (h.group(2), span)
    return best[0] if best else None


def first_panic(stdout, test):
    """(file, line, first message line) of the first panic in test's captured output."""
    sec = re.search(rf"^---- {re.escape(test)} stdout ----$(.*?)(?=^---- |^failures:$|\Z)",
                    stdout, re.M | re.S)
    m = sec and re.search(r"panicked at ([^\s:]+):(\d+):\d+:\n(.*)", sec.group(1))
    return (m.group(1), int(m.group(2)), m.group(3).strip()) if m else None


def classify(test, panic):
    """The record of a red test's first panic: its kind, place and message. A module reached
    through #[path] panics at a path like src/m/../../tests/vectors/d.rs, which is normalized
    to the form locate returns before it is recorded or compared."""
    if panic is None:
        return {"kind": "unlocated"}
    file, line, msg = panic
    if os.path.isabs(file) and file.startswith(COPY + os.sep):
        file = os.path.relpath(file, COPY)
    file = os.path.normpath(file)
    rec = {"at": f"{file}:{line}", "msg": msg[:300]}
    for kind, path in [("own", test)] + [("helper", h) for h in HELPERS]:
        loc = locate(path)
        if loc and loc[0] == file and loc[1][0] <= line <= loc[1][1]:
            rec["kind"] = kind
            return rec
    rec["kind"] = "collateral"
    if not os.path.isabs(file) and os.path.exists(os.path.join(COPY, file)):
        rec["in"] = enclosing_fn(file, line)
    return rec


def failed(stdout):
    return re.findall(r"^test (\S+) \.\.\. FAILED$", stdout, re.M)


def occurrences(root, rel, old):
    """How many times old occurs in root/rel; 0 when the file does not exist."""
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as f:
            return f.read().count(old)
    except FileNotFoundError:
        return 0


def check(spec_path, orig):
    """Report every edit of SPEC whose old snippet does not occur exactly once in orig.
    Writes nothing. Returns the exit code: 1 when any mutation is broken, else 0."""
    with open(spec_path, encoding="utf-8") as f:
        muts = json.load(f)
    broken = 0
    for m in muts:
        bad = False
        for e in m["edits"]:
            n = occurrences(orig, e["file"], e["old"])
            if n != 1:
                print(f'{m["row"]} {m["label"]} {e["file"]}: the old snippet occurs {n} times')
                bad = True
        broken += bad
    print(f"{broken} of {len(muts)} mutations broken")
    return 1 if broken else 0


def usage():
    print("usage: python3 -I -B mutate.py SPEC.json RESULTS.jsonl\n"
          "       python3 -I -B mutate.py --check SPEC.json\n"
          "       python3 -I -B mutate.py --check-scratch", file=sys.stderr)
    sys.exit(2)


def copy_overlap(copy, orig):
    """How the resolved copy path overlaps the resolved real tree, or None when the two
    are separate: "is", "lies inside" or "contains"."""
    copy_real, orig_real = os.path.realpath(copy), os.path.realpath(orig)
    common = os.path.commonpath([copy_real, orig_real])
    if copy_real == orig_real:
        return "is"
    if common == orig_real:
        return "lies inside"
    if common == copy_real:
        return "contains"
    return None


def stop_unless_scratch_is_separate(scr, orig):
    """Exit 2 unless SCR/did-btcr2-rust is a tree apart from orig and SCR/target is not
    orig's target dir. Explicit exits, not asserts: python3 -O strips asserts."""
    copy = os.path.join(scr, "did-btcr2-rust")
    overlap = copy_overlap(copy, orig)
    if overlap:
        print(f"SCR/did-btcr2-rust must be a separate copy, but it {overlap} the real tree: "
              f"{os.path.realpath(copy)}", file=sys.stderr)
        sys.exit(2)
    target = os.path.join(scr, "target")
    if os.path.realpath(target) == os.path.realpath(os.path.join(orig, "target")):
        print(f"CARGO_TARGET_DIR must not be did-btcr2-rust/target: {os.path.realpath(target)}",
              file=sys.stderr)
        sys.exit(2)


def main():
    global COPY, ORIG, ENV
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        if "ORIG" not in os.environ:
            usage()
        sys.exit(check(sys.argv[2], os.environ["ORIG"]))
    if len(sys.argv) == 2 and sys.argv[1] == "--check-scratch":
        if "SCR" not in os.environ or "ORIG" not in os.environ:
            usage()
        stop_unless_scratch_is_separate(os.environ["SCR"], os.environ["ORIG"])
        sys.exit(0)
    if len(sys.argv) != 3 or sys.argv[1].startswith("--") or "SCR" not in os.environ \
            or "ORIG" not in os.environ:
        usage()
    spec_path, out_path = sys.argv[1], sys.argv[2]
    scr, ORIG = os.environ["SCR"], os.environ["ORIG"]
    stop_unless_scratch_is_separate(scr, ORIG)
    COPY = os.path.join(scr, "did-btcr2-rust")
    target = os.path.join(scr, "target")
    ENV = dict(os.environ, CARGO_TARGET_DIR=target, BTCR2_REQUIRE_TEST_SUITE="1")
    with open(spec_path, encoding="utf-8") as f:
        muts = json.load(f)
    stop_if_dirty("before the pass")
    for m in muts:
        saved = {}
        rec = {"row": m["row"], "label": m["label"], "desc": m["desc"], "tests": m["tests"]}
        try:
            for e in m["edits"]:
                p = os.path.join(COPY, e["file"])
                try:
                    with open(p, encoding="utf-8") as f:
                        text = f.read()
                except OSError as err:
                    # Recorded like a snippet that does not occur once, so the
                    # mutations after it still run.
                    raise ValueError(f'{e["file"]}: cannot be read ({err.strerror or err})') from err
                saved.setdefault(p, text)
                n = text.count(e["old"])
                if n != 1:
                    raise ValueError(f'{e["file"]}: the old snippet occurs {n} times')
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text.replace(e["old"], e["new"], 1))
            _, out, err, timed_out = run(
                ["cargo", "test", "-p", "did-btcr2", "--lib", "--locked", "--", "--exact", *m["tests"]],
                cwd=COPY)
            both = out + err
            rec["timeout"] = timed_out
            rec["compiled"] = "could not compile" not in both
            rec["ran"] = sum(int(x) for x in re.findall(r"^running (\d+) tests?$", out, re.M))
            rec["red"] = [t for t in m["tests"] if t in failed(out)]
            rec["green"] = [t for t in m["tests"] if re.search(rf"^test {re.escape(t)} \.\.\. ok$", out, re.M)]
            rec["panics"] = {t: classify(t, first_panic(out, t)) for t in rec["red"]}
            if not rec["compiled"]:
                rec["compile_error"] = "\n".join(l for l in both.splitlines() if l.startswith("error"))[:2000]
            if rec["compiled"] and not timed_out and not rec["red"]:
                _, out, _, full_timed_out = run(["cargo", "test", "-p", "did-btcr2", "--lib", "--locked"], cwd=COPY)
                rec["full_suite_timeout"] = full_timed_out
                rec["uncited_red"] = sorted(set(failed(out)) - set(m["tests"]))
        except ValueError as err:
            rec["spec_error"] = str(err)
        finally:
            for p, text in saved.items():
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
                os.utime(p, None)
        stop_if_dirty(f'after reverting {m["row"]} {m["label"]}')
        rec["revert_clean"] = True
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        kinds = ",".join(f'{t.rsplit("::", 1)[-1]}={v["kind"]}' for t, v in rec.get("panics", {}).items())
        print(m["row"], m["label"], "red", len(rec.get("red", [])), "of", len(m["tests"]),
              "ran", rec.get("ran"), kinds, "TIMEOUT" if rec.get("timeout") else "",
              rec.get("spec_error", ""), "" if rec.get("compiled", True) else "COMPILE ERROR",
              "" if "uncited_red" not in rec else "uncited red: " + (", ".join(rec["uncited_red"]) or "none"),
              flush=True)


if __name__ == "__main__":
    main()
