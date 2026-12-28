"""Self-test of the mutation kit against a did-btcr2-rust tree.

Usage: python3 -I -B test_mutate.py TREE

TREE is a did-btcr2-rust tree (the real one or a copy); it is only read. Checks that
mutate.py locates cited tests, in inline modules and in module files, and classifies panics
as the conformance guard does, that every test the catalogs cite resolves in TREE, that
its HELPERS and TEST_CFGS equal TOKEN_HELPERS and TEST_CFGS in TREE/tests/conformance.rs, that --check reports a
broken catalog, that the run refuses the real tree's target dir and a copy that is the
real tree, lies inside it or contains it, that report.py --cited counts red per row, and
that render_md.py renders the records mutate.py writes. Temporary files go to the system temp dir.
Prints "ok" and exits 0, or names the first failed check and exits 1. The checks do not
use assert, so they also hold under python3 -O.
"""
import glob, importlib.util, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MUTATE = os.path.join(HERE, "mutate.py")
REPORT = os.path.join(HERE, "report.py")
RENDER = os.path.join(HERE, "render_md.py")


def check(ok, msg):
    if not ok:
        print(f"FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


def run(script, args, env_extra=None, flags=("-I", "-B")):
    env = dict(os.environ, **(env_extra or {}))
    p = subprocess.run([sys.executable, *flags, script, *args], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p.returncode, p.stdout, p.stderr


if len(sys.argv) != 2:
    print("usage: python3 -I -B test_mutate.py TREE", file=sys.stderr)
    sys.exit(2)
TREE = os.path.abspath(sys.argv[1])

spec = importlib.util.spec_from_file_location("mutate", MUTATE)
mu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mu)
mu.COPY = TREE

# Every citation resolves to a span, as the conformance guard's find_test_in_source does.
cites = [
    "document::tests::invalid_did_update_detail",
    "document::tests::signed_updates::update_rejects_id_change",
    "resolver::tests::minted::minted_fork_raises_late_publishing",
    "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
    "identifier::sha256_hash_serde_tests::sha256_hash_round_trips_as_base64url_no_pad",
    "update::tests::confirm_duplicate_in_range_mismatch_is_late_publishing",
    "test_vectors::read_fixture_or_skip",
    "zcap::tests::test_round_trip",
    "document::tests::source_documents",
]
for c in cites:
    loc = mu.locate(c)
    check(loc is not None, f"locate({c}) found no fn")
    rel, span = loc
    check(span[0] <= span[1], f"locate({c}) gave an empty span {span}")
check(mu.locate("document::tests::no_such_test_anywhere") is None,
      "locate of a missing fn must be None")

# So does every test the catalogs cite.
catalogs = sorted(glob.glob(os.path.join(HERE, "spec-*.json")))
check(catalogs, "no spec-*.json beside this script")
for path in catalogs:
    with open(path, encoding="utf-8") as f:
        for mutation in json.load(f):
            for c in mutation["tests"]:
                check(mu.locate(c) is not None,
                      f"{os.path.basename(path)} {mutation['row']} {mutation['label']} cites {c}, "
                      "which does not resolve")

rel, span = mu.locate("document::tests::source_documents")
check(mu.enclosing_fn(rel, span[0] + 2) == "source_documents",
      f"enclosing_fn at {rel}:{span[0] + 2} is {mu.enclosing_fn(rel, span[0] + 2)}, not source_documents")
rel2, span2 = mu.locate("resolver::tests::minted::minted_fork_raises_late_publishing")
mid = (span2[0] + span2[1]) // 2

# Two scripted failures: one panics inside another fn (collateral), one inside its own body.
out = f"""running 2 tests
test document::tests::signed_updates::update_rejects_id_change ... FAILED
test resolver::tests::minted::minted_fork_raises_late_publishing ... FAILED

failures:

---- document::tests::signed_updates::update_rejects_id_change stdout ----

thread 'document::tests::signed_updates::update_rejects_id_change' panicked at {rel}:{span[0]+2}:14:
the source documents build
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- resolver::tests::minted::minted_fork_raises_late_publishing stdout ----

thread 'resolver::tests::minted::minted_fork_raises_late_publishing' panicked at {rel2}:{mid}:9:
assertion `left == right` failed

failures:
    document::tests::signed_updates::update_rejects_id_change
    resolver::tests::minted::minted_fork_raises_late_publishing

test result: FAILED. 0 passed; 2 failed
"""
failed = mu.failed(out)
check(failed == ["document::tests::signed_updates::update_rejects_id_change",
                 "resolver::tests::minted::minted_fork_raises_late_publishing"],
      f"failed() parsed {failed}")
collateral = mu.classify(failed[0], mu.first_panic(out, failed[0]))
check(collateral.get("kind") == "collateral" and collateral.get("in") == "source_documents"
      and collateral.get("at") == f"{rel}:{span[0] + 2}",
      f"a panic inside source_documents classified {collateral}")
own = mu.classify(failed[1], mu.first_panic(out, failed[1]))
check(own.get("kind") == "own" and own.get("at") == f"{rel2}:{mid}",
      f"a panic inside the test's own body classified {own}")
hrel, hspan = mu.locate("document::tests::invalid_did_update_detail")
helper = mu.classify("document::tests::signed_updates::update_rejects_id_change", (hrel, hspan[0] + 1, "x"))
check(helper.get("kind") == "helper", f"a panic inside a HELPERS fn classified {helper}")
unlocated = mu.classify("document::tests::signed_updates::update_rejects_id_change", None)
check(unlocated == {"kind": "unlocated"}, f"no panic line classified {unlocated}")

# HELPERS must equal TOKEN_HELPERS, or a helper-located red would be called collateral.
with open(os.path.join(TREE, "tests", "conformance.rs"), encoding="utf-8") as f:
    conformance = f.read()
m = re.search(r"const TOKEN_HELPERS: &\[&str\] = &\[(.*?)\];", conformance, re.S)
check(m is not None, "tests/conformance.rs has no `const TOKEN_HELPERS: &[&str] = &[...];`")
token_helpers = re.findall(r'"([^"]+)"', m.group(1))
check(token_helpers == mu.HELPERS,
      f"mutate.py HELPERS {mu.HELPERS} differ from tests/conformance.rs TOKEN_HELPERS {token_helpers}")

# TEST_CFGS must be the guard's, or the two would resolve different citations.
m = re.search(r"const TEST_CFGS: &\[&str\] = &\[(.*?)\];", conformance, re.S)
check(m is not None, "tests/conformance.rs has no `const TEST_CFGS: &[&str] = &[...];`")
test_cfgs = [raw or plain for raw, plain in re.findall(r'r#"(.*?)"#|"([^"]+)"', m.group(1))]
check(test_cfgs == mu.TEST_CFGS,
      f"mutate.py TEST_CFGS {mu.TEST_CFGS} differ from tests/conformance.rs TEST_CFGS {test_cfgs}")

tmp = tempfile.mkdtemp()
try:
    # Module files are followed by the guard's rule, on the tree shapes its self-tests use.
    TEST = "#[test]\nfn name() {\n    panic!();\n}\n"
    PATH = '#[path = "%s"]\n'
    modules = os.path.join(tmp, "modules")
    for name, text in {
        "src/lib.rs": "pub mod m;\nmod gone;\nmod inline {\n    fn other() {}\n}\n\n#[cfg(test)]\n" + PATH % "../tests/vectors/top.rs"
                      + "pub(crate) mod top;\n" + PATH % "../tests/vectors/none.rs" + "mod gone_path;\n"
                      + PATH % "not_rs.inc" + "mod not_rs;\n",
        "src/not_rs.inc": TEST,
        # Stale: lib.rs leads elsewhere, declares nothing, or holds an inline module.
        "src/top.rs": "\n\n\n" + TEST + "\nfn stale() {}\n",
        "src/gone_path.rs": TEST,
        "src/undeclared.rs": TEST,
        "src/undeclared_dir/mod.rs": TEST,
        "src/inline.rs": TEST,
        "src/m.rs": "mod tests;\nmod dir;\nmod gone;\n" + PATH % "../tests/vectors/none.rs"
                    + "mod gone_path;\n" + PATH % "../tests/elsewhere.rs" + "mod elsewhere;\n"
                    + '#[cfg_attr(test, path = "b.rs")]\nmod b;\n'
                    + "mod a {\n    mod b;\n    " + PATH % "c.rs" + "    mod c;\n}\n\n" + TEST,
        "src/m/tests.rs": "mod topic;\n#[cfg(test)]\n" + PATH % "../../tests/vectors/d.rs"
                          + "// The drivers;\nmod vectors;\n\nmod inline {\n    #[test]\n    fn name() {}\n}\n",
        "src/m/tests/topic.rs": TEST,
        "src/m/dir/mod.rs": "mod kid;\n",
        "src/m/dir/kid.rs": TEST,
        "src/m/a/b.rs": TEST,
        "src/m/a/c.rs": TEST,
        "src/m/b.rs": TEST,
        "src/c.rs": TEST,
        "tests/elsewhere.rs": TEST,
        "tests/vectors/d.rs": "mod kid;\n\n" + TEST + "\nfn other() {\n    panic!();\n}\n",
        "tests/vectors/kid.rs": TEST,
        "tests/vectors/d/kid.rs": "fn decoy() {}\n",
        "tests/vectors/top.rs": "mod kid;\n\n" + TEST,
    }.items():
        path = os.path.join(modules, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    mu.COPY = modules
    for c, expected in [
        ("m::tests::topic::name", ("src/m/tests/topic.rs", (2, 4))),
        ("m::tests::inline::name", ("src/m/tests.rs", (9, 9))),
        ("m::dir::kid::name", ("src/m/dir/kid.rs", (2, 4))),
        ("m::a::b::name", ("src/m/a/b.rs", (2, 4))),
        ("m::tests::vectors::name", ("tests/vectors/d.rs", (4, 6))),
        ("m::tests::vectors::kid::name", ("tests/vectors/kid.rs", (2, 4))),
        ("top::name", ("tests/vectors/top.rs", (4, 6))),
        ("top::kid::name", ("tests/vectors/kid.rs", (2, 4))),
        ("m::gone::name", None),
        ("m::gone_path::name", None),
        ("m::elsewhere::name", None),
        ("gone::name", None),
        ("gone_path::name", None),
        ("not_rs::name", None),
        ("top::stale", None),
        ("undeclared::name", None),
        ("undeclared_dir::name", None),
        ("inline::name", None),
        ("m::name", ("src/m.rs", (17, 19))),
        ("m::tests::name", None),
        ("m::tests::vectors::kid::other", None),
        ("m::a::c::name", None),
        ("m::b::name", None),
    ]:
        check(mu.locate(c) == expected, f"locate({c}) is {mu.locate(c)}, not {expected}")
    # A cfg on the way to the test, in each place the guard judges: the mod line of a module
    # in its own file, at the top level and below, that of an inline module, an inner
    # attribute of a followed file and of an inline module, and the test itself.
    def cfg_tree(attribute):
        outer, inner = f"#[{attribute}]\n", f"#![{attribute}]\n"
        return {
            "src/lib.rs": "mod m;\nmod inner_top;\n" + outer + "mod top;\n",
            "src/top.rs": TEST,
            "src/inner_top.rs": "//! Docs.\n" + inner + "\n" + TEST,
            "src/m.rs": outer + "mod file;\nmod inner_file;\nmod between;\n"
                        + outer + "mod inline {\n    #[test]\n    fn name() {}\n}\n"
                        + "mod inner_inline {\n    " + inner + "\n    #[test]\n    fn name() {}\n}\n"
                        + outer + "#[test]\nfn first() {}\n#[test]\n" + outer + "fn last() {}\n"
                        + f"#[{attribute}] // why;\n// Why;\n#[test]\nfn commented() {{}}\n",
            "src/m/file.rs": TEST,
            "src/m/inner_file.rs": "//! Docs.\n\n" + inner + "\n" + TEST,
            "src/m/between.rs": inner + "mod kid;\n",
            "src/m/between/kid.rs": TEST,
        }

    judged = ["top::name", "inner_top::name", "m::file::name", "m::inner_file::name",
              "m::between::kid::name", "m::inline::name", "m::inner_inline::name", "m::first",
              "m::last", "m::commented"]
    for n, (attribute, passes) in enumerate([
        ("cfg(test)", True),
        ('cfg(any(test, feature = "test-support"))', True),
        ("allow(dead_code)", True),
        ("cfg(any())", False),
        ("cfg(unix)", False),
        ("cfg(not(test))", False),
        ("cfg(all(test, unix))", False),
        ('cfg(feature = "test-support")', False),
        ("cfg_attr(unix, cfg(any()))", False),
        ("cfg_attr(unix, ignore)", False),
    ]):
        mu.COPY = os.path.join(tmp, f"cfg-{n}")
        for name, text in cfg_tree(attribute).items():
            path = os.path.join(mu.COPY, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        for c in judged:
            check((mu.locate(c) is not None) == passes,
                  f"locate({c}) under {attribute} is {mu.locate(c)}")
    mu.COPY = modules

    # rustc reports a module reached through #[path] by the unnormalized path.
    raw = "src/m/../../tests/vectors/d.rs"
    for file in (raw, os.path.join(modules, raw)):
        rec = mu.classify("m::tests::vectors::name", (file, 5, "x"))
        check(rec == {"kind": "own", "at": "tests/vectors/d.rs:5", "msg": "x"},
              f"a panic at {file}:5, in the test's own body, classified {rec}")
        rec = mu.classify("m::tests::vectors::name", (file, 9, "x"))
        check(rec == {"kind": "collateral", "at": "tests/vectors/d.rs:9", "msg": "x", "in": "other"},
              f"a panic at {file}:9, in another fn, classified {rec}")
    mu.COPY = TREE

    # --check: one mutation whose old snippet occurs once, one whose snippet occurs nowhere.
    zcap = os.path.join(TREE, "src", "zcap.rs")
    with open(zcap, encoding="utf-8") as f:
        once = "fn test_round_trip("
        check(f.read().count(once) == 1, f"src/zcap.rs must hold `{once}` exactly once")
    absent = "this snippet occurs in no source file " + "x" * 16
    catalog = [
        {"row": "r.md:a", "label": "a1", "desc": "d", "tests": [],
         "edits": [{"file": "src/zcap.rs", "old": once, "new": "fn renamed("}]},
        {"row": "r.md:b", "label": "b1", "desc": "d", "tests": [],
         "edits": [{"file": "src/zcap.rs", "old": absent, "new": "y"}]},
    ]
    spec_path = os.path.join(tmp, "spec.json")
    with open(spec_path, "w", encoding="utf-8") as f:
        json.dump(catalog, f)
    code, stdout, stderr = run(MUTATE, ["--check", spec_path], {"ORIG": TREE})
    check(code == 1, f"--check on a broken catalog exited {code}: {stdout}{stderr}")
    check(stdout.splitlines() == ["r.md:b b1 src/zcap.rs: the old snippet occurs 0 times",
                                  "1 of 2 mutations broken"],
          f"--check printed {stdout!r}")
    missing_path = os.path.join(tmp, "spec-missing.json")
    with open(missing_path, "w", encoding="utf-8") as f:
        json.dump([{"row": "r.md:c", "label": "c1", "desc": "d", "tests": [],
                    "edits": [{"file": "src/no_such_file.rs", "old": "x", "new": "y"}]}], f)
    code, stdout, _ = run(MUTATE, ["--check", missing_path], {"ORIG": TREE})
    check(code == 1 and stdout.splitlines() == [
        "r.md:c c1 src/no_such_file.rs: the old snippet occurs 0 times", "1 of 1 mutations broken"],
        f"--check of a missing file exited {code} and printed {stdout!r}")
    sound_path = os.path.join(tmp, "spec-sound.json")
    with open(sound_path, "w", encoding="utf-8") as f:
        json.dump(catalog[:1], f)
    code, stdout, _ = run(MUTATE, ["--check", sound_path], {"ORIG": TREE})
    check(code == 0 and stdout.splitlines() == ["0 of 1 mutations broken"],
          f"--check of a sound catalog exited {code} and printed {stdout!r}")

    # The run refuses a target dir that is the real tree's, even under -O.
    scr = os.path.join(tmp, "scr")
    os.mkdir(scr)
    os.symlink(os.path.join(TREE, "target"), os.path.join(scr, "target"))
    code, _, stderr = run(MUTATE, [os.devnull, os.path.join(tmp, "x.jsonl")],
                          {"SCR": scr, "ORIG": TREE}, flags=("-O", "-I", "-B"))
    check(code == 2 and "CARGO_TARGET_DIR must not be did-btcr2-rust/target" in stderr,
          f"a SCR/target resolving to TREE/target exited {code}: {stderr}")
    check(not os.path.exists(os.path.join(tmp, "x.jsonl")), "the refused run wrote a results file")

    # The run refuses a copy that is the real tree, lies inside it or contains it, before
    # it writes anything, even under -O; --check-scratch makes the same checks alone.
    real = os.path.join(tmp, "real", "did-btcr2-rust")
    os.makedirs(os.path.join(real, "src"))
    sentinel = os.path.join(real, "src", "zcap.rs")
    with open(sentinel, "w", encoding="utf-8") as f:
        f.write("fn test_round_trip() {}\n")
    outer = os.path.join(tmp, "outer")
    nested = os.path.join(outer, "did-btcr2-rust", "inner", "did-btcr2-rust")
    os.makedirs(nested)
    linked = os.path.join(tmp, "linked")
    os.mkdir(linked)
    os.symlink(real, os.path.join(linked, "did-btcr2-rust"))
    with open(os.path.join(tmp, "rename.json"), "w", encoding="utf-8") as f:
        json.dump([{"row": "r.md:a", "label": "a1", "desc": "d", "tests": [],
                    "edits": [{"file": "src/zcap.rs", "old": "fn test_round_trip(",
                               "new": "fn renamed("}]}], f)
    for name, scr, orig, overlap in [
        ("the superproject root", os.path.dirname(real), real, "is"),
        ("a symbolic link to the real tree", linked, real, "is"),
        ("a directory inside the real tree", os.path.join(real, "scratch"), real, "lies inside"),
        ("an ancestor of the real tree", outer, nested, "contains"),
    ]:
        results = os.path.join(tmp, "overlap.jsonl")
        code, _, stderr = run(MUTATE, [os.path.join(tmp, "rename.json"), results],
                              {"SCR": scr, "ORIG": orig}, flags=("-O", "-I", "-B"))
        check(code == 2 and f"must be a separate copy, but it {overlap} the real tree" in stderr,
              f"a run with SCR as {name} exited {code}: {stderr}")
        check(not os.path.exists(results), f"the run with SCR as {name} wrote a results file")
        code, stdout, stderr = run(MUTATE, ["--check-scratch"], {"SCR": scr, "ORIG": orig})
        check(code == 2 and f"it {overlap} the real tree" in stderr and stdout == "",
              f"--check-scratch with SCR as {name} exited {code}: {stdout}{stderr}")
    with open(sentinel, encoding="utf-8") as f:
        check(f.read() == "fn test_round_trip() {}\n", "a refused run edited the real tree")
    code, stdout, stderr = run(MUTATE, ["--check-scratch"],
                               {"SCR": os.path.join(tmp, "separate"), "ORIG": real})
    check(code == 0 and stdout == "" and stderr == "",
          f"--check-scratch with a separate SCR exited {code}: {stdout}{stderr}")

    # report.py --cited: a citation counts only when a record of its own row turns it red.
    conf = os.path.join(tmp, "conformance.rs")
    with open(conf, "w", encoding="utf-8") as f:
        f.write("""const CURATED: &[ConformanceRow] = &[
    ConformanceRow {
        id: "x.md:row-a",
        status: Status::Covered {
            tests: &[
                // one citation
                "m::tests::t_a",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "x.md:row-b",
        status: Status::Partial {
            tests: &["m::tests::t_b"],
            missing: "the rest",
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "x.md:row-c",
        status: Status::DeferredProducerSide,
    },
];
""")

    def cited(name, records):
        path = os.path.join(tmp, name + ".jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(dict({"desc": "d", "tests": []}, **r)) + "\n")
        code, stdout, stderr = run(REPORT, ["--cited", conf, path])
        return code, stdout.splitlines(), stderr

    a_green = {"row": "x.md:row-a", "label": "a1", "red": []}
    b_red = {"row": "x.md:row-b", "label": "b1", "red": ["m::tests::t_b"]}
    # (i) t_a is red only under another row and under the control pseudo-row.
    code, lines, err = cited("other-row", [
        a_green, {"row": "x.md:row-b", "label": "b1", "red": ["m::tests::t_a", "m::tests::t_b"]},
        {"row": "control", "label": "c", "red": ["m::tests::t_a"]}])
    check(code == 1 and lines == ["x.md:row-a Covered m::tests::t_a"],
          f"--cited with t_a red only under another row exited {code}: {lines} {err}")
    # (ii) t_a is red only under a note: row, which evidences no matrix row.
    code, lines, err = cited("note-row", [
        a_green, b_red, {"row": "note:x", "label": "n", "red": ["m::tests::t_a"]}])
    check(code == 1 and lines == ["x.md:row-a Covered m::tests::t_a"],
          f"--cited with t_a red only under a note: row exited {code}: {lines} {err}")
    # (iii) a record of the same row turns t_a red: nothing to report.
    code, lines, err = cited("same-row", [
        {"row": "x.md:row-a", "label": "a1", "red": ["m::tests::t_a"]}, b_red])
    check(code == 0 and lines == [], f"--cited with t_a red under its own row exited {code}: {lines} {err}")
    # A later record of the same (row, label) replaces the earlier one.
    code, lines, err = cited("re-run", [
        {"row": "x.md:row-a", "label": "a1", "red": ["m::tests::t_a"]}, a_green, b_red])
    check(code == 1 and lines == ["x.md:row-a Covered m::tests::t_a"],
          f"--cited after a green re-run of the same mutation exited {code}: {lines} {err}")
    # A Covered row with no record fails; an unevidenced Partial row is only reported.
    code, lines, err = cited("no-record", [b_red])
    check(code == 1 and lines == ["x.md:row-a Covered (no record)"],
          f"--cited with no record of the Covered row exited {code}: {lines} {err}")
    code, lines, err = cited("partial-only", [{"row": "x.md:row-a", "label": "a1",
                                               "red": ["m::tests::t_a"]},
                                              {"row": "x.md:row-b", "label": "b1", "red": []}])
    check(code == 0 and lines == ["x.md:row-b Partial m::tests::t_b"],
          f"--cited with only a Partial citation unevidenced exited {code}: {lines} {err}")
    # A file without a CURATED table is an input error, not a finding.
    with open(conf, "w", encoding="utf-8") as f:
        f.write("const OTHER: &[u8] = &[];\n")
    code, lines, err = cited("no-table", [b_red])
    check(code == 2 and "no `const CURATED" in err,
          f"--cited on a file without CURATED exited {code}: {lines} {err}")

    def fake_pass(name, catalog):
        """Run mutate.py over catalog against a one-file fake tree and a copy of it.
        Every mutation must be refused before cargo runs. Returns (exit code, stderr,
        results path, records)."""
        base = os.path.join(tmp, "fake-" + name)
        orig = os.path.join(base, "orig")
        os.makedirs(os.path.join(orig, "src"))
        with open(os.path.join(orig, "src", "zcap.rs"), "w", encoding="utf-8") as f:
            f.write("fn test_round_trip() {}\n")
        shutil.copytree(orig, os.path.join(base, "scr", "did-btcr2-rust"))
        spec = os.path.join(base, "spec.json")
        with open(spec, "w", encoding="utf-8") as f:
            json.dump(catalog, f)
        results = os.path.join(base, "results.jsonl")
        code, _, stderr = run(MUTATE, [spec, results],
                              {"SCR": os.path.join(base, "scr"), "ORIG": orig})
        records = []
        if os.path.exists(results):
            with open(results, encoding="utf-8") as f:
                records = [json.loads(line) for line in f if line.strip()]
        return code, stderr, results, records

    def render(name, results):
        """render_md.py over results with a template of the three markers alone:
        (exit code, the output's lines, stderr)."""
        template = os.path.join(tmp, name + "-template.md")
        with open(template, "w", encoding="utf-8") as f:
            f.write("@@TABLE@@\n\n@@FLOOR@@\n\n@@CITATIONS@@\n")
        out = os.path.join(tmp, name + "-out.md")
        code, _, stderr = run(RENDER, [template, out, results])
        lines = []
        if os.path.exists(out):
            with open(out, encoding="utf-8") as f:
                lines = f.read().splitlines()
        return code, lines, stderr

    # A record mutate.py writes when an edit's old snippet does not occur exactly once
    # carries spec_error and no red, ran or panics; render_md.py says so in its row.
    code, stderr, results, records = fake_pass("spec-error", [
        {"row": "r.md:s", "label": "s1", "desc": "d", "tests": ["m::tests::t_s"],
         "edits": [{"file": "src/zcap.rs", "old": absent, "new": "y"}]}])
    check(code == 0 and len(records) == 1
          and records[0].get("spec_error") == "src/zcap.rs: the old snippet occurs 0 times"
          and "red" not in records[0] and "ran" not in records[0],
          f"a pass over a broken snippet exited {code} and wrote {records}: {stderr}")
    code, lines, stderr = render("spec-error", results)
    check(code == 0, f"render_md.py on a spec_error record exited {code}: {stderr}")
    check("| `r.md:s` | (s1) d | spec error: src/zcap.rs: the old snippet occurs 0 times | "
          "—/1 | spec error | yes |" in lines, f"render_md.py rendered {lines}")
    check("- `r.md:s`: **NO OWN-BODY RED**" in lines
          and "  - `m::tests::t_s` -> **never red**" in lines,
          f"render_md.py rendered the floor and citations as {lines}")

    # An edit of a file that does not exist is recorded as a spec error, and the pass
    # goes on to the next mutation instead of dying with a traceback.
    code, stderr, results, records = fake_pass("missing-file", [
        {"row": "r.md:m", "label": "m1", "desc": "d", "tests": [],
         "edits": [{"file": "src/no_such_file.rs", "old": "x", "new": "y"}]},
        {"row": "r.md:m", "label": "m2", "desc": "d", "tests": [],
         "edits": [{"file": "src/zcap.rs", "old": absent, "new": "y"}]}])
    check(code == 0 and "Traceback" not in stderr,
          f"a pass with a missing edit file exited {code}: {stderr}")
    check([(r["label"], r.get("spec_error")) for r in records] == [
        ("m1", "src/no_such_file.rs: cannot be read (No such file or directory)"),
        ("m2", "src/zcap.rs: the old snippet occurs 0 times")],
        f"a pass with a missing edit file wrote {records}")

    # The uncited-red cell says "none" only for a mutation that every test survived in a
    # finished full-suite run; one that was never fully tested says why.
    tested = {"desc": "d", "tests": ["m::tests::t_u"], "timeout": False, "compiled": True,
              "ran": 1, "red": [], "green": ["m::tests::t_u"], "panics": {}, "revert_clean": True}
    cases = [
        ("compile", {"compiled": False, "ran": 0, "green": [], "compile_error": "error[E0425]"},
         "did not compile"),
        ("timeout", {"timeout": True, "green": []}, "timeout"),
        ("no-full-suite", {}, "full suite not run"),
        ("full-suite-timeout", {"full_suite_timeout": True, "uncited_red": []},
         "full suite timed out"),
        ("survivor", {"full_suite_timeout": False, "uncited_red": []}, "none"),
        ("uncited", {"full_suite_timeout": False, "uncited_red": ["m::tests::other"]},
         "m::tests::other"),
        ("red", {"red": ["m::tests::t_u"], "green": [],
                 "panics": {"m::tests::t_u": {"kind": "own", "at": "src/m.rs:3", "msg": "x"}}},
         "—"),
    ]
    results = os.path.join(tmp, "untested.jsonl")
    with open(results, "w", encoding="utf-8") as f:
        for label, fields, _ in cases:
            f.write(json.dumps(dict(tested, row="r.md:u", label=label, **fields)) + "\n")
    code, lines, stderr = render("untested", results)
    check(code == 0, f"render_md.py on untested records exited {code}: {stderr}")
    for label, _, expected in cases:
        row = [l for l in lines if l.startswith(f"| `r.md:u` | ({label}) ")]
        check(len(row) == 1 and row[0].split(" | ")[4] == expected,
              f"the {label} record's uncited cell is not {expected!r}: {row}")
finally:
    shutil.rmtree(tmp)

print("ok")
