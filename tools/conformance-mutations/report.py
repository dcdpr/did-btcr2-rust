"""Summarise mutate.py results files.

Usage: python3 -I -B report.py RESULTS.jsonl [MORE.jsonl ...]
       python3 -I -B report.py --cited CONFORMANCE_RS RESULTS.jsonl [MORE.jsonl ...]

Later records with the same (row, label) replace earlier ones (re-runs after a fix-up).
Prints one markdown table line per record, then per-row never-red citations, the
own-body floor check (NO OWN-BODY RED), and flags for unusable records.

--cited reads the CURATED rows of CONFORMANCE_RS (tests/conformance.rs) and checks each
Covered or Partial row's citations against the records. A citation is evidenced only when
a record of the same row lists it in "red"; a record of a row with no CURATED entry (the
"control" pseudo-row, a "note:" row) evidences nothing. It prints
"<row id> <Covered|Partial> <citation>" for each citation no record of its row turns red,
and "<row id> <Covered|Partial> (no record)" for a row with no record at all. It exits 1
when it prints any Covered line; Partial lines are informational.
"""
import json, re, sys


def short(test):
    return test.rsplit("::", 1)[-1]


def red_cell(rec):
    parts = []
    for t in rec.get("red", []):
        p = rec.get("panics", {}).get(t)
        if p is None:
            parts.append(f"{short(t)} (NO PANIC ENTRY)")
        elif p["kind"] == "collateral":
            where = p.get("at", "?")
            inside = p.get("in")
            parts.append(f"{short(t)} (collateral: {where}" + (f" in {inside})" if inside else ")"))
        else:
            parts.append(f"{short(t)} ({p['kind']})")
    return ", ".join(parts) or "none"


def load(paths):
    """(records by (row, label), keys in first-seen order); a later record of the same
    (row, label) replaces the earlier one."""
    records = {}
    order = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                key = (rec["row"], rec["label"])
                if key not in records:
                    order.append(key)
                records[key] = rec
    return records, order


def fail(msg):
    """Exit 2: a usage or input error, distinct from the 1 that reports an unevidenced row."""
    print(msg, file=sys.stderr)
    sys.exit(2)


def curated_rows(conformance_rs):
    """[(id, status, [citation, ...])] of the CURATED table, in table order."""
    with open(conformance_rs, encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"^const CURATED: &\[ConformanceRow\] = &\[\n(.*?)^\];$", text, re.M | re.S)
    if m is None:
        fail(f"{conformance_rs}: no `const CURATED: &[ConformanceRow] = &[` table")
    rows = []
    for chunk in ("\n" + m.group(1)).split("\n    ConformanceRow {")[1:]:
        ident = re.search(r'^\s*id: "([^"]+)"', chunk, re.M)
        status = re.search(r"status: Status::(\w+)", chunk)
        if ident is None or status is None:
            fail(f"{conformance_rs}: a CURATED row without an id or a status:\n{chunk[:300]}")
        tests = []
        listed = re.search(r"tests: &\[(.*?)\]", chunk, re.S)
        if listed:
            body = "\n".join(l for l in listed.group(1).split("\n") if not l.strip().startswith("//"))
            tests = re.findall(r'"([^"]+)"', body)
        rows.append((ident.group(1), status.group(1), tests))
    if not rows:
        fail(f"{conformance_rs}: the CURATED table has no rows")
    return rows


def unevidenced_citations(conformance_rs, paths):
    """Print the Covered and Partial citations no record of their row turns red.
    Returns the exit code: 1 when a Covered line was printed, else 0."""
    records, _ = load(paths)
    red_by_row = {}
    for (row, _), rec in records.items():
        red_by_row.setdefault(row, set()).update(rec.get("red", []))
    code = 0
    for ident, status, tests in curated_rows(conformance_rs):
        if status not in ("Covered", "Partial"):
            continue
        if ident not in red_by_row:
            lines = [f"{ident} {status} (no record)"]
        else:
            lines = [f"{ident} {status} {t}" for t in tests if t not in red_by_row[ident]]
        for line in lines:
            print(line)
        if lines and status == "Covered":
            code = 1
    return code


def main():
    if sys.argv[1:2] == ["--cited"]:
        if len(sys.argv) < 4:
            fail("usage: python3 -I -B report.py --cited CONFORMANCE_RS RESULTS.jsonl [MORE.jsonl ...]")
        sys.exit(unevidenced_citations(sys.argv[2], sys.argv[3:]))
    records, order = load(sys.argv[1:])

    print("| row | label | desc | red tests | ran/cited | uncited red | revert clean |")
    print("|---|---|---|---|---|---|---|")
    for key in order:
        r = records[key]
        if r.get("red"):
            uncited = ""
        elif "uncited_red" in r:
            uncited = ", ".join(r["uncited_red"]) or "none"
        else:
            uncited = ""
        print(f"| {r['row']} | {r['label']} | {r['desc']} | {red_cell(r)} | "
              f"{r.get('ran')}/{len(r['tests'])} | {uncited} | "
              f"{'yes' if r.get('revert_clean') else 'NO'} |")

    rows = {}
    for key in order:
        rows.setdefault(key[0], []).append(records[key])

    print()
    for row, recs in rows.items():
        cited = []
        for r in recs:
            for t in r["tests"]:
                if t not in cited:
                    cited.append(t)
        ever_red = {t for r in recs for t in r.get("red", [])}
        never = [t for t in cited if t not in ever_red]
        if never:
            print(f"never red: {row}: " + ", ".join(never))

    print()
    for row, recs in rows.items():
        floor = any(p["kind"] in ("own", "helper")
                    for r in recs for p in r.get("panics", {}).values())
        if not floor:
            print(f"NO OWN-BODY RED: {row}")

    print()
    for key in order:
        r = records[key]
        flags = []
        if r.get("spec_error"):
            flags.append("spec_error: " + r["spec_error"])
        if r.get("compiled") is False:
            flags.append("compile error")
        if r.get("timeout"):
            flags.append("timeout")
        if r.get("full_suite_timeout"):
            flags.append("full-suite timeout")
        if r.get("ran") != len(r["tests"]):
            flags.append(f"ran {r.get('ran')} of {len(r['tests'])} cited")
        missing = [t for t in r.get("red", []) if t not in r.get("panics", {})]
        if missing:
            flags.append("red without a panics entry: " + ", ".join(missing))
        if not r.get("red") and "uncited_red" not in r and not r.get("spec_error"):
            flags.append("all green but no full-suite result")
        if flags:
            print(f"FLAG {key[0]} {key[1]}: " + "; ".join(flags))


if __name__ == "__main__":
    main()
