"""Fill the evidence tables of a mutation record from mutate.py results.

Usage: python3 -I -B render_md.py TEMPLATE.md OUT.md RESULTS.jsonl [MORE.jsonl ...]
TEMPLATE holds each of the markers @@TABLE@@, @@FLOOR@@ and @@CITATIONS@@ exactly once.
A record with "spec_error" (an edit's old snippet did not occur exactly once, so nothing
ran) carries no "red", "ran" or "panics"; its table row says "spec error" and why. The
uncited-red column says "none" only for a mutation every test survived; one that did not
compile, timed out, or whose full-suite run did not happen or did not finish says so.
"""
import json, sys

if len(sys.argv) < 4:
    print("usage: python3 -I -B render_md.py TEMPLATE.md OUT.md RESULTS.jsonl [MORE.jsonl ...]",
          file=sys.stderr)
    sys.exit(2)
template, out_path, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
records, order = {}, []
for path in paths:
    for line in open(path, encoding="utf-8"):
        if line.strip():
            r = json.loads(line)
            key = (r["row"], r["label"])
            if key not in records:
                order.append(key)
            records[key] = r

# Rows in the order they first appear; mutations of a row in label order.
row_order = []
for row, _ in order:
    if row not in row_order:
        row_order.append(row)
by_row = {row: sorted((records[k] for k in order if k[0] == row), key=lambda r: r["label"])
          for row in row_order}


def short(t):
    return t.rsplit("::", 1)[-1]


def kind(p):
    if p["kind"] == "collateral":
        return f"collateral: {p['at']}" + (f" in `{p['in']}`" if p.get("in") else "")
    return p["kind"]


def red_of(r):
    return r.get("red", [])


def panic_of(r, t):
    return r.get("panics", {}).get(t, {"kind": "unlocated"})


def panic_kind(r, t):
    return panic_of(r, t)["kind"]


def uncited_cell(r):
    """The uncited-red cell. "none" only for a mutation that compiled, left every cited
    test green and turned no other test red in a full-suite run that finished; a
    mutation that was never tested says why instead."""
    if r.get("spec_error"):
        return "spec error"
    if r.get("compiled") is False:
        return "did not compile"
    if r.get("timeout"):
        return "timeout"
    if red_of(r):
        return "—"
    if "uncited_red" not in r:
        return "full suite not run"
    if r.get("full_suite_timeout"):
        return "full suite timed out"
    return ", ".join(r["uncited_red"]) or "none"


lines = ["| row id | mutation | cited tests red (own / helper / collateral) | ran/cited | uncited red | revert diff clean |",
         "|---|---|---|---|---|---|"]
for row in row_order:
    for r in by_row[row]:
        if r.get("spec_error"):
            red = f"spec error: {r['spec_error']}"
        else:
            red = ", ".join(f"`{short(t)}` ({kind(panic_of(r, t))})" for t in red_of(r)) or "none"
        uncited = uncited_cell(r)
        ran = r.get("ran")
        lines.append(f"| `{row}` | ({r['label']}) {r['desc']} | {red} | "
                     f"{'—' if ran is None else ran}/{len(r['tests'])} | "
                     f"{uncited} | {'yes' if r.get('revert_clean') else 'NO'} |")
table = "\n".join(lines)

floor = []
for row in row_order:
    hits = []
    for r in by_row[row]:
        for t in red_of(r):
            if panic_kind(r, t) in ("own", "helper"):
                hits.append(f"`{short(t)}` ({panic_kind(r, t)}, {r['label']})")
    floor.append(f"- `{row}`: " + (", ".join(hits) if hits else "**NO OWN-BODY RED**"))
floor = "\n".join(floor)

cites = []
for row in row_order:
    cited = []
    for r in by_row[row]:
        for t in r["tests"]:
            if t not in cited:
                cited.append(t)
    cites.append(f"- `{row}`")
    for t in cited:
        labels = [f"{r['label']} ({panic_kind(r, t)})" for r in by_row[row] if t in red_of(r)]
        cites.append(f"  - `{t}` -> " + (", ".join(labels) if labels else "**never red**"))
cites = "\n".join(cites)

text = open(template, encoding="utf-8").read()
for marker, body in (("@@TABLE@@", table), ("@@FLOOR@@", floor), ("@@CITATIONS@@", cites)):
    if text.count(marker) != 1:
        print(f"{template}: the marker {marker} occurs {text.count(marker)} times, not once",
              file=sys.stderr)
        sys.exit(2)
    text = text.replace(marker, body)
open(out_path, "w", encoding="utf-8").write(text)
print(len(order), "records,", len(row_order), "rows")
