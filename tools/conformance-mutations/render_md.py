"""Fill the evidence tables of a mutation record from mutate.py results.

Usage: python3 -I -B render_md.py TEMPLATE.md OUT.md RESULTS.jsonl [MORE.jsonl ...]
TEMPLATE holds each of the markers @@TABLE@@, @@FLOOR@@ and @@CITATIONS@@ exactly once.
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


lines = ["| row id | mutation | cited tests red (own / helper / collateral) | ran/cited | uncited red | revert diff clean |",
         "|---|---|---|---|---|---|"]
for row in row_order:
    for r in by_row[row]:
        red = ", ".join(f"`{short(t)}` ({kind(r['panics'][t])})" for t in r["red"]) or "none"
        if r["red"]:
            uncited = "—"
        else:
            uncited = ", ".join(r.get("uncited_red", [])) or "none"
        lines.append(f"| `{row}` | ({r['label']}) {r['desc']} | {red} | {r['ran']}/{len(r['tests'])} | "
                     f"{uncited} | {'yes' if r['revert_clean'] else 'NO'} |")
table = "\n".join(lines)

floor = []
for row in row_order:
    hits = []
    for r in by_row[row]:
        for t in r["red"]:
            if r["panics"][t]["kind"] in ("own", "helper"):
                hits.append(f"`{short(t)}` ({r['panics'][t]['kind']}, {r['label']})")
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
        labels = [f"{r['label']} ({r['panics'][t]['kind']})" for r in by_row[row] if t in r["red"]]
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
