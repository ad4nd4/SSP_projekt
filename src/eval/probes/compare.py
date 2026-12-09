#!/usr/bin/env python3
"""Compare two or more scenario runs side by side.

  python3 probes/compare.py results/flood_* results/firewall_* --md compare.md
"""
import argparse
import json
import os


def load(d):
    with open(os.path.join(d, "summary.json")) as f:
        s = json.load(f)
    return s["meta"]["label"], {r["scenario"]: r for r in s["rows"]}


def fmt(v, suffix=""):
    return "-" if v is None else "%s%s" % (v, suffix)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dirs", nargs="+")
    p.add_argument("--md")
    a = p.parse_args()

    runs = [load(d) for d in a.dirs]
    scenarios = []
    for _, rows in runs:
        scenarios += [s for s in rows if s not in scenarios]

    head = ["scenario"]
    for label, _ in runs:
        head += ["%s: passed" % label, "%s: h1/h2 ok" % label, "%s: SYN_RECV" % label]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for sc in scenarios:
        cells = [sc]
        for _, rows in runs:
            r = rows.get(sc, {})
            cells += [fmt(r.get("passed_pct"), "%"),
                      "%s / %s" % (fmt(r.get("h1_ok_pct"), "%"), fmt(r.get("h2_ok_pct"), "%")),
                      fmt(r.get("srv_syn_recv_max"))]
        lines.append("| " + " | ".join(cells) + " |")

    print("\n".join(lines))
    if a.md:
        with open(a.md, "w") as f:
            f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
