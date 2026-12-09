#!/usr/bin/env python3
"""Sample TCP socket states from /proc/net/tcp; main metric is SYN_RECV (half-open)."""
import argparse
import json
import time

STATES = {"01": "ESTABLISHED", "03": "SYN_RECV", "06": "TIME_WAIT", "0A": "LISTEN"}


def sample():
    counts = dict.fromkeys(STATES.values(), 0)
    with open("/proc/net/tcp") as f:
        next(f)
        for line in f:
            st = line.split()[3]
            if st in STATES:
                counts[STATES[st]] += 1
    return counts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--duration", type=float, default=10)
    p.add_argument("--interval", type=float, default=0.25)
    p.add_argument("--json")
    a = p.parse_args()

    series = []
    end = time.monotonic() + a.duration
    t0 = time.monotonic()
    while time.monotonic() < end:
        s = sample()
        series.append((round(time.monotonic() - t0, 2), s["SYN_RECV"], s["ESTABLISHED"]))
        time.sleep(a.interval)

    syn = [x[1] for x in series] or [0]
    est = [x[2] for x in series] or [0]
    res = {"syn_recv_max": max(syn), "syn_recv_avg": round(sum(syn) / len(syn), 1),
           "established_max": max(est), "series": series}
    print("SYN_RECV max=%d avg=%.1f, ESTABLISHED max=%d"
          % (res["syn_recv_max"], res["syn_recv_avg"], res["established_max"]))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f)


if __name__ == "__main__":
    main()
