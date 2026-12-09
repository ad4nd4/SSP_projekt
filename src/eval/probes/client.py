#!/usr/bin/env python3
"""Benign HTTP client: one GET per interval, records success rate and latency."""
import argparse
import http.client
import json
import time


def pct(values, q):
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(q * len(v)))], 1)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", default="10.0.0.100")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--path", default="/")
    p.add_argument("--duration", type=float, default=10)
    p.add_argument("--interval", type=float, default=0.2)
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--json")
    a = p.parse_args()

    ok = fail = 0
    lat = []
    errors = {}
    end = time.monotonic() + a.duration
    while time.monotonic() < end:
        t = time.monotonic()
        try:
            conn = http.client.HTTPConnection(a.target, a.port, timeout=a.timeout)
            conn.request("GET", a.path)
            r = conn.getresponse()
            r.read()
            conn.close()
            if r.status < 500:
                ok += 1
                lat.append((time.monotonic() - t) * 1000)
            else:
                fail += 1
                errors["HTTP %d" % r.status] = errors.get("HTTP %d" % r.status, 0) + 1
        except Exception as e:
            fail += 1
            errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1
        rest = a.interval - (time.monotonic() - t)
        if rest > 0:
            time.sleep(rest)

    total = ok + fail
    res = {"requests": total, "ok": ok, "fail": fail,
           "success_rate": round(100.0 * ok / total, 1) if total else None,
           "lat_ms_p50": pct(lat, 0.5), "lat_ms_p95": pct(lat, 0.95), "lat_ms_max": pct(lat, 1.0),
           "errors": errors}
    print(json.dumps(res))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f)


if __name__ == "__main__":
    main()
