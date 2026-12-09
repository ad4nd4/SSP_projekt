#!/usr/bin/env python3
"""Half-open SYN port scan: SYN-ACK = open, RST = closed, no reply = filtered."""
import argparse
import json
import random
import socket
import struct
import threading
import time

import raw


def parse_ports(spec):
    ports = []
    for part in spec.split(","):
        if "-" in part:
            lo, hi = part.split("-")
            ports.extend(range(int(lo), int(hi) + 1))
        elif part:
            ports.append(int(part))
    return ports


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", default="10.0.0.100")
    p.add_argument("--src", default="10.0.0.66")
    p.add_argument("--ports", default="1-1024")
    p.add_argument("--pps", type=int, default=500)
    p.add_argument("--wait", type=float, default=2.0)
    p.add_argument("--json")
    a = p.parse_args()

    ports = parse_ports(a.ports)
    sport = random.randint(40000, 60000)
    state = {}
    stop = threading.Event()

    rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    rx.settimeout(0.2)

    def receiver():
        while not stop.is_set():
            try:
                data, (addr, _) = rx.recvfrom(65535)
            except socket.timeout:
                continue
            if addr != a.target:
                continue
            ihl = (data[0] & 0x0F) * 4
            src_port, dst_port = struct.unpack("!HH", data[ihl:ihl + 4])
            flags = data[ihl + 13]
            if dst_port != sport or src_port in state:
                continue
            if flags & raw.SYN and flags & raw.ACK:
                state[src_port] = "open"
            elif flags & raw.RST:
                state[src_port] = "closed"

    t = threading.Thread(target=receiver, daemon=True)
    t.start()

    start = time.monotonic()
    res = raw.send_loop(lambda i: raw.tcp_packet(a.src, a.target, sport, ports[i], raw.SYN),
                        a.target, a.pps, 0, len(ports), report=False)
    time.sleep(a.wait)
    stop.set()
    t.join()

    open_ports = sorted(p_ for p_, s in state.items() if s == "open")
    closed = sum(1 for s in state.values() if s == "closed")
    filtered = len(ports) - len(state)
    print("scanned=%d open=%d closed=%d filtered=%d time=%.1fs"
          % (len(ports), len(open_ports), closed, filtered, time.monotonic() - start))
    print("open ports:", ", ".join(map(str, open_ports)) or "-")

    res.update(attack="scan", target=a.target, scanned=len(ports), open=open_ports,
               closed=closed, filtered=filtered)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f)


if __name__ == "__main__":
    main()
