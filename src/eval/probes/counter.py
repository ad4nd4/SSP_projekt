#!/usr/bin/env python3
"""Count and classify TCP packets arriving at a host, against a SYN-based state table."""
import argparse
import collections
import json
import socket
import struct
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iface", required=True)
    p.add_argument("--duration", type=float, default=10)
    p.add_argument("--benign", default="10.0.0.1,10.0.0.2,10.0.0.100")
    p.add_argument("--json")
    a = p.parse_args()
    benign = set(a.benign.split(","))

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024 * 1024)
    s.bind((a.iface, 0))
    s.settimeout(0.2)

    c = collections.Counter()
    syn_by_src = collections.Counter()
    sent_syn = set()
    known = set()

    end = time.monotonic() + a.duration
    while time.monotonic() < end:
        try:
            frame, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        if len(frame) < 54 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if ip[9] != socket.IPPROTO_TCP:
            continue
        ihl = (ip[0] & 0x0F) * 4
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        flags = ip[ihl + 13]

        if addr[2] == PACKET_OUTGOING:
            c["out_total"] += 1
            if flags & SYN:
                key = (sport, dst, dport)
                known.add(key)
                if not flags & ACK:
                    sent_syn.add(key)
            if flags & RST:
                c["out_rst"] += 1
            continue

        c["in_total"] += 1
        key = (dport, src, sport)
        if flags & RST:
            c["rst"] += 1
        if flags & FIN:
            c["fin"] += 1
        if flags & SYN and not flags & ACK:
            c["syn"] += 1
            syn_by_src[src] += 1
            if src not in benign:
                c["syn_attack"] += 1
            known.add(key)
        elif flags & SYN and flags & ACK:
            c["synack_ok" if key in sent_syn else "synack_unsol"] += 1
        elif key in known:
            c["in_state"] += 1
        else:
            c["out_of_state"] += 1

    res = dict(c)
    res["iface"] = a.iface
    res["syn_sources"] = len(syn_by_src)
    res["top_syn_sources"] = syn_by_src.most_common(5)
    print(json.dumps(res))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f)


if __name__ == "__main__":
    main()
