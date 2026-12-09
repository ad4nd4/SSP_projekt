#!/usr/bin/env python3
"""Run attack scenarios on the project topology and report their effect.

Needs sudo and a controller already running. For each scenario it starts the
probes (packet counters on srv and h1, socket-state monitor on srv), normal HTTP
traffic from h1/h2, then one attack from atk, and collects the JSON results.

  sudo python3 probes/scenarios.py --label flood
  sudo python3 probes/scenarios.py --label firewall --scenarios synflood,synack
  python3 probes/scenarios.py --list
"""
import argparse
import datetime
import json
import os
import sys
import time

PROBES = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.dirname(PROBES)
ATTACKS = os.path.join(EVAL, "attacks")
SRC = os.path.dirname(EVAL)
sys.path.insert(0, os.path.join(SRC, "mn"))

# scenario -> attack command (pps/dur filled in), victim host, and the counter
# field that holds the attack packets which reached that victim.
SCENARIOS = {
    "baseline": dict(desc="Normal traffic only, no attack (reference).",
                     cmd=None, victim="srv", metric=None),
    "synflood": dict(desc="SYN flood from atk's own address.",
                     cmd="synflood.py --spoof none --pps {pps} --duration {dur}",
                     victim="srv", metric="syn_attack"),
    "synflood_spoofed": dict(desc="SYN flood with a random spoofed source per packet.",
                             cmd="synflood.py --spoof random --pps {pps} --duration {dur}",
                             victim="srv", metric="syn_attack"),
    "synack": dict(desc="Unsolicited SYN-ACKs to h1, spoofed as srv:80.",
                   cmd="synack.py --target 10.0.0.1 --spoof 10.0.0.100 --pps {pps} --duration {dur}",
                   victim="h1", metric="synack_unsol"),
    "synack_flood": dict(desc="SYN-ACK flood to srv from random spoofed sources.",
                         cmd="synack.py --target 10.0.0.100 --spoof random --sport 443 --pps {pps} --duration {dur}",
                         victim="srv", metric="synack_unsol"),
    "oos_data": dict(desc="PSH-ACK with HTTP data in sessions never opened.",
                     cmd="oos.py --flags PA --pps {pps} --duration {dur}",
                     victim="srv", metric="out_of_state"),
    "ack_flood": dict(desc="Bare ACK flood, random spoofed sources.",
                      cmd="oos.py --flags A --spoof random --pps {pps} --duration {dur}",
                      victim="srv", metric="out_of_state"),
    "rst_flood": dict(desc="Blind RST flood spoofed as h1.",
                      cmd="oos.py --flags R --spoof 10.0.0.1 --pps {pps} --duration {dur}",
                      victim="srv", metric="out_of_state"),
    "xmas_scan": dict(desc="XMAS packets (FIN+PSH+URG).",
                      cmd="oos.py --flags FPU --pps {pps} --duration {dur}",
                      victim="srv", metric="out_of_state"),
    "port_scan": dict(desc="SYN scan of srv ports 1-1024.",
                      cmd="scan.py --ports 1-1024 --pps {pps}",
                      victim="srv", metric="syn_attack"),
    "conn_flood": dict(desc="Valid full-handshake connection flood (state tracking alone cannot stop it).",
                       cmd="conns.py --rate 100 --max 1000 --duration {dur} --hold 2",
                       victim="srv", metric="syn_attack"),
}


def weaken_server(srv):
    # No SYN cookies + small backlog so a SYN flood is visible; synack_retries=1
    # lets half-open entries expire in ~3 s so scenarios do not bleed into each other.
    for k, v in (("net.ipv4.tcp_syncookies", 0), ("net.ipv4.tcp_max_syn_backlog", 128),
                 ("net.ipv4.tcp_synack_retries", 1)):
        srv.cmd("sysctl -w %s=%s" % (k, v))


def start_server(srv):
    srv.cmd("python3 %s/httpd.py /tmp/eval_www 80 > /tmp/eval_httpd.log 2>&1 &" % PROBES)
    time.sleep(1)


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def run_scenario(net, name, sc, a, out):
    h1, h2, atk = net.get("h1"), net.get("h2"), net.get("atk")
    srv = net.get("srv")
    total = a.lead + a.duration + a.tail
    f = lambda kind: os.path.join(out, "%s_%s.json" % (name, kind))

    print("\n=== %s: %s" % (name, sc["desc"]))
    procs = [
        srv.popen(["python3", PROBES + "/counter.py", "--iface", "srv-eth0",
                   "--duration", str(total), "--json", f("counter_srv")]),
        h1.popen(["python3", PROBES + "/counter.py", "--iface", "h1-eth0",
                  "--duration", str(total), "--json", f("counter_h1")]),
        srv.popen(["python3", PROBES + "/sockstate.py", "--duration", str(total),
                   "--json", f("sockstate")]),
    ]
    time.sleep(0.5)
    procs += [
        h1.popen(["python3", PROBES + "/client.py", "--duration", str(total - 0.5), "--json", f("h1")]),
        h2.popen(["python3", PROBES + "/client.py", "--duration", str(total - 0.5), "--json", f("h2")]),
    ]
    if sc["cmd"]:
        time.sleep(a.lead)
        cmd = sc["cmd"].format(pps=a.pps, dur=a.duration).split()
        cmd[0] = os.path.join(ATTACKS, cmd[0])
        procs.append(atk.popen(["python3"] + cmd + ["--json", f("attack")]))
    for p in procs:
        output, _ = p.communicate()
        if p.returncode:
            print("  ! %s exited with %s:\n%s" % (" ".join(map(str, p.args[-6:])), p.returncode,
                                                  (output or b"").decode(errors="replace")[-800:]))

    atk_res = load(f("attack"))
    sniff = load(f("counter_" + sc["victim"]))
    state = load(f("sockstate"))
    c1, c2 = load(f("h1")), load(f("h2"))

    sent = atk_res.get("sent", atk_res.get("established"))
    passed = sniff.get(sc["metric"], 0) if sc["metric"] else None
    if name == "conn_flood" and sent is not None:
        sent += atk_res.get("failed", 0)
    row = {
        "scenario": name, "victim": sc["victim"],
        "attack_sent": sent, "attack_at_victim": passed,
        "passed_pct": round(100.0 * passed / sent, 1) if sent and passed is not None else None,
        "h1_ok_pct": c1.get("success_rate"), "h2_ok_pct": c2.get("success_rate"),
        "h1_p95_ms": c1.get("lat_ms_p95"), "h2_p95_ms": c2.get("lat_ms_p95"),
        "srv_syn_recv_max": state.get("syn_recv_max"), "srv_established_max": state.get("established_max"),
    }
    if name == "port_scan":
        row["open_ports_seen"] = atk_res.get("open")
    print("  " + ", ".join("%s=%s" % kv for kv in row.items() if kv[0] != "scenario"))
    return row


def fmt(v):
    return "-" if v is None else str(v)


def write_summary(rows, out, meta):
    cols = ["scenario", "victim", "attack_sent", "attack_at_victim", "passed_pct",
            "h1_ok_pct", "h2_ok_pct", "h1_p95_ms", "h2_p95_ms", "srv_syn_recv_max"]
    lines = ["# Results: %s" % meta["label"], "",
             "- time: %s" % meta["time"],
             "- pps=%s, attack=%ss, weakened server=%s" % (meta["pps"], meta["duration"], meta["weak_server"]),
             "", "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        lines.append("| " + " | ".join(fmt(r.get(c)) for c in cols) + " |")
    with open(os.path.join(out, "summary.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump({"meta": meta, "rows": rows}, f, indent=2)
    print("\n" + "\n".join(lines[5:]))
    print("\nResults: %s" % out)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--scenarios", default="all")
    p.add_argument("--list", action="store_true")
    p.add_argument("--label", default="run")
    p.add_argument("--pps", type=int, default=500)
    p.add_argument("--duration", type=float, default=10)
    p.add_argument("--lead", type=float, default=2)
    p.add_argument("--tail", type=float, default=3)
    p.add_argument("--cooldown", type=float, default=4)
    p.add_argument("--keep-server-defaults", action="store_true")
    p.add_argument("--out", default=os.path.join(EVAL, "results"))
    p.add_argument("--ctrl-ip", default="127.0.0.1")
    p.add_argument("--ctrl-port", type=int, default=6653)
    p.add_argument("--bw", type=int, default=10)
    p.add_argument("--cli", action="store_true")
    p.add_argument("--force", action="store_true", help="run even if pingall fails completely")
    a = p.parse_args()

    if a.list:
        for n, sc in SCENARIOS.items():
            print("%-18s %s" % (n, sc["desc"]))
        return

    names = list(SCENARIOS) if a.scenarios == "all" else a.scenarios.split(",")
    for n in names:
        if n not in SCENARIOS:
            sys.exit("unknown scenario: %s (see --list)" % n)
    if os.geteuid() != 0:
        sys.exit("run with sudo (Mininet needs root)")

    from mininet.link import TCLink
    from mininet.log import setLogLevel
    from mininet.net import Mininet
    from mininet.node import OVSKernelSwitch, RemoteController
    from mininet.cli import CLI
    from topo import FirewallTopo

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(a.out, "%s_%s" % (a.label, stamp))
    os.makedirs(out, exist_ok=True)

    setLogLevel("warning")
    net = Mininet(topo=FirewallTopo(bw=a.bw), switch=OVSKernelSwitch, controller=None,
                  link=TCLink, autoSetMacs=False)
    net.addController("c0", controller=RemoteController, ip=a.ctrl_ip, port=a.ctrl_port)
    net.start()
    rows = []
    try:
        srv = net.get("srv")
        if not a.keep_server_defaults:
            weaken_server(srv)
        start_server(srv)

        loss = net.pingAll(timeout=1)
        if loss >= 100 and not a.force:
            sys.exit("ERROR: pingall lost 100%% -- controller not running on %s:%s? "
                     "Start it first, or pass --force if the firewall blocks ICMP."
                     % (a.ctrl_ip, a.ctrl_port))
        if loss > 0:
            print("WARNING: pingall loss %.0f%% -- firewall may be dropping ICMP." % loss)

        for i, n in enumerate(names):
            if i:
                time.sleep(a.cooldown)
            rows.append(run_scenario(net, n, SCENARIOS[n], a, out))

        write_summary(rows, out, {"label": a.label, "time": stamp, "pps": a.pps,
                                  "duration": a.duration, "weak_server": not a.keep_server_defaults,
                                  "scenarios": names})
        if a.cli:
            CLI(net)
    finally:
        net.get("srv").cmd("pkill -f httpd.py")
        net.stop()
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid:
            os.chown(a.out, int(uid), int(gid))
            for root, dirs, files in os.walk(out):
                for x in dirs + files + [""]:
                    os.chown(os.path.join(root, x), int(uid), int(gid))


if __name__ == "__main__":
    main()
