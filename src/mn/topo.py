import argparse
import time
import os
from datetime import datetime

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info
from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, RemoteController
from mininet.term import cleanUpScreens, makeTerm
from mininet.topo import Topo


TRAFFIC_GENS_DIR = "traffic_gen"
LOGS_DIR = "logs"
CMD_POSTFIX = "2>&1 &"
ATK_TIME = 120
ATK_TYPE = "synflood"

def timestamp_now():
    return datetime.now().strftime("%d-%m-%Y-%H-%M-%S")

def wait_and_log(sw, t, interval=1):
    log_path = os.path.join('.', LOGS_DIR)
    if not os.path.exists(log_path):
        os.makedirs(log_path)

    end = time.time() + t

    while time.time() < end:
        res = sw.cmd(f'ovs-ofctl -O OpenFlow13 dump-flows {sw.name}')

        with open(os.path.join(log_path, 'flows.log'), 'a') as f:
            f.write(f'[{timestamp_now()}]: {res}')

        time.sleep(min(interval, max(0, end - time.time())))

class FirewallTopo(Topo):
    def build(self, bw=100):
        s1 = self.addSwitch("s1", protocols="OpenFlow13")
        s2 = self.addSwitch("s2", protocols="OpenFlow13")

        h1 = self.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
        h2 = self.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
        atk = self.addHost("atk", ip="10.0.0.66/24", mac="00:00:00:00:00:66")
        srv = self.addHost("srv", ip="10.0.0.100/24", mac="00:00:00:00:01:00")

        self.addLink(h1, s1, bw=bw)
        self.addLink(h2, s1, bw=bw)
        self.addLink(atk, s1, bw=bw)

        self.addLink(s1, s2, bw=bw)

        self.addLink(srv, s2, bw=bw)

def run(args):
    net = Mininet(
        topo=FirewallTopo(bw=args.bw),
        switch=OVSKernelSwitch,
        controller=None,
        link=TCLink,
        autoSetMacs=False,
    )

    net.addController(
        "c0", controller=RemoteController, ip=args.ctrl_ip, port=args.ctrl_port
    )

    net.start()

    start_time = timestamp_now()

    srv = net.get("srv")
    srv.cmd(f'{TRAFFIC_GENS_DIR}/srv_setup_and_run.sh > ./{LOGS_DIR}/srv_{start_time}.log {CMD_POSTFIX}')

    time.sleep(3)

    h1 = net.get("h1")
    h1.cmd(f'{TRAFFIC_GENS_DIR}/client.sh 10.0.0.100 h1 0 > ./{LOGS_DIR}/h1_{start_time}.log {CMD_POSTFIX}')

    h2 = net.get("h2")
    h2.cmd(f'{TRAFFIC_GENS_DIR}/client.sh 10.0.0.100 h2 0 > ./{LOGS_DIR}/h2_{start_time}.log {CMD_POSTFIX}')

    atk = net.get("atk")
    atk.cmd(f'{TRAFFIC_GENS_DIR}/attacker.sh 10.0.0.100 {ATK_TYPE} {ATK_TIME} > ./{LOGS_DIR}/atk_{start_time}.log {CMD_POSTFIX}')

    terms = []

    if args.xterms:
        for node in [srv, h1, h2, atk, net.get("s1"), net.get("s2")]:
            terms.append(makeTerm(node, title = node.name))

    wait_and_log(net.get("s1"), ATK_TIME + 10, interval = 5)

    CLI(net)

    if args.xterms:
        cleanUpScreens()
        for t in terms:
            t.terminate()

    net.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bw", type=int, default=10, help="bandwidth [Mbps], default is 10")
    parser.add_argument("--ctrl-ip", default="127.0.0.1", help="controller ip addr, default is 127.0.0.1")
    parser.add_argument("--ctrl-port", type=int, default=6653, help="controller port, default is 6653")
    parser.add_argument("--xterms", action='store_true')

    setLogLevel("info")
    run(parser.parse_args())
