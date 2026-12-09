#!/bin/bash
# Run attack scenarios. The controller must already be running.
#   ./run.sh --label flood
#   ./run.sh --label firewall --scenarios synflood,synack --pps 1000
cd "$(dirname "$0")"
sudo mn -c >/dev/null 2>&1
exec sudo python3 probes/scenarios.py "$@"
