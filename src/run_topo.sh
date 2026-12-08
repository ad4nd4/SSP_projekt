#!/bin/bash
cd "$(dirname "$0")"
sudo mn -c >/dev/null 2>&1
exec sudo python3 mn/topo.py "$@"
