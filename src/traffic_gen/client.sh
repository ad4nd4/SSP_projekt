#!/bin/bash

# client.sh <srv_ip> <this_hostname> [time_to_ping]   (time_to_ping == 0 -> inf.)

trap '' HUP

SERVER=${1:?no srv IP}
LABEL=${2:?no hostname}
DURATION=${3:-0}

cd "$(dirname "$0")"
mkdir -p logs
LOG="logs/${LABEL}_client.log"

FILES=(index.html index.html index.html page.txt page.txt
       small_10k.bin small_10k.bin doc_100k.pdf doc_100k.pdf
       img_500k.jpg img_500k.jpg archive_2m.zip video_10m.mp4 big_50m.iso)

START=$(date +%s)

while :; do
    if [ "$DURATION" -gt 0 ] && [ $(( $(date +%s) - START )) -ge "$DURATION" ]; then
        echo "$LABEL -- timeout"
        break
    fi

    F=${FILES[RANDOM % ${#FILES[@]}]} # i hate bash
    T0=$(date +%s.%N)

    wget -q -O /dev/null --timeout=10 --tries=1 "http://$SERVER/$F"

    RC=$?
    T1=$(date +%s.%N)

    awk -v t0="$T0" -v t1="$T1" -v f="$F" -v rc="$RC" -v l="$LABEL" \
        'BEGIN{printf "%s %s %s rc=%d %.2fs\n", strftime("%T"), l, f, rc, t1-t0}' >> "$LOG"

    # losowa przerwa 0.5-3.0 s

    sleep "$(awk -v r=$RANDOM 'BEGIN{printf "%.1f", 0.5 + (r % 26)/10}')"
done
