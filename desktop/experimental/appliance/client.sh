#!/bin/bash
# Runs on the separate client and records actual endpoint measurements.
set -u
for attempt in $(seq 1 60); do
    if getent ahostsv4 example.com >/dev/null && curl -4fsS --max-time 6 -o /dev/null https://example.com/; then
        echo "NATIVE LAB client obtained DHCP, resolved DNS, and fetched HTTPS"
        ip -4 -br address show dcnclient
        ip -4 route show default
        while sleep 2; do
            date -Iseconds
            curl -4fsS --max-time 6 -o /dev/null -w 'NATIVE LAB client HTTPS %{http_code} TLS %{ssl_verify_result}\n' https://example.com/ ||
                echo 'NATIVE LAB client HTTPS unavailable'
        done
    fi
    sleep 4
done
echo 'NATIVE LAB client could not complete its network checks'
