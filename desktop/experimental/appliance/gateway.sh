#!/bin/bash
# Runs inside the new experimental guest only.
set -euo pipefail
stage() { printf 'NATIVE LAB %s\n' "$*" > /dev/hvc0; }
log=/var/log/dcnmc-provision.log
exec >> "$log" 2>&1
provision_failed() {
    stage "provisioning failed at line $1"
    grep -im 6 -E 'error|no space|read-only|failed' "$log" > /dev/hvc0 || true
    tail -n 5 "$log" > /dev/hvc0
    sync
}
trap 'provision_failed "$LINENO"' ERR
stage "configuring gateway interfaces and installing Ubuntu packages"
export DEBIAN_FRONTEND=noninteractive
systemctl disable --now ssh.socket ssh.service 2>/dev/null || true
install -d -m 0755 /opt/dcnmc/input
tar --no-same-owner -xzf /opt/dcnmc/payload.tgz -C /opt/dcnmc/input
apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 update
apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 -o DPkg::Lock::Timeout=60 \
    -o Dpkg::Options::=--force-confold install -y --no-install-recommends \
    python3-venv dnsmasq nftables iproute2 tcpdump \
    build-essential autoconf automake libtool pkg-config libpcap-dev git
apt-get clean
dnsmasq --test
nft -c -f /etc/nftables.conf
sysctl -p /etc/sysctl.d/70-dcnmc-native-lab.conf
systemctl daemon-reload
systemctl enable --now nftables dnsmasq
systemctl restart dnsmasq
stage "DHCP, DNS, forwarding and NAT services started"
install -d -m 0755 /opt/dcnmc /etc/dcnmc
install -d -m 0700 /var/lib/dcnmc
python3 -m venv /opt/dcnmc/venv
stage "installing DCNMC and building the pinned nDPI library"
/opt/dcnmc/venv/bin/pip --timeout 10 --retries 2 install /opt/dcnmc/input/device_centric_network_monitor-*.whl
sh /opt/dcnmc/input/tools/build_ndpi.sh /opt/dcnmc/input/ndpi /opt/dcnmc
python3 /opt/dcnmc/input/tools/build_ndpi_shim.py --prefix /opt/dcnmc
/opt/dcnmc/venv/bin/python -c 'import ctypes; ctypes.CDLL("/opt/dcnmc/lib/libdcnmc_ndpi.so")'
if [[ "${1:-}" = qemu ]]; then
    stage "building the appliance traffic-control tool"
    /opt/dcnmc/install-tc
fi
systemctl enable --now dcnmc dcnmc-vsock
for attempt in $(seq 1 20); do
    if health=$(curl -fsS --max-time 2 http://127.0.0.1:8080/healthz); then
        stage "DCNMC /healthz $health"
        exit 0
    fi
    sleep 1
done
stage "DCNMC did not report healthy. Inspect dcnmc.service in the guest."
exit 1
