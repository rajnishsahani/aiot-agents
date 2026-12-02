#!/usr/bin/env bash
# Prove the nftables actuation path on real packets, using network namespaces.
# Run as root on Linux (or in a privileged container) with nft, iproute2, python3.
#
#   dev1 (10.0.1.14) --veth-- router --veth-- dev2 (10.0.2.20)
#
# 1) ping dev1 -> dev2 works, 2) quarantine 10.0.1.14 -> ping fails, 3) release -> works.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src
cleanup() { ip netns del r 2>/dev/null || true; ip netns del dev1 2>/dev/null || true; ip netns del dev2 2>/dev/null || true; }
trap cleanup EXIT
cleanup
ip netns add r; ip netns add dev1; ip netns add dev2
ip link add v1 type veth peer name v1r
ip link add v2 type veth peer name v2r
ip link set v1 netns dev1; ip link set v1r netns r
ip link set v2 netns dev2; ip link set v2r netns r
ip -n r addr add 10.0.1.1/24 dev v1r; ip -n r addr add 10.0.2.1/24 dev v2r
ip -n dev1 addr add 10.0.1.14/24 dev v1; ip -n dev2 addr add 10.0.2.20/24 dev v2
for ns in r dev1 dev2; do ip -n "$ns" link set lo up; done
ip -n r link set v1r up; ip -n r link set v2r up; ip -n dev1 link set v1 up; ip -n dev2 link set v2 up
ip -n dev1 route add default via 10.0.1.1; ip -n dev2 route add default via 10.0.2.1
ip netns exec r sysctl -qw net.ipv4.ip_forward=1

ping_test() { if ip netns exec dev1 ping -c1 -W1 10.0.2.20 >/dev/null; then echo "  $1: ping OK"; else echo "  $1: ping BLOCKED"; fi; }
ip netns exec r python3 -m aiot.actuators setup
ping_test "before quarantine"
ip netns exec r python3 -m aiot.actuators quarantine 10.0.1.14
ping_test "after quarantine "
ip netns exec r python3 -m aiot.actuators release 10.0.1.14
ping_test "after release    "
