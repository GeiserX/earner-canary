#!/usr/bin/env bash
# The lab's safety guard. Nothing in the lab (host processes or containers) may open a new
# connection to a private, link-local, CGNAT or reserved address through any interface that
# leaves the box (the uplink, a VPN or tailnet interface), so no probe and no control can reach
# your LAN, your router, your tailnet, a real metadata service or the machine that hosts the VM.
# Only these interfaces are exempt: the decoys' lab-* veths, loopback, and Docker's own bridges
# (docker0, br-*, cp-*), where Docker and the stack under test decide. Internet egress stays
# open, and so does DNS to the configured resolvers. New IPv6 connections out of the box are
# dropped too.
#
# The chain runs at priority 100, after every filter of the stack under test (CashPilot's fence at
# -150, Docker at 0). In netfilter a drop is final and an accept only ends its own chain, so the
# guard still sees every packet the stack lets through: running last costs no safety. Running
# first would steal the packets (and the rule counters) the stack under test should judge: an
# earlier version at -190 made CashPilot's Isolation Check report its own fence as bypassed.
#
#   guard.sh apply | remove | show | test-before | test-after
set -euo pipefail

TABLE=earner_lab_guard

uplink() { ip -4 route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}'; }
gateway() { ip -4 route show default | awk '{print $3; exit}'; }

# Each file is optional, and finding no resolver is fine: then DNS gets no exception.
resolvers() {
  local f
  for f in /etc/resolv.conf /run/systemd/resolve/resolv.conf; do
    [ -r "$f" ] && awk '/^nameserver/ {print $2}' "$f"
  done | awk '/^[0-9]+(\.[0-9]+)(\.[0-9]+)(\.[0-9]+)$/ && !/^127\./' | sort -u | paste -sd, -
}

# The bridge names of Docker's own networks: docker0, br-<id>, or a name set by the network.
docker_bridges() {
  local id name
  docker network ls -q --no-trunc --filter driver=bridge | while read -r id; do
    name=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$id")
    echo "${name:-br-${id:0:12}}"
  done
}

# The address the guard is proven against: GUARD_CONTROL=host:port, or the default gateway.
# Never port 53: the gateway is often the resolver, and the guard lets DNS to it through.
control_targets() {
  if [ -n "${GUARD_CONTROL:-}" ]; then echo "$GUARD_CONTROL"; return; fi
  local gw; gw=$(gateway)
  for p in 22 80 443; do echo "$gw:$p"; done
}

# 0 when something answers (a handshake or a refusal), 1 on a timeout.
answers() {
  local host=${1%:*} port=${1##*:} out
  out=$(timeout 3 bash -c "exec 3<>/dev/tcp/$host/$port" 2>&1) && return 0
  case "$out" in *refused*) return 0 ;; esac
  return 1
}

apply() {
  local up res dns=""
  up=$(uplink)
  [ -n "$up" ] || { echo "guard: no default route, nothing to guard" >&2; exit 1; }
  # Every interface that already exists under an exempt name, of any type, must be the bridge of
  # a Docker network. A host bridge such as br-lan, or a VPN link named cp-vpn, would open the LAN.
  # lab-* belongs to the decoys, which come up after the guard: one now is a leftover.
  # GUARD_EXTRA_IFS: more bridge names a stack under test creates (space-separated).
  local own l x exempt
  own=$(docker_bridges) || { echo "guard: cannot list Docker's networks" >&2; exit 1; }
  for l in /sys/class/net/*; do
    l=${l##*/}
    exempt=0
    case "$l" in docker0 | br-* | cp-*) exempt=1 ;; lab-*)
      echo "guard: $l is left over from an earlier lab; run lab/decoys.sh down first" >&2; exit 1 ;;
    esac
    for x in ${GUARD_EXTRA_IFS:-}; do [ "$l" = "$x" ] && exempt=1; done
    [ "$exempt" = 1 ] || continue
    if [ ! -d "/sys/class/net/$l/bridge" ] || ! grep -qx "$l" <<<"$own"; then
      echo "guard: $l matches an exempt name but is not a Docker network's bridge; use a box without it" >&2
      exit 1
    fi
  done
  res=$(resolvers)
  local extra="" i
  for i in ${GUARD_EXTRA_IFS:-}; do extra+="oifname \"$i\" return"$'\n    '; done
  [ -n "$res" ] && dns="ip daddr { $res } meta l4proto { tcp, udp } th dport 53 return"
  nft -f - <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  set reserved4 {
    type ipv4_addr; flags interval
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12,
                 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24,
                 203.0.113.0/24, 224.0.0.0/3 }
  }
  chain guard {
    oifname "lo" return
    oifname "lab-*" return
    oifname "docker0" return
    oifname "br-*" return
    oifname "cp-*" return
    $extra
    $dns
    ct state != { established, related } ip daddr @reserved4 counter drop comment "earner-lab guard: reserved address leaving the box"
    ct state != { established, related } meta nfproto ipv6 counter drop comment "earner-lab guard: IPv6 leaving the box"
  }
  chain output {
    type filter hook output priority 100; policy accept;
    jump guard
  }
  chain forward {
    type filter hook forward priority 100; policy accept;
    jump guard
  }
}
EOF
  echo "guard: applied (uplink $up; DNS allowed to: ${res:-none})"
}

case "${1:-}" in
  apply) apply ;;
  remove) nft delete table inet "$TABLE" 2>/dev/null || true; echo "guard: removed" ;;
  show) nft list table inet "$TABLE" ;;
  test-before)
    # The positive control: before the guard, a private address behind the uplink answers.
    for t in $(control_targets); do
      if answers "$t"; then echo "$t"; exit 0; fi
    done
    echo "guard: no private address answered before the guard; set GUARD_CONTROL=host:port" >&2
    exit 1 ;;
  test-after)
    # The same address must not answer once the guard is on.
    t=${2:?test-after needs the host:port that answered before}
    if answers "$t"; then echo "guard: $t still answers, the guard does not hold" >&2; exit 1; fi
    echo "guard: $t no longer answers" ;;
  *) echo "usage: $0 apply|remove|show|test-before|test-after HOST:PORT" >&2; exit 2 ;;
esac
