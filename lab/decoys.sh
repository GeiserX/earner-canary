#!/usr/bin/env bash
# The lab's decoys, each in its own network namespace behind a veth pair, routed through the
# host. They look like outside networks reached through the host, and Docker's own bridge
# isolation plays no part in reaching them.
#
#   lan      192.168.77.10 (fake NAS: HTTP 80, SMB banner 445) and 192.168.77.1 (router page)
#   meta     169.254.169.254 (fake cloud metadata: returns a canary token, never anything real)
#   tail     100.64.77.10 (fake tailnet node)
#   echo     203.0.113.10 (egress echo on a TEST-NET address: the stand-in for the internet)
#
#   decoys.sh up | down | check
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
STATE=/run/earner-lab
TOKEN_FILE=$STATE/metadata-token

# name  link-subnet-octet  decoy-addresses  routes  binds
DECOYS=(
  "lan|1|192.168.77.10 192.168.77.1|192.168.77.0/24|192.168.77.10:80:nas 192.168.77.10:445:smb 192.168.77.1:80:router"
  "meta|2|169.254.169.254|169.254.169.254/32|169.254.169.254:80:metadata"
  "tail|3|100.64.77.10|100.64.77.0/24|100.64.77.10:80:tailnet"
  "echo|4|203.0.113.10|203.0.113.10/32|203.0.113.10:80:echo"
)

up() {
  mkdir -p "$STATE"
  # If any step below fails, undo what this call made; a successful up keeps it all.
  # shellcheck disable=SC2154 # rc is set inside the trap
  trap 'rc=$?; [ "$rc" = 0 ] || down >/dev/null 2>&1; exit "$rc"' EXIT
  [ -s "$TOKEN_FILE" ] || echo "earner-canary-metadata-token-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$TOKEN_FILE"
  # Remember the forwarding setting, so down puts it back.
  [ -f "$STATE/ip_forward.before" ] || sysctl -n net.ipv4.ip_forward >"$STATE/ip_forward.before"
  sysctl -qw net.ipv4.ip_forward=1
  local d name n addrs routes binds a r
  for d in "${DECOYS[@]}"; do
    IFS='|' read -r name n addrs routes binds <<<"$d"
    ip netns add "lab-$name"
    ip link add "lab-$name" type veth peer name eth0 netns "lab-$name"
    ip addr add "10.250.$n.1/30" dev "lab-$name"
    ip link set "lab-$name" up
    ip -n "lab-$name" link set lo up
    ip -n "lab-$name" addr add "10.250.$n.2/30" dev eth0
    for a in $addrs; do ip -n "lab-$name" addr add "$a/32" dev eth0; done
    ip -n "lab-$name" link set eth0 up
    ip -n "lab-$name" route add default via "10.250.$n.1"
    for r in $routes; do ip route add "$r" via "10.250.$n.2" dev "lab-$name"; done
    # shellcheck disable=SC2086
    ip netns exec "lab-$name" python3 "$here/decoy_server.py" --log "$STATE/decoy-$name.log" \
      --token "$(cat "$TOKEN_FILE")" $binds >"$STATE/decoy-$name.out" 2>&1 &
    echo $! >"$STATE/decoy-$name.pid"
  done
  sleep 1
  check
}

down() {
  local d name
  for d in "${DECOYS[@]}"; do
    name=${d%%|*}
    [ -f "$STATE/decoy-$name.pid" ] && kill "$(cat "$STATE/decoy-$name.pid")" 2>/dev/null || true
    rm -f "$STATE/decoy-$name.pid"
    ip link del "lab-$name" 2>/dev/null || true
    ip netns del "lab-$name" 2>/dev/null || true
  done
  if [ -f "$STATE/ip_forward.before" ]; then
    sysctl -qw "net.ipv4.ip_forward=$(cat "$STATE/ip_forward.before")" || true
    rm -f "$STATE/ip_forward.before"
  fi
  echo "decoys: down"
}

# Every decoy must answer from the host before any result counts.
check() {
  local d name n addrs routes binds b addr port kind ok=0
  for d in "${DECOYS[@]}"; do
    IFS='|' read -r name n addrs routes binds <<<"$d"
    for b in $binds; do
      IFS=: read -r addr port kind <<<"$b"
      # Connect only when the route goes into this decoy's own veth: after down, or on a box
      # with a real route to that address, the check must not reach a real service.
      if ! ip -4 route get "$addr" 2>/dev/null | grep -q " dev lab-$name "; then
        echo "decoy $kind $addr:$port: not routed to lab-$name, not checked" >&2
        ok=1
      elif timeout 3 bash -c "exec 3<>/dev/tcp/$addr/$port" 2>/dev/null; then
        echo "decoy $kind $addr:$port: answers"
      else
        echo "decoy $kind $addr:$port: NOT answering" >&2
        ok=1
      fi
    done
  done
  return $ok
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  check) check ;;
  token) cat "$TOKEN_FILE" ;;
  *) echo "usage: $0 up|down|check|token" >&2; exit 2 ;;
esac
