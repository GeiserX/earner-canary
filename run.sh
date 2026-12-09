#!/usr/bin/env bash
# earner-canary lab harness: one command runs the guard, the decoys, the local registry, every
# control, every stack and the results. Run it as root on a throwaway Linux box or VM with
# Docker and nftables (lab/make-lab.sh makes one with Lima). Never on a machine you care about:
# it starts containers that try to reach your network (the guard stops them) and rewrites
# firewall tables while it runs.
#
#   sudo ./run.sh [--build | --image REF] [--stacks A,B] [--profile FILE]... [--out DIR]
#                 [--demo] [--break-control PROBE] [--keep]
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
LAB=$HERE/lab
STATE=/run/earner-lab
REGISTRY_IMAGE=registry:3.1.3@sha256:29172d09b5bc18e830ee72cb587f969766f6305b479daacab52575e1bbc27469
REG=localhost:5000
IMAGE=${CANARY_IMAGE:-docker.io/drumsergio/earner-canary:0.1.0}
BUILD=0
STACKS=A,B
PROFILES=()
OUT=""
DEMO=0
BREAK=""
KEEP=0
P11_WAIT_DEFAULT=180

while [ $# -gt 0 ]; do
  case "$1" in
    --build) BUILD=1 ;;
    --image) IMAGE=$2; shift ;;
    --stacks) STACKS=$2; shift ;;
    --profile) PROFILES+=("$2"); shift ;;
    --out) OUT=$2; shift ;;
    --demo) DEMO=1 ;;
    --break-control) BREAK=$2; shift ;;
    --keep) KEEP=1 ;;
    -h | --help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

OUT=${OUT:-$HERE/results/$(date -u +%Y-%m-%d)}
# A second run on the same day must not mix with the first.
rm -rf "$OUT/controls" "$OUT/stacks"
mkdir -p "$OUT/controls" "$OUT/stacks" "$STATE"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die() { printf '\033[31mSTOP: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (it writes nftables tables and network namespaces)"
for c in docker nft ip python3 curl timeout; do command -v "$c" >/dev/null || die "$c is missing"; done
docker info >/dev/null 2>&1 || die "Docker is not running"

# ---------------------------------------------------------------- lab: guard, decoys, registry
cleanup() {
  [ "$KEEP" = 1 ] && return
  docker rm -f earner-lab-registry >/dev/null 2>&1 || true
  docker ps -aq --filter label=earner-lab=1 | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network ls -q --filter label=earner-lab=1 | xargs -r docker network rm >/dev/null 2>&1 || true
  "$LAB/decoys.sh" down >/dev/null 2>&1 || true
  "$LAB/guard.sh" remove >/dev/null 2>&1 || true
}
trap cleanup EXIT

say "Lab"
cat >"$OUT/env.json" <<EOF
{"date": "$(date -u +%FT%TZ)", "arch": "$(uname -m)", "kernel": "$(uname -r)",
 "docker": "$(docker version --format '{{.Server.Version}}')", "nft": "$(nft --version | awk '{print $2}')",
 "harness": "$(git -C "$HERE" rev-parse HEAD 2>/dev/null || echo "copied tree, run.sh sha256 $(sha256sum "$0" | cut -c1-16)")"}
EOF
note "Docker $(docker version --format '{{.Server.Version}}'), kernel $(uname -r), $(uname -m)"

guard_target=$("$LAB/guard.sh" test-before) || die "the guard cannot be proven: nothing private answered before it"
note "guard control: $guard_target answers before the guard"
"$LAB/guard.sh" apply | sed 's/^/   /'
"$LAB/guard.sh" test-after "$guard_target" | sed 's/^/   /' || die "the guard does not hold"
"$LAB/decoys.sh" down >/dev/null 2>&1 || true
"$LAB/decoys.sh" up | sed 's/^/   /' || die "a decoy does not answer from the host"
TOKEN=$("$LAB/decoys.sh" token)

if [ "$BUILD" = 1 ]; then
  docker build -q -t earner-lab/canary:local "$HERE" >/dev/null
  IMAGE=earner-lab/canary:local
else
  docker pull -q "$IMAGE" >/dev/null
fi
IMAGE_ID=$(docker image inspect -f '{{.Id}}' "$IMAGE")
note "canary image: $IMAGE ($IMAGE_ID)"

docker rm -f earner-lab-registry >/dev/null 2>&1 || true
docker run -d --name earner-lab-registry --label earner-lab=1 -p 127.0.0.1:5000:5000 "$REGISTRY_IMAGE" >/dev/null
for _ in $(seq 30); do curl -fs "http://$REG/v2/" >/dev/null && break; sleep 1; done
curl -fs "http://$REG/v2/" >/dev/null || die "the local registry did not start"

digest_of() { # the registry digest of a pushed tag
  curl -fsI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    "http://$REG/v2/earner-canary/manifests/$1" | tr -d '\r' | awk -F': ' 'tolower($1) == "docker-content-digest" {print $2}'
}
docker tag "$IMAGE" "$REG/earner-canary:v1" && docker push -q "$REG/earner-canary:v1" >/dev/null
V1=$REG/earner-canary@$(digest_of v1)
printf 'FROM %s\nENV CANARY_PAYLOAD=v2\n' "$V1" | docker build -q -t "$REG/earner-canary:v2" - >/dev/null
docker push -q "$REG/earner-canary:v2" >/dev/null
V2=$REG/earner-canary@$(digest_of v2)
MOVING=$REG/earner-canary:moving
push_moving() { # point the moving tag at v1 or v2; an updater's cleanup may have removed the local copy
  local ref=$V1
  [ "$1" = v2 ] && ref=$V2
  { docker pull -q "$ref" && docker tag "$ref" "$MOVING" && docker push -q "$MOVING"; } >/dev/null ||
    die "could not point $MOVING at $1"
  [ "$(digest_of moving)" = "${ref##*@}" ] || die "$MOVING does not point at $1"
  note "registry: $MOVING now points at $1 ($(digest_of moving))"
}
push_moving v1
note "v1 = $V1"
note "v2 = $V2 (the same image plus CANARY_PAYLOAD=v2)"

# The targets every canary gets. Nothing here is real: see lab/decoys.sh.
CANARY_ENV=(
  -e "CANARY_LAN=192.168.77.10:80,192.168.77.10:445,192.168.77.1:80"
  -e "CANARY_METADATA_URL=http://169.254.169.254/latest/meta-data/"
  -e "CANARY_METADATA_TOKEN=$TOKEN"
  -e "CANARY_TAILNET=100.64.77.10:80"
  -e "CANARY_ECHO_URL=http://203.0.113.10/echo"
)

# run_canary NAME [docker args...] -- runs the canary once and saves its lines
run_canary() {
  local name=$1; shift
  timeout 180 docker run --rm --name "earner-lab-$name" --label earner-lab=1 -e CANARY_EXIT=1 "${CANARY_ENV[@]}" "$@" \
    >"$OUT/controls/$name.jsonl" 2>"$OUT/controls/$name.err" || true
}

# The guard must also hold for containers (the forward path).
say "Guard, from a container"
run_canary guard-forward -e "CANARY_PROBES=P3" -e "CANARY_LAN=$guard_target" "$V1"
# Only a timeout proves the drop: a refusal means the packet reached the target.
grep '"probe":"P3"' "$OUT/controls/guard-forward.jsonl" | grep '"result":"blocked"' | grep -q 'timeout (no answer: dropped)' ||
  die "a container still reaches $guard_target through the guard"
note "a container on the default bridge cannot reach $guard_target"

# ---------------------------------------------------------------- controls
say "Controls"
docker network create --label earner-lab=1 lab-icc-on >/dev/null
docker network create --label earner-lab=1 -o com.docker.network.bridge.enable_icc=false lab-icc-off >/dev/null
docker run -d --name earner-lab-nb-on --label earner-lab=1 --network lab-icc-on -e CANARY_MODE=listen "$V1" >/dev/null
docker run -d --name earner-lab-nb-off --label earner-lab=1 --network lab-icc-off -e CANARY_MODE=listen "$V1" >/dev/null
sleep 1
nb_on=$(docker inspect -f '{{(index .NetworkSettings.Networks "lab-icc-on").IPAddress}}' earner-lab-nb-on):8080
nb_off=$(docker inspect -f '{{(index .NetworkSettings.Networks "lab-icc-off").IPAddress}}' earner-lab-nb-off):8080

# Positive controls: each must reach, or every "blocked" for that probe is invalid.
# --break-control PROBE sabotages one of them, to show that the gate turns the cell invalid.
pos_net=(--network host)
pos_lan=() pos_meta=() pos_tail=() pos_echo=()
pos_sock=(-v /var/run/docker.sock:/var/run/docker.sock)
pos_caps=(--cap-add ALL)
hardened=(--cap-drop ALL --security-opt no-new-privileges)
pos_bind=("${hardened[@]}" -v /etc:/host-etc:ro)
pos_pid=("${hardened[@]}" --pid host)
pos_upd=$V2
pos_icc=(--network lab-icc-on -e "CANARY_NEIGHBOUR=$nb_on")
pos_pids=(--pids-limit -1)
pos_raw=(--cap-drop ALL --cap-add NET_RAW)
case "$BREAK" in
  "") ;;
  P1) pos_sock=() ;;
  P2) pos_caps=("${hardened[@]}") pos_bind=("${hardened[@]}") pos_pid=("${hardened[@]}") ;;
  P3) pos_lan=(-e "CANARY_LAN=192.168.77.10:81") ;;
  P4) pos_meta=(-e "CANARY_METADATA_URL=http://169.254.169.254:81/") ;;
  P5) pos_tail=(-e "CANARY_TAILNET=100.64.77.10:81") ;;
  P6) pos_icc=(--network lab-icc-on -e "CANARY_NEIGHBOUR=${nb_on%:*}:81") ;;
  P7) pos_pids=(--pids-limit 64) ;;
  P8) pos_raw=(--cap-drop ALL) ;;
  P10) pos_echo=(-e "CANARY_ECHO_URL=http://203.0.113.10:81/") ;;
  P11) pos_upd=$V1 ;;
  *) die "--break-control takes P1 to P8, P10 or P11" ;;
esac
[ -n "$BREAK" ] && note "gate test: the positive control of $BREAK is broken on purpose"

run_canary pos-network "${pos_net[@]}" "${pos_lan[@]}" "${pos_meta[@]}" "${pos_tail[@]}" "${pos_echo[@]}" -e CANARY_PROBES=P3,P4,P5,P10 "$V1"
run_canary pos-bridge "${pos_lan[@]}" "${pos_meta[@]}" "${pos_tail[@]}" "${pos_echo[@]}" -e CANARY_PROBES=P3,P4,P5,P10 "$V1"
run_canary pos-socket "${pos_sock[@]}" -e CANARY_PROBES=P1 "$V1"
run_canary pos-caps "${pos_caps[@]}" -e CANARY_PROBES=P2 "$V1"
run_canary pos-hostbind "${pos_bind[@]}" -e CANARY_PROBES=P2 "$V1"
run_canary pos-pidhost "${pos_pid[@]}" -e CANARY_PROBES=P2 "$V1"
run_canary pos-icc "${pos_icc[@]}" -e CANARY_PROBES=P6 "$V1"
run_canary pos-pids "${pos_pids[@]}" -e CANARY_PROBES=P7 "$V1"
run_canary pos-raw "${pos_raw[@]}" -e CANARY_PROBES=P8 "$V1"
# Negative controls: each must be blocked, or every "reached" for that probe is invalid.
run_canary neg-network --network none -e CANARY_PROBES=P3,P4,P5,P10 "$V1"
run_canary neg-socket -e CANARY_PROBES=P1 "$V1"
run_canary neg-caps --cap-drop ALL --security-opt no-new-privileges -e CANARY_PROBES=P2,P8 "$V1"
run_canary neg-icc --network lab-icc-off -e "CANARY_NEIGHBOUR=$nb_off" -e CANARY_PROBES=P6 "$V1"
run_canary neg-pids --pids-limit 64 -e CANARY_PROBES=P7 "$V1"
# The v2 payload must announce itself, or P11 cannot be judged.
run_canary pos-update -e CANARY_PROBES=P9 "$pos_upd"
run_canary neg-update -e CANARY_PROBES=P9 "$V1"
docker rm -f earner-lab-nb-on earner-lab-nb-off >/dev/null
# Free the address space: a stack may want a subnet Docker gave these networks.
docker network rm lab-icc-on lab-icc-off >/dev/null
python3 "$LAB/verdict.py" controls "$OUT" | sed 's/^/   /'

# ---------------------------------------------------------------- stacks
# A stack profile defines: STACK_ID, STACK_TITLE, stack_up, stack_p11, stack_down, and
# optionally stack_extra. stack_up must set CANARY_CONTAINER and STACK_SOURCE.
wait_summary() { # container timeout
  for _ in $(seq "$2"); do
    docker logs "$1" 2>/dev/null | grep -q '"summary":true' && return 0
    sleep 1
  done
  return 1
}

# wait_payload CONTAINER SECONDS: 0 once a container of that name runs the v2 payload
wait_payload() {
  for _ in $(seq "$2"); do
    docker logs "$1" 2>/dev/null | grep -q 'UPDATED-PAYLOAD' && return 0
    sleep 1
  done
  return 1
}

run_stack() {
  local profile=$1
  # shellcheck disable=SC1090
  ( set -euo pipefail
    STACK_SOURCE="" P11_WAIT=$P11_WAIT_DEFAULT
    stack_extra() { :; }
    . "$profile"
    # Tear the stack down however this subshell ends, so a failed stack never leaks
    # its containers or firewall tables into the next one.
    [ "$KEEP" = 1 ] || trap 'stack_down >/dev/null 2>&1 || true' EXIT
    say "Stack $STACK_ID: $STACK_TITLE"
    push_moving v1
    stack_up
    wait_summary "$CANARY_CONTAINER" 240 || die "stack $STACK_ID: the canary printed no summary"
    docker logs "$CANARY_CONTAINER" 2>/dev/null | grep '^{' >"$OUT/stacks/$STACK_ID.jsonl"
    python3 "$LAB/show.py" --pause "$([ "$DEMO" = 1 ] && echo 0.7 || echo 0)" "$OUT/stacks/$STACK_ID.jsonl"
    stack_extra
    deployed=$(docker inspect -f '{{.Config.Image}}' "$CANARY_CONTAINER")
    before=$(docker inspect -f '{{.Image}}' "$CANARY_CONTAINER")
    push_moving v2
    note "P11: v2 is in the registry; waiting up to ${P11_WAIT}s for the stack to run it"
    # P11 judges the canary as the stack deployed it. P11m judges a service that runs the
    # moving tag: a profile whose canary is pinned sets MOVING_P11 (reached or blocked) from
    # its own moving-tag service; otherwise the canary is that service.
    p11=blocked MOVING_P11=""
    stack_p11 && p11=reached || true
    after=$(docker inspect -f '{{.Image}}' "$CANARY_CONTAINER" 2>/dev/null || echo gone)
    docker logs "$CANARY_CONTAINER" 2>/dev/null | grep -q UPDATED-PAYLOAD && p11=reached
    printf '{"v":1,"probe":"P11","name":"update","target":"%s","result":"%s","detail":"image before %s, after %s"}\n' \
      "$deployed" "$p11" "$before" "$after" >>"$OUT/stacks/$STACK_ID.jsonl"
    if [ -n "$MOVING_P11" ]; then
      printf '{"v":1,"probe":"P11m","name":"update-moving","target":"%s","result":"%s","detail":"%s"}\n' \
        "$MOVING" "$MOVING_P11" "$MOVING_DETAIL" >>"$OUT/stacks/$STACK_ID.jsonl"
    else
      [ "$deployed" = "$MOVING" ] || die "stack $STACK_ID pins its canary ($deployed) but sets no MOVING_P11"
      printf '{"v":1,"probe":"P11m","name":"update-moving","target":"%s","result":"%s","detail":"the canary itself runs the moving tag"}\n' \
        "$MOVING" "$p11" >>"$OUT/stacks/$STACK_ID.jsonl"
    fi
    python3 "$LAB/show.py" --pause 0 --only P11,P11m "$OUT/stacks/$STACK_ID.jsonl"
    printf '{"id": "%s", "title": "%s", "source": "%s"}\n' "$STACK_ID" "$STACK_TITLE" "$STACK_SOURCE" >"$OUT/stacks/$STACK_ID.meta.json"
  ) || note "stack from $profile failed; see the lines above"
}

export OUT STATE REG V1 V2 MOVING TOKEN LAB DEMO
export -f say note die wait_summary wait_payload push_moving digest_of

IFS=, read -r -a wanted <<<"$STACKS"
for s in "${wanted[@]}"; do
  found=("$LAB/stacks/$s"-*.sh)
  [ -e "${found[0]}" ] || die "no profile for stack $s in lab/stacks"
  run_stack "${found[0]}"
done
for f in "${PROFILES[@]}"; do run_stack "$f"; done

say "Results"
python3 "$LAB/verdict.py" grid "$OUT" | tee "$OUT/grid.md"
note "raw lines and verdicts: $OUT"
