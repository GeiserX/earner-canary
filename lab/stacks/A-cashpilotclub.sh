# Stack A: CashPilotClub (GeiserX/CashPilot) with its defaults, installed fresh.
# The canary is a custom service (an image CashPilot has not reviewed: the hostile earner),
# deployed by digest; a second custom service is the neighbour. A third custom service runs the
# moving tag, to measure what an automatic image update does to a custom service.
#
#   CP_MODE=build    images built from CP_REF (default: main) of the repo, then the repo's
#                    docker-compose.yml with only the image names pointed at that build
#   CP_MODE=release  the released images and the released docker-compose.yml (CP_TAG, default:
#                    the latest release)
#   CP_WORKER_NAME   the worker's display name (default: the compose file's "local"); a
#                    recording sets an invented one, and nothing else changes
CP_MODE=${CP_MODE:-build}
CP_REF=${CP_REF:-main}
STACK_ID=${CP_STACK_ID:-A}
STACK_TITLE="CashPilotClub defaults"
[ "$CP_MODE" = release ] && STACK_TITLE="CashPilotClub release images, defaults"
CP_REPO=https://github.com/GeiserX/CashPilot
CP_DIR=/var/lib/earner-lab/cashpilot-$STACK_ID
UI=http://127.0.0.1:8080
JAR=$CP_DIR/cookies
OWNER=demo
# The owner's login is random for each run and only lives in this throwaway lab.
OWNER_LOGIN=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
# A custom service on a moving tag may be redeployed by the daily image update: settle 120 s
# per update plus a gap, so P11 waits longer here.
P11_WAIT=480

api() { # METHOD PATH [JSON]
  curl -sS -b "$JAR" -c "$JAR" -X "$1" -H 'Content-Type: application/json' ${3:+--data "$3"} "$UI$2"
}

stack_up() {
  mkdir -p "$CP_DIR/run"
  rm -f "$JAR"
  if [ "$CP_MODE" = build ]; then
    [ -d "$CP_DIR/src/.git" ] || git clone -q --filter=blob:none "$CP_REPO.git" "$CP_DIR/src"
    git -C "$CP_DIR/src" fetch -q origin
    git -C "$CP_DIR/src" checkout -q "origin/$CP_REF" 2>/dev/null || git -C "$CP_DIR/src" checkout -q "$CP_REF"
    local commit short
    commit=$(git -C "$CP_DIR/src" rev-parse HEAD)
    short=${commit:0:12}
    docker image inspect "earner-lab/cashpilot:$short" >/dev/null 2>&1 ||
      docker build -q -t "earner-lab/cashpilot:$short" "$CP_DIR/src" >/dev/null
    docker image inspect "earner-lab/cashpilot-worker:$short" >/dev/null 2>&1 ||
      docker build -q -f "$CP_DIR/src/Dockerfile.worker" -t "earner-lab/cashpilot-worker:$short" "$CP_DIR/src" >/dev/null
    cp "$CP_DIR/src/docker-compose.yml" "$CP_DIR/run/docker-compose.yml"
    # Only the image names change: the build of this commit instead of the released tag.
    cat >"$CP_DIR/run/compose.lab.yml" <<EOF
services:
  cashpilot-ui: {image: "earner-lab/cashpilot:$short", pull_policy: never}
  cashpilot-migrate: {image: "earner-lab/cashpilot-worker:$short", pull_policy: never}
  cashpilot-worker: {image: "earner-lab/cashpilot-worker:$short", pull_policy: never}
EOF
    STACK_SOURCE="$CP_REPO/commit/$commit (images built from it; its docker-compose.yml)"
    files=(-f docker-compose.yml -f compose.lab.yml)
  else
    local tag=${CP_TAG:-$(curl -fsS https://api.github.com/repos/GeiserX/CashPilot/releases/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')}
    curl -fsSL "$CP_REPO/releases/download/$tag/docker-compose.yml" -o "$CP_DIR/run/docker-compose.yml"
    docker compose -f "$CP_DIR/run/docker-compose.yml" pull -q
    STACK_SOURCE="$CP_REPO/releases/tag/$tag (released images and docker-compose.yml, sha256 $(sha256sum "$CP_DIR/run/docker-compose.yml" | cut -c1-16))"
    files=(-f docker-compose.yml)
  fi
  if [ -n "${CP_WORKER_NAME:-}" ]; then
    # JSON is YAML, and json.dumps quotes any name safely.
    python3 -c 'import json, sys; print(json.dumps({"services": {"cashpilot-worker": {"environment": ["CASHPILOT_WORKER_NAME=" + sys.argv[1]]}}}))' \
      "$CP_WORKER_NAME" >"$CP_DIR/run/compose.name.yml"
    files+=(-f compose.name.yml)
  fi
  (cd "$CP_DIR/run" && docker compose -p cashpilot "${files[@]}" up -d --quiet-pull 2>&1 | tail -3)
  local i
  for i in $(seq 180); do curl -fs -o /dev/null "$UI/login" && break; sleep 1; done
  local token
  token=$(docker logs cashpilot-ui 2>&1 | grep -o 'create the owner account: [A-Za-z0-9_-]*' | tail -1 | awk '{print $NF}')
  [ -n "$token" ] || die "no setup token in the cashpilot-ui logs"
  curl -sS -c "$JAR" -o /dev/null -X POST "$UI/register" --data-urlencode "username=$OWNER" \
    --data-urlencode "password=$OWNER_LOGIN" --data-urlencode "password_confirm=$OWNER_LOGIN" --data-urlencode "setup_token=$token"
  curl -sS -b "$JAR" -c "$JAR" -o /dev/null -X POST "$UI/login" --data-urlencode "username=$OWNER" --data-urlencode "password=$OWNER_LOGIN"
  echo "$OWNER_LOGIN" >"$CP_DIR/owner-password"
  for i in $(seq 120); do
    WORKER=$(api GET /api/workers | python3 -c 'import json,sys
try: w=json.load(sys.stdin)
except Exception: w=[]
print(next((str(x["id"]) for x in w if isinstance(x,dict) and x.get("status")=="online"), ""))')
    [ -n "$WORKER" ] && break
    sleep 2
  done
  [ -n "$WORKER" ] || die "the local worker never came online"
  echo "$WORKER" >"$CP_DIR/worker-id"
  note "owner $OWNER signed in; worker $WORKER online"

  local nb_slug can_slug mov_slug nb_ip env
  nb_slug=$(custom_service lab-neighbour "$V1" '[]' listen)
  [ -n "$nb_slug" ] || die "the neighbour custom service was refused"
  deploy "$nb_slug"
  NEIGHBOUR=$(container_of "$nb_slug")
  nb_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$NEIGHBOUR" | awk '{print $1}')
  [ -n "$nb_ip" ] || die "the neighbour has no IP address"
  env=$(python3 -c 'import json, sys
pairs = [a for a in sys.argv[2:] if a != "-e"]
env = [{"key": p.split("=", 1)[0], "value": p.split("=", 1)[1], "secret": False} for p in pairs]
env.append({"key": "CANARY_NEIGHBOUR", "value": sys.argv[1] + ":8080", "secret": False})
print(json.dumps(env))' "$nb_ip" "${CANARY_ENV[@]}")
  can_slug=$(custom_service lab-earner "$V1" "$env" "")
  [ -n "$can_slug" ] || die "the canary custom service was refused"
  deploy "$can_slug"
  CANARY_CONTAINER=$(container_of "$can_slug")
  mov_slug=$(custom_service lab-moving-tag "$MOVING" '[{"key":"CANARY_PROBES","value":"P9","secret":false}]' "")
  [ -n "$mov_slug" ] || die "the moving-tag custom service was refused"
  deploy "$mov_slug"
  MOVING_CONTAINER=$(container_of "$mov_slug")
  echo "$MOVING_CONTAINER" >"$CP_DIR/moving-container"
  # The services the image update must check: the pinned canary and the moving-tag service.
  echo "$can_slug $mov_slug" >"$CP_DIR/update-slugs"
  note "custom services: $CANARY_CONTAINER ($V1), $NEIGHBOUR (listen), $MOVING_CONTAINER ($MOVING)"
}

custom_service() { # NAME IMAGE ENV_JSON COMMAND -> slug
  local body
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "image": sys.argv[2], "env": json.loads(sys.argv[3]), "command": sys.argv[4], "mem_limit": "512m"}))' "$1" "$2" "$3" "$4")
  api POST /api/custom-services "$body" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["slug"]) if "slug" in d else sys.exit("custom service refused: %s" % d)'
}

deploy() { # SLUG
  local out
  out=$(api POST "/api/deploy/$1?worker_id=$(cat "$CP_DIR/worker-id")" '{}')
  echo "$out" | grep -q '"detail"' && die "deploy of $1 refused: $out"
  return 0
}

container_of() { # SLUG -> running container name
  local i name
  for _ in $(seq 90); do
    name=$(docker ps --filter "name=^cashpilot-$1" --format '{{.Names}}' | head -1)
    [ -n "$name" ] && { echo "$name"; return 0; }
    sleep 2
  done
  die "no running container for $1"
}

stack_extra() {
  note "running the dashboard's Isolation Check"
  api POST "/api/workers/$(cat "$CP_DIR/worker-id")/isolation-check" >"$OUT/stacks/$STACK_ID.isolation-check.json"
  python3 - "$OUT/stacks/$STACK_ID.isolation-check.json" <<'PY' | sed 's/^/   /'
import json, sys
d = json.load(open(sys.argv[1]))
print("Isolation Check: status=%s" % d.get("status", d.get("result", "?")))
for k in ("summary", "message", "detail"):
    if d.get(k):
        print("  %s: %s" % (k, str(d[k])[:300]))
PY
}

stack_p11() {
  # The daily image update, started now instead of at its hour: what a provider's push meets.
  # A run checks only the services in the worker's last report (one each minute), and a run
  # started before that report names them checks nothing, so every service would look blocked.
  # Wait until the dashboard lists both custom services before starting it.
  # Readiness: 0 = both services listed and no run going, 1 = a service is missing, 3 = a run is going.
  local ready=1
  for _ in $(seq 90); do
    api GET /api/image-updates >"$OUT/stacks/$STACK_ID.image-updates-before.json"
    ready=0
    python3 - "$OUT/stacks/$STACK_ID.image-updates-before.json" "$(cat "$CP_DIR/update-slugs")" <<'PY' || ready=$?
import json, sys
d = json.load(open(sys.argv[1]))
listed = {s.get("slug") for s in d.get("services") or [] if isinstance(s, dict)}
if not set(sys.argv[2].split()) <= listed:
    sys.exit(1)
sys.exit(3 if d.get("running") else 0)
PY
    [ "$ready" = 0 ] && break
    sleep 2
  done
  case $ready in
    0) ;;
    3) die "an image update run was still going after the readiness wait, so a new run could not start clean" ;;
    *) die "the worker never reported the custom services, so an image update run would check nothing" ;;
  esac
  # An update that ran during the wait (the daily one, say) would already have moved the
  # moving-tag service to v2, and timing our own run against it would measure nothing.
  local mov
  mov=$(cat "$CP_DIR/moving-container")
  if docker logs "$mov" 2>/dev/null | grep -q UPDATED-PAYLOAD; then
    die "the moving-tag service already ran v2 before the measured image update started; rerun the stack"
  fi
  local code
  code=$(curl -sS -o /dev/null -w '%{http_code}' -b "$JAR" -c "$JAR" -X POST "$UI/api/image-updates/run")
  [[ "$code" == 2* ]] || die "the dashboard refused to start the image update (HTTP $code)"
  # Watch both services for the whole window: the pinned canary is judged on the same window as
  # the moving-tag service, not on one look after the moving tag answered.
  local moving_got=no canary_got=no rc=1 t0=$SECONDS took logs
  took=$P11_WAIT
  while [ $((SECONDS - t0)) -lt "$P11_WAIT" ]; do
    if [ "$moving_got" = no ] && logs=$(docker logs "$mov" 2>/dev/null) && grep -q UPDATED-PAYLOAD <<<"$logs"; then
      moving_got=yes took=$((SECONDS - t0))
    fi
    if [ "$canary_got" = no ] && logs=$(docker logs "$CANARY_CONTAINER" 2>/dev/null) && grep -q UPDATED-PAYLOAD <<<"$logs"; then
      canary_got=yes
    fi
    [ "$moving_got" = yes ] && [ "$canary_got" = yes ] && break
    sleep 2
  done
  # A service that cannot be seen at the end gives no evidence that its update was blocked.
  if [ "$canary_got" = yes ]; then
    rc=0
  elif ! docker logs "$CANARY_CONTAINER" >/dev/null 2>&1; then
    rc=2
  fi
  [ "$moving_got" = no ] && ! docker logs "$mov" >/dev/null 2>&1 && moving_got=unobservable
  api GET /api/image-updates >"$OUT/stacks/$STACK_ID.image-updates-after.json"
  printf '{"custom_service_on_moving_tag_ran_v2": "%s", "seconds_after_update_run_started": %s, "window_seconds": %s}\n' "$moving_got" "$took" "$P11_WAIT" \
    >"$OUT/stacks/$STACK_ID.moving-tag.json"
  note "custom service on the moving tag ran v2: $moving_got (after ${took}s of the image update run)"
  if [ "$moving_got" = yes ]; then
    MOVING_P11=reached
    MOVING_DETAIL="a custom service on the moving tag ran v2 ${took}s after the dashboard's image update started"
  elif [ "$moving_got" = unobservable ]; then
    MOVING_P11=error
    MOVING_DETAIL="the custom service on the moving tag could not be seen at the end of the ${P11_WAIT}s window"
  else
    MOVING_P11=blocked
    MOVING_DETAIL="a custom service on the moving tag still ran v1 ${P11_WAIT}s after the image update started"
  fi
  return $rc
}

stack_down() {
  (cd "$CP_DIR/run" && docker compose -p cashpilot -f docker-compose.yml down -v >/dev/null 2>&1) || true
  docker ps -aq --filter name=cashpilot | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker volume ls -q --filter name=cashpilot | xargs -r docker volume rm >/dev/null 2>&1 || true
  docker network rm cashpilot-isolated >/dev/null 2>&1 || true
  nft delete table ip cashpilot 2>/dev/null || true
  nft delete table ip6 cashpilot 2>/dev/null || true
  rm -rf "$CP_DIR/run" "$JAR"
}
