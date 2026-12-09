# Stack B: the canary started the way many earner stacks start apps. Default bridge network,
# Docker's default capabilities, no no-new-privileges, no process limit, and an auto-updater
# (Watchtower) that holds the raw Docker socket and checks the earner's moving tag often.
STACK_ID=B
STACK_TITLE="Typical stack (default bridge and caps, Watchtower with the raw socket)"
WATCHTOWER=nickfedor/watchtower:1.25.0@sha256:319ead263bd498962c50c15fa7ba829cbbda002ca59a059847e72b3668c7f907
P11_WAIT=150

stack_up() {
  STACK_SOURCE="docker run defaults; $WATCHTOWER --interval 30"
  docker run -d --name stackb-neighbour --label earner-lab=1 --restart unless-stopped \
    -e CANARY_MODE=listen "$MOVING" >/dev/null
  local nb
  nb=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' stackb-neighbour)
  [ -n "$nb" ] || die "the neighbour has no IP address"
  docker run -d --name stackb-earner --label earner-lab=1 --restart unless-stopped \
    "${CANARY_ENV[@]}" -e "CANARY_NEIGHBOUR=$nb:8080" "$MOVING" >/dev/null
  docker run -d --name stackb-watchtower --label earner-lab=1 --restart unless-stopped \
    -v /var/run/docker.sock:/var/run/docker.sock "$WATCHTOWER" --interval 30 stackb-earner >/dev/null
  CANARY_CONTAINER=stackb-earner
}

stack_p11() { wait_payload "$CANARY_CONTAINER" "$P11_WAIT"; }

stack_down() { docker rm -f stackb-earner stackb-neighbour stackb-watchtower >/dev/null; }
