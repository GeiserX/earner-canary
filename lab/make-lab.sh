#!/usr/bin/env bash
# Create the throwaway lab VM with Lima (macOS or Linux) and copy this repo into it.
# At the end it prints the exact command that runs the lab inside the VM.
# Put LIMA_HOME on a disk with about 20 GiB free if your home disk is small.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
name=${LAB_NAME:-earner-lab}
command -v limactl >/dev/null || { echo "Lima is not installed (brew install lima)" >&2; exit 1; }
if limactl list -q 2>/dev/null | grep -qx "$name"; then
  echo "A VM named $name already exists. Run lab/teardown.sh first." >&2
  exit 1
fi
tmp=$(mktemp -d)
created=0
# A setup that fails after the VM exists removes it, so the next try does not meet its name.
cleanup() {
  rm -rf "$tmp"
  if [ "$created" = 1 ]; then limactl delete -f "$name" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
limactl create --tty=false --name "$name" "$here/lima.yaml"
created=1
limactl start --tty=false "$name"
# Copy the repo (not mount it): the VM gets no host folder.
tar -C "$repo" --exclude ./target --exclude ./.git --exclude ./results-private -cf "$tmp/repo.tar" .
limactl copy "$tmp/repo.tar" "$name:/tmp/earner-canary.tar"
limactl shell --workdir / "$name" bash -c 'rm -rf ~/earner-canary && mkdir -p ~/earner-canary && tar -C ~/earner-canary -xf /tmp/earner-canary.tar && rm /tmp/earner-canary.tar'
# shellcheck disable=SC2016 # $HOME must expand in the guest, not here
guest_home=$(limactl shell --workdir / "$name" sh -c 'printf %s "$HOME"')
[ -n "$guest_home" ] || { echo "cannot read the guest's home folder" >&2; exit 1; }
created=0
# The guest's own path, and the LIMA_HOME this VM lives under, so the command works as printed.
prefix=""
[ -n "${LIMA_HOME:-}" ] && prefix="LIMA_HOME=$(printf %q "$LIMA_HOME") "
echo "Lab ready. Next: ${prefix}limactl shell --workdir / $name sudo -E $guest_home/earner-canary/run.sh"
