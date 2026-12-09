#!/usr/bin/env bash
# Create the throwaway lab VM with Lima (macOS or Linux) and copy this repo into it.
# Then run:  limactl shell earner-lab sudo -E ./earner-canary/run.sh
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
limactl create --tty=false --name "$name" "$here/lima.yaml"
limactl start --tty=false "$name"
# Copy the repo (not mount it): the VM gets no host folder.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -C "$repo" --exclude ./target --exclude ./.git --exclude ./results-private -cf "$tmp/repo.tar" .
limactl copy "$tmp/repo.tar" "$name:/tmp/earner-canary.tar"
limactl shell --workdir / "$name" bash -c 'rm -rf ~/earner-canary && mkdir -p ~/earner-canary && tar -C ~/earner-canary -xf /tmp/earner-canary.tar && rm /tmp/earner-canary.tar'
echo "Lab ready. Next: limactl shell --workdir / $name sudo -E \$HOME/earner-canary/run.sh"
