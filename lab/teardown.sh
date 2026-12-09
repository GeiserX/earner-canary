#!/usr/bin/env bash
# Delete the lab VM and its disks, then show that nothing is left under LIMA_HOME.
set -euo pipefail
name=${LAB_NAME:-earner-lab}
home=${LIMA_HOME:-$HOME/.lima}
if limactl list -q 2>/dev/null | grep -qx "$name"; then
  limactl delete -f "$name"
fi
if [ -e "$home/$name" ]; then
  echo "Still present: $home/$name" >&2
  exit 1
fi
echo "VM $name deleted; $home/$name is gone."
