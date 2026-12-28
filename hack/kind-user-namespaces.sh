#!/usr/bin/env bash
# Lets a kind cluster start pods in a user namespace on a machine that has DMI files, such as a cloud VM.
# kind hides the product name and UUID of the machine with file mounts over /sys. With such a mount in the
# node, the kernel refuses a new /sys to a pod in a user namespace, so no Box starts:
# `error mounting "sysfs" to rootfs at "/sys": operation not permitted`.
# Usage: hack/kind-user-namespaces.sh <cluster>
set -euo pipefail

for node in $(kind get nodes --name "$1"); do
  docker exec "$node" sh -c \
    'while target="$(findmnt -rno TARGET | grep -m1 /dmi/id/)"; do umount "$target" || exit 1; done'
done
