#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only inventory using the same archive verifier as manual recovery.
set -eu
dir=${HOMENET_BACKUP_DIR:-/root/openclash_backups}
rc=0
manager=/usr/share/homenet/vps/node-manager.sh
if [ -r "$manager" ] && grep -Fq 'homenet.front.mount=dir' "$manager"; then
    echo "node_manager directory_mount_capable"
else
    echo "node_manager upgrade_or_verify_before_front_migration"
    rc=2
fi
command -v homenet >/dev/null || { echo "snapshots unchecked: homenet unavailable"; exit 2; }
[ -e "$dir" ] || { echo "snapshots absent"; exit "$rc"; }
[ -d "$dir" ] && [ -r "$dir" ] && [ -x "$dir" ] || { echo "snapshots unchecked: directory unreadable"; exit 2; }
count=0
for archive in "$dir"/openclash-backup-*.tar.gz; do
    [ -e "$archive" ] || continue
    count=$((count + 1))
    if result=$(homenet backup verify "$archive" 2>&1); then
        case "$result" in
            *'（MANIFEST_VERIFIED，'*) state=manifest_verified ;;
            *'（LEGACY_NO_MANIFEST，'*) state=legacy_without_manifest ;;
            *) state=unchecked; rc=2 ;;
        esac
    else
        case "$result" in
            *LEGACY_SNAPSHOT_NO_MANIFEST*) state=legacy_without_manifest ;;
            *) state=verification_failed ;;
        esac
        rc=2
    fi
    printf '%s %s\n' "$state" "${archive##*/}"
done
printf 'snapshots %s\n' "$count"
exit "$rc"