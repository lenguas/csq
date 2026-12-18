#!/bin/bash
# Run from Finder or with bash Start.command in the extracted folder.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd -P -- "$(dirname -- "$0")"
if [[ $(uname -s) != Darwin || $EUID -eq 0 ]]; then
    echo "Run this script as your regular macOS user, without sudo." >&2
    exit 1
fi
if [[ $# -eq 0 ]]; then
    set -- tun
fi
case "$*" in
    tun|"tun --debug"|"tun --foreground"|"tun --manual"|"tun --diagnose"|check|logs|down|status|cleanup) ;;
    *) echo "Usage: bash Start.command [tun [--debug | --manual | --diagnose | --foreground] | check | logs | down | status | cleanup]" >&2; exit 2 ;;
esac
bins=(./csq-mac ./client-2.5.3)
for f in "${bins[@]}" ./SHA256SUMS; do
    if [[ ! -f "$f" || -L "$f" ]]; then
        echo "Expected a regular file at $f. Rebuild or restore the complete folder." >&2
        exit 1
    fi
done
# Verify both exact filenames, even if the manifest has been truncated.
actual=$(shasum -a 256 csq-mac client-2.5.3)
expected=$(cat ./SHA256SUMS)
if [[ -z "$actual" || "$actual" != "$expected" ]]; then
    echo "Checksum mismatch. Rebuild or restore the complete folder." >&2
    exit 1
fi
for f in "${bins[@]}"; do
    codesign --verify "$f"
done
if [[ $1 == tun || $1 == check ]]; then
    echo "Clearing extended attributes and enabling execution on both VPN binaries."
    xattr -cr "${bins[@]}"
    chmod +x "${bins[@]}"
fi
exec sudo -- ./csq-mac "$@"
