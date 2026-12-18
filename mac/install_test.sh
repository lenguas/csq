#!/bin/bash
# Exercise the installer against an isolated home without administrator access.
set -euo pipefail
cd -P -- "$(dirname -- "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/test home"
mkdir -p "$work/mac/rebuilt" "$HOME/.local/bin"
cp install.sh "$work/mac/"
cp rebuilt/{csq-mac,client-2.5.3,SHA256SUMS} "$work/mac/rebuilt/"
cd "$work"
link="$HOME/.local/bin/csq-socks"
dest="$HOME/.local/libexec/csq-socks"
ln -s "$work/missing" "$link"
for run in first upgrade; do
    bash mac/install.sh --user --no-build
    "$link" --help | grep -q 'tun --foreground'
    cmp "$dest/client-2.5.3" mac/rebuilt/client-2.5.3
    cmp "$dest/csq-mac" mac/rebuilt/csq-mac
done
reject() {
    if bash mac/install.sh --user --no-build; then
        echo 'Unexpected installation success' >&2
        exit 1
    fi
}
mv mac/rebuilt/SHA256SUMS original
echo broken >mac/rebuilt/SHA256SUMS
reject
mv original mac/rebuilt/SHA256SUMS
rm "$link"
echo existing >"$link"
reject
[[ $(cat "$link") == existing ]]
rm "$link"
bash mac/install.sh --user --no-build
mv mac removed
"$link" --help >/dev/null
echo 'Installer checks passed'
