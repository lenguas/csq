#!/bin/bash
# Build as the calling user. Elevate only the copy into /usr/local.
set -euo pipefail
cd -P -- "$(dirname -- "$0")"
usage() { echo 'Usage: bash mac/install.sh [--user] [--no-build]'; }
build=yes
prefix=/usr/local
for arg in "$@"; do
    case "$arg" in
        --user) prefix="$HOME/.local" ;;
        --no-build) build=no ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
fail() { echo "$*" >&2; exit 1; }
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || fail 'Requires an Apple Silicon Mac.'
if [[ $build == yes ]]; then
    [[ $EUID != 0 ]] || fail 'Run the build as a regular user without sudo.'
    /bin/bash ./build-mac.sh
fi
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $prefix == /usr/local || $EUID != 0 ]] || fail 'Run --user without sudo.'
cd rebuilt
for file in csq-mac client-2.5.3 SHA256SUMS; do
    [[ -f $file && ! -L $file ]] || fail "Rebuild first. Missing or invalid $file."
done
verify() {
    [[ $(shasum -a 256 csq-mac client-2.5.3) == "$manifest" ]] || fail 'Checksum mismatch. Rebuild before installing.'
    codesign --verify --strict csq-mac
    codesign --verify --strict client-2.5.3
}
manifest=$(cat SHA256SUMS)
verify
if [[ $prefix == /usr/local && $EUID != 0 ]]; then
    exec /usr/bin/sudo -- /bin/bash "$PWD/../install.sh" --no-build
fi
umask 022
dir="$prefix/libexec/csq-socks"
link="$prefix/bin/csq-socks"
for path in "$prefix/bin" "$prefix/libexec" "$dir"; do
    [[ ! -L $path ]] || fail "Refusing to install through symlink $path"
done
if [[ -L $link ]]; then
    [[ $(readlink "$link") == "$dir/csq-mac" || ! -e $link ]] || fail "Existing shortcut points elsewhere: $link"
elif [[ -e $link ]]; then
    fail "Existing command at $link. Move it before installing."
fi
mkdir -p "$prefix/bin" "$dir"
stage=$(mktemp -d "$dir/.install.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
install -m 755 csq-mac client-2.5.3 "$stage/"
(cd "$stage" && verify)
for file in client-2.5.3 csq-mac; do
    [[ ! -d $dir/$file ]] || fail "Unexpected directory at $dir/$file"
    mv -f "$stage/$file" "$dir/$file"
done
ln -sfn "$dir/csq-mac" "$link"
echo "Installed $link"
echo 'Run csq-socks --help or csq-socks tun.'
