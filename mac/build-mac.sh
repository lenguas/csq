#!/bin/bash
# Build natively on an Apple Silicon Mac with Xcode command line tools, Go and Rust.
set -euo pipefail
cd "$(dirname "$0")"
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || { echo "Run on an Apple Silicon Mac"; exit 1; }
patch="$PWD/client-2.5.3.patch"
[[ -f "$patch" ]] || patch="$PWD/../source/client-2.5.3.patch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for tool in git go cargo rustc; do
    command -v "$tool" >/dev/null || { echo "Missing $tool. See mac/README.md for build requirements." >&2; exit 1; }
done
revision=84187d681b609915b9840d4fa083e21960849292
echo "Fetching engine source at $revision"
git init --quiet "$work/engine"
git -C "$work/engine" fetch --quiet --depth=1 https://github.com/Afteroid/csqttr.git "$revision"
git -C "$work/engine" checkout --quiet --detach "$revision"
git -C "$work/engine" apply "$patch" "$PWD/darwin.patch"
go test -race ./...
export CARGO_TARGET_DIR="$work/engine/rust-client/target"
export MACOSX_DEPLOYMENT_TARGET=13.0 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_OPT_LEVEL=2
(cd "$work/engine/rust-client" && cargo build --locked --release --target aarch64-apple-darwin)
mkdir -p rebuilt
cp Start.command Diagnose.command Status.command Stop.command rebuilt/
chmod 755 rebuilt/{Start,Diagnose,Status,Stop}.command
cp "$work/engine/rust-client/target/aarch64-apple-darwin/release/client" rebuilt/client-2.5.3
CGO_ENABLED=1 go build -buildvcs=false -trimpath -o rebuilt/csq-mac .
ln -sfn csq-mac rebuilt/csq-socks
(cd rebuilt && shasum -a 256 csq-mac client-2.5.3 >SHA256SUMS)
(cd rebuilt && shasum -a 256 -c SHA256SUMS && codesign --verify --strict csq-mac && codesign --verify --strict client-2.5.3)
echo "Built and verified in $PWD/rebuilt"
