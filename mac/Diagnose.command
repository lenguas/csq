#!/bin/bash
set -eu
cd -P -- "$(dirname -- "$0")"
exec /bin/bash ./Start.command tun --diagnose
