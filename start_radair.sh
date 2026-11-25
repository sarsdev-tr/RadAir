#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ -x "./target/release/radair" ]; then
    exec "./target/release/radair" "$@"
elif [ -x "./target/debug/radair" ]; then
    exec "./target/debug/radair" "$@"
elif [ -x "./radair" ]; then
    exec "./radair" "$@"
elif [ -x "./RadAir.app/Contents/MacOS/RadAir" ]; then
    exec "./RadAir.app/Contents/MacOS/RadAir" "$@"
elif [ -x "./RadAir.app/Contents/MacOS/radair" ]; then
    exec "./RadAir.app/Contents/MacOS/radair" "$@"
else
    echo "RadAir binary (radair) not found."
    echo "Build it first with: cargo build --release -p wifi-studio --bin radair"
    exit 1
fi
