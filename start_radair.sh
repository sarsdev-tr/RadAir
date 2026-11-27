#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -x "$SCRIPT_DIR/target/release/radair" ]; then
    exec "$SCRIPT_DIR/target/release/radair" "$@"
elif [ -x "$SCRIPT_DIR/target/debug/radair" ]; then
    exec "$SCRIPT_DIR/target/debug/radair" "$@"
elif [ -x "$SCRIPT_DIR/radair" ]; then
    exec "$SCRIPT_DIR/radair" "$@"
elif [ -x "$SCRIPT_DIR/RadAir.app/Contents/MacOS/RadAir" ]; then
    exec "$SCRIPT_DIR/RadAir.app/Contents/MacOS/RadAir" "$@"
elif [ -x "$SCRIPT_DIR/RadAir.app/Contents/MacOS/radair" ]; then
    exec "$SCRIPT_DIR/RadAir.app/Contents/MacOS/radair" "$@"
else
    echo "RadAir binary (radair) not found."
    echo "Build it first with: cargo build --release -p radair --bin radair"
    exit 1
fi
