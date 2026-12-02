#!/bin/sh
# Builds mview in a Linux container (Docker / OrbStack) and runs it.
#   ./dev.sh                  run mview on samples/running
#   ./dev.sh cargo test       run any command in the container instead
set -e
cd "$(dirname "$0")"
[ -t 0 ] && TTY=-it
if [ $# -eq 0 ]; then
  set -- sh -c 'cargo build -q && gcc samples/running/running.c -o /tmp/running || exit 1
/tmp/running & target/debug/mview -p $!'
fi
# Always the host's own architecture: an emulated container (e.g. Rosetta) returns fake registers.
case "$(uname -m)" in arm64|aarch64) PLATFORM=linux/arm64 ;; *) PLATFORM=linux/amd64 ;; esac
# SYS_PTRACE lets mview read the registers. Named volumes cache the registry and build output.
exec docker run --rm $TTY --platform "$PLATFORM" --cap-add SYS_PTRACE \
  -v "$PWD":/src -v mview-cargo:/usr/local/cargo/registry -v mview-target:/src/target -w /src \
  rust:1 "$@"
