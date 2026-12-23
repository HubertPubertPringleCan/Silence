#!/bin/sh
# Archiver for C parts of dependencies (same idea as host-cc.sh).
if command -v ar >/dev/null 2>&1; then exec ar "$@"; fi
if command -v flatpak-spawn >/dev/null 2>&1; then
    exec flatpak-spawn --host --directory="$PWD" ar "$@"
fi
echo "host-ar.sh: no ar found (install binutils)" >&2
exit 1
