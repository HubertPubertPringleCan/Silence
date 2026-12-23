#!/bin/sh
# C compiler / linker for Linux builds: use a local one when there is one; inside the
# Craft Anything Flatpak sandbox (which has none), borrow the host's through flatpak-spawn.
if command -v cc >/dev/null 2>&1; then exec cc "$@"; fi
if command -v gcc >/dev/null 2>&1; then exec gcc "$@"; fi
if command -v flatpak-spawn >/dev/null 2>&1; then
    exec flatpak-spawn --host --directory="$PWD" cc "$@"
fi
echo "host-cc.sh: no C compiler found (install gcc or clang)" >&2
exit 1
