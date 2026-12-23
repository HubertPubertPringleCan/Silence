#!/bin/sh
# Build Silence as a single AppImage file: dist/Silence-x86_64.AppImage
#
#   sh tools/make-appimage.sh        (run from the app folder)
#
# Needs: cargo, curl, mksquashfs (squashfs-tools). Inside a Flatpak sandbox the packaging
# steps run on the host system automatically.
set -eu
cd "$(dirname "$0")/.."
APP="$PWD"
ARCH="$(uname -m)"
OUT="$APP/dist/Silence-$ARCH.AppImage"
WORK="$APP/target/appimage"
RUNTIME="$WORK/runtime-$ARCH"

host() {
  if [ -e /.flatpak-info ] && command -v flatpak-spawn >/dev/null 2>&1; then
    flatpak-spawn --host "$@"
  else
    "$@"
  fi
}

echo "1/4 Building the optimized program…"
cargo build --release

echo "2/4 Laying out the app folder…"
DIR="$WORK/Silence.AppDir"
mkdir -p "$WORK"
[ -d "$DIR" ] && mv "$DIR" "$WORK/old-$(date +%s)"
mkdir -p "$DIR/usr/bin" "$DIR/usr/share/applications" "$DIR/usr/share/icons/hicolor/128x128/apps"
# The window, the command line, and the helper the browser extension talks to (Silence keeps a
# lasting copy of the helper in its data folder, since this folder only exists while it runs).
for b in silence-app silence silence-native-host; do
  cp "target/release/$b" "$DIR/usr/bin/$b"
  chmod 755 "$DIR/usr/bin/$b"
done
cp extension/icon-128.png "$DIR/silence.png"
cp extension/icon-128.png "$DIR/.DirIcon"
cp extension/icon-128.png "$DIR/usr/share/icons/hicolor/128x128/apps/silence.png"
cat > "$DIR/silence.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Silence
Comment=One private identity per site: email alias, password, VPN and browser profile
Exec=silence-app
Icon=silence
Categories=Network;Security;Utility;
Terminal=false
StartupWMClass=silence
DESKTOP
cp "$DIR/silence.desktop" "$DIR/usr/share/applications/silence.desktop"
cat > "$DIR/AppRun" <<'APPRUN'
#!/bin/sh
# `Silence.AppImage cli <command>` runs the command line; anything else opens the window.
HERE="$(dirname "$(readlink -f "$0")")"
if [ "$1" = "cli" ]; then shift; exec "$HERE/usr/bin/silence" "$@"; fi
exec "$HERE/usr/bin/silence-app" "$@"
APPRUN
chmod 755 "$DIR/AppRun"

echo "3/4 Getting the AppImage starter (once)…"
if [ ! -s "$RUNTIME" ]; then
  curl -fL --max-time 120 -o "$RUNTIME.part" \
    "https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-$ARCH"
  head -c 4 "$RUNTIME.part" | grep -q "ELF" || { echo "The download wasn't an AppImage starter."; exit 1; }
  mv "$RUNTIME.part" "$RUNTIME"
fi
echo "   starter fingerprint: $(sha256sum "$RUNTIME" | cut -c1-64)"

echo "4/4 Packing…"
mkdir -p "$APP/dist"
IMG="$WORK/silence.squashfs"
[ -e "$IMG" ] && mv "$IMG" "$IMG.old"
host mksquashfs "$DIR" "$IMG" -root-owned -noappend -comp zstd -b 1M -quiet
cat "$RUNTIME" "$IMG" > "$OUT.part"
chmod 755 "$OUT.part"
mv "$OUT.part" "$OUT"
echo
echo "Done: $OUT ($(du -h "$OUT" | cut -f1))"
