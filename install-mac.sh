#!/bin/bash
# MuseX Phase 1 installer for Ken's Mac mini. Run once in Terminal:
#   bash ~/Downloads/musex-install/install-mac.sh
# Idempotent: safe to re-run. Does not overwrite an existing policy.yaml.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/github.com/simagix/musex"
STATE="$HOME/.musex"
PLIST="$HOME/Library/LaunchAgents/com.simagix.musex.plist"
BLENDER="/Applications/Blender.app/Contents/MacOS/Blender"

echo "== MuseX install =="
command -v python3 >/dev/null || { echo "python3 not found"; exit 1; }
[ -x "$BLENDER" ] || echo "WARNING: Blender not at $BLENDER (daemon will fail jobs until fixed)"

mkdir -p "$DEST" "$STATE" "$HOME/Library/LaunchAgents" "$HOME/BlenderJobs"
# Copy code (exclude caches); keep any local edits to spec/README out of the way by backing up
rsync -a --exclude '__pycache__' "$SRC/musex/" "$DEST/musex/"
rsync -a --exclude '__pycache__' "$SRC/tests/" "$DEST/tests/"
mkdir -p "$DEST/examples"
cp "$SRC/examples/policy.yaml" "$DEST/examples/policy.yaml"
cp "$SRC/README.md" "$SRC/SECURITY.md" "$SRC/CHANGELOG.md" "$SRC/musex-daemon-spec.md" "$SRC/VERSION" "$DEST/" 2>/dev/null || true

if [ ! -f "$STATE/policy.yaml" ]; then
  cp "$SRC/examples/policy.yaml" "$STATE/policy.yaml"
  echo "policy.yaml installed (blender.preview auto, blender.render ask, ~/BlenderJobs/**)"
else
  echo "policy.yaml already exists — left untouched"
fi
chmod 700 "$STATE"

cd "$DEST"
echo "== running acceptance tests on this Mac =="
python3 -m unittest discover -s tests 2>&1 | tail -3

if [ ! -f "$STATE/clients.json" ]; then
  echo "== pairing client muse-ken =="
  python3 -m musex --state-dir "$STATE" pair muse-ken --key-out "$STATE/client.key"
  chmod 600 "$STATE/client.key"
  echo "client key at $STATE/client.key (hand to Muse's side; keep private)"
else
  echo "already paired — clients.json exists"
fi

cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.simagix.musex</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>-m</string><string>musex</string>
    <string>--state-dir</string><string>$STATE</string>
    <string>--blender-bin</string><string>$BLENDER</string>
    <string>serve</string>
  </array>
  <key>WorkingDirectory</key><string>$DEST</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
  <key>StandardOutPath</key><string>$STATE/daemon.log</string>
  <key>StandardErrorPath</key><string>$STATE/daemon.log</string>
</dict>
</plist>
PLISTEOF

launchctl bootout "gui/$(id -u)/com.simagix.musex" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 2
echo "== daemon status =="
python3 -m musex --state-dir "$STATE" status || { echo "daemon not answering; check $STATE/daemon.log"; exit 1; }
echo
echo "Jobs refuse until you pin the rulebook (v0.3.0):"
echo "  python3 -m musex --state-dir ~/.musex policy-accept"
echo "  chmod 400 ~/.musex/policy.yaml"
echo "  python3 -m musex --state-dir ~/.musex status   # pin state ok"
echo "MuseX is running. Kill switch:  python3 -m musex --state-dir ~/.musex stop   (from $DEST)"
echo "Approve parked renders:          python3 -m musex --state-dir ~/.musex approve <job-id>"
