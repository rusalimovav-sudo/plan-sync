#!/bin/bash
# Runs the viewer in the simulator: empty start, then twice with a dummy pack.
set -euxo pipefail; cd "$(dirname "$0")"; O="$PWD/../out"; B=app.packviewer.shell
python3 -m venv /tmp/v; /tmp/v/bin/pip -q install cryptography; echo TEST-TEST-TEST-TEST-TEST-TEST > /tmp/t.key; /tmp/v/bin/python pack.py test /tmp/t.pack /tmp/t.key demo:
D=$(xcrun simctl list devices available | grep -E "iPhone 17 \(" | head -1 | grep -oE "[0-9A-F-]{36}")
xcrun simctl boot "$D"; xcrun simctl bootstatus "$D" -b; xcrun simctl install "$D" "$O/sim/Viewer.app"
xcrun simctl launch "$D" $B; sleep 8; xcrun simctl io "$D" screenshot "$O/1-empty.png"; xcrun simctl terminate "$D" $B
export SIMCTL_CHILD_TEST_PACK=/tmp/t.pack SIMCTL_CHILD_TEST_KEY=$(cat /tmp/t.key)
xcrun simctl launch "$D" $B; sleep 8; xcrun simctl io "$D" screenshot "$O/2-pack.png"; xcrun simctl terminate "$D" $B
unset SIMCTL_CHILD_TEST_PACK SIMCTL_CHILD_TEST_KEY
xcrun simctl launch "$D" $B; sleep 8; xcrun simctl io "$D" screenshot "$O/3-again.png"
xcrun simctl shutdown "$D"; rm -rf "$O/sim"
