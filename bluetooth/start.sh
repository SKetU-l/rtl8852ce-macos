#!/bin/bash
# start.sh (as root): gives the radio its firmware, then lets macOS's bluetoothd look for it again.
# Needed after every start of the computer.
cd "$(dirname "$0")" || exit 1

kmutil showloaded 2>/dev/null | grep -q as.acidanthera.BlueToolFixup || {
	echo "BlueToolFixup is not loaded: macOS cannot use the radio"
	exit 1
}
for try in {1..6}; do
	build/rtlbt load deps
	result=$?
	case $result in
	0) break ;;
	2 | 3 | 7) [ "$try" = 6 ] || sleep 5 ;; # not there yet
	*) exit $result ;;
	esac
done
[ $result = 0 ] || exit $result
sleep 1
nvram bluetoothExternalDongleFailed=%00 # after one failed try macOS never looks again
launchctl kickstart -k system/com.apple.bluetoothd
