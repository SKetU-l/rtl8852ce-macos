#!/bin/bash
# start.sh ADDRESS (as root): gives the driver the card's address and lets macOS use the Wi-Fi
cd "$(dirname "$0")/.." || exit 1
go() { sysctl debug.rtw89n_go="$1" >/dev/null || exit 1; }

state=$(sysctl -n debug.rtw89n_go) || {
	echo "Rtw89Native.kext is not loaded, or this is not run as root"
	exit 1
}
[ "$state" = 0 ] || {
	echo "the driver is in state $state already"
	exit 1
}
build/setmac "$1" || exit 1
go 1
go 2
go 3

# macOS makes the network interface a moment later; marking it up applies the last choice in the menu
for _ in {1..20}; do
	name=$(ioreg -r -c Rtw89Wifi -l -w0 | sed -n 's/.*"BSD Name" = "\(en[0-9]*\)".*/\1/p' | head -1)
	[ -z "$name" ] || break
	sleep 1
done
[ -n "$name" ] || {
	echo "macOS made no network interface"
	exit 1
}
sleep 1
ifconfig "$name" up
echo "Wi-Fi is $name"
