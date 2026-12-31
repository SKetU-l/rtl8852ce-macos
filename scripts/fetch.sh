#!/bin/bash
# Downloads to deps/ what is not part of this repository, always the same versions:
#   MacKernelSDK   kernel headers and libraries (Apple's open source licence)
#   itlwm          headers of macOS's private Wi-Fi classes (GPL-2.0)
#   firmware       Realtek's firmware for the card, from linux-firmware (LICENCE.rtlwifi_firmware.txt)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p deps

get() { # get FOLDER ADDRESS COMMIT PATH...
	local folder=deps/$1 address=$2 commit=$3
	shift 3
	[ "$(git -C "$folder" rev-parse HEAD 2>/dev/null)" != "$commit" ] || return 0
	rm -rf "$folder"
	git init -q "$folder"
	git -C "$folder" sparse-checkout set --no-cone "$@"
	git -C "$folder" fetch -q --depth 1 --filter=blob:none "$address" "$commit"
	git -C "$folder" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

get MacKernelSDK https://github.com/acidanthera/MacKernelSDK.git 3f750085caa17ec3a7880f11c11bf4f48cd6a164 /Headers /Library /LICENSE.txt
get itlwm https://github.com/laobamac/itlwm.git 83c423ec5e9791d4f0a5a42cc97e98133642230a \
	/include /itl80211 /itlwm/PrivateSPI.pch /LICENSE

firmware=deps/rtw8852c_fw-2.bin
sum=e988277807b3b5e7e9c695bad12c5c6a08488f3d787091208c680813585845f3
if ! echo "$sum  $firmware" | shasum -a 256 -c - >/dev/null 2>&1; then
	curl -fsSL -o "$firmware.new" \
		https://gitlab.com/kernel-firmware/linux-firmware/-/raw/20261224/rtw89/rtw8852c_fw-2.bin
	echo "$sum  $firmware.new" | shasum -a 256 -c - >/dev/null || {
		echo "the firmware is not the expected file" >&2
		exit 1
	}
	mv "$firmware.new" "$firmware"
fi
echo "deps/ is complete"
