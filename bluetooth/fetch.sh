#!/bin/bash
# Downloads to deps/ what is not part of this repository, always the same versions:
#   BrcmPatchRAM   BlueToolFixup, which lets macOS use a radio that is not Apple's (GPL-2.0)
#   Lilu           headers for it (BSD-3-Clause)
#   firmware       Realtek's, from linux-firmware (LICENCE.rtlwifi_firmware.txt)
# MacKernelSDK comes from "make fetch" in the folder above.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p deps

get() { # get FILE SHA256 ADDRESS
	echo "$2  deps/$1" | shasum -a 256 -c - >/dev/null 2>&1 && return
	curl -fsSL --retry 5 --connect-timeout 15 --speed-limit 1000 --speed-time 20 \
		-o "deps/$1.new" "$3"
	echo "$2  deps/$1.new" | shasum -a 256 -c - >/dev/null || {
		echo "$1 is not the expected file" >&2
		exit 1
	}
	mv "deps/$1.new" "deps/$1"
}

brcm=https://raw.githubusercontent.com/acidanthera/BrcmPatchRAM/eea28464a08d92789e1d7d691a259b9f1816d489
get BlueToolFixup.cpp 571132c0b098135e1f16cb37d1b806fb81ad19cb9619e331b44d3cf8f88c90e9 $brcm/BrcmPatchRAM/BlueToolFixup.cpp
get BlueToolFixup-Info.plist 082f0e29530235b174021c75f9b4bb457822adf3f3cf86a5dae9215654f8ee07 $brcm/BrcmPatchRAM/BlueToolFixup-Info.plist
get Lilu.zip e95df95d82e8b151047abf359ecd9c853755c59293e19dfcc3907da8fbd8cf89 \
	https://github.com/acidanthera/Lilu/releases/download/1.7.2/Lilu-1.7.2-DEBUG.zip
linux=https://gitlab.com/kernel-firmware/linux-firmware/-/raw/20261224/rtl_bt
get rtl8852cu_config.bin 6c28a3f07c6a30ed208c4b64862a23f02b7d93543ea980edd24df16bab45095f \
	$linux/rtl8761bu_config.bin # the name is a link to it in linux-firmware
get rtl8852cu_fw_v2.bin d1314df53b8f4282f9db57a727ba77c180bc6fd05bf2c306e960326a4ef48660 \
	$linux/rtl8852cu_fw_v2.bin
[ -d deps/Lilu.kext ] || unzip -q deps/Lilu.zip 'Lilu.kext/Contents/Resources/*' -d deps
echo "bluetooth/deps/ is complete"
