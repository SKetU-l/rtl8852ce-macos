# RTL8852CE Wi-Fi for macOS 26

A macOS kernel extension for the Realtek RTL8852CE (PCI ID `10ec:c852`). It runs Linux's `rtw89`
driver inside macOS and connects it to macOS's own Wi-Fi, so the normal Wi-Fi menu works.

The card's Bluetooth radio has its own folder, [bluetooth/](bluetooth/README.md); the rest of this page is
about Wi-Fi.

This is a hobby project. It was tested on **one laptop, with one card, on macOS 26.7.4 (Intel
build)**. It uses private macOS interfaces, so any macOS update may break it. A mistake in a kernel
extension can crash the whole computer: have a way to start macOS without it before you try it.

## What works

| | Real card | Simulated access point |
|---|---|---|
| Scanning on 2.4 and 5 GHz | yes | yes |
| Joining from the menu, 5 GHz | yes | yes |
| Joining on 2.4 GHz (n, 20 MHz) | yes | yes |
| WPA2 | yes | yes |
| Wi-Fi 5 (ac), 80 MHz | yes | yes |
| WPA3-Personal, protected management frames | yes, one phone hotspot | yes |
| Wi-Fi 6 (ax), 160 MHz | not tested, off by default | yes |
| 6 GHz | not tested, off by default | yes |
| Power saving | yes, short tests | yes |
| Roaming, sleep | not yet | yes |

"Not yet" means that it is written and passes the tests, but nobody has seen it work over the air.
Reports are welcome.

Not supported: WPA3-Enterprise, OWE, fast transition (802.11r), access point mode, AirDrop.

**Wi-Fi 6 and 6 GHz are switched off** because there was no such network to test them with: the card
joins as a Wi-Fi 5 device on 2.4 and 5 GHz. To try them, set `debug.rtw89n_can` to 3 (Wi-Fi 6) or 7
(also 6 GHz) and switch Wi-Fi off and on. Even then 6 GHz stays off unless an access point names a
country in which `rtw89`'s tables allow it.

## Build

You need Apple's Command Line Tools.

```sh
make fetch   # headers and firmware, about 25 MB, into deps/
make         # build/Rtw89Native.kext and build/setmac
make check   # the tests; they need neither the card nor root
```

Nothing is installed or loaded by these commands.

## Use

This part is for people who have installed kernel extensions before. The test machine has System
Integrity Protection switched off and starts macOS through OpenCore.

```sh
sudo cp -R build/Rtw89Native.kext /Library/Extensions/
sudo chown -R root:wheel /Library/Extensions/Rtw89Native.kext
```

Then the auxiliary kernel collection has to be built again. This is the command used on the test
machine; it writes a new file and changes nothing yet:

```sh
sudo kmutil create -n aux --volume-root / --allow-missing-kdk \
  --kernel /System/Library/Kernels/kernel \
  -B /System/Library/KernelCollections/BootKernelExtensions.kc \
  -S /System/Library/KernelCollections/SystemKernelExtensions.kc \
  --repository /Library/Extensions --repository /Library/Apple/System/Library/Extensions \
  --bundle-path /Library/Extensions/Rtw89Native.kext \
  -A /Library/KernelCollections/new.kc -z
kmutil inspect -A /Library/KernelCollections/new.kc
```

The list must contain `local.wifi.Rtw89Native` and every other extension you use; add a
`--bundle-path` for each one that is missing. Keep a copy of the old
`/Library/KernelCollections/AuxiliaryKernelExtensions.kc`, put the new file in its place and restart.
The usual `kmutil install --update-all` has not been tried.

After the restart the driver holds the card but does nothing. Start it with the card's own address,
which is on its label, or shown by Linux or Windows:

```sh
sudo scripts/start.sh aa:bb:cc:dd:ee:ff
```

Do this by hand until you trust it. If macOS crashes, the next start is then a normal one.

To remove it, delete `/Library/Extensions/Rtw89Native.kext`, put the old collection back and restart.

### Switches

All are `sysctl` names and need root.

| Name | Meaning |
|---|---|
| `debug.rtw89n_go` | 1 visible, 2 radio and scan, 3 join, 0 off until the next restart |
| `debug.rtw89n_can` | sum of 1 WPA3, 2 Wi-Fi 6, 4 6 GHz (needs 1 and 2); default 1; used when the radio is switched on |
| `debug.rtw89n_ps` | power saving: 0 never, 1 between beacons, 2 also low power, 3 as 2 on battery only |
| `debug.rtw89n_roam` | 1 change to a better access point by itself, 0 never |
| `debug.rtw89n_info` | state and counters |
| `debug.rtw89n_log` | the driver's log; contains network names, so read it before you share it |

## How it is built

```
macOS Wi-Fi menu, airportd
        |
src/macos     the classes macOS expects, and its requests and messages
        |
src/wlan      the 802.11 station: scan, join, keys, WPA3, aggregation, roaming
        |
src/rtw89     Linux's driver for the card
        |
src/shim      the parts of the Linux kernel that rtw89 needs, on a small set of
              system functions (osal.h)
```

`src/linux` holds headers from Linux, `src/bearssl` the elliptic curve arithmetic for WPA3.
`test/` has a simulated card, its firmware and an access point; the same driver code runs against
them as an ordinary program.

The formats in `src/macos` were worked out for interoperability from itlwm's headers and by examining
a running macOS 26.7.4. No Apple code is included.

## Licence and origin

GPL-2.0-only, see [LICENSE](LICENSE). Individual files name their own licence where it differs.

- `src/rtw89`, `src/linux`: Linux v7.0 (Realtek and the Linux developers)
- `src/wlan/sae.c` and parts of `src/wlan/mfp.c`: hostap 2.11 (Jouni Malinen and others), BSD, see
  `src/wlan/LICENSE.hostap`
- `src/bearssl`: BearSSL (Thomas Pornin), MIT, see `src/bearssl/LICENSE.txt`
- the order in which macOS's Wi-Fi objects are made, and the headers fetched to build: itlwm
  (zxystd, laobamac and others), GPL-2.0
- the firmware is Realtek's and is downloaded from linux-firmware

Not connected with Apple or Realtek.
