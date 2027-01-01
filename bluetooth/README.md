# RTL8852CE Bluetooth for macOS 26

The RTL8852CE card also has a Bluetooth radio, connected over USB (ID `0bda:c85c`). This folder
makes macOS use it. It is separate from the Wi-Fi driver: either works without the other.

It was tested on **one laptop, with one card, on macOS 26.7.4 (build 25G429, Intel) only**. With any
other build `make` stops, because the places it changes have to be found again (see `places.py`).

The firmware loader here was run on the card. The extension in daily use on the test machine is an
earlier build that changes the same six places; this tidied version passes `make check` but has not
been started yet.

## What works

| | |
|---|---|
| Firmware, switching on, searching for devices | yes |
| Low-energy mouse | yes, one model, after the switch below |
| Headphones | yes, one model |
| Pairing a phone | yes, one Android phone |
| Keyboards, game controllers | not tested |
| Headphones, mouse and phone at once, with Wi-Fi on 5 GHz | yes, short test: no packet lost on Wi-Fi |
| The same with Wi-Fi on 2.4 GHz | not tested |
| AirDrop, Handoff | no |
| Closing and opening the lid | yes, on a laptop that only switches its screen off |
| Sleep | not tested |

macOS polls a low-energy mouse at most every 15 ms, also when the mouse asks for less.

## How it works

1. `rtlbt` sends the firmware to the radio from an ordinary program. This is needed after every
   power-on.
2. `BlueToolFixup.kext` (from acidanthera's BrcmPatchRAM) lets macOS's `bluetoothd` accept a radio
   that is not Apple's. With `BlueToolFixup.patch` it also changes six places that this radio needs.
   They are changed in memory as the pages are read; the file on disk stays as it is. A place is
   changed only if the bytes around it are the known ones.
3. `btkeep` keeps the changed pages readable. Without it `bluetoothd` can crash when memory runs
   short.

## Build

You need Apple's Command Line Tools.

```sh
make fetch                 # in the folder above: kernel headers
cd bluetooth
make fetch                 # BlueToolFixup, Lilu's headers, firmware
make                       # rtlbt, btkeep and BlueToolFixup.kext in build/
make check                 # tests without the radio
```

Nothing is installed. `build/` contains bytes of your own `bluetoothd`: do not publish it.

## Use

You need OpenCore with Lilu 1.7.2 or later. Replace BlueToolFixup, if you have it, with
`build/BlueToolFixup.kext`, after Lilu in `Kernel > Add`, and do not load BrcmPatchRAM or another
Bluetooth firmware extension for this radio. Keep a way to start macOS without it.

After the restart, `sysctl debug.rtlbt_places` shows how many places have been changed so far; the
number grows as macOS reads the pages. Then:

```sh
sudo ./start.sh            # firmware, then bluetoothd again; after every start
sudo build/btkeep          # keep this running
```

If a low-energy device connects but does not answer, switch off the 2 Mbit/s speed. This is
macOS's own setting and stays over restarts:

```sh
sudo defaults write /Library/Preferences/com.apple.MobileBluetooth.debug Stack -dict-add force1M -bool true
sudo launchctl kickstart -k system/com.apple.bluetoothd
```

The boot argument `-rtlbtoff` leaves out the six places. To remove everything, take the extension
out of OpenCore, stop `btkeep` and restart.

## Origin

GPL-2.0-only, like the rest of this repository.

- `rtlbt.m` follows the protocol and file format of Linux's `drivers/bluetooth/btrtl.c`
- `hook.s` and most of the places: [RealtekBluetoothCompat](https://github.com/tanner02/RealtekBluetoothCompat)
  (tanner02), GPL-2.0-only
- BlueToolFixup: [BrcmPatchRAM](https://github.com/acidanthera/BrcmPatchRAM) (acidanthera), GPL-2.0;
  downloaded, not included
- Lilu's headers (acidanthera), BSD-3-Clause, and Realtek's firmware from linux-firmware are
  downloaded too

Not connected with Apple or Realtek.
