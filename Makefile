# make fetch     downloads what is not in this repository (headers, firmware) to deps/
# make           builds build/Rtw89Native.kext and build/setmac; nothing is installed or loaded
# make check     runs the driver against a simulated card and access point, in user space
#
# The portable part (src/rtw89 = the Linux v7.0 driver, src/shim, src/wlan) is compiled without any
# system header, twice: for the kernel and for the tests.
B    := build
SDK  := deps/MacKernelSDK
AIR  := deps/itlwm
FW   := deps/rtw8852c_fw-2.bin
KEXT := $(B)/Rtw89Native.kext

PORT := $(filter-out src/rtw89/wow.c,$(wildcard src/rtw89/*.c)) \
	$(wildcard src/shim/*.c src/wlan/*.c src/bearssl/*.c)

WARN := -Wall -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable \
	-Wno-missing-braces -Wno-gnu -Wno-pointer-sign -Wno-address-of-packed-member \
	-Wno-sign-conversion -Wno-shorten-64-to-32 -Wno-implicit-int-conversion \
	-Wno-conditional-uninitialized
CF   := -arch x86_64 -std=gnu11 -O2 -ffreestanding -fno-builtin -fno-strict-overflow \
	-fno-strict-aliasing -fno-delete-null-pointer-checks -nostdinc -fno-common \
	-fms-extensions $(WARN) -Isrc/shim/include -Isrc/linux -DCONFIG_RTW89_DEBUGMSG -MMD -MP
KERN := -arch x86_64 -mmacosx-version-min=11.0 -mkernel -nostdinc -I$(SDK)/Headers -DKERNEL \
	-DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT -fno-builtin -fno-common \
	-fno-stack-protector -fvisibility=hidden -Os -Wall -Wno-shadow -MMD -MP
KXX  := $(KERN) -std=c++17 -fapple-kext -fno-rtti -fno-exceptions -fno-c++-static-destructors \
	-Wno-unused-parameter
WIFI := $(KXX) -w -DAIRPORT_WCL -DAIRPORT -DIO80211FAMILY_V2 -D__PRIVATE_SPI__ \
	-D__IO80211_TARGET=260000 -include $(AIR)/itlwm/PrivateSPI.pch \
	-I$(AIR)/include/Airport/macOS26 -I$(AIR)/include -I$(AIR)/include/Airport \
	-I$(AIR)/itl80211 -I$(AIR)/itl80211/openbsd
UF   := -g -fsanitize=address,undefined -fno-sanitize=alignment -fno-omit-frame-pointer

VERSION = $(shell plutil -extract CFBundleVersion raw src/macos/Info.plist)
KOBJ := $(PORT:src/%.c=$(B)/kern/%.o) $(B)/kern/macos/wcl.o $(B)/kern/macos/nat.o \
	$(B)/macos/Native.o $(B)/macos/osal_kext.o $(B)/macos/kmod_info.o $(B)/macos/firmware.o
TOBJ := $(PORT:src/%.c=$(B)/user/%.o) $(patsubst test/%.c,$(B)/test/%.o,$(wildcard test/*.c))

all: $(KEXT) $(B)/setmac

$(B)/kern/%.o: src/%.c
	@mkdir -p $(@D)
	clang $(CF) -Os -fvisibility=hidden -mkernel -mmacosx-version-min=11.0 -fno-stack-protector -c $< -o $@

$(B)/macos/Native.o: src/macos/Native.cpp
	@mkdir -p $(@D)
	clang++ $(WIFI) -c $< -o $@

$(B)/macos/osal_kext.o: src/macos/osal_kext.cpp
	@mkdir -p $(@D)
	clang++ $(KXX) -c $< -o $@

$(B)/macos/kmod_info.o: src/macos/kmod_info.c src/macos/Info.plist
	@mkdir -p $(@D)
	clang $(KERN) -DKMOD_VERSION='"$(VERSION)"' -c $< -o $@

$(B)/macos/firmware.o: src/macos/firmware.S $(FW)
	@mkdir -p $(@D)
	clang -arch x86_64 -mmacosx-version-min=11.0 '-DFWFILE="$(FW)"' -c $< -o $@

$(KEXT): $(KOBJ) src/macos/Info.plist
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	cp src/macos/Info.plist $@/Contents/
	clang++ -arch x86_64 -mmacosx-version-min=11.0 -nostdlib -Xlinker -kext \
		-L$(SDK)/Library/universal $(KOBJ) -lkmodc++ -lkmod -lcc_kext \
		-o $@/Contents/MacOS/Rtw89Native
	codesign --force --sign - $@

$(B)/setmac: tools/setmac.c
	@mkdir -p $(@D)
	clang -arch x86_64 -O2 -Wall -Wextra $< -o $@

# test/osal_user.c and test/limit.c stand on macOS's own headers, everything else on none
$(B)/test/osal_user.o $(B)/test/limit.o: $(B)/test/%.o: test/%.c
	@mkdir -p $(@D)
	clang -arch x86_64 -O1 $(UF) -Wall -MMD -MP -c $< -o $@

$(B)/test/%.o: test/%.c
	@mkdir -p $(@D)
	clang $(CF) $(UF) -c $< -o $@

$(B)/user/%.o: src/%.c
	@mkdir -p $(@D)
	clang $(CF) $(UF) -c $< -o $@

$(B)/wifitest: $(TOBJ)
	clang -arch x86_64 $(UF) $^ -o $@

check: $(B)/wifitest $(FW)
	test/run.sh $(B)/wifitest $(FW)

fetch:
	scripts/fetch.sh

$(FW):
	@echo "run 'make fetch' first" && false

clean:
	rm -rf $(B)

.PHONY: all check fetch clean
-include $(shell find $(B) -name '*.d' 2>/dev/null)
