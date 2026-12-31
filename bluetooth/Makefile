# make fetch     downloads headers, BlueToolFixup and the firmware to deps/ (after "make fetch" in ..)
# make           builds build/rtlbt, build/btkeep and build/BlueToolFixup.kext; installs nothing
# make check     tests them without the radio
B    := build
SDK  := ../deps/MacKernelSDK
LILU := deps/Lilu.kext/Contents/Resources
KEXT := $(B)/BlueToolFixup.kext
VERSION := 2.7.3

KERN := -arch x86_64 -mmacosx-version-min=12.0 -nostdinc -I$(SDK)/Headers \
	-I$(SDK)/PrivateHeaders -I$(LILU) -I. -mkernel -fno-builtin -fno-common \
	-fno-stack-protector -DKERNEL -DKERNEL_PRIVATE -DAPPLE -DNeXT -DPRODUCT_NAME=BlueToolFixup \
	-DMODULE_VERSION=$(VERSION) -DLILU_CUSTOM_IOKIT_INIT=1 -Os -w
KXX  := $(KERN) -std=c++14 -fapple-kext -fno-exceptions -fno-rtti -fno-c++-static-destructors

all: $(B)/rtlbt $(B)/btkeep $(KEXT)

$(B)/rtlbt: rtlbt.m
	@mkdir -p $(B)
	clang -fobjc-arc -O2 -Wall -Wextra -Wno-missing-field-initializers $< -o $@ \
		-framework Foundation -framework IOKit -framework IOUSBHost

$(B)/hook.o: hook.s
	@mkdir -p $(B)
	clang -arch x86_64 -c $< -o $@

# also makes pages.h and bluetoothd.x86_64
$(B)/places.h: places.py $(B)/hook.o
	python3 places.py $(B)/hook.o $(B)

$(B)/btkeep: btkeep.c $(B)/places.h
	clang -O2 -Wall -Wextra $< -o $@

$(B)/BlueToolFixup.cpp: deps/BlueToolFixup.cpp BlueToolFixup.patch
	@mkdir -p $(B)
	patch -s -o $@ deps/BlueToolFixup.cpp BlueToolFixup.patch

$(KEXT): $(B)/BlueToolFixup.cpp realtek.hpp kmod_info.c $(B)/places.h deps/BlueToolFixup-Info.plist
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	clang++ $(KXX) -c $(B)/BlueToolFixup.cpp -o $(B)/BlueToolFixup.o
	clang++ $(KXX) -c $(LILU)/Library/plugin_start.cpp -o $(B)/plugin_start.o
	clang $(KERN) -c kmod_info.c -o $(B)/kmod_info.o
	clang++ -arch x86_64 -mmacosx-version-min=12.0 -nostdlib -Xlinker -kext \
		-L$(SDK)/Library/universal $(B)/BlueToolFixup.o $(B)/plugin_start.o $(B)/kmod_info.o \
		-lkmodc++ -lkmod -lcc_kext -o $@/Contents/MacOS/BlueToolFixup
	sed -e 's/$$(DEVELOPMENT_LANGUAGE)/en/; s/$$(MODULE_VERSION)/$(VERSION)/' \
		-e 's/$$(PRODUCT_BUNDLE_IDENTIFIER)/as.acidanthera.BlueToolFixup/' \
		-e 's/$$([A-Z_]*NAME[:a-z0-9]*)/BlueToolFixup/' \
		deps/BlueToolFixup-Info.plist > $@/Contents/Info.plist
	plutil -lint -s $@/Contents/Info.plist

$(B)/test_places: test_places.cpp realtek.hpp $(B)/places.h
	clang++ -arch x86_64 -std=c++17 -O1 -Wall -I. $< -o $@

check: all $(B)/test_places
	$(B)/test_places $(B)/bluetoothd.x86_64
	$(B)/rtlbt select deps/rtl8852cu_fw_v2.bin 2 0 $(B)/parts.bin
	@test $$(stat -f %z $(B)/parts.bin) -gt 50000 && echo "ok     firmware for ROM 1 found"
	@head -c 50000 deps/rtl8852cu_fw_v2.bin > $(B)/cut.bin; \
		! $(B)/rtlbt select $(B)/cut.bin 2 0 $(B)/none.bin && echo "ok     damaged file refused"

fetch:
	./fetch.sh

clean:
	rm -rf $(B)

.PHONY: all check fetch clean
