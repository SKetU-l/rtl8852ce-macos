// SPDX-License-Identifier: GPL-2.0-only
#include <mach/mach_types.h>
#include <libkern/OSKextLib.h>
extern kern_return_t _start(kmod_info_t *ki, void *data);
extern kern_return_t _stop(kmod_info_t *ki, void *data);
#ifndef KMOD_NAME
#define KMOD_NAME local.wifi.Rtw89Native
#endif
#ifndef KMOD_VERSION
#define KMOD_VERSION "0.1.0" /* must be CFBundleVersion of the Info.plist */
#endif
#define DECL(n) KMOD_EXPLICIT_DECL(n, KMOD_VERSION, _start, _stop)
__attribute__((visibility("default")))
DECL(KMOD_NAME) __private_extern__ kmod_start_func_t *_realmain = 0;
__private_extern__ kmod_stop_func_t *_antimain = 0;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
