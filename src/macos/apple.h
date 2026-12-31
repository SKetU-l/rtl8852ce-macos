/* SPDX-License-Identifier: GPL-2.0-only */
/* Private classes of macOS 26 (IO80211Family, IOSkywalkFamily, CoreCapture). The headers come from
 * itlwm, see scripts/fetch.sh */
#ifndef APPLE_H
#define APPLE_H
#include <Airport/Apple80211.h>
#include <IO80211ControllerV2.h>
#include <IO80211InfraInterface.h>
#include <IO80211InfraProtocol.h>
#include <FaultReporter.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <IOKit/IOLib.h>
#include <IOKit/network/IOBasicOutputQueue.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <net/kpi_interface.h>
#include <net/if_media.h>
#include <sys/kauth.h>
#include <sys/sysctl.h>
#include <sys/errno.h>
#endif
