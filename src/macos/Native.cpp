// SPDX-License-Identifier: GPL-2.0-only
/* Native macOS Wi-Fi for the RTL8852CE: the classes that IO80211Family wants to see. What they are
 * asked is answered in wcl.c; whatever takes time happens in nat.c.
 *
 * Loading the kext does nothing: Rtw89Card holds the PCI device and waits for
 * sysctl debug.rtw89n_go (root), one level after the other:
 *
 *   1  the family's objects are made, macOS sees a Wi-Fi card; the card itself is not touched
 *      (debug.rtw89n_mac must have been given its address before)
 *   2  macOS may switch the radio on and off and look for networks
 *   3  macOS may join networks
 *   0  the radio goes off and stays off until macOS starts again
 *
 * The family's objects stay until macOS shuts down. If making them fails half way, they are left as
 * they are and the state is -1. The order of making them follows itlwm (GPL-2.0). */
#include "apple.h"
#include "osal_kext.h"
#include "../shim/ifc.h"
#include "wcl.h"
#define OWNER "local.wifi.Rtw89Native"
class Rtw89If;
class Rtw89En;
static IOService *nub;
static IOPCIDevice *card;
static struct nat N;
static UInt8 mac[6];
static bool have_mac, dead;
static volatile int state, spoiled, ending;
static const char *volatile step = "nothing yet";
static IOLock *lock, *txl;
static volatile bool txon, stalled;
static unsigned long ndrop, nrx, ntx;
static osal_event *bell;
static osal_thread *worker;
static IONotifier *power;
static int logfrom, level, slow;
static void nap(int what, const char *why);

/* a step is told before it is done. With debug.rtw89n_slow the driver then waits so many ms: time
 * for a helper to force the line to the disk, so that it is there after a panic.
 * Never inside the gate */
static void say(const char *s)
{
	klog("- %s", s);
	IOLog("rtw89n: %s\n", s);
	int n = slow;
	if (n > 0)
		IOSleep(n < 3000 ? n : 3000);
}

static void STEP(const char *s)
{
	step = s;
	say(s);
}

/* ---- the network interface, as every program sees it (en...). The family's own interface object
 * stands beside it and is asked about Wi-Fi things */
class Rtw89En : public IOEthernetInterface
{
	OSDeclareDefaultStructors(Rtw89En)
      public:
	Rtw89If *wifi;
	bool there;

	bool setup(IONetworkController *c, Rtw89If *w)
	{
		wifi = w;
		there = false;
		return IOEthernetInterface::init(c);
	}

	IOReturn attachToDataLinkLayer(IOOptionBits o, void *p) override;

	void detachFromDataLinkLayer(IOOptionBits o, void *p) override
	{
		IOEthernetInterface::detachFromDataLinkLayer(o, p);
		there = false;
	}

	IOService *
	getProvider() const override; /* IOSkywalkFamily looks at the provider of a Wi-Fi interface
					 and wants to find its own class there */
};
OSDefineMetaClassAndStructors(Rtw89En, IOEthernetInterface)

class Rtw89If : public IO80211InfraProtocol
{
	OSDeclareDefaultStructors(Rtw89If)
      public:
	bool setup(IOService *c);
	IOReturn setMacAddress(mloAddrArray &a) override;
	IOReturn setPowerState(unsigned long n, IOService *who) override;
#define R(way, name, num, type) IOReturn way##name(type *d) override;
#include "protocol.inc"
#undef R
};
OSDefineMetaClassAndStructors(Rtw89If, IO80211InfraProtocol)

class Rtw89Wifi : public IO80211Controller
{
	OSDeclareDefaultStructors(Rtw89Wifi)
      public:
	IO80211WorkQueue *queue;
	IOCommandGate *gate;
	CCPipe *pipe[3];
	CCLogStream *logger;
	CCStream *faults;
	CCFaultReporter *core;
	IO80211FaultReporter *reporter;
	Rtw89If *wifi;
	IOEthernetInterface *en;
	IONetworkMedium *med;
	bool init(OSDictionary *d) override;
	bool start(IOService *p) override;
	bool logs();

	/* power tree: the root domain, our card object's child the controller, below it the Wi-Fi
	 * interface. Apple's IO80211InfraInterface::setPowerState(1) is what tells its Wi-Fi logic
	 * that the system is awake, and it comes only through a tree that works. Sleep itself
	 * reaches us earlier, through registerPrioritySleepWakeInterest */
	IOReturn registerWithPolicyMaker(IOService *pm) override
	{
		static IOPMPowerState st[2] = {{kIOPMPowerStateVersion1},
					       {kIOPMPowerStateVersion1,
						kIOPMDeviceUsable | kIOPMPowerOn, kIOPMPowerOn,
						kIOPMPowerOn}};
		return pm->registerPowerDriver(this, st, 2);
	}

	IOReturn setPowerState(unsigned long n, IOService *) override
	{
		klog("power state %lu", n);
		return kIOPMAckImplied;
	}

	void joinPMtree(IOService *d) override
	{
		addPowerChild(d);
	}

	IOWorkLoop *getWorkLoop() const override
	{
		return queue;
	}

	IO80211WorkQueue *getWorkQueue() const override
	{
		return queue;
	}

	bool createWorkQueue() override
	{
		return queue != NULL;
	}

	CCLogStream *getLogger() const override
	{
		return logger;
	}

	CommonFaultReporter *getFaultReporterFromDriver() override
	{
		return reporter;
	}

	bool getLogPipes(CCPipe **a, CCPipe **b, CCPipe **c) override
	{
		if (a)
			*a = pipe[0];
		if (b)
			*b = pipe[1];
		if (c)
			*c = pipe[2];
		return a || b || c;
	}

	/* the network controller */
	IONetworkInterface *createInterface() override;

	IOOutputQueue *createOutputQueue() override
	{
		return IOBasicOutputQueue::withTarget(this);
	}

	UInt32 outputPacket(mbuf_t m, void *) override;

	IOReturn getHardwareAddress(IOEthernetAddress *a) override
	{
		memcpy(a->bytes, mac, 6);
		return kIOReturnSuccess;
	}

	IOReturn setHardwareAddress(const void *a, UInt32 n) override
	{
		return n == 6 && a && !memcmp(a, mac, 6) ? kIOReturnSuccess : kIOReturnNotPermitted;
	}

	IOReturn getMaxPacketSize(UInt32 *n) const override
	{
		*n = kIOEthernetMaxPacketSize;
		return kIOReturnSuccess;
	}

	IOReturn enable(IONetworkInterface *) override
	{
		return kIOReturnSuccess;
	}

	IOReturn disable(IONetworkInterface *) override
	{
		if (IOOutputQueue *q = getOutputQueue())
			q->flush();
		return kIOReturnSuccess;
	}

	IOReturn setMulticastMode(bool) override
	{
		return kIOReturnSuccess;
	}

	IOReturn setMulticastList(IOEthernetAddress *, UInt32) override
	{
		return kIOReturnSuccess;
	}

	IOReturn setMulticastList(const ether_addr *, unsigned) override
	{
		return kIOReturnSuccess;
	}

	IOReturn setPromiscuousMode(bool) override
	{
		return kIOReturnSuccess;
	}

	IOReturn selectMedium(const IONetworkMedium *m) override
	{
		setSelectedMedium(m);
		return kIOReturnSuccess;
	}

	const OSString *newVendorString() const override
	{
		return OSString::withCString("Realtek");
	}

	const OSString *newModelString() const override
	{
		return OSString::withCString("RTL8852CE Wi-Fi 6E");
	}

	/* called before every request to the driver: the place to count what macOS wants. It must
	 * answer false, or the request is refused with a number that means nothing */
	bool isCommandProhibited(int cmd) override
	{
		wcl_ask(&N, cmd);
		return false;
	}

	SInt32 handleCardSpecific(IO80211SkywalkInterface *, unsigned long, void *, bool) override
	{
		return kIOReturnUnsupported;
	}

	SInt32 enableFeature(IO80211FeatureCode f, void *) override
	{
		return f == kIO80211Feature80211n ? 0 : 102;
	}

	IOReturn getDRIVER_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) override
	{
		return ask(WQ_DRIVER_VERSION, 0, d);
	}

	IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) override
	{
		return ask(WQ_HARDWARE_VERSION, 0, d);
	}

	IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface *,
				      apple80211_capability_data *d) override
	{
		return ask(WQ_CARD_CAPS, 0, d);
	}

	IOReturn getPOWER(IO80211SkywalkInterface *, apple80211_power_data *d) override
	{
		return ask(WQ_POWER, 0, d);
	}

	IOReturn setPOWER(IO80211SkywalkInterface *, apple80211_power_data *d) override
	{
		return ask(WQ_POWER, 1, d);
	}

	IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface *,
				 apple80211_country_code_data *d) override
	{
		return ask(WQ_COUNTRY, 0, d);
	}

	IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface *,
				 apple80211_country_code_data *d) override
	{
		return ask(WQ_COUNTRY, 1, d);
	}

	IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface *, apple80211_debug_command *) override
	{
		return kIOReturnUnsupported;
	}

	/* every request goes through the gate, whether macOS holds it already or not */
	struct req {
		int cmd, set;
		void *d;
		unsigned r;
	};

	static IOReturn asked(OSObject *, void *a, void *, void *, void *)
	{
		req *q = (req *)a;
		q->r = dead ? NOFFLINE : wcl_request(&N, q->cmd, q->set, q->d);
		return kIOReturnSuccess;
	}

	IOReturn ask(int cmd, int set, void *d)
	{
		req q = {cmd, set, d, NNOTREADY};
		if (gate)
			gate->runAction(asked, &q);
		return (IOReturn)q.r;
	}

	static IOReturn inside(OSObject *, void *f, void *x, void *, void *)
	{
		((void (*)(void *))f)(x);
		return kIOReturnSuccess;
	}

	static IOReturn prepare(OSObject *, void *w, void *ifn, void *, void *)
	{
		return ((IO80211InfraInterface *)w)->prepareBSDInterface((ifnet_t)ifn, 0);
	}
};
OSDefineMetaClassAndStructors(Rtw89Wifi, IO80211Controller)
static Rtw89Wifi *me;

#define R(way, name, num, type)                                 \
	IOReturn Rtw89If::way##name(type *d)                    \
	{                                                       \
		return me->ask(num, #way[0] == 's', (void *)d); \
	}
#include "protocol.inc"
#undef R

bool Rtw89If::setup(IOService *c)
{
	ether_addr a;
	memcpy(&a, mac, 6);
	return IO80211InfraInterface::init() && IO80211SkywalkInterface::init(c, &a);
}

IOReturn Rtw89If::setMacAddress(mloAddrArray &a)
{
	return (IOReturn)wcl_set_mac(&N, (const UInt8 *)&a);
} /* the first six bytes are the address */

/* the power tree. "Off" comes after "the Mac is about to sleep", when the card is long off; if that
 * word was missing, the card goes off here. Not from inside the gate */
IOReturn Rtw89If::setPowerState(unsigned long n, IOService *who)
{
	klog("power of the interface: %lu", n);
	if (!n && worker)
		nap(NS_TREE_DOWN, "the power goes");
	IOReturn r = IO80211InfraInterface::setPowerState(n, who);
	if (n && worker)
		nat_sleep(&N, NS_TREE_UP);
	return r;
}

IOService *Rtw89En::getProvider() const
{
	return there ? (IOService *)wifi : IOEthernetInterface::getProvider();
}

IOReturn Rtw89En::attachToDataLinkLayer(IOOptionBits o, void *p)
{
	char name[IFNAMSIZ];
	UInt8 no = 0;
	if (!wifi || !setInterfaceSubType(3))
		return kIOReturnNotReady; /* 3: IFNET_SUBFAMILY_WIFI, only before it is attached */
	say("a name for the interface");
	IOReturn r = IOEthernetInterface::attachToDataLinkLayer(o, p);
	if (r != kIOReturnSuccess) {
		klog("macOS did not take the interface: %x", r);
		return r;
	}
	ifnet_t i = getIfnet();
	snprintf(name, sizeof(name), "%s%u", ifnet_name(i), ifnet_unit(i));
	OSData *b = OSData::withBytes(&no, 1);
	OSString *s = OSString::withCString(name), *q = OSString::withCString(ifnet_name(i));
	OSNumber *u = OSNumber::withNumber(ifnet_unit(i), 8);
	if (b)
		wifi->setProperty("built-in", b);
	if (s)
		wifi->setProperty("IOInterfaceName", s);
	if (u)
		wifi->setProperty("IOInterfaceUnit", u);
	if (q)
		wifi->setProperty("IOInterfaceNamePrefix", q);
	OSSafeReleaseNULL(b);
	OSSafeReleaseNULL(s);
	OSSafeReleaseNULL(q);
	OSSafeReleaseNULL(u);
	setProperty("IOMACAddress", mac, 6);
	say("the family takes the interface");
	r = me->queue->onThread() ? kIOReturnNotPermitted
				  : me->gate->runAction(Rtw89Wifi::prepare, wifi, i);
	if (r != kIOReturnSuccess) {
		klog("the family did not take the interface %s: %x", name, r);
		IOEthernetInterface::detachFromDataLinkLayer(o, p);
		return r;
	}
	there = true;
	say("programs may ask");
	wifi->registerService();
	klog("the interface is %s", name);
	return r;
}

/* ---- packets */
static size_t mlen(mbuf_t m)
{
	size_t n = 0;
	for (; m; m = mbuf_next(m))
		n += mbuf_len(m);
	return n;
}

UInt32 Rtw89Wifi::outputPacket(mbuf_t m, void *)
{
	size_t n = mlen(m);
	UInt8 *d = NULL;
	UInt32 r = kIOReturnOutputDropped;
	IOLockLock(txl);
	if (txon && portable_tx_full()) {
		stalled = true;
		__sync_synchronize();
		if (portable_tx_full()) {
			IOLockUnlock(txl);
			return kIOReturnOutputStall;
		}
		stalled = false;
	} /* macOS keeps the packet and brings it again after net_room */
	void *s = txon && n >= 14 ? portable_tx_new((unsigned)n, &d) : NULL;
	if (s) {
		for (mbuf_t x = m; x; x = mbuf_next(x)) {
			memcpy(d, mbuf_data(x), mbuf_len(x));
			d += mbuf_len(x);
		}
		if (!portable_tx(s))
			r = kIOReturnOutputSuccess;
	}
	if (r == kIOReturnOutputSuccess)
		ntx++;
	else
		ndrop++;
	IOLockUnlock(txl);
	freePacket(m);
	return r;
}

extern "C" void net_room(void)
{
	if (!stalled)
		return;
	stalled = false;
	if (me)
		if (IOOutputQueue *q = me->getOutputQueue())
			q->service(IOBasicOutputQueue::kServiceAsync);
}

extern "C" void net_rx(const void *f, unsigned n)
{
	mbuf_t m;
	const UInt8 *d = (const UInt8 *)f;
	if (!me || !me->en || !n || !(m = me->allocatePacket(n))) {
		ndrop++;
		return;
	}
	for (mbuf_t x = m; x && n; x = mbuf_next(x)) {
		size_t k = mbuf_len(x) < n ? mbuf_len(x) : n;
		memcpy(mbuf_data(x), d, k);
		d += k;
		n -= (unsigned)k;
	}
	nrx++;
	me->en->inputPacket(m, (UInt32)(d - (const UInt8 *)f));
}

extern "C" void net_link(int) {} /* the link is told by wcl.c, together with the family */

/* ---- what the core needs (struct nat_os) */
static int os_battery(void *) /* the Mac's battery says whether the charger is connected; a computer
				 without one has it always. Asked every 10 s at most */
{
	static uint64_t next;
	static int is;
	uint64_t now = osal_ns();
	if (now < next)
		return is;
	next = now + 10000000000ull;
	is = 0;
	OSDictionary *m = IOService::serviceMatching("IOPMPowerSource");
	OSIterator *it = m ? IOService::getMatchingServices(m) : NULL;
	if (m)
		m->release();
	if (!it)
		return is;
	while (OSObject *o = it->getNextObject()) {
		IOService *s = OSDynamicCast(IOService, o);
		OSObject *v = s ? s->copyProperty("ExternalConnected") : NULL;
		if (v == kOSBooleanFalse)
			is = 1;
		if (v)
			v->release();
	}
	it->release();
	return is;
}

static void os_gate(void *, void (*f)(void *), void *x)
{
	IOReturn r = me->gate->runAction(Rtw89Wifi::inside, (void *)f, x);
	if (r != kIOReturnSuccess)
		klog("BUG: the gate is closed for the worker: %x", r);
}

static int os_post(void *, nu32 msg, const void *d, nu32 len)
{
	IOReturn r = me->postMessage(me->wifi, msg, (void *)d, len, true);
	if (r != kIOReturnSuccess)
		klog("macOS refuses the message %u with %u bytes: %x", msg, len, r);
	return r;
}

static void os_wake(void *)
{
	osal_event_post(bell);
}

static nu64 os_ms(void *)
{
	return osal_ns() / 1000000;
}

static void os_link(void *, int up, nu32 mbit)
{
	if (up && me->en)
		if (ifnet_t i = me->en->getIfnet())
			ifnet_set_flags(i, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
	me->setLinkStatus(kIONetworkLinkValid | (up ? kIONetworkLinkActive : 0), me->med,
			  (UInt64)mbit * 1000000);
}

static SInt64 s_live;

static int os_card(void *, int open) /* the worker only */
{
	int r;
	if (open) {
		if (spoiled)
			return -EIO;
		if ((r = kosal_card_begin(nub, card, 1, &spoiled)))
			return r;
		s_live = kosal_live;
		if (!(r = shim_start())) {
			if (!(r = portable_open(card))) {
				IOLockLock(txl);
				txon = true;
				IOLockUnlock(txl);
				return 0;
			}
		}
		shim_stop();
		if (kosal_live != s_live)
			klog("%lld memory blocks not given back", (long long)(kosal_live - s_live));
		return kosal_card_end(nub, card, 1, r, &spoiled);
	}
	IOLockLock(txl);
	txon = stalled = false;
	IOLockUnlock(txl);
	r = portable_close();
	shim_stop();
	if (kosal_live != s_live)
		klog("%lld memory blocks not given back", (long long)(kosal_live - s_live));
	return kosal_card_end(nub, card, 2, r, &spoiled);
}

static void work(void *)
{
	while (!ending)
		osal_event_wait(bell, nat_run(&N) * 1000ll);
	nat_end(&N);
	klog("the radio is off for good; %lu packets sent, %lu received, %lu dropped", ntx, nrx,
	     ndrop);
}

/* ---- making it all */
bool Rtw89Wifi::init(OSDictionary *d)
{
	return (queue = IO80211WorkQueue::workQueue()) && IO80211Controller::init(d);
}

IONetworkInterface *Rtw89Wifi::createInterface()
{
	Rtw89En *e = new Rtw89En;
	if (e && !e->setup(this, wifi)) {
		e->release();
		e = NULL;
	}
	return e;
}

bool Rtw89Wifi::logs() /* CoreCapture: the family stops the machine when the driver has no fault
			  reporter. CCPipe::startPipe by name: the slots of that old header are not
			  right */
{
	static const struct {
		const char *name, *file;
		UInt64 type, data, size;
		UInt32 filesize, files;
	} p[3] = {{"DriverLogs", "Rtw89_Logs", 0, 1, 0x200000, 0x1000000, 2},
		  {"DatapathEvents", "Rtw89_Datapath", 0, 0, 0x200000, 0x2800000, 2},
		  {"StateSnapshots", "StateSnapshots", 0x200000001, 2, 128, 0, 0}};

	CCPipeOptions *o = (CCPipeOptions *)IOMalloc(sizeof(*o));
	CCStreamOptions *s = (CCStreamOptions *)IOMalloc(sizeof(*s));
	bool ok = o && s;
	for (int i = 0; i < 3 && ok; i++) {
		bzero(o, sizeof(*o));
		o->pipe_type = p[i].type;
		o->log_data_type = p[i].data;
		o->pipe_size = p[i].size;
		if (i < 2) {
			o->min_log_size_notify = 0xccccc;
			o->notify_threshold = 1000;
		}
		strlcpy(o->file_name, p[i].file, sizeof(o->file_name));
		if (i != 1)
			strlcpy(o->name, i ? "0" : "wlan0", sizeof(o->name));
		strlcpy(o->directory_name, "WiFi", sizeof(o->directory_name));
		o->pad9 = p[i].filesize;
		o->pad10 = p[i].files;
		pipe[i] = CCPipe::withOwnerNameCapacity(this, OWNER, p[i].name, o);
		ok = pipe[i] && pipe[i]->CCPipe::startPipe();
		if (!ok)
			klog("no log pipe %s", p[i].name);
	}
	if (ok) {
		bzero(s, sizeof(*s));
		logger = OSDynamicCast(CCLogStream, CCStream::withPipeAndName(pipe[0], "Rtw89", s));
		s->stream_type = 1;
		s->console_level = ~0ull;
		faults = CCStream::withPipeAndName(pipe[2], "FaultReporter", s);
	}
	if (CCDataStream *d = OSDynamicCast(CCDataStream, faults))
		core = CCFaultReporter::withStreamWorkloop(d, queue);
	if (core)
		reporter = IO80211FaultReporter::allocWithParams(core);
	if (o)
		IOFree(o, sizeof(*o));
	if (s)
		IOFree(s, sizeof(*s));
	if (ok && (!logger || !reporter))
		klog("no logger (%d) or no fault reporter (%d)", !logger, !reporter);
	return ok && logger && reporter;
}

bool Rtw89Wifi::start(IOService *p)
{
	typedef IOSkywalkEthernetInterface::RegistrationInfo info_e;
	typedef IOSkywalkNetworkInterface::RegistrationInfo info_n;
	UInt8 no = 0;
	if (OSData *b = OSData::withBytes(&no, 1)) {
		setProperty("built-in", b);
		b->release();
	}
	setProperty("DriverKitDriver", kOSBooleanFalse);
	STEP("logs");
	if (!logs())
		return false;
	STEP("controller");
	if (!IO80211Controller::start(p))
		return false;
	STEP("gate");
	if (!(gate = IOCommandGate::commandGate(this)) ||
	    queue->addEventSource(gate) != kIOReturnSuccess)
		return false;
	STEP("media");
	OSDictionary *d = OSDictionary::withCapacity(2);
	IONetworkMedium *none = IONetworkMedium::medium(kIOMediumIEEE80211None, 0);
	med = IONetworkMedium::medium(kIOMediumIEEE80211, 54000000);
	bool ok = d && none && med && IONetworkMedium::addMedium(d, med) &&
		  IONetworkMedium::addMedium(d, none) && publishMediumDictionary(d) &&
		  setCurrentMedium(med) && setSelectedMedium(med);
	OSSafeReleaseNULL(d);
	OSSafeReleaseNULL(none);
	if (!ok)
		return false;
	STEP("Wi-Fi interface");
	wifi = new Rtw89If;
	if (!wifi || !wifi->setup(this))
		return false;
	wifi->setInterfaceRole(1);
	wifi->setInterfaceId(1);
	STEP("attach it");
	if (!wifi->attach(this) || !attachInterface(wifi, this))
		return false;
	STEP("network interface");
	IONetworkInterface *n = NULL;
	if (!IONetworkController::attachInterface(&n, false) ||
	    !(en = OSDynamicCast(IOEthernetInterface, n)))
		return false;
	if (IOOutputQueue *q = getOutputQueue()) {
		q->setCapacity(512);
		q->start();
	} else
		return false;
	STEP("registration");
	info_e *a = (info_e *)IOMalloc(sizeof(*a));
	info_n *b = (info_n *)IOMalloc(sizeof(*b));
	if (!a || !b)
		return false;
	bzero(a, sizeof(*a));
	if (!wifi->initRegistrationInfo(a, 1, sizeof(*a)) || !wifi->mExpansionData ||
	    !wifi->mExpansionData2)
		return false;
	memcpy(b, a, sizeof(*b));
	wifi->mExpansionData->fRegistrationInfo = b;
	wifi->mExpansionData2->fRegistrationInfo = a;
	wifi->deferBSDAttach(true); /* they stay with the interface */
	STEP("start the Wi-Fi interface");
	if (!wifi->start(this))
		return false;
	STEP("publish");
	setLinkStatus(kIONetworkLinkValid);
	en->registerService();
	registerService();
	return true;
}

static int make(void) /* level 1. Lock held; once in a start of macOS */
{
	static const struct nat_os os = {NULL,    os_gate, os_post, os_wake,
					 os_link, os_card, os_ms,   os_battery};
	int r = nat_init(&N, &os, 1, mac);
	if (r)
		return -r;
	spoiled = 0;
	state = -1;
	OSDictionary *d = OSDictionary::withCapacity(1);
	OSString *s = OSString::withCString("airport");
	if (d && s)
		d->setObject("IONetworkRootType", s);
	OSSafeReleaseNULL(s);
	STEP("controller object");
	Rtw89Wifi *w = new Rtw89Wifi;
	bool ok = w && d && w->init(d);
	OSSafeReleaseNULL(d);
	if (!ok)
		return EIO;
	me = w;
	if (!w->attach(nub) || nub->getWorkLoop() != w->getWorkLoop()) {
		klog("FAILED: attach");
		return EIO;
	}
	if (!w->start(nub)) {
		klog("FAILED at: %s", step);
		IOLog("rtw89n: failed at %s\n", step);
		return EIO;
	}
	STEP("worker");
	if (!(worker = osal_thread_start(work, NULL, "rtw89 native")))
		return ENOMEM;
	state = level = 1;
	STEP("macOS has a Wi-Fi card");
	return 0;
}

/* the radio off, for good. Not from inside the gate */
static void end(const char *why)
{
	IOLockLock(lock);
	if (worker && !ending) {
		klog("%s: the radio goes off", why);
		if (N.open)
			portable_abort();
		ending = 1;
		osal_event_post(bell);
		osal_thread_join(worker);
		worker = NULL;
		dead = true;
		state = spoiled ? -1 : 0;
		step = "off until the next start of macOS";
	}
	IOLockUnlock(lock);
}

/* the Mac is about to sleep: the card has to be off before macOS goes on. Usually less than a
 * second; if it takes longer than 8, the sleep comes all the same */
static void nap(int what, const char *why)
{
	IOLockLock(lock);
	if (worker && !ending) {
		bool was = N.nap;
		if (!was) {
			klog("%s", why);
			if (N.open)
				portable_abort();
		}
		nat_sleep(&N, what);
		int ms = 0;
		while (!N.napped && ms < 8000) {
			IOSleep(5);
			ms += 5;
		}
		if (!was || ms)
			klog(N.napped ? "ready for the sleep after %d ms"
				      : "NOT ready for the sleep after %d ms",
			     ms);
	}
	IOLockUnlock(lock);
}

static IOReturn on_power(void *, void *, UInt32 type, IOService *, void *, vm_size_t)
{
	switch (type) {
	case kIOMessageSystemWillPowerOff:
	case kIOMessageSystemWillRestart:
		end("macOS goes down");
		break;
	case kIOMessageSystemWillSleep:
		nap(NS_SLEEP, "the Mac is about to sleep");
		break;
	case kIOMessageSystemWillNotSleep:
	case kIOMessageSystemHasPoweredOn:
		if (worker) {
			klog("the Mac is awake");
			nat_sleep(&N, NS_AWAKE);
		}
		break;
	}
	return kIOReturnSuccess;
}

/* ---- sysctls; all for root only */
static bool root(void)
{
	return kauth_cred_issuser(kauth_cred_get());
}

static int s_go SYSCTL_HANDLER_ARGS
{
	int v = state, e;
	if (!root())
		return EPERM;
	e = sysctl_handle_int(oidp, &v, 0, req);
	if (e || !req->newptr)
		return e;
	if (v == 0) {
		end("by hand");
		return 0;
	}
	IOLockLock(lock);
	if (!card || ending)
		e = ENXIO;
	else if (v < 0 || v > LV_JOIN)
		e = EINVAL;
	else if (!have_mac)
		e = EDESTADDRREQ;
	else if (state < 0)
		e = EIO;
	else if (v == 1)
		e = state ? EALREADY : make();
	else if (state < 1 || v != state + 1)
		e = EPERM;
	else {
		state = level = v;
		N.level = v;
		klog("level %d", v);
		osal_event_post(bell);
	}
	IOLockUnlock(lock);
	return e;
}
static int s_nap SYSCTL_HANDLER_ARGS /* the driver's part of a sleep, without one: the same way as
					with a real one */
{
	int v = worker && N.nap, e;
	if (!root())
		return EPERM;
	e = sysctl_handle_int(oidp, &v, 0, req);
	if (e || !req->newptr)
		return e;
	if (state < 2 || !worker)
		return ENXIO;
	if (v == 1)
		nap(NS_SLEEP, "as if the Mac were about to sleep");
	else if (!v)
		on_power(NULL, NULL, kIOMessageSystemHasPoweredOn, NULL, NULL, 0);
	else
		return EINVAL;
	return 0;
}
static int
	s_mac SYSCTL_HANDLER_ARGS /* the card's own address, six bytes: macOS wants it before the
				     radio is on. The card's efuse is compared with it when it is */
{
	UInt8 a[6];
	if (!root())
		return EPERM;
	if (req->oldptr || !req->newptr || req->newlen != 6)
		return EINVAL;
	int e = SYSCTL_IN(req, a, 6);
	if (e)
		return e;
	if (!wcl_mac_ok(a))
		return EINVAL;
	IOLockLock(lock);
	if (state || me)
		e = EBUSY;
	else {
		memcpy(mac, a, 6);
		have_mac = true;
	}
	IOLockUnlock(lock);
	return e;
}

static int text_out(struct sysctl_req *req, char *b, size_t n)
{
	if (req->oldlen && n + 1 > req->oldlen)
		n = req->oldlen - 1;
	b[n] = 0;
	return SYSCTL_OUT(req, b, n + 1);
}

static int s_log SYSCTL_HANDLER_ARGS
{
	if (!root())
		return EPERM;
	size_t from = logfrom > 0 ? logfrom : 0, n = klog_get(NULL, 0, from);
	if (!req->oldptr)
		return SYSCTL_OUT(req, NULL, n + 1 + 0x4000);
	char *b = (char *)IOMalloc(KLOG_SIZE);
	if (!b)
		return ENOMEM;
	n = klog_get(b, KLOG_SIZE - 1, from);
	int e = text_out(req, b, n);
	IOFree(b, KLOG_SIZE);
	return e;
}
static int s_info SYSCTL_HANDLER_ARGS /* what macOS asked for, how often, and what was refused */
{
	enum { MOST = 0x10000 };

	if (!root())
		return EPERM;
	if (!req->oldptr)
		return SYSCTL_OUT(req, NULL, MOST);
	char *b = (char *)IOMalloc(MOST);
	if (!b)
		return ENOMEM;
	int n = snprintf(b, MOST, "state %d (%s)%s; packets: %lu sent, %lu received, %lu dropped\n",
			 state, step, spoiled ? ", the card may not be used any more" : "", ntx,
			 nrx, ndrop);
	if (me)
		n += snprintf(b + n, MOST - n,
			      "short breaks mended while connected: %d; changes to another access "
			      "point: %d; keys renewed in this connection: %d own, %d of the "
			      "group; sleeps: %d%s\npower saving: %s; asleep between the beacons "
			      "%u times, in the card's low power %u times, %llu s; macOS set %u\n",
			      N.mended, N.roams, N.renewed[0], N.renewed[1], N.naps,
			      N.nap ? ", asleep now" : "",
			      N.st.ps == 2 ? "on, with low power"
			      : N.st.ps    ? "on"
					   : "off",
			      N.st.ps_lps, N.st.ps_low, N.st.ps_low_ms / 1000, (unsigned)N.mac_ps);
	if (me)
		n += wcl_summary(&N, b + n, MOST - n);
	int e = text_out(req, b, n < MOST ? n : MOST - 1);
	IOFree(b, MOST);
	return e;
}
#define ROOTRW (CTLFLAG_RW | CTLFLAG_LOCKED)
SYSCTL_PROC(_debug, OID_AUTO, rtw89n_go, CTLTYPE_INT | ROOTRW, 0, 0, s_go, "I",
	    "native Wi-Fi: 1 visible, 2 on, off and scan, 3 join, 0 radio off until the next start "
	    "of macOS; reads the state (-1: failed)");
SYSCTL_PROC(_debug, OID_AUTO, rtw89n_mac, CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_LOCKED, 0, 0, s_mac,
	    "S,ether_addr", "native Wi-Fi: the card's address, before go = 1");
SYSCTL_PROC(_debug, OID_AUTO, rtw89n_log, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0, s_log,
	    "A", "native Wi-Fi: what happened (root only)");
SYSCTL_PROC(_debug, OID_AUTO, rtw89n_info, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0,
	    s_info, "A", "native Wi-Fi: state, and what macOS asked for (root only)");
SYSCTL_INT(_debug, OID_AUTO, rtw89n_from, ROOTRW, &logfrom, 0,
	   "native Wi-Fi: rtw89n_log begins at this byte");
SYSCTL_INT(_debug, OID_AUTO, rtw89n_slow, ROOTRW, &slow, 0,
	   "native Wi-Fi: wait so many ms before every step of making the card visible, so that "
	   "the log is on the disk when a step ends in a panic");
SYSCTL_PROC(_debug, OID_AUTO, rtw89n_nap, CTLTYPE_INT | ROOTRW, 0, 0, s_nap, "I",
	    "native Wi-Fi: 1 = give the card back as if the Mac were about to sleep, 0 = awake "
	    "again (after 60 s by itself)");
extern "C" int keep_roaming;
SYSCTL_INT(_debug, OID_AUTO, rtw89n_ps, ROOTRW, &nat_power, 0,
	   "native Wi-Fi, power saving: 0 never, 1 between the beacons, 2 with the card's own low "
	   "power states, 3 = 2 on battery and 0 on the charger");
SYSCTL_INT(_debug, OID_AUTO, rtw89n_roam, ROOTRW, &keep_roaming, 0,
	   "native Wi-Fi: 1 = change to a clearly better access point of the same network by "
	   "itself, 0 = never, 2 = now to any other one (a test; then 1 again)");
SYSCTL_INT(_debug, OID_AUTO, rtw89n_can, ROOTRW, &nat_can, 0,
	   "native Wi-Fi, what macOS may use (sum): 1 WPA3 and protected management frames, 2 "
	   "Wi-Fi 6, 4 6 GHz (only with 1 and 2); set it before rtw89n_go. 0: as version 0.1.5");
static struct sysctl_oid *const oids[] = {&sysctl__debug_rtw89n_can,  &sysctl__debug_rtw89n_roam,
					  &sysctl__debug_rtw89n_ps,   &sysctl__debug_rtw89n_nap,
					  &sysctl__debug_rtw89n_slow, &sysctl__debug_rtw89n_go,
					  &sysctl__debug_rtw89n_mac,  &sysctl__debug_rtw89n_log,
					  &sysctl__debug_rtw89n_info, &sysctl__debug_rtw89n_from};

/* ---- what macOS loads: it takes the card and does nothing with it */
class Rtw89Card : public IOService
{
	OSDeclareDefaultStructors(Rtw89Card)
      public:
	bool start(IOService *p) override;
	void stop(IOService *p) override;

	void joinPMtree(IOService *d) override
	{
		if (IOPMrootDomain *r = getPMRootDomain())
			((IOService *)r)->addPowerChild(d);
	} /* below the root domain, not below the card: macOS must not switch the card's power
	     because of us */

	IOWorkLoop *getWorkLoop() const override
	{
		return me ? (IOWorkLoop *)me->queue : IOService::getWorkLoop();
	} /* the provider must hand out the same queue as the controller, as Apple's bus driver
	     does: IONetworkController::start compares them, and binds the thread of a loop that is
	     not its provider's; IO80211WorkQueue::getThread() is always 0 */
};
OSDefineMetaClassAndStructors(Rtw89Card, IOService)

bool Rtw89Card::start(IOService *p)
{
	IOPCIDevice *d = OSDynamicCast(IOPCIDevice, p);
	if (nub || !d || portable_sizes() != IFC_SIZES || !IOService::start(p))
		return false;
	lock = IOLockAlloc();
	txl = IOLockAlloc();
	if (!lock || !txl || !kosal_init()) {
		kosal_exit();
		if (lock)
			IOLockFree(lock);
		if (txl)
			IOLockFree(txl);
		lock = txl = NULL;
		IOService::stop(p);
		return false;
	}
	bell = osal_event_new();
	nub = this;
	card = d;
	ending = state = level = 0;
	dead = false;
	power = registerPrioritySleepWakeInterest(on_power, this, NULL);
	if (!power) {
		klog("no word about switching off");
		IOLog("rtw89n: no word about switching off: write 0 to debug.rtw89n_go by hand "
		      "before\n");
	}
	for (auto o : oids)
		sysctl_register_oid(o);
	IOLog("rtw89n: loaded; nothing touched (sysctl debug.rtw89n_go)\n");
	return true;
}

void Rtw89Card::stop(IOService *p) /* only possible before go = 1: after that macOS keeps the kext,
				      because objects of its classes live */
{
	if (power) {
		power->remove();
		power = NULL;
	}
	end("the driver is taken away");
	for (auto o : oids)
		sysctl_unregister_oid(o);
	if (me) {
		IOService::stop(p);
		return;
	} /* the objects of the family live on and still use the locks and the log */
	osal_event_free(bell);
	nub = NULL;
	card = NULL;
	kosal_exit();
	IOLockFree(lock);
	IOLockFree(txl);
	lock = txl = NULL;
	have_mac = false;
	IOService::stop(p);
}
