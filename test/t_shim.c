// SPDX-License-Identifier: GPL-2.0-only
/* The Linux layer itself: text, bits, lists, time, work, packets, DMA. */
#include "test.h"
#include <linux/bitfield.h>
#include "../src/shim/arena.h"
static int count;
static u64 at[4];
static struct work_struct w1;
static struct delayed_work d1;
static struct completion c1;
static volatile int stage;

static void f_count(struct work_struct *w)
{
	__sync_fetch_and_add(&count, 1);
}

static void f_slow(struct work_struct *w)
{
	stage = 1;
	msleep(30);
	stage = 2;
}

static void f_timer(struct timer_list *t)
{
	at[0] = osal_ns();
	__sync_fetch_and_add(&count, 1);
}

static void f_complete(struct work_struct *w)
{
	msleep(5);
	complete(&c1);
}

static int polls;
static struct napi_struct nap;
static struct net_device *nd;

static int f_poll(struct napi_struct *n, int b)
{
	polls++;
	if (polls < 3)
		return b;
	if (polls == 3) {
		CHECK(!napi_schedule(n));
		CHECK(!napi_complete_done(n, 1));
		return 1;
	}
	napi_complete_done(n, 0);
	return 0;
}

static int cmp_u32(const void *a, const void *b)
{
	return *(const u32 *)a < *(const u32 *)b ? -1 : *(const u32 *)a > *(const u32 *)b;
}

static int fmtis(const char *want, const char *f, ...)
{
	char b[200];
	va_list a;
	va_start(a, f);
	int n = vscnprintf(b, sizeof(b), f, a);
	va_end(a);
	if (memcmp(b, want, strlen(want) + 1) || n != (int)strlen(want)) {
		printf("got '%s', wanted '%s'\n", b, want);
		return 0;
	}
	return 1;
}

static int chunks, chunks_max = 3;

static void *chunk_new(osal_size n, unsigned long long *bus, void **os)
{
	static u64 b = 0x50000000;
	if (chunks == chunks_max)
		return NULL;
	chunks++;
	*bus = b;
	b += 0x1000000;
	return *os = osal_alloc(n);
}

static void chunk_free(void *p, void *os)
{
	CHECK(p == os);
	chunks--;
	osal_free(p);
}

static void t_arena(void)
{
	static struct arena a;

	static struct {
		u8 *p;
		u32 n;
		u8 v;
	} b[400];

	unsigned long long bus, bus2;
	u32 seed = 1;
	int full = 0;
	for (int r = 0; r < 60000; r++) {
		seed = seed * 1103515245 + 12345;
		u32 i = (seed >> 8) % 400;
		if (b[i].p) {
			CHECK(b[i].p[0] == b[i].v && b[i].p[b[i].n / 2] == b[i].v &&
			      b[i].p[b[i].n - 1] == b[i].v);
			CHECK(arena_free(&a, b[i].p, b[i].n));
			b[i].p = NULL;
			continue;
		}
		b[i].n = 1 + (seed >> 4) % ((r & 7) ? 3000 : 70000);
		b[i].v = r;
		b[i].p = arena_alloc(&a, b[i].n, &bus, chunk_new);
		if (!b[i].p) {
			full++;
			continue;
		}
		CHECK(b[i].p[0] == 0 && b[i].p[b[i].n - 1] == 0 &&
		      !(bus & (b[i].n >= 4096 ? 4095 : 1023)));
		CHECK(arena_bus(&a, b[i].p + b[i].n - 1, 1, &bus2) && bus2 == bus + b[i].n - 1);
		memset(b[i].p, b[i].v, b[i].n);
	}
	CHECK(full > 0 && chunks == 3);
	for (int i = 0; i < 400; i++)
		if (b[i].p)
			CHECK(arena_free(&a, b[i].p, b[i].n));
	CHECK(a.blocks == 0 && a.used == 0);
	u8 *p = arena_alloc(&a, 5000, &bus, chunk_new);
	CHECK(!arena_free(&a, p + 1, 5000) && !arena_free(&a, p, 9000) &&
	      !arena_free(&a, &seed, 4));
	CHECK(!arena_bus(&a, p, 9000, &bus2));
	CHECK(arena_free(&a, p, 5000) && !arena_free(&a, p, 5000));
	CHECK(!arena_alloc(&a, ARENA_CHUNK + 1, &bus, chunk_new));
	arena_end(&a, chunk_free);
	CHECK(chunks == 0);
}

struct li {
	int v;
	struct list_head l;
};

void t_shim(void)
{
	u8 mac[6] = {0xa, 0xb, 0xc, 1, 2, 0xff};
	char s[4];
	CHECK(fmtis("a -5 007 0x1f 1F [ab  ] [  ab] 50%", "a %d %03u %#x %X [%-4s] [%4s] 50%%", -5,
		    7u, 0x1f, 0x1f, "ab", "ab"));
	CHECK(fmtis("0a:0b:0c:01:02:ff 0a0b0c 0a 0b 18446744073709551615 -1 z",
		    "%pM %3phN %*ph %llu %hhd %c", mac, mac, 2, mac, ~0ull, 255, 'z'));
	CHECK(snprintf(s, 4, "%s", "abcdef") == 6 && s[3] == 0 && s[2] == 'c');
	CHECK(scnprintf(s, 4, "%s", "abcdef") == 3);
	CHECK(GENMASK(7, 4) == 0xf0 && BIT(3) == 8 && ilog2(1024) == 10 && fls(0x80) == 8 &&
	      roundup_pow_of_two(17) == 32 && sign_extend32(0xf, 3) == -1);
	CHECK(FIELD_PREP(GENMASK(15, 8), 0x12) == 0x1200 &&
	      le32_get_bits(cpu_to_le32(0x1200), GENMASK(15, 8)) == 0x12);
	CHECK(DIV_ROUND_CLOSEST(-7, 2) == -4 && DIV_ROUND_CLOSEST(7, 2) == 4 &&
	      int_sqrt(1000000) == 1000);
	CHECK(cpu_to_be16(0x1234) == 0x3412 && get_unaligned_be32("\1\2\3\4") == 0x01020304);
	{
		u32 x = 5;
		CHECK(min_t(u8, x, 300) == 5 && clamp(x, 6u, 9u) == 6);
	}
	CHECK(crc32_le(~0u, "123456789", 9) == ~0xcbf43926u);
	{
		DECLARE_BITMAP(b, 100);
		bitmap_zero(b, 100);
		set_bit(70, b);
		set_bit(3, b);
		CHECK(find_first_bit(b, 100) == 3 && find_next_bit(b, 100, 4) == 70 &&
		      bitmap_weight(b, 100) == 2);
		CHECK(test_and_clear_bit(70, b) && !test_bit(70, b));
		bitmap_fill(b, 100);
		CHECK(bitmap_weight(b, 100) == 100 && find_first_zero_bit(b, 100) == 100);
	}
	{
		LIST_HEAD(h);
		struct li a[3], *p, *q;
		int sum = 0;
		for (int i = 0; i < 3; i++) {
			a[i].v = i + 1;
			list_add_tail(&a[i].l, &h);
		}
		list_for_each_entry_safe (p, q, &h, l) {
			sum = sum * 10 + p->v;
			if (p->v == 2)
				list_del(&p->l);
		}
		CHECK(sum == 123);
		list_for_each_entry (p, &h, l)
			sum = sum * 10 + p->v;
		CHECK(sum == 12313);
	}
	{
		u32 a[5] = {5, 1, 4, 1, 3};
		sort(a, 5, 4, cmp_u32, NULL);
		CHECK(a[0] == 1 && a[1] == 1 && a[2] == 3 && a[4] == 5);
	}
	long live = osal_live, dma = osal_dma_live;
	t_arena();
	CHECK(shim_start() == 0);
	{
		INIT_WORK(&w1, f_count);
		count = 0;
		for (int i = 0; i < 100; i++) {
			queue_work(system_wq, &w1);
			flush_work(&w1);
		}
		CHECK(count == 100);
		struct work_struct sl;
		INIT_WORK(&sl, f_slow);
		queue_work(system_wq, &sl);
		while (!stage)
			osal_sleep_us(100);
		cancel_work_sync(&sl);
		CHECK(stage == 2);
	}
	{
		struct timer_list t;
		timer_setup(&t, f_timer, 0);
		count = 0;
		u64 t0 = osal_ns();
		mod_timer(&t, jiffies + 20);
		msleep(60);
		CHECK(count == 1);
		CHECKF(at[0] - t0 >= 18000000 && at[0] - t0 < 45000000, "%llu ns", at[0] - t0);
		mod_timer(&t, jiffies + 20);
		CHECK(timer_delete_sync(&t) == 1);
		msleep(30);
		CHECK(count == 1);
	}
	{
		INIT_DELAYED_WORK(&d1, f_count);
		count = 0;
		CHECK(queue_delayed_work(system_wq, &d1, 10));
		CHECK(!queue_delayed_work(system_wq, &d1, 10));
		msleep(50);
		CHECK(count == 1);
		queue_delayed_work(system_wq, &d1, 1000);
		CHECK(cancel_delayed_work_sync(&d1));
	}
	{
		struct work_struct c;
		init_completion(&c1);
		INIT_WORK(&c, f_complete);
		CHECK(wait_for_completion_timeout(&c1, 5) == 0);
		queue_work(system_wq, &c);
		CHECK(wait_for_completion_timeout(&c1, 1000) > 900);
		CHECK(wait_for_completion_timeout(&c1, 1) == 0);
		complete_all(&c1);
		CHECK(wait_for_completion_timeout(&c1, 1) && wait_for_completion_timeout(&c1, 1));
		flush_work(&c);
	}
	{
		nd = alloc_netdev_dummy(0);
		netif_napi_add(nd, &nap, f_poll);
		CHECK(!napi_schedule(&nap));
		napi_enable(&nap);
		CHECK(napi_schedule(&nap));
		napi_synchronize(&nap);
		CHECKF(polls == 4, "%d", polls);
		napi_disable(&nap);
		CHECK(!napi_schedule(&nap));
		netif_napi_del(&nap);
		free_netdev(nd);
	}
	{
		struct sk_buff *k = dev_alloc_skb(100), *c, *e;
		struct sk_buff_head q;
		unsigned long long bus;
		CHECK(skb_headroom(k) == 64 && skb_tailroom(k) >= 100);
		skb_put_data(k, "hello", 5);
		*(u8 *)skb_push(k, 1) = '>';
		CHECK(k->len == 6 && !memcmp(k->data, ">hello", 6));
		bus = dma_map_single(NULL, k->data, k->len, DMA_TO_DEVICE);
		CHECK(!dma_mapping_error(NULL, bus) && user_bus(bus, 6) == k->data);
		CHECK(dma_mapping_error(NULL, dma_map_single(NULL, s, 4, DMA_TO_DEVICE)));
		c = skb_copy(k, 0);
		skb_pull(k, 1);
		skb_trim(k, 2);
		CHECK(k->len == 2 && c->len == 6 && c->data != k->data);
		e = skb_expand_head(c, 200);
		CHECK(e && skb_headroom(e) >= 200 && !memcmp(e->data, ">hello", 6) &&
		      skb_put(e, 1) == e->data + 6);
		skb_queue_head_init(&q);
		skb_queue_tail(&q, k);
		skb_queue_head(&q, e);
		CHECK(skb_queue_len(&q) == 2 && skb_peek(&q) == e);
		skb_unlink(k, &q);
		kfree_skb(k);
		skb_queue_purge(&q);
	}
	{
		struct device d = {0};
		void *a = devm_kzalloc(&d, 10, 0), *b = devm_kmemdup(&d, "xyz", 3, 0);
		CHECK(a && b && !memcmp(b, "xyz", 3));
		devm_kfree(&d, a);
		shim_devres_release(&d);
	}
	kfree_rcu((struct li *)osal_alloc(10), l);
	shim_stop();
	CHECKF(osal_live == live, "%ld blocks left", osal_live - live);
	CHECKF(osal_dma_live == dma, "%ld DMA blocks left", osal_dma_live - dma);
}
