/* SPDX-License-Identifier: GPL-2.0-only */
/* A small Linux for the rtw89 driver: just the types, macros and calls it and the 802.11 headers
 * use, on top of osal.h. Written for this project (interfaces after Linux v7.0, bodies our own).
 * All <linux/...> names in this folder lead here. Simplifications, on purpose:
 *  - nothing runs in interrupt context, so "atomic" allocations and spin locks may block for a
 * moment;
 *  - RCU readers never sleep: what they may still hold is freed a second later (kfree_rcu),
 * synchronize_rcu waits 20 ms;
 *  - packet buffers are always one piece of DMA memory, so mapping one is a lookup and can never
 * point outside the arena. */
#ifndef SHIM_H
#define SHIM_H
#include "../osal.h"

/* ---- compiler and types ---- */
typedef unsigned char u8, __u8;
typedef unsigned short u16, __u16;
typedef unsigned int u32, __u32;
typedef unsigned long long u64, __u64;
typedef signed char s8, __s8;
typedef short s16, __s16;
typedef int s32, __s32;
typedef long long s64, __s64;
typedef u8 uint8_t;
typedef u16 uint16_t;
typedef u32 uint32_t;
typedef u64 uint64_t;
typedef s8 int8_t;
typedef s16 int16_t;
typedef s32 int32_t;
typedef s64 int64_t;
typedef u16 __le16, __be16, __sum16;
typedef u32 __le32, __be32, __wsum;
typedef u64 __le64, __be64;
typedef unsigned long size_t;
typedef long ssize_t;
typedef long long loff_t;
typedef unsigned long uintptr_t;
typedef long ptrdiff_t;
typedef unsigned long ulong;
typedef unsigned int uint;
typedef unsigned short umode_t;
typedef unsigned int gfp_t;
typedef u64 dma_addr_t;
typedef s64 ktime_t;
typedef unsigned long kernel_ulong_t;
typedef u64 netdev_features_t;
typedef _Bool bool;
typedef u32 dev_t;
typedef u32 pci_power_t;
#define true 1
#define false 0
#ifndef NULL
#define NULL ((void *)0)
#endif
typedef __builtin_va_list va_list;
#define va_start __builtin_va_start
#define va_end __builtin_va_end
#define va_arg __builtin_va_arg
#define va_copy __builtin_va_copy
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define __maybe_unused __attribute__((unused))
#define __always_unused __attribute__((unused))
#define __printf(a, b) __attribute__((format(printf, a, b)))
#define __must_check
#define __compiletime_error(m) __attribute__((error(m)))
#define __compiletime_warning(m)
#define __always_inline inline __attribute__((always_inline))
#define noinline __attribute__((noinline))
#define __iomem
#define __rcu
#define __force
#define __user
#define __bitwise
#define __percpu
#define __init
#define __exit
#define __read_mostly
#define __counted_by(x)
#define __counted_by_le(x)
#define __counted_by_be(x)
#define __nonstring
#define __cold
#define __pure __attribute__((pure))
#define __attribute_const__ __attribute__((const))
#define __acquires(x)
#define __releases(x)
#define __acquire(x) \
	do {         \
	} while (0)
#define __release(x) \
	do {         \
	} while (0)
#define __same_type(a, b) __builtin_types_compatible_p(typeof(a), typeof(b))
#define typeof __typeof__
#define asm __asm__
#define fallthrough __attribute__((fallthrough))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define barrier() __asm__ __volatile__("" ::: "memory")
#define mb() __sync_synchronize()
#define rmb() barrier()
#define wmb() barrier()
#define smp_mb() mb()
#define smp_rmb() barrier()
#define smp_wmb() barrier()
#define dma_rmb() barrier()
#define dma_wmb() barrier()
#define cpu_relax() __builtin_ia32_pause()
#define READ_ONCE(x) (*(const volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile typeof(x) *)&(x) = (v))
#define __stringify_1(x...) #x
#define __stringify(x...) __stringify_1(x)
#define ___PASTE(a, b) a##b
#define __PASTE(a, b) ___PASTE(a, b)
#define __UNIQUE_ID(p) __PASTE(__PASTE(__uid_, p), __COUNTER__)
#define static_assert(e, ...) _Static_assert(e, #e)
#define BUILD_BUG_ON(c) _Static_assert(!(c), #c)
#define BUILD_BUG_ON_MSG(c, m) \
	do {                   \
	} while (0) /* used on values that only an optimizer knows */
#define __BUILD_BUG_ON_NOT_POWER_OF_2(n) \
	do {                             \
	} while (0)
#define BUILD_BUG_ON_ZERO(e) ((int)(sizeof(struct { int : (-!!(e)); })))
#define BUILD_BUG() \
	do {        \
	} while (0)
#define __must_be_array(a) 0
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define offsetof(t, m) __builtin_offsetof(t, m)
#define sizeof_field(t, m) sizeof(((t *)0)->m)
#define offsetofend(t, m) (offsetof(t, m) + sizeof_field(t, m))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define container_of_const(p, t, m) container_of(p, t, m)
#define typecheck(t, x) 1
#define DECLARE_FLEX_ARRAY(T, N) \
	struct {                 \
		struct {         \
		} __empty_##N;   \
		T N[];           \
	}
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) \
	union {                                      \
		struct {                             \
			MEMBERS                      \
		} ATTRS;                             \
		struct TAG {                         \
			MEMBERS                      \
		} ATTRS NAME;                        \
	} ATTRS
#define struct_group(NAME, MEMBERS...) __struct_group(, NAME, , MEMBERS)
#define struct_group_attr(NAME, A, MEMBERS...) __struct_group(, NAME, A, MEMBERS)
#define struct_group_tagged(TAG, NAME, MEMBERS...) __struct_group(TAG, NAME, , MEMBERS)
#define TRAILING_OVERLAP(T, N, F, M...)                          \
	union {                                                  \
		T N;                                             \
		struct {                                         \
			unsigned char __off_##F[offsetof(T, F)]; \
			M                                        \
		};                                               \
	}
#define __flex_array_size(p, m, n) ((size_t)(n) * sizeof(*(p)->m))
#define struct_size(p, m, n) (sizeof(*(p)) + __flex_array_size(p, m, n))
#define struct_size_t(t, m, n) struct_size((t *)NULL, m, n)
#define flex_array_size(p, m, n) __flex_array_size(p, m, n)
#define size_add(a, b) ((size_t)(a) + (size_t)(b))
#define array_size(a, b) ((size_t)(a) * (size_t)(b))
#define __ADDRESSABLE(x)
#define EXPORT_SYMBOL(x) struct __shim_none
#define EXPORT_SYMBOL_GPL(x) struct __shim_none
#define MODULE_AUTHOR(x) struct __shim_none
#define MODULE_DESCRIPTION(x) struct __shim_none
#define MODULE_LICENSE(x) struct __shim_none
#define MODULE_FIRMWARE(x) struct __shim_none
#define MODULE_PARM_DESC(a, b) struct __shim_none
#define MODULE_DEVICE_TABLE(a, b) struct __shim_none
#define module_param_named(a, b, c, d) struct __shim_none
#define module_param(a, b, c) struct __shim_none
#define module_pci_driver(d) struct pci_driver *shim_pci_driver_##d = &d
#define THIS_MODULE NULL
struct module;
struct seq_file;
struct inode;
struct file;
struct dentry;
struct device_node;
#define IS_ENABLED(x) 0
#define IS_REACHABLE(x) 0
#define IS_BUILTIN(x) 0
#define L1_CACHE_BYTES 64
#define SMP_CACHE_BYTES 64
#define PAGE_SIZE 4096ul
#define PAGE_SHIFT 12
#define BITS_PER_LONG 64
#define BITS_PER_LONG_LONG 64
#define BITS_PER_BYTE 8
#define NSEC_PER_SEC 1000000000L
#define NSEC_PER_MSEC 1000000L
#define NSEC_PER_USEC 1000L
#define USEC_PER_SEC 1000000L
#define USEC_PER_MSEC 1000L
#define MSEC_PER_SEC 1000L
#define U8_MAX ((u8)~0U)
#define S8_MAX ((s8)(U8_MAX >> 1))
#define S8_MIN ((s8)(-S8_MAX - 1))
#define U16_MAX ((u16)~0U)
#define S16_MAX ((s16)(U16_MAX >> 1))
#define S16_MIN ((s16)(-S16_MAX - 1))
#define U32_MAX ((u32)~0U)
#define S32_MAX ((s32)(U32_MAX >> 1))
#define S32_MIN ((s32)(-S32_MAX - 1))
#define U64_MAX ((u64)~0ULL)
#define INT_MAX ((int)(~0U >> 1))
#define INT_MIN (-INT_MAX - 1)
#define UINT_MAX (~0U)
#define LONG_MAX ((long)(~0UL >> 1))
#define ULONG_MAX (~0UL)
#define HZ_PER_KHZ 1000UL
#define KHZ_PER_MHZ 1000UL
#define HZ_PER_MHZ 1000000UL
#define MEGA 1000000UL
#define KILO 1000UL

/* ---- numbers ---- */
#define __cmp1(op, a, b)            \
	({                          \
		typeof(a) _x = (a); \
		typeof(b) _y = (b); \
		_x op _y ? _x : _y; \
	})
#define __constcmp(op, a, b) ((a)op(b) ? (a) : (b))
#define __careful(op, a, b)                                                       \
	__builtin_choose_expr(__builtin_constant_p(a) && __builtin_constant_p(b), \
			      __constcmp(op, a, b), __cmp1(op, a, b))
#define min(a, b) __careful(<, a, b)
#define max(a, b) __careful(>, a, b)
#define min_t(t, a, b) __careful(<, (t)(a), (t)(b))
#define max_t(t, a, b) __careful(>, (t)(a), (t)(b))
#define MIN(a, b) __constcmp(<, a, b)
#define MAX(a, b) __constcmp(>, a, b)
#define MIN_T(t, a, b) __constcmp(<, (t)(a), (t)(b))
#define MAX_T(t, a, b) __constcmp(>, (t)(a), (t)(b))
#define min3(a, b, c) min(min(a, b), c)
#define max3(a, b, c) max(max(a, b), c)
#define umin(a, b) min((u64)(a), (u64)(b))
#define umax(a, b) max((u64)(a), (u64)(b))
#define min_not_zero(x, y)                                   \
	({                                                   \
		typeof(x) _a = (x);                          \
		typeof(y) _b = (y);                          \
		_a == 0 ? _b : (_b == 0 ? _a : min(_a, _b)); \
	})
#define clamp(v, l, h)                                  \
	({                                              \
		typeof(v) _v = (v), _l = (l), _h = (h); \
		_v<_l ? _l : _v> _h ? _h : _v;          \
	})
#define clamp_t(t, v, l, h)                              \
	({                                               \
		t _v = (t)(v), _l = (t)(l), _h = (t)(h); \
		_v<_l ? _l : _v> _h ? _h : _v;           \
	})
#define clamp_val(v, l, h) clamp_t(typeof(v), v, l, h)
#define in_range(v, s, n) ((u64)(v) - (u64)(s) < (u64)(n))
#define abs(x)                      \
	({                          \
		typeof(x) _x = (x); \
		_x < 0 ? -_x : _x;  \
	})
#define abs_diff(a, b)                       \
	({                                   \
		typeof(a) _a = (a);          \
		typeof(b) _b = (b);          \
		_a > _b ? _a - _b : _b - _a; \
	})
#define swap(a, b)                  \
	do {                        \
		typeof(a) _t = (a); \
		(a) = (b);          \
		(b) = _t;           \
	} while (0)
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define DIV_ROUND_DOWN_ULL(n, d) ((u64)(n) / (d))
#define DIV_ROUND_UP_ULL(n, d) (((u64)(n) + (d) - 1) / (d))
#define DIV_ROUND_CLOSEST(x, d)                                                        \
	({                                                                             \
		typeof(x) _x = (x);                                                    \
		typeof(d) _d = (d);                                                    \
		(((typeof(x))-1) > 0 || ((typeof(d))-1) > 0 || ((_x > 0) == (_d > 0))) \
			? ((_x + _d / 2) / _d)                                         \
			: ((_x - _d / 2) / _d);                                        \
	})
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#define rounddown(x, y) ((x) - ((x) % (y)))
#define round_up(x, y) ((((x) - 1) | ((typeof(x))((y) - 1))) + 1)
#define round_down(x, y) ((x) & ~((typeof(x))((y) - 1)))
#define ALIGN(x, a) round_up(x, a)
#define ALIGN_DOWN(x, a) round_down(x, a)
#define IS_ALIGNED(x, a) (((x) & ((typeof(x))(a) - 1)) == 0)
#define PTR_ALIGN(p, a) ((typeof(p))ALIGN((unsigned long)(p), (a)))
#define do_div(n, b)                              \
	({                                        \
		u32 _b = (b), _r = (u64)(n) % _b; \
		(n) = (u64)(n) / _b;              \
		_r;                               \
	})

static inline u64 div_u64(u64 a, u32 b)
{
	return a / b;
}

static inline s64 div_s64(s64 a, s32 b)
{
	return a / b;
}

static inline u64 div64_u64(u64 a, u64 b)
{
	return a / b;
}

static inline u64 div_u64_rem(u64 a, u32 b, u32 *r)
{
	*r = a % b;
	return a / b;
}

static inline u64 mul_u32_u32(u32 a, u32 b)
{
	return (u64)a * b;
}

#define BIT(n) (1UL << (n))
#define BIT_ULL(n) (1ULL << (n))
#define BIT_U8(n) ((u8)BIT(n))
#define BIT_U16(n) ((u16)BIT(n))
#define BIT_U32(n) ((u32)BIT(n))
#define BIT_MASK(n) (1UL << ((n) % 64))
#define BIT_WORD(n) ((n) / 64)
#define BITS_TO_LONGS(n) DIV_ROUND_UP(n, 64)
#define BITS_TO_BYTES(n) DIV_ROUND_UP(n, 8)
#define GENMASK(h, l) ((~0UL << (l)) & (~0UL >> (63 - (h))))
#define GENMASK_ULL(h, l) ((~0ULL << (l)) & (~0ULL >> (63 - (h))))
#define GENMASK_U8(h, l) ((u8)GENMASK(h, l))
#define GENMASK_U16(h, l) ((u16)GENMASK(h, l))
#define GENMASK_U32(h, l) ((u32)GENMASK(h, l))
#define hweight8(x) ((unsigned)__builtin_popcount((u8)(x)))
#define hweight16(x) ((unsigned)__builtin_popcount((u16)(x)))
#define hweight32(x) ((unsigned)__builtin_popcount((u32)(x)))
#define hweight64(x) ((unsigned)__builtin_popcountll((u64)(x)))
#define hweight_long(x) hweight64(x)
#define HWEIGHT8(x) __builtin_popcount((u8)(x))
#define HWEIGHT32(x) __builtin_popcount((u32)(x))
#define ffs(x) __builtin_ffs(x)
#define __ffs(x) ((unsigned long)__builtin_ctzl(x))
#define __ffs64(x) ((unsigned long)__builtin_ctzll(x))
#define ffz(x) __ffs(~(x))
#define __fls(x) ((unsigned long)(63 - __builtin_clzl(x)))

static inline int fls(unsigned x)
{
	return x ? 32 - __builtin_clz(x) : 0;
}

static inline int fls64(u64 x)
{
	return x ? 64 - __builtin_clzll(x) : 0;
}

static inline int fls_long(unsigned long x)
{
	return fls64(x);
}

#define ilog2(n)                                                                                \
	__builtin_choose_expr(__builtin_constant_p(n), ((n) < 2 ? 0 : 63 - __builtin_clzll(n)), \
			      (fls64(n) - 1))
#define is_power_of_2(n) ((n) != 0 && (((n) & ((n) - 1)) == 0))
#define __roundup_pow_of_two(n) ((n) == 1 ? 1 : (1UL << (64 - __builtin_clzll((u64)(n) - 1))))
#define roundup_pow_of_two(n) __roundup_pow_of_two(n)
#define rounddown_pow_of_two(n) (1UL << (63 - __builtin_clzll(n)))

static inline s32 sign_extend32(u32 v, int i)
{
	u8 s = 31 - i;
	return (s32)(v << s) >> s;
}

static inline s64 sign_extend64(u64 v, int i)
{
	u8 s = 63 - i;
	return (s64)(v << s) >> s;
}

static inline u32 ror32(u32 w, unsigned s)
{
	return (w >> (s & 31)) | (w << ((-s) & 31));
}

static inline u32 rol32(u32 w, unsigned s)
{
	return (w << (s & 31)) | (w >> ((-s) & 31));
}

int int_pow_(int, int);

static inline unsigned long int_sqrt(unsigned long x)
{
	unsigned long b = 1UL << 62, r = 0;
	while (b > x)
		b >>= 2;
	while (b) {
		if (x >= r + b) {
			x -= r + b;
			r = (r >> 1) + b;
		} else
			r >>= 1;
		b >>= 2;
	}
	return r;
}

#define lower_32_bits(n) ((u32)((n) & 0xffffffff))
#define upper_32_bits(n) ((u32)((u64)(n) >> 32))

/* ---- byte order: this is a little endian machine ---- */
#define cpu_to_le16(x) ((__le16)(u16)(x))
#define cpu_to_le32(x) ((__le32)(u32)(x))
#define cpu_to_le64(x) ((__le64)(u64)(x))
#define le16_to_cpu(x) ((u16)(x))
#define le32_to_cpu(x) ((u32)(x))
#define le64_to_cpu(x) ((u64)(x))
#define cpu_to_be16(x) ((__be16)__builtin_bswap16((u16)(x)))
#define cpu_to_be32(x) ((__be32)__builtin_bswap32((u32)(x)))
#define cpu_to_be64(x) ((__be64)__builtin_bswap64((u64)(x)))
#define be16_to_cpu(x) __builtin_bswap16((u16)(x))
#define be32_to_cpu(x) __builtin_bswap32((u32)(x))
#define be64_to_cpu(x) __builtin_bswap64((u64)(x))
#define __cpu_to_le16 cpu_to_le16
#define __cpu_to_le32 cpu_to_le32
#define __le16_to_cpu le16_to_cpu
#define __le32_to_cpu le32_to_cpu
#define htons(x) cpu_to_be16(x)
#define ntohs(x) be16_to_cpu(x)
#define htonl(x) cpu_to_be32(x)
#define ntohl(x) be32_to_cpu(x)
#define le16_to_cpup(p) le16_to_cpu(*(p))
#define le32_to_cpup(p) le32_to_cpu(*(p))
#define le64_to_cpup(p) le64_to_cpu(*(p))
#define le32_to_cpu_array(b, n) \
	do {                    \
	} while (0)
#define cpu_to_le32_array(b, n) \
	do {                    \
	} while (0)

static inline void le16_add_cpu(__le16 *v, u16 a)
{
	*v += a;
}

static inline void le32_add_cpu(__le32 *v, u32 a)
{
	*v += a;
}

#define __DEF_UNAL(n, t, sw)                               \
	static inline t get_unaligned_##n(const void *p)   \
	{                                                  \
		t v;                                       \
		__builtin_memcpy(&v, p, sizeof(v));        \
		return sw(v);                              \
	}                                                  \
	static inline void put_unaligned_##n(t v, void *p) \
	{                                                  \
		v = sw(v);                                 \
		__builtin_memcpy(p, &v, sizeof(v));        \
	}
#define __same(x) (x)
__DEF_UNAL(le16, u16, __same)
__DEF_UNAL(le32, u32, __same)
__DEF_UNAL(le64, u64, __same)
__DEF_UNAL(be16, u16, __builtin_bswap16)
__DEF_UNAL(be32, u32, __builtin_bswap32) __DEF_UNAL(be64, u64, __builtin_bswap64)
#define get_unaligned(p)                                  \
	({                                                \
		struct {                                  \
			typeof(*(p)) x;                   \
		} __packed const *_p = (const void *)(p); \
		_p->x;                                    \
	})
#define put_unaligned(v, p)                   \
	do {                                  \
		struct {                      \
			typeof(*(p)) x;       \
		} __packed *_p = (void *)(p); \
		_p->x = (v);                  \
	} while (0)

	/* ---- memory and strings ---- */
	void *memcpy(void *, const void *, size_t);
void *memmove(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
char *strstr(const char *, const char *);
ssize_t strscpy_(char *d, const char *s, size_t n);
#define strscpy(d, s, ...) strscpy_(d, s, sizeof(d))
#define strscpy_pad(d, s, ...) strscpy_(d, s, sizeof(d))
int scnprintf(char *b, size_t n, const char *f, ...);
int snprintf(char *b, unsigned long n, const char *f, ...);
int vscnprintf(char *b, size_t n, const char *f, va_list a);
void *memchr_inv(const void *p, int c, size_t n);
#define memset_after(o, v, m)                             \
	do {                                              \
		u8 *_p = (u8 *)(o);                       \
		size_t _o = offsetofend(typeof(*(o)), m); \
		memset(_p + _o, v, sizeof(*(o)) - _o);    \
	} while (0)
#define memset_startat(o, v, m)                        \
	do {                                           \
		u8 *_p = (u8 *)(o);                    \
		size_t _o = offsetof(typeof(*(o)), m); \
		memset(_p + _o, v, sizeof(*(o)) - _o); \
	} while (0)
#define GFP_KERNEL 0u
#define GFP_ATOMIC 1u
#define __GFP_NOWARN 2u
#define __GFP_ZERO 0u
#define kzalloc(n, g) osal_alloc(n)
#define kmalloc(n, g) osal_alloc(n)
#define kcalloc(n, s, g) osal_alloc((size_t)(n) * (s))
#define kmalloc_array(n, s, g) osal_alloc((size_t)(n) * (s))
#define kvzalloc(n, g) osal_alloc(n)
#define kvmalloc(n, g) osal_alloc(n)
#define vzalloc(n) osal_alloc(n)
#define vmalloc(n) osal_alloc(n)
#define __shim_gfp(...) 0
#define kzalloc_obj(o, ...) ((typeof(o) *)osal_alloc(sizeof(o)))
#define kmalloc_obj(o, ...) ((typeof(o) *)osal_alloc(sizeof(o)))
#define kzalloc_objs(o, n, ...) ((typeof(o) *)osal_alloc(sizeof(o) * (size_t)(n)))
#define kzalloc_flex(o, m, n, ...) ((typeof(o) *)osal_alloc(struct_size((typeof(o) *)NULL, m, n)))
void kfree(const void *p);
#define kvfree(p) kfree(p)
#define vfree(p) kfree(p)
#define kfree_sensitive(p) kfree(p)
void *kmemdup(const void *p, size_t n, gfp_t g);
char *kstrdup(const char *s, gfp_t g);
#define DEFINE_FREE(n, t, f)

static inline void __shim_kfree_cleanup(void *p)
{
	kfree(*(void **)p);
}

#define __free(x) __attribute__((cleanup(__shim_kfree_cleanup)))
#define no_free_ptr(p)              \
	({                          \
		typeof(p) _v = (p); \
		(p) = NULL;         \
		_v;                 \
	})
#define return_ptr(p) return no_free_ptr(p)

/* ---- errors, messages ---- */
#define EPERM 1
#define ENOENT 2
#define ESRCH 3
#define EINTR 4
#define EIO 5
#define ENXIO 6
#define EAGAIN 11
#define ENOMEM 12
#define EFAULT 14
#define EBUSY 16
#define EACCES 13
#define EPROTONOSUPPORT 93
#define EEXIST 17
#define ENODEV 19
#define EINVAL 22
#define ENOTTY 25
#define ENOSPC 28
#define ERANGE 34
#define ENOLINK 67
#define EPROTO 71
#define EOVERFLOW 75
#define EOPNOTSUPP 95
#define ENOTSUPP 524
#define ENOBUFS 105
#define ENOTCONN 107
#define ETIMEDOUT 110
#define EALREADY 114
#define EINPROGRESS 115
#define ECANCELED 125
#define ERFKILL 132
#define EUCLEAN 117
#define ENOKEY 126
#define ESTALE 116
#define ENETDOWN 100
#define ENODATA 61
#define EMSGSIZE 90
#define EADDRINUSE 98
#define ENOLCK 37
#define EPROBE_DEFER 517
#define MAX_ERRNO 4095
#define IS_ERR_VALUE(x) unlikely((unsigned long)(void *)(x) >= (unsigned long)-MAX_ERRNO)
#define ERR_PTR(e) ((void *)(long)(e))
#define PTR_ERR(p) ((long)(p))
#define IS_ERR(p) IS_ERR_VALUE(p)
#define IS_ERR_OR_NULL(p) (!(p) || IS_ERR(p))
#define PTR_ERR_OR_ZERO(p) (IS_ERR(p) ? (int)PTR_ERR(p) : 0)
#define ERR_CAST(p) ((void *)(p))
void printk_(const char *lvl, const char *f, ...) __printf(2, 3);
void vprintk_(const char *lvl, const char *f, va_list a);
#define KERN_ERR ""
#define KERN_WARNING ""
#define KERN_INFO ""
#define KERN_DEBUG ""
#define printk(f, a...) printk_("", f, ##a)
#define pr_err(f, a...) printk_("error: ", f, ##a)
#define pr_warn(f, a...) printk_("warning: ", f, ##a)
#define pr_info(f, a...) printk_("", f, ##a)
#define pr_debug(f, a...) \
	do {              \
	} while (0)
#define dev_err(d, f, a...) printk_("error: ", f, ##a)
#define dev_warn(d, f, a...) printk_("warning: ", f, ##a)
#define dev_info(d, f, a...) printk_("", f, ##a)
#define dev_notice(d, f, a...) printk_("", f, ##a)
#define dev_dbg(d, f, a...) printk_("debug: ", f, ##a)
#define dev_WARN(d, f, a...) printk_("WARN: ", f, ##a)

struct va_format {
	const char *fmt;
	va_list *va;
};

#define DUMP_PREFIX_OFFSET 0
#define DUMP_PREFIX_NONE 1
#define print_hex_dump(l, p, t, r, g, b, n, a) shim_hexdump(p, b, n)
#define print_hex_dump_bytes(p, t, b, n) shim_hexdump(p, b, n)
#define print_hex_dump_debug(p, t, r, g, b, n, a) \
	do {                                      \
	} while (0)
void shim_hexdump(const char *pre, const void *b, size_t n);
int shim_warn(const char *file, int line, const char *what);
#define WARN_ON(c)                                         \
	({                                                 \
		int _c = !!(c);                            \
		if (unlikely(_c))                          \
			shim_warn(__FILE__, __LINE__, #c); \
		unlikely(_c);                              \
	})
#define WARN(c, f, a...)                                   \
	({                                                 \
		int _c = !!(c);                            \
		if (unlikely(_c)) {                        \
			shim_warn(__FILE__, __LINE__, #c); \
			printk_("", f, ##a);               \
		}                                          \
		unlikely(_c);                              \
	})
#define WARN_ON_ONCE(c)                                    \
	({                                                 \
		static int _once;                          \
		int _c = !!(c);                            \
		if (unlikely(_c && !_once)) {              \
			_once = 1;                         \
			shim_warn(__FILE__, __LINE__, #c); \
		}                                          \
		unlikely(_c);                              \
	})
#define WARN_ONCE(c, f, a...)                              \
	({                                                 \
		static int _once;                          \
		int _c = !!(c);                            \
		if (unlikely(_c && !_once)) {              \
			_once = 1;                         \
			shim_warn(__FILE__, __LINE__, #c); \
			printk_("", f, ##a);               \
		}                                          \
		unlikely(_c);                              \
	})
#define BUG_ON(c) WARN_ON(c)
#define BUG() shim_warn(__FILE__, __LINE__, "BUG")
#define lockdep_assert_held(l) \
	do {                   \
		(void)(l);     \
	} while (0)
#define lockdep_assert_not_held(l) \
	do {                       \
		(void)(l);         \
	} while (0)
#define lockdep_assert_none_held_once() \
	do {                            \
	} while (0)
#define lockdep_is_held(l) 1
#define lockdep_assert(c) \
	do {              \
	} while (0)
#define might_sleep() \
	do {          \
	} while (0)
#define might_sleep_if(c) \
	do {              \
	} while (0)
#define KBUILD_MODNAME "rtw89"
#define BITS_PER_TYPE(t) (sizeof(t) * 8)
#define roundup_u64(x, y) (((u64)(x) + (y) - 1) / (y) * (y))
#define dev_info_once dev_info
#define dev_warn_once dev_warn
#define dev_err_once dev_err
#define dev_printk(l, d, f, a...) printk_("", f, ##a)

static inline const char *str_on_off(bool v)
{
	return v ? "on" : "off";
}

static inline const char *str_yes_no(bool v)
{
	return v ? "yes" : "no";
}

static inline const char *str_enable_disable(bool v)
{
	return v ? "enable" : "disable";
}

static inline const char *str_enabled_disabled(bool v)
{
	return v ? "enabled" : "disabled";
}

struct lock_class_key {
	int x;
};

#define BUILD_BUG_ON_NOT_POWER_OF_2(n) BUILD_BUG_ON((n) == 0 || (((n) & ((n) - 1)) != 0))
#define DEFINE_GUARD(name, type, lock, unlock)                                 \
	typedef type class_##name##_t;                                         \
	static inline class_##name##_t class_##name##_new(class_##name##_t _T) \
	{                                                                      \
		lock;                                                          \
		return _T;                                                     \
	}                                                                      \
	static inline void class_##name##_end(class_##name##_t *_p)            \
	{                                                                      \
		class_##name##_t _T = *_p;                                     \
		if (_T) {                                                      \
			unlock;                                                \
		}                                                              \
	}
#define guard(name)                                                                        \
	class_##name##_t __UNIQUE_ID(guard) __attribute__((cleanup(class_##name##_end))) = \
		class_##name##_new
#define scoped_guard(name, a...)                                                   \
	for (class_##name##_t _s                                                   \
	     __attribute__((cleanup(class_##name##_end))) = class_##name##_new(a), \
	     *_d = (void *)1;                                                      \
	     _d; _d = NULL)
#define DEFINE_LOCK_GUARD_1(n, t, l, u, a...)

/* ---- atomics, bits ---- */
typedef struct {
	volatile int counter;
} atomic_t;

typedef struct {
	volatile s64 counter;
} atomic64_t;

typedef atomic64_t atomic_long_t;
#define ATOMIC_INIT(i) {(i)}
#define atomic_read(v) ((v)->counter)
#define atomic_set(v, i) ((v)->counter = (i))
#define atomic_add(i, v) ((void)__sync_add_and_fetch(&(v)->counter, i))
#define atomic_sub(i, v) ((void)__sync_sub_and_fetch(&(v)->counter, i))
#define atomic_inc(v) atomic_add(1, v)
#define atomic_dec(v) atomic_sub(1, v)
#define atomic_add_return(i, v) __sync_add_and_fetch(&(v)->counter, i)
#define atomic_sub_return(i, v) __sync_sub_and_fetch(&(v)->counter, i)
#define atomic_inc_return(v) atomic_add_return(1, v)
#define atomic_dec_return(v) atomic_sub_return(1, v)
#define atomic_dec_and_test(v) (atomic_dec_return(v) == 0)
#define atomic_cmpxchg(v, o, n) __sync_val_compare_and_swap(&(v)->counter, o, n)
#define atomic_xchg(v, n) __atomic_exchange_n(&(v)->counter, n, __ATOMIC_SEQ_CST)
#define atomic64_read atomic_read
#define atomic64_set atomic_set
#define atomic64_inc_return atomic_inc_return
#define atomic64_inc atomic_inc
#define xchg(p, v) __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST)
#define cmpxchg(p, o, n) __sync_val_compare_and_swap(p, o, n)

typedef struct {
	atomic_t refs;
} refcount_t;

#define refcount_set(r, n) atomic_set(&(r)->refs, n)
#define refcount_read(r) atomic_read(&(r)->refs)
#define refcount_inc(r) atomic_inc(&(r)->refs)
#define refcount_dec_and_test(r) atomic_dec_and_test(&(r)->refs)

static inline bool refcount_inc_not_zero(refcount_t *r)
{
	int o;
	do {
		o = atomic_read(&r->refs);
		if (!o)
			return false;
	} while (atomic_cmpxchg(&r->refs, o, o + 1) != o);
	return true;
}

#define set_bit(n, a) \
	((void)__sync_fetch_and_or(&((volatile unsigned long *)(a))[(n) / 64], 1UL << ((n) % 64)))
#define clear_bit(n, a)                                                         \
	((void)__sync_fetch_and_and(&((volatile unsigned long *)(a))[(n) / 64], \
				    ~(1UL << ((n) % 64))))
#define change_bit(n, a) \
	((void)__sync_fetch_and_xor(&((volatile unsigned long *)(a))[(n) / 64], 1UL << ((n) % 64)))

static inline bool shim_test_bit(unsigned long n, const volatile unsigned long *a)
{
	return a[n / 64] >> (n % 64) & 1;
}

#define test_bit(n, a) shim_test_bit(n, (const volatile unsigned long *)(a))

static inline bool shim_tas(unsigned long n, volatile unsigned long *a)
{
	unsigned long m = 1UL << (n % 64);
	return __sync_fetch_and_or(&a[n / 64], m) & m;
}

static inline bool shim_tac(unsigned long n, volatile unsigned long *a)
{
	unsigned long m = 1UL << (n % 64);
	return __sync_fetch_and_and(&a[n / 64], ~m) & m;
}

#define test_and_set_bit(n, a) shim_tas(n, (volatile unsigned long *)(a))
#define test_and_clear_bit(n, a) shim_tac(n, (volatile unsigned long *)(a))
#define __set_bit set_bit
#define __clear_bit clear_bit
#define __test_and_set_bit test_and_set_bit
#define __test_and_clear_bit test_and_clear_bit
#define __assign_bit(n, a, v)            \
	do {                             \
		if (v)                   \
			set_bit(n, a);   \
		else                     \
			clear_bit(n, a); \
	} while (0)
#define assign_bit __assign_bit
#define DECLARE_BITMAP(n, b) unsigned long n[BITS_TO_LONGS(b)]

static inline unsigned long find_next_bit(const unsigned long *a, unsigned long n, unsigned long o)
{
	for (; o < n; o++)
		if (test_bit(o, a))
			return o;
	return n;
}

static inline unsigned long find_next_zero_bit(const unsigned long *a, unsigned long n,
					       unsigned long o)
{
	for (; o < n; o++)
		if (!test_bit(o, a))
			return o;
	return n;
}

#define find_first_bit(a, n) find_next_bit(a, n, 0)
#define find_first_zero_bit(a, n) find_next_zero_bit(a, n, 0)

static inline unsigned long find_last_bit(const unsigned long *a, unsigned long n)
{
	for (unsigned long o = n; o--;)
		if (test_bit(o, a))
			return o;
	return n;
}

#define for_each_set_bit(b, a, n) \
	for ((b) = find_next_bit(a, n, 0); (b) < (n); (b) = find_next_bit(a, n, (b) + 1))
#define for_each_clear_bit(b, a, n) \
	for ((b) = find_next_zero_bit(a, n, 0); (b) < (n); (b) = find_next_zero_bit(a, n, (b) + 1))
#define bitmap_zero(d, n) ((void)memset(d, 0, BITS_TO_LONGS(n) * 8))

static inline void bitmap_fill(unsigned long *d, unsigned n)
{
	memset(d, 0xff, BITS_TO_LONGS(n) * 8);
	if (n % 64)
		d[n / 64] &= (1UL << (n % 64)) - 1;
}

#define bitmap_copy(d, s, n) ((void)memcpy(d, s, BITS_TO_LONGS(n) * 8))

static inline void bitmap_or(unsigned long *d, const unsigned long *a, const unsigned long *b,
			     unsigned n)
{
	for (unsigned i = 0; i < BITS_TO_LONGS(n); i++)
		d[i] = a[i] | b[i];
}

static inline bool bitmap_and(unsigned long *d, const unsigned long *a, const unsigned long *b,
			      unsigned n)
{
	unsigned long r = 0;
	for (unsigned i = 0; i < BITS_TO_LONGS(n); i++)
		r |= d[i] = a[i] & b[i];
	return r;
}

#define bitmap_empty(a, n) (find_first_bit(a, n) == (n))
#define bitmap_full(a, n) (find_first_zero_bit(a, n) == (n))

static inline unsigned bitmap_weight(const unsigned long *a, unsigned n)
{
	unsigned w = 0, i;
	for_each_set_bit (i, a, n)
		w++;
	return w;
}

static inline void bitmap_set(unsigned long *a, unsigned s, unsigned n)
{
	while (n--) {
		__set_bit(s, a);
		s++;
	}
}

static inline void bitmap_clear(unsigned long *a, unsigned s, unsigned n)
{
	while (n--) {
		__clear_bit(s, a);
		s++;
	}
}

/* ---- lists ---- */
struct list_head {
	struct list_head *next, *prev;
};

struct hlist_node {
	struct hlist_node *next, **pprev;
};

struct hlist_head {
	struct hlist_node *first;
};

struct rb_node {
	struct rb_node *l, *r;
};

struct rb_root {
	struct rb_node *n;
};

struct rhash_head {
	void *n;
};

struct rhlist_head {
	struct rhash_head h;
};

#define LIST_HEAD_INIT(n) {&(n), &(n)}
#define LIST_HEAD(n) struct list_head n = LIST_HEAD_INIT(n)
#define INIT_LIST_HEAD(l)                   \
	do {                                \
		struct list_head *_l = (l); \
		_l->next = _l->prev = _l;   \
	} while (0)

static inline void __list_add(struct list_head *n, struct list_head *p, struct list_head *x)
{
	x->prev = n;
	n->next = x;
	n->prev = p;
	p->next = n;
}

static inline void list_add(struct list_head *n, struct list_head *h)
{
	__list_add(n, h, h->next);
}

static inline void list_add_tail(struct list_head *n, struct list_head *h)
{
	__list_add(n, h->prev, h);
}

static inline void __list_del(struct list_head *p, struct list_head *n)
{
	n->prev = p;
	p->next = n;
}

static inline void list_del(struct list_head *e)
{
	__list_del(e->prev, e->next);
	e->next = e->prev = NULL;
}

static inline void list_del_init(struct list_head *e)
{
	__list_del(e->prev, e->next);
	INIT_LIST_HEAD(e);
}

static inline int list_empty(const struct list_head *h)
{
	return READ_ONCE(h->next) == h;
}

#define list_empty_careful list_empty

static inline int list_is_singular(const struct list_head *h)
{
	return !list_empty(h) && h->next == h->prev;
}

static inline void list_move(struct list_head *l, struct list_head *h)
{
	__list_del(l->prev, l->next);
	list_add(l, h);
}

static inline void list_move_tail(struct list_head *l, struct list_head *h)
{
	__list_del(l->prev, l->next);
	list_add_tail(l, h);
}

static inline void __list_splice(const struct list_head *l, struct list_head *p,
				 struct list_head *n)
{
	struct list_head *f = l->next, *t = l->prev;
	f->prev = p;
	p->next = f;
	t->next = n;
	n->prev = t;
}

static inline void list_splice(const struct list_head *l, struct list_head *h)
{
	if (!list_empty(l))
		__list_splice(l, h, h->next);
}

static inline void list_splice_tail(struct list_head *l, struct list_head *h)
{
	if (!list_empty(l))
		__list_splice(l, h->prev, h);
}

static inline void list_splice_init(struct list_head *l, struct list_head *h)
{
	if (!list_empty(l)) {
		__list_splice(l, h, h->next);
		INIT_LIST_HEAD(l);
	}
}

static inline void list_splice_tail_init(struct list_head *l, struct list_head *h)
{
	if (!list_empty(l)) {
		__list_splice(l, h->prev, h);
		INIT_LIST_HEAD(l);
	}
}

#define list_entry(p, t, m) container_of(p, t, m)
#define list_first_entry(p, t, m) list_entry((p)->next, t, m)
#define list_last_entry(p, t, m) list_entry((p)->prev, t, m)
#define list_first_entry_or_null(p, t, m) (list_empty(p) ? NULL : list_first_entry(p, t, m))
#define list_next_entry(p, m) list_entry((p)->m.next, typeof(*(p)), m)
#define list_entry_is_head(p, h, m) (&(p)->m == (h))
#define list_for_each(p, h) for (p = (h)->next; p != (h); p = p->next)
#define list_for_each_safe(p, n, h) for (p = (h)->next, n = p->next; p != (h); p = n, n = p->next)
#define list_for_each_entry(p, h, m)                                               \
	for (p = list_first_entry(h, typeof(*p), m); !list_entry_is_head(p, h, m); \
	     p = list_next_entry(p, m))
#define list_for_each_entry_safe(p, n, h, m)                                    \
	for (p = list_first_entry(h, typeof(*p), m), n = list_next_entry(p, m); \
	     !list_entry_is_head(p, h, m); p = n, n = list_next_entry(n, m))
#define list_for_each_entry_continue(p, h, m) \
	for (p = list_next_entry(p, m); !list_entry_is_head(p, h, m); p = list_next_entry(p, m))
#define list_for_each_entry_rcu(p, h, m, c...) list_for_each_entry (p, h, m)
#define list_add_rcu list_add
#define list_add_tail_rcu list_add_tail
#define list_del_rcu(e)                         \
	do {                                    \
		struct list_head *_e = (e);     \
		__list_del(_e->prev, _e->next); \
	} while (0)

/* ---- time ---- */
#define HZ 1000
#define jiffies ((unsigned long)(osal_ns() / 1000000) + 300000)
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define time_before(a, b) time_after(b, a)
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define time_before_eq(a, b) time_after_eq(b, a)
#define time_is_before_jiffies(a) time_after(jiffies, a)
#define time_is_after_jiffies(a) time_before(jiffies, a)
#define msecs_to_jiffies(m) ((unsigned long)(m))
#define secs_to_jiffies(s) ((unsigned long)(s) * 1000)
#define usecs_to_jiffies(u) DIV_ROUND_UP((unsigned long)(u), 1000)
#define jiffies_to_msecs(j) ((unsigned int)(j))
#define jiffies_to_usecs(j) ((unsigned int)(j) * 1000)
#define round_jiffies_relative(j) (j)
#define round_jiffies(j) (j)
#define ktime_get() ((ktime_t)osal_ns())
#define ktime_get_boottime() ((ktime_t)osal_ns())
#define ktime_get_boottime_ns() osal_ns()
#define ktime_get_ns() osal_ns()
#define ktime_get_real() ((ktime_t)osal_ns())
#define ktime_to_ns(t) (t)
#define ktime_to_us(t) ((t) / 1000)
#define ktime_to_ms(t) ((t) / 1000000)
#define ktime_add_us(t, u) ((t) + (s64)(u) * 1000)
#define ktime_add_ns(t, u) ((t) + (s64)(u))
#define ktime_add(a, b) ((a) + (b))
#define ktime_sub(a, b) ((a) - (b))
#define ktime_ms_delta(a, b) (((a) - (b)) / 1000000)
#define ktime_us_delta(a, b) (((a) - (b)) / 1000)
#define ktime_compare(a, b) ((a) < (b) ? -1 : (a) > (b))
#define ms_to_ktime(m) ((ktime_t)(m) * 1000000)
#define ns_to_ktime(n) ((ktime_t)(n))
#define local_clock() osal_ns()
#define udelay(u) osal_delay_us(u)
#define ndelay(n) osal_delay_us(DIV_ROUND_UP(n, 1000))
#define mdelay(m) osal_sleep_us((u64)(m) * 1000)
#define msleep(m) osal_sleep_us((u64)(m) * 1000)
#define usleep_range(a, b) osal_sleep_us(a)
#define usleep_range_state(a, b, s) osal_sleep_us(a)
#define fsleep(u) osal_sleep_us(u)
#define cond_resched() \
	do {           \
	} while (0)
#define get_random_bytes(p, n) osal_random(p, n)
#define eth_random_addr(a) shim_random_addr(a)

static inline u32 get_random_u32(void)
{
	u32 v;
	osal_random(&v, 4);
	return v;
}

static inline u32 get_random_u32_below(u32 n)
{
	return get_random_u32() % n;
}

/* ---- locks ---- */
typedef struct {
	void *volatile l;
} spinlock_t;

typedef spinlock_t raw_spinlock_t;
typedef spinlock_t rwlock_t;

typedef struct {
	int x;
} seqcount_t;

#define DEFINE_SPINLOCK(n) spinlock_t n
#define spin_lock_init(s) ((s)->l = NULL)
#define spin_lock(s) osal_spin_lock(&(s)->l)
#define spin_unlock(s) osal_spin_unlock(&(s)->l)
#define spin_trylock(s) osal_spin_trylock(&(s)->l)
#define spin_lock_bh spin_lock
#define spin_unlock_bh spin_unlock
#define spin_lock_irq spin_lock
#define spin_unlock_irq spin_unlock
#define spin_lock_irqsave(s, f) \
	do {                    \
		(f) = 0;        \
		spin_lock(s);   \
	} while (0)
#define spin_unlock_irqrestore(s, f) \
	do {                         \
		(void)(f);           \
		spin_unlock(s);      \
	} while (0)
#define local_bh_disable() \
	do {               \
	} while (0)
#define local_bh_enable() \
	do {              \
	} while (0)
#define local_irq_save(f) \
	do {              \
		(f) = 0;  \
	} while (0)
#define local_irq_restore(f) \
	do {                 \
		(void)(f);   \
	} while (0)

struct mutex {
	osal_mutex *m;
};

void mutex_init_(struct mutex *);
#define mutex_init(m) mutex_init_(m)
void mutex_destroy(struct mutex *);
void mutex_lock(struct mutex *);
void mutex_unlock(struct mutex *);
int mutex_trylock(struct mutex *);
bool mutex_is_locked(struct mutex *);
#define mutex_lock_nested(m, n) mutex_lock(m)

struct rw_semaphore {
	struct mutex m;
};

struct rcu_head {
	struct rcu_head *next;
	void (*func)(struct rcu_head *);
	u64 when;
};

#define callback_head rcu_head
#define rcu_read_lock() \
	do {            \
	} while (0)
#define rcu_read_unlock() \
	do {              \
	} while (0)
#define rcu_read_lock_held() 1
#define rcu_dereference(p) READ_ONCE(p)
#define rcu_dereference_raw(p) READ_ONCE(p)
#define rcu_dereference_check(p, c) READ_ONCE(p)
#define rcu_dereference_protected(p, c) (p)
#define rcu_dereference_rtnl(p) (p)
#define rtnl_dereference(p) (p)
#define rcu_access_pointer(p) READ_ONCE(p)
#define rcu_assign_pointer(p, v)  \
	do {                      \
		mb();             \
		WRITE_ONCE(p, v); \
	} while (0)
#define RCU_INIT_POINTER(p, v) WRITE_ONCE(p, v)
#define rcu_replace_pointer(p, v, c)      \
	({                                \
		typeof(p) _o = (p);       \
		rcu_assign_pointer(p, v); \
		_o;                       \
	})
void call_rcu(struct rcu_head *h, void (*f)(struct rcu_head *));
void shim_kfree_rcu(void *p);
#define kfree_rcu(p, m) shim_kfree_rcu(p)
#define kfree_rcu_mightsleep(p) shim_kfree_rcu(p)
#define synchronize_rcu() osal_sleep_us(20000)
#define synchronize_net() osal_sleep_us(20000)

struct shim_irq_count {
	long irqs, looks, found, work;
	bool look;
};
extern struct shim_irq_count shim_irq;
void shim_sync_irq(void);
struct delayed_work;
bool shim_queue_rx_work(struct delayed_work *d,
			unsigned long delay); /* interrupts; looks of the timer; looks that found
						 something; ring entries handled */
#define synchronize_irq(i) shim_sync_irq()
#define rcu_barrier() \
	do {          \
	} while (0)

struct completion {
	osal_event *e;
	volatile int done;
};

void init_completion(struct completion *);
void reinit_completion(struct completion *);
void complete(struct completion *);
void complete_all(struct completion *);
unsigned long wait_for_completion_timeout(struct completion *, unsigned long j);
void wait_for_completion(struct completion *);
bool completion_done(struct completion *);
void shim_completion_free(struct completion *);

typedef struct {
	osal_event *e;
} wait_queue_head_t;

struct wait_queue_entry {
	int x;
};

typedef int class_rcu_t;

static inline int class_rcu_new(void)
{
	return 0;
}

static inline void class_rcu_end(int *p) {}
DEFINE_GUARD(spinlock_irqsave, spinlock_t *, spin_lock(_T), spin_unlock(_T))
DEFINE_GUARD(spinlock_bh, spinlock_t *, spin_lock(_T), spin_unlock(_T))
DEFINE_GUARD(spinlock, spinlock_t *, spin_lock(_T), spin_unlock(_T))
DEFINE_GUARD(mutex, struct mutex *, mutex_lock(_T), mutex_unlock(_T))

/* ---- work ---- */
struct work_struct;
typedef void (*work_func_t)(struct work_struct *);
struct workqueue_struct;

struct work_struct {
	struct list_head entry;
	work_func_t func;
	struct workqueue_struct *wq;
	volatile int pending;
};

struct timer_list {
	struct list_head entry;
	u64 expires_ns;
	unsigned long expires;
	void (*function)(struct timer_list *);
	volatile int pending;
};

struct delayed_work {
	struct work_struct work;
	struct timer_list timer;
	struct workqueue_struct *wq;
};

struct hrtimer {
	struct timer_list t;
};

enum hrtimer_restart { HRTIMER_NORESTART, HRTIMER_RESTART };

#define CLOCK_BOOTTIME 7
#define HRTIMER_MODE_REL 1
#define hrtimer_setup(t, f, c, m) \
	do {                      \
		(void)(f);        \
	} while (0)
#define to_delayed_work(w) container_of(w, struct delayed_work, work)
#define INIT_WORK(w, f)                      \
	do {                                 \
		INIT_LIST_HEAD(&(w)->entry); \
		(w)->func = (f);             \
		(w)->wq = NULL;              \
		(w)->pending = 0;            \
	} while (0)
void shim_dwork_timer(struct timer_list *t);
#define INIT_DELAYED_WORK(d, f)                                \
	do {                                                   \
		INIT_WORK(&(d)->work, f);                      \
		timer_setup(&(d)->timer, shim_dwork_timer, 0); \
		(d)->wq = NULL;                                \
	} while (0)
#define timer_setup(t, f, fl)                \
	do {                                 \
		INIT_LIST_HEAD(&(t)->entry); \
		(t)->function = (f);         \
		(t)->pending = 0;            \
	} while (0)
#define timer_container_of(v, t, m) container_of(t, typeof(*v), m)
int mod_timer(struct timer_list *t, unsigned long expires);
int timer_delete(struct timer_list *t);
int timer_delete_sync(struct timer_list *t);
int timer_shutdown_sync(struct timer_list *t);
#define del_timer_sync timer_delete_sync
#define timer_pending(t) ((t)->pending)
#define WQ_UNBOUND 2
#define WQ_HIGHPRI 16
#define WQ_MEM_RECLAIM 8
#define WQ_FREEZABLE 4
#define WQ_BH 1
#define WQ_PERCPU 0
#define alloc_workqueue(n, f, m, a...) shim_wq_new(n)
#define alloc_ordered_workqueue(n, f, a...) shim_wq_new(n)
#define create_singlethread_workqueue(n) shim_wq_new(n)
struct workqueue_struct *shim_wq_new(const char *name);
void destroy_workqueue(struct workqueue_struct *);
extern struct workqueue_struct *system_wq;
#define system_unbound_wq system_wq
#define system_dfl_wq system_wq
#define system_percpu_wq system_wq
bool queue_work(struct workqueue_struct *, struct work_struct *);
bool queue_delayed_work(struct workqueue_struct *, struct delayed_work *, unsigned long);
bool mod_delayed_work(struct workqueue_struct *, struct delayed_work *, unsigned long);
#define schedule_work(w) queue_work(system_wq, w)
#define schedule_delayed_work(w, d) queue_delayed_work(system_wq, w, d)
bool cancel_work_sync(struct work_struct *);
bool cancel_work(struct work_struct *);
bool cancel_delayed_work(struct delayed_work *);
bool cancel_delayed_work_sync(struct delayed_work *);
bool flush_work(struct work_struct *);
bool flush_delayed_work(struct delayed_work *);
void flush_workqueue(struct workqueue_struct *);
void drain_workqueue(struct workqueue_struct *);
#define work_pending(w) ((w)->pending)
#define delayed_work_pending(d) ((d)->work.pending || (d)->timer.pending)
int shim_start(void);
void shim_stop(void); /* before the first and after the last use of everything here */

/* ---- devices ---- */
struct device_driver {
	const char *name;
	const void *pm;
	struct module *owner;
};
struct class;
struct attribute_group;

struct device {
	struct device *parent;
	void *driver_data;
	struct device_driver *driver;
	void *platform_data;
	struct device_node *of_node;
	const char *name;
	struct list_head devres;
	spinlock_t devres_lock;
	u64 dma_mask;
	void *os;
	void *power;
};

#define dev_get_drvdata(d) ((d)->driver_data)
#define dev_set_drvdata(d, p) ((d)->driver_data = (p))
#define dev_name(d) ((d)->name ? (d)->name : "rtw89")
#define device_wakeup_enable(d) 0
#define device_set_wakeup_capable(d, x) \
	do {                            \
	} while (0)
#define device_set_wakeup_enable(d, x) \
	do {                           \
	} while (0)
#define device_may_wakeup(d) 0
#define dev_coredumpv(d, b, n, g) vfree(b)
void *devm_kzalloc(struct device *, size_t, gfp_t);
void devm_kfree(struct device *, const void *);
void shim_devres_release(struct device *);
#define devm_kcalloc(d, n, s, g) devm_kzalloc(d, (size_t)(n) * (s), g)
#define devm_kmalloc(d, n, g) devm_kzalloc(d, n, g)
void *devm_kmemdup(struct device *, const void *, size_t, gfp_t);

typedef struct {
	int event;
} pm_message_t;

struct dev_pm_ops {
	int (*suspend)(struct device *);
	int (*resume)(struct device *);
};

#define SIMPLE_DEV_PM_OPS(n, s, r) const struct dev_pm_ops n = {.suspend = s, .resume = r}
#define DEFINE_SIMPLE_DEV_PM_OPS(n, s, r) const struct dev_pm_ops n = {.suspend = s, .resume = r}
#define pm_ptr(p) (p)
#define pm_sleep_ptr(p) (p)

struct firmware {
	size_t size;
	const u8 *data;
	void *priv;
};

int request_firmware(const struct firmware **fw, const char *name, struct device *dev);
#define firmware_request_nowarn(f, n, d) request_firmware(f, n, d)
#define request_partial_firmware_into_buf shim_no_partial
#define firmware_request_nowait_nowarn shim_no_nowait
void release_firmware(const struct firmware *fw);
#define FW_ACTION_UEVENT 1

/* DMA */
enum dma_data_direction { DMA_BIDIRECTIONAL, DMA_TO_DEVICE, DMA_FROM_DEVICE, DMA_NONE };

#define DMA_BIT_MASK(n) (((n) == 64) ? ~0ULL : ((1ULL << (n)) - 1))
#define DMA_MAPPING_ERROR (~(dma_addr_t)0)
#define dma_set_mask_and_coherent(d, m) ((d)->dma_mask = (m), 0)
#define dma_set_mask(d, m) ((d)->dma_mask = (m), 0)

static inline void *dma_alloc_coherent(struct device *d, size_t n, dma_addr_t *b, gfp_t g)
{
	return osal_dma_alloc(n, b);
}

static inline void dma_free_coherent(struct device *d, size_t n, void *p, dma_addr_t b)
{
	if (p)
		osal_dma_free(p, n);
}

static inline dma_addr_t dma_map_single(struct device *d, void *p, size_t n,
					enum dma_data_direction x)
{
	unsigned long long b;
	return osal_dma_bus(p, n, &b) ? b : DMA_MAPPING_ERROR;
}

#define dma_unmap_single(d, b, n, x) barrier()
#define dma_mapping_error(d, b) ((b) == DMA_MAPPING_ERROR)
#define dma_sync_single_for_cpu(d, b, n, x) barrier()
#define dma_sync_single_for_device(d, b, n, x) barrier()
#define DEFINE_DMA_UNMAP_ADDR(a) dma_addr_t a
#define DEFINE_DMA_UNMAP_LEN(a) u32 a

/* PCI */
struct pci_device_id {
	u32 vendor, device, subvendor, subdevice, class, class_mask;
	kernel_ulong_t driver_data;
};

struct resource {
	u64 start, end;
};
struct pci_bus;

struct pci_dev {
	struct device dev;
	u16 vendor, device, subsystem_vendor, subsystem_device;
	u32 class;
	u8 revision;
	int irq;
	struct pci_bus *bus;
	u8 pcie_cap;
	bool is_busmaster;
	void *base;
	size_t len;
};

struct pci_driver {
	const char *name;
	const struct pci_device_id *id_table;
	int (*probe)(struct pci_dev *, const struct pci_device_id *);
	void (*remove)(struct pci_dev *);
	void (*shutdown)(struct pci_dev *);
	struct device_driver driver;
	const struct pci_error_handlers *err_handler;
};

typedef enum {
	pci_channel_io_normal = 1,
	pci_channel_io_frozen,
	pci_channel_io_perm_failure
} pci_channel_state_t;

typedef enum {
	PCI_ERS_RESULT_NONE = 1,
	PCI_ERS_RESULT_CAN_RECOVER,
	PCI_ERS_RESULT_NEED_RESET,
	PCI_ERS_RESULT_DISCONNECT,
	PCI_ERS_RESULT_RECOVERED
} pci_ers_result_t;

struct pci_error_handlers {
	pci_ers_result_t (*error_detected)(struct pci_dev *, pci_channel_state_t);
	pci_ers_result_t (*mmio_enabled)(struct pci_dev *);
	pci_ers_result_t (*slot_reset)(struct pci_dev *);
	void (*resume)(struct pci_dev *);
};

#define PCI_ANY_ID (~0u)
#define PCI_DEVICE(v, d) \
	.vendor = (v), .device = (d), .subvendor = PCI_ANY_ID, .subdevice = PCI_ANY_ID
#define PCI_DEVICE_SUB(v, d, sv, sd) \
	.vendor = (v), .device = (d), .subvendor = (sv), .subdevice = (sd)
#define PCI_VENDOR_ID_REALTEK 0x10ec
#define PCI_VENDOR_ID_INTEL 0x8086
#define PCI_VENDOR_ID_ASMEDIA 0x1b21
#define PCI_COMMAND 4
#define PCI_COMMAND_INTX_DISABLE 0x400
#define PCI_EXP_LNKCTL 16
#define PCI_EXP_LNKCTL_ASPM_L1 2
#define PCI_EXP_LNKCTL_CLKREQ_EN 0x100
#define PCI_EXP_LNKSTA 18
#define PCI_EXP_LNKSTA_CLS 0xf
#define PCI_EXP_LNKSTA_NLW 0x3f0
#define PCI_EXP_LNKSTA_CLS_2_5GB 1
#define PCI_EXP_LNKSTA_CLS_5_0GB 2
#define PCI_EXP_DEVCAP 4
#define PCI_EXP_DEVCTL2 40
#define PCI_EXP_DEVCTL2_COMP_TMOUT_DIS 0x10
#define PCI_EXP_DEVCTL2_LTR_EN 0x400
#define PCI_EXP_DEVCTL 8
#define PCI_EXP_DEVCTL_READRQ 0x7000
#define PCI_EXT_CAP_ID_L1SS 0x1e
#define PCI_L1SS_CTL1 8
#define PCI_L1SS_CTL1_L1SS_MASK 0xf
#define PCI_CAP_ID_EXP 0x10
#define PCI_EXP_DEVSTA 10
#define PCI_EXP_DEVSTA_TRPND 0x20
#define PCI_IRQ_MSI 2
#define PCI_IRQ_INTX 1
#define PCI_IRQ_ALL_TYPES 7
#define PCI_D0 0
#define PCI_D3hot 3
#define PCI_D3cold 4
#define pci_get_drvdata(p) ((p)->dev.driver_data)
#define pci_set_drvdata(p, d) ((p)->dev.driver_data = (d))
#define pci_name(p) "rtw89"
#define to_pci_dev(d) container_of(d, struct pci_dev, dev)
void shim_forget_master(void);

static inline int pci_enable_device(struct pci_dev *p)
{
	return osal_pci_enable(p->dev.os, 1) ? 0 : -EIO;
}

#define pcim_enable_device pci_enable_device

static inline void pci_disable_device(struct pci_dev *p)
{
	osal_pci_master(p->dev.os, 0);
	shim_forget_master();
	osal_pci_enable(p->dev.os, 0);
}
/* The card may reach into memory only from the moment it is switched on (portable.c). Linux allows
 * it earlier: a card that a driver before left on could then write to that driver's freed memory.
 */
extern struct pci_dev *shim_master_wait;
void shim_master_check(u32 v, volatile void *a);
void shim_dma_off(struct pci_dev *p);
void shim_pci_state(struct pci_dev *p, bool end);

static inline void pci_set_master(struct pci_dev *p)
{
	shim_master_wait = p;
}

static inline void pci_clear_master(struct pci_dev *p)
{
	osal_pci_master(p->dev.os, 0);
}

#define pci_request_regions(p, n) 0
#define pci_release_regions(p) \
	do {                   \
	} while (0)

static inline void *pci_iomap(struct pci_dev *p, int bar, unsigned long max)
{
	p->base = osal_pci_map(p->dev.os, &p->len);
	shim_pci_state(p, false);
	return p->base;
}

static inline void pci_iounmap(struct pci_dev *p, void *a)
{
	shim_pci_state(p, true);
	osal_pci_unmap(p->dev.os, a);
	p->base = NULL;
}

#define pci_resource_len(p, b) 0x100000
#define pci_alloc_irq_vectors(p, a, b, f) 1
#define pci_free_irq_vectors(p) \
	do {                    \
	} while (0)
#define pci_irq_vector(p, n) 0
#define pci_enable_wake(p, s, e) 0
#define pci_upstream_bridge(p) ((struct pci_dev *)NULL)
#define pci_set_power_state(p, s) 0
#define pci_save_state(p) 0
#define pci_restore_state(p) \
	do {                 \
	} while (0)
#define pci_disable_link_state(p, s) 0
#define pcie_get_readrq(p) 512
#define PCIE_LINK_STATE_L1 4

static inline int pci_read_config_byte(struct pci_dev *p, int r, u8 *v)
{
	*v = osal_pci_cfg_read(p->dev.os, r, 1);
	return 0;
}

static inline int pci_read_config_word(struct pci_dev *p, int r, u16 *v)
{
	*v = osal_pci_cfg_read(p->dev.os, r, 2);
	return 0;
}

static inline int pci_read_config_dword(struct pci_dev *p, int r, u32 *v)
{
	*v = osal_pci_cfg_read(p->dev.os, r, 4);
	return 0;
}

static inline int pci_write_config_byte(struct pci_dev *p, int r, u8 v)
{
	osal_pci_cfg_write(p->dev.os, r, 1, v);
	return 0;
}

static inline int pci_write_config_word(struct pci_dev *p, int r, u16 v)
{
	osal_pci_cfg_write(p->dev.os, r, 2, v);
	return 0;
}

static inline int pci_write_config_dword(struct pci_dev *p, int r, u32 v)
{
	osal_pci_cfg_write(p->dev.os, r, 4, v);
	return 0;
}

static inline int pci_find_ext_capability(struct pci_dev *p, int id)
{
	return osal_pci_find_ext_cap(p->dev.os, id);
}

static inline int pcie_capability_read_word(struct pci_dev *p, int r, u16 *v)
{
	int c = osal_pci_find_cap(p->dev.os, PCI_CAP_ID_EXP);
	if (!c) {
		*v = 0;
		return -EINVAL;
	}
	return pci_read_config_word(p, c + r, v);
}

static inline int pcie_capability_write_word(struct pci_dev *p, int r, u16 v)
{
	int c = osal_pci_find_cap(p->dev.os, PCI_CAP_ID_EXP);
	return c ? pci_write_config_word(p, c + r, v) : -EINVAL;
}

static inline int pcie_capability_clear_and_set_word(struct pci_dev *p, int r, u16 cl, u16 se)
{
	u16 v;
	int e = pcie_capability_read_word(p, r, &v);
	return e ? e : pcie_capability_write_word(p, r, (v & ~cl) | se);
}

#define pcie_capability_set_word(p, r, s) pcie_capability_clear_and_set_word(p, r, 0, s)
#define pcie_capability_clear_word(p, r, c) pcie_capability_clear_and_set_word(p, r, c, 0)
#define readb(a) osal_read8(a)
#define readw(a) osal_read16(a)
#define readl(a) osal_read32(a)
#define writeb(v, a) osal_write8(a, v)
#define writew(v, a) osal_write16(a, v)
#define writel(v, a)                                 \
	do {                                         \
		u32 _wv = (v);                       \
		volatile void *_wa = (a);            \
		if (unlikely(shim_master_wait))      \
			shim_master_check(_wv, _wa); \
		osal_write32(_wa, _wv);              \
	} while (0)
typedef int irqreturn_t;
typedef irqreturn_t (*irq_handler_t)(int, void *);
#define IRQ_NONE 0
#define IRQ_HANDLED 1
#define IRQ_WAKE_THREAD 2
#define IRQF_SHARED 0x80
#define IRQF_ONESHOT 0x2000
int devm_request_threaded_irq(struct device *, unsigned irq, irq_handler_t h, irq_handler_t t,
			      unsigned long f, const char *n, void *d);
void devm_free_irq(struct device *, unsigned irq, void *d);

/* DMI and ACPI: this laptop is not in the lists of quirks, and the regulatory ACPI tables are read
 * later (step "regulatory") */
enum dmi_field {
	DMI_NONE,
	DMI_SYS_VENDOR,
	DMI_PRODUCT_NAME,
	DMI_PRODUCT_VERSION,
	DMI_PRODUCT_SKU,
	DMI_PRODUCT_FAMILY,
	DMI_BOARD_VENDOR,
	DMI_BOARD_NAME,
	DMI_BIOS_VENDOR
};

struct dmi_strmatch {
	u8 slot;
	const char *substr;
};

struct dmi_system_id {
	int (*callback)(const struct dmi_system_id *);
	const char *ident;
	struct dmi_strmatch matches[4];
	void *driver_data;
};

#define DMI_MATCH(a, b) {.slot = a, .substr = b}
#define DMI_EXACT_MATCH(a, b) {.slot = a, .substr = b}
#define dmi_first_match(l) ((const struct dmi_system_id *)NULL)
#define dmi_check_system(l) 0

/* ---- packets ---- */
#define ETH_ALEN 6
#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define ETH_P_ARP 0x0806
#define ETH_P_IPV6 0x86DD
#define ETH_P_PAE 0x888E
#define ETH_P_AARP 0x80F3
#define ETH_P_IPX 0x8137
#define ETH_P_PREAUTH 0x88C7
#define ETH_P_TDLS 0x890D
#define ETH_P_802_2 4
#define ETH_P_802_3_MIN 0x600
#define ETH_DATA_LEN 1500
#define ETH_P_WAPI 0x88B4
#define ETH_P_80221 0x8917
#define ARPHRD_ETHER 1
#define ARPOP_REQUEST 1
#define ARPOP_REPLY 2
#define CHECKSUM_NONE 0
#define CHECKSUM_UNNECESSARY 1
#define CHECKSUM_PARTIAL 3
#define IFNAMSIZ 16
#define MAX_ADDR_LEN 32

struct ethhdr {
	u8 h_dest[ETH_ALEN], h_source[ETH_ALEN];
	__be16 h_proto;
} __packed;

struct arphdr {
	__be16 ar_hrd, ar_pro;
	u8 ar_hln, ar_pln;
	__be16 ar_op;
};

struct iphdr {
	u8 ihl : 4, version : 4, tos;
	__be16 tot_len, id, frag_off;
	u8 ttl, protocol;
	__sum16 check;
	__be32 saddr, daddr;
};

struct in6_addr {
	union {
		u8 u6_addr8[16];
		__be32 u6_addr32[4];
	} in6_u;
};

struct ipv6hdr {
	u8 priority : 4, version : 4, flow_lbl[3];
	__be16 payload_len;
	u8 nexthdr, hop_limit;
	struct in6_addr saddr, daddr;
};

struct udphdr {
	__be16 source, dest, len;
	__sum16 check;
};

#define IPPROTO_ICMP 1
#define IPPROTO_UDP 17
#define IPPROTO_TCP 6

static inline bool is_zero_ether_addr(const u8 *a)
{
	return !(a[0] | a[1] | a[2] | a[3] | a[4] | a[5]);
}

static inline bool is_multicast_ether_addr(const u8 *a)
{
	return a[0] & 1;
}

static inline bool is_unicast_ether_addr(const u8 *a)
{
	return !(a[0] & 1);
}

static inline bool is_broadcast_ether_addr(const u8 *a)
{
	return (a[0] & a[1] & a[2] & a[3] & a[4] & a[5]) == 0xff;
}

static inline bool is_valid_ether_addr(const u8 *a)
{
	return !is_multicast_ether_addr(a) && !is_zero_ether_addr(a);
}

static inline bool is_local_ether_addr(const u8 *a)
{
	return a[0] & 2;
}

static inline bool ether_addr_equal(const u8 *a, const u8 *b)
{
	return !memcmp(a, b, 6);
}

#define ether_addr_equal_64bits ether_addr_equal
#define ether_addr_equal_unaligned ether_addr_equal

static inline bool ether_addr_equal_masked(const u8 *a, const u8 *b, const u8 *m)
{
	for (int i = 0; i < 6; i++)
		if ((a[i] ^ b[i]) & m[i])
			return false;
	return true;
}

#define ether_addr_copy(d, s) ((void)memcpy(d, s, ETH_ALEN))
#define eth_hw_addr_set(d, s) ((void)memcpy((d)->dev_addr, s, ETH_ALEN))

static inline void eth_broadcast_addr(u8 *a)
{
	memset(a, 0xff, 6);
}

static inline void eth_zero_addr(u8 *a)
{
	memset(a, 0, 6);
}

static inline void shim_random_addr(u8 *a)
{
	osal_random(a, 6);
	a[0] = (a[0] & 0xfe) | 2;
}

static inline u64 ether_addr_to_u64(const u8 *a)
{
	u64 u = 0;
	for (int i = 0; i < 6; i++)
		u = u << 8 | a[i];
	return u;
}

static inline void u64_to_ether_addr(u64 u, u8 *a)
{
	for (int i = 5; i >= 0; i--) {
		a[i] = u;
		u >>= 8;
	}
}
struct net_device;

struct napi_struct {
	struct list_head poll_list;
	unsigned long state;
	int weight;
	int (*poll)(struct napi_struct *, int);
	struct net_device *dev;
	struct work_struct work;
};

struct net_device_stats {
	unsigned long rx_packets, tx_packets, rx_bytes, tx_bytes, rx_errors, tx_errors, rx_dropped,
		tx_dropped;
};

struct net_device {
	char name[IFNAMSIZ];
	u8 dev_addr[6];
	unsigned mtu;
	struct wireless_dev *ieee80211_ptr;
	void *priv;
	unsigned long state;
	struct device dev;
	netdev_features_t features;
	int ifindex;
	u32 flags;
};

#define ETHTOOL_FWVERS_LEN 32
#define NETDEV_ALIGN 32
#define read_pnet(p) ((p)->net)
#define write_pnet(p, n) ((p)->net = (n))
#define netif_running(d) 1
#define rfkill_pause_polling(r) \
	do {                    \
	} while (0)
#define rfkill_resume_polling(r) \
	do {                     \
	} while (0)
#define rfkill_blocked(r) false
typedef u32 codel_time_t;
typedef u32 codel_tdiff_t;
struct netdev_hw_addr_list;
struct net_device_path_ctx;
struct net_device_path;

enum tc_setup_type { TC_NONE };
struct net;
struct ethtool_drvinfo;
struct ethtool_stats;
struct iw_handler_def;
struct iw_request_info;
struct iw_statistics;
struct genl_info;

struct nlattr {
	u16 nla_len, nla_type;
};

struct nla_policy {
	u8 type;
};
struct netlink_ext_ack;
struct netlink_callback;
struct socket;
struct sock;
struct bpf_prog;
struct cfg80211_registered_device;
struct rfkill;
#define init_net (*(struct net *)NULL)
typedef int netdev_tx_t;

typedef struct {
	struct net *net;
} possible_net_t;

typedef u32 netlink_dummy_t;

enum rfkill_hard_block_reasons { RFKILL_HARD_BLOCK_SIGNAL = 1, RFKILL_HARD_BLOCK_NOT_OWNER = 2 };

struct sk_buff {
	struct sk_buff *next, *prev;
	struct net_device *dev;
	char cb[48] __aligned(8);
	unsigned int len, data_len, truesize, pad;
	u16 queue_mapping, mac_header, network_header, transport_header, mac_len;
	__be16 protocol;
	u32 priority, mark, hash;
	u8 ip_summed, pkt_type, encapsulation;
	__wsum csum;
	ktime_t tstamp;
	unsigned char *head, *data, *tail, *end;
	struct sock *sk;
	void (*destructor)(struct sk_buff *);
	atomic_t users;
	struct list_head list;
	bool wifi_acked_valid, wifi_acked;
	void *os;
};

struct sk_buff_head {
	struct sk_buff *next, *prev;
	u32 qlen;
	spinlock_t lock;
};

void shim_poll_gave_up(
	const char *file, int line,
	const char *cond); /* linux/iopoll.h: the card did not do in time what was waited for */
struct sk_buff *alloc_skb(unsigned n, gfp_t g);
#define dev_alloc_skb(n) alloc_skb_pad(n)
#define __dev_alloc_skb(n, g) alloc_skb_pad(n)
#define netdev_alloc_skb(d, n) alloc_skb_pad(n)
struct sk_buff *alloc_skb_pad(unsigned n); /* with 64 bytes in front */
void kfree_skb(struct sk_buff *);
#define consume_skb kfree_skb
#define dev_kfree_skb kfree_skb
#define dev_kfree_skb_any kfree_skb
#define dev_kfree_skb_irq kfree_skb
struct sk_buff *skb_copy(const struct sk_buff *, gfp_t);
struct sk_buff *skb_clone(struct sk_buff *, gfp_t);
struct sk_buff *skb_expand_head(struct sk_buff *, unsigned headroom);
int pskb_expand_head(struct sk_buff *, int nhead, int ntail, gfp_t);
void *skb_put(struct sk_buff *, unsigned n);
void *skb_push(struct sk_buff *, unsigned n);
void *skb_pull(struct sk_buff *, unsigned n);
void skb_trim(struct sk_buff *, unsigned n);
#define __skb_put skb_put
#define __skb_push skb_push
#define __skb_pull skb_pull
#define __skb_trim skb_trim

static inline void *skb_put_zero(struct sk_buff *s, unsigned n)
{
	void *p = skb_put(s, n);
	memset(p, 0, n);
	return p;
}

static inline void *skb_put_data(struct sk_buff *s, const void *d, unsigned n)
{
	void *p = skb_put(s, n);
	memcpy(p, d, n);
	return p;
}

static inline void skb_put_u8(struct sk_buff *s, u8 v)
{
	*(u8 *)skb_put(s, 1) = v;
}

static inline void skb_reserve(struct sk_buff *s, int n)
{
	s->data += n;
	s->tail += n;
}

static inline unsigned skb_headroom(const struct sk_buff *s)
{
	return s->data - s->head;
}

static inline int skb_tailroom(const struct sk_buff *s)
{
	return s->end - s->tail;
}

#define skb_headlen(s) ((s)->len)
#define skb_is_nonlinear(s) 0
#define skb_linearize(s) 0
#define skb_cloned(s) 0
#define skb_shared(s) 0
#define skb_is_gso(s) 0
#define skb_frag_list_init(s) \
	do {                  \
	} while (0)
#define skb_get_queue_mapping(s) ((s)->queue_mapping)
#define skb_set_queue_mapping(s, q) ((s)->queue_mapping = (q))
#define skb_reset_mac_header(s) ((s)->mac_header = (s)->data - (s)->head)
#define skb_reset_network_header(s) ((s)->network_header = (s)->data - (s)->head)
#define skb_set_network_header(s, o) ((s)->network_header = (s)->data - (s)->head + (o))
#define skb_set_mac_header(s, o) ((s)->mac_header = (s)->data - (s)->head + (o))
#define skb_mac_header(s) ((s)->head + (s)->mac_header)
#define skb_network_header(s) ((s)->head + (s)->network_header)
#define skb_transport_header(s) ((s)->head + (s)->transport_header)
#define skb_reset_transport_header(s) ((s)->transport_header = (s)->data - (s)->head)
#define ip_hdr(s) ((struct iphdr *)skb_network_header(s))
#define ipv6_hdr(s) ((struct ipv6hdr *)skb_network_header(s))
#define udp_hdr(s) ((struct udphdr *)skb_transport_header(s))
#define skb_network_offset(s) ((int)(s)->network_header - (int)((s)->data - (s)->head))
#define skb_transport_offset(s) ((int)(s)->transport_header - (int)((s)->data - (s)->head))
#define skb_get_hash(s) ((s)->hash)
#define skb_mac_gso_segment(s, f) ((s))

static inline void __skb_queue_head_init(struct sk_buff_head *q)
{
	q->next = q->prev = (struct sk_buff *)q;
	q->qlen = 0;
}

static inline void skb_queue_head_init(struct sk_buff_head *q)
{
	spin_lock_init(&q->lock);
	__skb_queue_head_init(q);
}

#define skb_queue_len(q) ((q)->qlen)
#define skb_queue_len_lockless(q) READ_ONCE((q)->qlen)
#define skb_queue_empty(q) ((q)->next == (struct sk_buff *)(q))
#define skb_queue_empty_lockless skb_queue_empty

static inline void __skb_queue_tail(struct sk_buff_head *q, struct sk_buff *s)
{
	s->next = (struct sk_buff *)q;
	s->prev = q->prev;
	q->prev->next = s;
	q->prev = s;
	q->qlen++;
}

static inline void __skb_queue_head(struct sk_buff_head *q, struct sk_buff *s)
{
	s->prev = (struct sk_buff *)q;
	s->next = q->next;
	q->next->prev = s;
	q->next = s;
	q->qlen++;
}

static inline void __skb_unlink(struct sk_buff *s, struct sk_buff_head *q)
{
	q->qlen--;
	s->next->prev = s->prev;
	s->prev->next = s->next;
	s->next = s->prev = NULL;
}

static inline struct sk_buff *skb_peek(const struct sk_buff_head *q)
{
	struct sk_buff *s = q->next;
	return s == (struct sk_buff *)q ? NULL : s;
}

static inline struct sk_buff *skb_peek_tail(const struct sk_buff_head *q)
{
	struct sk_buff *s = q->prev;
	return s == (struct sk_buff *)q ? NULL : s;
}

static inline struct sk_buff *__skb_dequeue(struct sk_buff_head *q)
{
	struct sk_buff *s = skb_peek(q);
	if (s)
		__skb_unlink(s, q);
	return s;
}

static inline void skb_queue_tail(struct sk_buff_head *q, struct sk_buff *s)
{
	spin_lock(&q->lock);
	__skb_queue_tail(q, s);
	spin_unlock(&q->lock);
}

static inline void skb_queue_head(struct sk_buff_head *q, struct sk_buff *s)
{
	spin_lock(&q->lock);
	__skb_queue_head(q, s);
	spin_unlock(&q->lock);
}

static inline void skb_unlink(struct sk_buff *s, struct sk_buff_head *q)
{
	spin_lock(&q->lock);
	__skb_unlink(s, q);
	spin_unlock(&q->lock);
}

static inline struct sk_buff *skb_dequeue(struct sk_buff_head *q)
{
	spin_lock(&q->lock);
	struct sk_buff *s = __skb_dequeue(q);
	spin_unlock(&q->lock);
	return s;
}

static inline void __skb_queue_purge(struct sk_buff_head *q)
{
	struct sk_buff *s;
	while ((s = __skb_dequeue(q)))
		kfree_skb(s);
}

static inline void skb_queue_purge(struct sk_buff_head *q)
{
	struct sk_buff *s;
	while ((s = skb_dequeue(q)))
		kfree_skb(s);
}

static inline void skb_queue_splice(const struct sk_buff_head *l, struct sk_buff_head *h)
{
	if (!skb_queue_empty(l)) {
		struct sk_buff *f = l->next, *t = l->prev, *n = h->next;
		f->prev = (struct sk_buff *)h;
		h->next = f;
		t->next = n;
		n->prev = t;
		h->qlen += l->qlen;
	}
}

static inline void skb_queue_splice_tail(const struct sk_buff_head *l, struct sk_buff_head *h)
{
	if (!skb_queue_empty(l)) {
		struct sk_buff *f = l->next, *t = l->prev, *p = h->prev;
		f->prev = p;
		p->next = f;
		t->next = (struct sk_buff *)h;
		h->prev = t;
		h->qlen += l->qlen;
	}
}

static inline void skb_queue_splice_init(struct sk_buff_head *l, struct sk_buff_head *h)
{
	skb_queue_splice(l, h);
	__skb_queue_head_init(l);
}

static inline void skb_queue_splice_tail_init(struct sk_buff_head *l, struct sk_buff_head *h)
{
	skb_queue_splice_tail(l, h);
	__skb_queue_head_init(l);
}

#define skb_queue_walk(q, s) for (s = (q)->next; s != (struct sk_buff *)(q); s = s->next)
#define skb_queue_walk_safe(q, s, t) \
	for (s = (q)->next, t = s->next; s != (struct sk_buff *)(q); s = t, t = s->next)
void netif_napi_add(struct net_device *, struct napi_struct *,
		    int (*poll)(struct napi_struct *, int));
void netif_napi_del(struct napi_struct *);
void napi_enable(struct napi_struct *);
void napi_disable(struct napi_struct *);
bool napi_schedule(struct napi_struct *);
bool napi_complete_done(struct napi_struct *, int);
void napi_synchronize(struct napi_struct *);
#define napi_is_scheduled(n) (((n)->state & 1) != 0)
#define NAPI_POLL_WEIGHT 64
#define netif_device_attach(d) \
	do {                   \
	} while (0)
#define netif_device_detach(d) \
	do {                   \
	} while (0)
struct net_device *alloc_netdev_dummy(int priv);
void free_netdev(struct net_device *);
#define netdev_priv(d) ((d)->priv)
#define init_dummy_netdev(d) \
	do {                 \
	} while (0)
#define NETDEV_TX_OK 0
void sort(void *b, size_t n, size_t s, int (*cmp)(const void *, const void *),
	  void (*sw)(void *, void *, int));
int hex2bin(u8 *d, const char *s, size_t n);
extern const u8 _ctype_dummy[];

static inline bool isdigit(int c)
{
	return c >= '0' && c <= '9';
}

static inline bool isalpha(int c)
{
	return (c | 32) >= 'a' && (c | 32) <= 'z';
}

static inline bool isupper(int c)
{
	return c >= 'A' && c <= 'Z';
}

static inline bool isascii(int c)
{
	return (unsigned)c < 128;
}

#define isprint(c) ((c) >= 32 && (c) < 127)
u32 crc32_le(u32 crc, const void *p, size_t n);
/* debugfs, seq files, leds: not here */
#define debugfs_create_dir(n, p) ((struct dentry *)NULL)
#define seq_printf(m, f, a...) \
	do {                   \
	} while (0)

typedef struct {
	u8 b[16];
} guid_t;

typedef struct {
	u8 b[16];
} uuid_t;

#define GUID_INIT(a, b, c, d0, d1, d2, d3, d4, d5, d6, d7)                                        \
	{                                                                                         \
		{                                                                                 \
			(a) & 0xff, ((a) >> 8) & 0xff, ((a) >> 16) & 0xff, ((a) >> 24) & 0xff,    \
				(b) & 0xff, ((b) >> 8) & 0xff, (c) & 0xff, ((c) >> 8) & 0xff, d0, \
				d1, d2, d3, d4, d5, d6, d7                                        \
		}                                                                                 \
	}

static inline bool guid_equal(const guid_t *a, const guid_t *b)
{
	return !memcmp(a, b, 16);
}
#endif
