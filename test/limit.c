// SPDX-License-Identifier: GPL-2.0-only
/* Ends the test program when it takes more than LIMIT_MB of memory: macOS does not enforce
 * setrlimit for memory, and a leak in a test should not take the whole computer with it. */
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
#define LIMIT_MB 1500

static unsigned long long used(void)
{
	task_vm_info_data_t v;
	mach_msg_type_number_t n = TASK_VM_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&v, &n))
		return 0;
	return v.phys_footprint >> 20;
}

static void *watch(void *p)
{
	while (used() <= LIMIT_MB)
		usleep(20000);
	fprintf(stderr, "more than %d MB of memory: ended\n", LIMIT_MB);
	_exit(97);
	return p;
}

__attribute__((constructor)) static void begin(void)
{
	pthread_t t;
	if (pthread_create(&t, NULL, watch, NULL))
		_exit(96);
}
