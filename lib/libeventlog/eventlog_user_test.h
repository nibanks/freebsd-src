/*-
 * Copyright (c) 2026 Netflix, Inc.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Test hooks exported by eventlog_user.c for tests/eventlog_user_lib_test.c;
 * private to libeventlog.
 */

#ifndef _EVENTLOG_USER_TEST_H_
#define	_EVENTLOG_USER_TEST_H_

#include <stdint.h>

struct eventlog_provider;

void		eventlog_test_set_commit_delay_us(uint32_t us);
int		eventlog_test_commit_delay_taken(void);
unsigned long	eventlog_test_get_dropped(struct eventlog_provider *provider);
unsigned long	eventlog_test_get_stuck_commit_waits(
		    struct eventlog_provider *provider);
uint64_t	eventlog_test_get_sess_enabled(
		    struct eventlog_provider *provider);

#endif /* !_EVENTLOG_USER_TEST_H_ */
