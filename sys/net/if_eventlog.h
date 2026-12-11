/*-
 * Copyright (c) 2026 Netflix, Inc.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _NET_IF_EVENTLOG_H_
#define _NET_IF_EVENTLOG_H_

/*
 * Direct hook entry points for the "if" eventlog provider.
 *
 * These cover the SIOCSIF{FLAGS,MTU,CAP*} transitions that lack a
 * kernel eventhandler today.  Lifecycle, link-state, rename, and
 * address events are hooked via the existing eventhandler(9)
 * declarations in <net/if_var.h> and need no in-tree changes here.
 *
 * Each entry point is a thin wrapper over the schema-generated
 * producer macro and does the standard _ENABLED short-circuit when
 * no subscriber matches the CONFIG keyword.  Calling these from
 * any context is safe.
 */

#ifdef _KERNEL

struct ifnet;

void	if_eventlog_log_flags_change(struct ifnet *ifp, uint32_t old_flags,
	    uint32_t new_flags);
void	if_eventlog_log_mtu_change(struct ifnet *ifp, uint32_t old_mtu,
	    uint32_t new_mtu);
void	if_eventlog_log_caps_change(struct ifnet *ifp, uint32_t old_caps,
	    uint32_t new_caps);

#endif /* _KERNEL */

#endif /* !_NET_IF_EVENTLOG_H_ */
