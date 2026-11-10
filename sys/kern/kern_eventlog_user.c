/*-
 * Copyright (c) 2026 Netflix, Inc.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#define EVENTLOG_INTERNAL
#include <sys/cdefs.h>
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/condvar.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/rwlock.h>
#include <sys/sx.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/ck.h>
#include <sys/smr.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/counter.h>
#include <sys/eventlog.h>
#include <sys/eventlog_subscriber.h>
#include <sys/time.h>
#include <sys/limits.h>
#include <machine/atomic.h>
#include <sys/conf.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/libkern.h>
#include <sys/ioccom.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/vm_radix.h>
#include <vm/uma.h>
#include <sys/eventlog_var.h>

/*
 * Hard ceiling (KMAX) on concurrent user-space provider streams a single
 * subscriber may buffer.  Per-subscriber metadata arrays are sized to this
 * at CREATE (cheap); the ring buffers themselves are allocated lazily as
 * streams go live and reclaimed when they go idle, so typical memory tracks
 * the active working set, not the cap.  Raise it if a busy subscriber sees
 * user-stream drops climb.
 */
u_int eventlog_max_user_streams = 1024;
SYSCTL_UINT(_kern_eventlog, OID_AUTO, max_user_streams,
    CTLFLAG_RWTUN, &eventlog_max_user_streams, 0,
    "Per-subscriber ceiling on concurrent buffered user-space provider "
    "streams (metadata sized to this at subscribe time; ring buffers "
    "allocated on demand)");

/*
 * Per-user-stream ring buffer size.  Each live user stream gets one
 * power-of-two ring of this size, allocated on first push and freed when
 * the stream is reclaimed.  Worst-case user-stream memory is
 * max_user_streams * this.
 */
u_int eventlog_user_buffer_size = 512 * 1024;	/* 512 KB */
SYSCTL_UINT(_kern_eventlog, OID_AUTO, user_buffer_size,
    CTLFLAG_RWTUN, &eventlog_user_buffer_size, 0,
    "Per-user-stream ring buffer size in bytes (one per live stream, read "
    "at subscribe time)");

/*
 * A user stream idle for longer than this is fully reclaimed: deactivated
 * and its ring buffers freed.  Must exceed max_holdback_us so a merely
 * lagging stream is not torn down underneath the merge.
 */
u_long eventlog_user_idle_reclaim_us = 5000000;	/* 5 s */
SYSCTL_ULONG(_kern_eventlog, OID_AUTO, user_idle_reclaim_us,
    CTLFLAG_RWTUN, &eventlog_user_idle_reclaim_us, 0,
    "Microseconds of inactivity after which an idle user stream's buffers "
    "are reclaimed");

/*
 * How often a subscriber blocked in read() wakes to drain user-space
 * submission rings when any producer channel exists.  Producers do zero
 * syscalls to submit, so this bounds idle-reader delivery latency (the
 * holdback ceiling, max_holdback_us, still bounds ordering separately).
 */
u_long eventlog_user_drain_poll_us = 100000;	/* 100 ms */
SYSCTL_ULONG(_kern_eventlog, OID_AUTO, user_drain_poll_us,
    CTLFLAG_RWTUN, &eventlog_user_drain_poll_us, 0,
    "Max microseconds a blocked subscriber waits before re-draining "
    "user-space submission rings");

/*
 * Ceiling on the total wired submission-ring memory a single non-root uid may
 * hold across all its provider channels.  Producing is unprivileged, so this
 * bounds the kernel memory an untrusted process can pin.  Root is exempt.
 */
static u_long eventlog_user_ring_max_per_uid = 256UL * 1024 * 1024; /* 256 MB */
SYSCTL_ULONG(_kern_eventlog, OID_AUTO, user_ring_max_bytes_per_uid,
    CTLFLAG_RWTUN, &eventlog_user_ring_max_per_uid, 0,
    "Max wired submission-ring bytes a single non-root uid may hold");

/*
 * Ceiling on live user-space providers across all fds.  Kernel and
 * user-space providers share one 16-bit id pool, so this keeps ids free for
 * kernel providers that register later.  Non-root callers may use only half
 * of it, so they cannot lock root's producers out.
 */
#define	EVENTLOG_MAX_USER_PROVIDERS_LIMIT	(UINT16_MAX - 4096)
static u_int eventlog_max_user_providers = 16384;

static int
sysctl_eventlog_max_user_providers(SYSCTL_HANDLER_ARGS)
{
	u_int val;
	int error;

	val = eventlog_max_user_providers;
	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (val > EVENTLOG_MAX_USER_PROVIDERS_LIMIT)
		return (EINVAL);
	eventlog_max_user_providers = val;
	return (0);
}
SYSCTL_PROC(_kern_eventlog, OID_AUTO, max_user_providers,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_eventlog_max_user_providers, "IU",
    "Max live user-space providers across all fds (non-root: half)");
SYSCTL_UINT(_kern_eventlog, OID_AUTO, user_providers, CTLFLAG_RD,
    &evl.user_providers, 0, "Live user-space providers");

/*
 * Max submission rings per provider fd.  >1 means the kernel supports
 * per-thread rings (repeatable EVENTLOG_IOCTL_SETUP_RING); a producer can
 * read this to decide whether EVENTLOG_PROVIDER_PER_THREAD_RINGS is usable.
 * Absent (ENOENT) on kernels predating multi-ring support.
 */
static u_int eventlog_user_rings_max = EVENTLOG_USER_RINGS_MAX;
SYSCTL_UINT(_kern_eventlog, OID_AUTO, user_rings_max, CTLFLAG_RD,
    &eventlog_user_rings_max, 0,
    "Max submission rings per provider fd (>1 = per-thread rings supported)");

/*
 * Upper bound on a decode blob copied in from an unprivileged user-space
 * provider at registration.  Well under EVENTLOG_DECODE_BLOB_MAX (which sizes
 * blobs read back from capture files): a real schema blob is a few KB, so this
 * caps the per-fd kernel memory a producer can pin (providers-per-fd * this)
 * without needing the ring quota.
 */
#define	EVENTLOG_USER_DECODE_BLOB_MAX	(64u * 1024u)

/*
 * Minimum spacing between consecutive submission-ring drains.  Drains fan a
 * producer's records out to every subscriber, so a drain triggered by one
 * reader serves them all; this collapses the stampede when many subscribers
 * read in lockstep without adding meaningful latency (well under the
 * holdback ceiling).
 */
#define	EVENTLOG_DRAIN_THROTTLE_US	200

/* Hash a (channel_id, stream_id) pair into the user-stream bucket index. */
static inline uint32_t
eventlog_user_hash(struct eventlog_subscriber *subscriber, uint32_t channel_id,
    uint16_t stream_id)
{
	uint64_t key = ((uint64_t)channel_id << 16) | stream_id;

	/* Fibonacci hashing, then mask to the power-of-two table size. */
	return ((uint32_t)(key * 11400714819323198485ull >> 48) &
	    subscriber->u.device.user_hash_mask);
}

/*
 * Fully reclaim a live user stream: unlink it from its hash bucket, remove
 * it from the active-slot permutation (swap with the last live entry), free
 * its ring buffers, and mark it idle.  Only legal when the stream's source
 * holds no buffered events (timestamps[src] == NONE), so the merge never
 * references the freed buffers.  Caller holds user_lock.
 */
void
eventlog_user_stream_reclaim(struct eventlog_subscriber *subscriber, int slot)
{
	struct eventlog_user_stream *us = &subscriber->u.device.user_streams[slot];
	struct eventlog_percpu_buffer *pcpu;
	uint32_t h;
	int16_t *pp;
	uint16_t pos, last, lastslot, src;

	mtx_assert(&subscriber->u.device.user_lock, MA_OWNED);

	/* Unlink from the hash bucket chain. */
	h = eventlog_user_hash(subscriber, us->channel_id, us->stream_id);
	for (pp = &subscriber->u.device.user_hash[h]; *pp != -1;
	    pp = &subscriber->u.device.user_streams[*pp].hnext) {
		if (*pp == slot) {
			*pp = us->hnext;
			break;
		}
	}
	us->hnext = -1;

	/* Remove from the active permutation: swap with the last live entry. */
	pos = us->active_idx;
	last = --subscriber->u.device.user_stream_active;
	lastslot = subscriber->u.device.user_active[last];
	subscriber->u.device.user_active[pos] = lastslot;
	subscriber->u.device.user_streams[lastslot].active_idx = pos;
	subscriber->u.device.user_active[last] = (uint16_t)slot;
	us->active_idx = last;

	/* Free the ring buffer; reactivation will re-allocate lazily. */
	src = subscriber->u.device.maxcpu + (uint16_t)slot;
	pcpu = &subscriber->u.device.percpu_buffers[src];
	if (pcpu->buffer != NULL) {
		free(pcpu->buffer, M_EVENTLOG);
		pcpu->buffer = NULL;
	}
	pcpu->buffer_size = 0;
	pcpu->buffer_mask = 0;
	/*
	 * Readers pair an acquire-load of head with a plain read of tail
	 * (eventlog_validate_ring, eventlog_copy_events_from_cpu,
	 * eventlog_ring_skip_pad), relying on head's acquire to also make
	 * tail's latest store visible. Reset tail first with a release
	 * store, then head, so a reader that observes the new head=0 is
	 * guaranteed to also observe tail=0 rather than a stale pre-reset
	 * tail -- the reverse order (or plain stores) can let a reader see
	 * head=0 with the old, larger tail still visible, underflowing
	 * head - tail.
	 */
	atomic_store_rel_32(&pcpu->tail, 0);
	atomic_store_rel_32(&pcpu->head, 0);
	subscriber->u.device.cpu_timestamps[src] = EVENTLOG_TIMESTAMP_NONE;
	us->active = false;
}

/*
 * Find (or lazily assign) the per-subscriber stream slot for a
 * (channel_id, stream_id) pair via the O(1) hash.  On a miss, claim a free
 * slot and allocate its ring buffers with M_NOWAIT (legal under user_lock,
 * an MTX_DEF mutex).  Returns NULL if the cap is reached or the buffer
 * allocation fails, in which case the caller drops and counts the record.
 *
 * Caller holds subscriber->u.device.user_lock.
 */
static struct eventlog_user_stream *
eventlog_user_stream_get(struct eventlog_subscriber *subscriber,
    uint32_t channel_id, uint16_t stream_id, uint64_t now)
{
	struct eventlog_user_stream *us;
	struct eventlog_percpu_buffer *pcpu;
	uint32_t h, sz;
	int16_t slot;
	uint16_t pos, src;

	mtx_assert(&subscriber->u.device.user_lock, MA_OWNED);

	h = eventlog_user_hash(subscriber, channel_id, stream_id);
	for (slot = subscriber->u.device.user_hash[h]; slot != -1;
	    slot = subscriber->u.device.user_streams[slot].hnext) {
		us = &subscriber->u.device.user_streams[slot];
		if (us->channel_id == channel_id && us->stream_id == stream_id)
			return (us);
	}

	/* Miss: claim the next free slot from the permutation, if any. */
	if (subscriber->u.device.user_stream_active >=
	    subscriber->u.device.user_stream_cap)
		return (NULL);
	pos = subscriber->u.device.user_stream_active;
	slot = subscriber->u.device.user_active[pos];
	us = &subscriber->u.device.user_streams[slot];

	/* Lazily allocate the ring buffer if this slot was never used or was
	 * reclaimed. */
	src = subscriber->u.device.maxcpu + (uint16_t)slot;
	pcpu = &subscriber->u.device.percpu_buffers[src];
	if (pcpu->buffer == NULL) {
		sz = eventlog_ring_pow2(subscriber->u.device.user_buffer_size);
		pcpu->buffer = malloc(sz, M_EVENTLOG, M_NOWAIT | M_ZERO);
		if (pcpu->buffer == NULL)
			return (NULL);
		pcpu->buffer_size = sz;
		pcpu->buffer_mask = sz - 1;
		pcpu->head = 0;
		pcpu->tail = 0;
	}

	/*
	 * Commit the activation.  The release store pairs with the lockless
	 * acquire loads in the reader's source scans, so a reader that
	 * observes the bumped count also observes the ring buffer and
	 * head/tail initialization above.
	 */
	atomic_store_rel_16(&subscriber->u.device.user_stream_active, pos + 1);
	us->active = true;
	us->channel_id = channel_id;
	us->stream_id = stream_id;
	us->join_wc = subscriber->u.device.consumer_wc;
	us->ws = 0;
	us->last_ts = 0;
	us->last_push_us = now;
	/*
	 * If the consumer has not been delivered anything yet there is no
	 * prefix to be out of order with, so the stream joins armed.
	 */
	us->armed = (us->join_wc == 0);

	/* Link into the hash bucket. */
	us->hnext = subscriber->u.device.user_hash[h];
	subscriber->u.device.user_hash[h] = slot;
	return (us);
}

/*
 * Map a provider_id to a provider registered on this channel, or NULL.
 * Linear over the channel's small provider set.
 */
static struct eventlog_provider *
eventlog_channel_lookup(struct eventlog_user_channel *chan,
    uint16_t provider_id)
{
	u_int i, n;

	n = atomic_load_acq_int(&chan->nproviders);
	for (i = 0; i < n; i++)
		if (chan->providers[i]->provider_id == provider_id)
			return (chan->providers[i]);
	return (NULL);
}

/*
 * If this subscriber is subscribed to provider, return true and its
 * level/keyword filter; otherwise false.
 */
static bool
eventlog_subscriber_wants(struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider, enum eventlog_level *level_out,
    uint32_t *keywords_out)
{
	struct eventlog_subscription *sub;

	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
		if (sub->provider == provider) {
			*level_out = sub->level;
			*keywords_out = sub->keywords;
			return (true);
		}
	}
	return (false);
}

/*
 * Route one validated push batch into a single subscriber. Records may mix
 * providers registered on the same channel, so each record resolves its
 * own provider and the subscriber's filter for it. Applies the level/
 * keyword filter, the late-join drop (events older than join_wc on an
 * unarmed stream), and the per-source ordering drop, then writes survivors
 * through the normal device write path so the merge orders them.
 *
 * Callers hold evl.subscribers_mtx (stable subscriber + subscription
 * lists). Device buffer writes are a lock-free single-producer ring
 * publish, so no SMR section is required here.
 */
static void
eventlog_user_push_to_subscriber(struct eventlog_subscriber *subscriber,
    struct eventlog_user_channel *chan, uint16_t stream_id,
    uint64_t ws_promise, const uint8_t *data, uint32_t bytes, uint32_t count,
    uint64_t now)
{
	struct eventlog_provider *provider;
	struct eventlog_user_stream *us;
	enum eventlog_level sub_level;
	uint32_t sub_keywords, off;
	uint16_t vid;
	uint32_t i;
	bool wrote = false;

	(void)bytes;

	/*
	 * Callback subscribers are synchronous and unordered; deliver the
	 * matching events immediately and return.
	 */
	if (subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_CALLBACK) {
		off = 0;
		for (i = 0; i < count; i++) {
			const struct eventlog_push_record *r =
			    (const struct eventlog_push_record *)(data + off);
			struct eventlog_event_header hdr;
			struct iovec iov;

			off += sizeof(*r) + r->payload_len;
			provider = eventlog_channel_lookup(chan, r->provider_id);
			if (provider == NULL)
				continue;
			if (!eventlog_subscriber_wants(subscriber, provider,
			    &sub_level, &sub_keywords))
				continue;
			if ((enum eventlog_level)r->level > sub_level ||
			    (r->keywords & sub_keywords) == 0)
				continue;
			hdr.event_length = (uint16_t)(sizeof(hdr) +
			    r->payload_len);
			hdr.cpu = r->cpu;
			hdr.provider_id = provider->provider_id;
			/* Callback path doesn't use RESERVED as a
			 * merge-source index; zero per the wire's rule. */
			hdr.RESERVED = 0;
			hdr.timestamp = r->timestamp_us;
			hdr.session_id = r->session_id;
			hdr.event_id = r->event_id;
			hdr.thread_id = r->thread_id;
			iov.iov_base = (void *)(uintptr_t)(r + 1);
			iov.iov_len = r->payload_len;
			eventlog_subscriber_write_event_callback(subscriber,
			    provider, r->session_id, &hdr, &iov, 1,
			    r->payload_len);
		}
		return;
	}

	/* Device subscriber without a user-stream pool can't buffer these. */
	if (subscriber->u.device.user_stream_cap == 0) {
		atomic_add_long(&subscriber->user_dropped_late, count);
		return;
	}

	mtx_lock(&subscriber->u.device.user_lock);
	off = 0;
	for (i = 0; i < count; i++) {
		const struct eventlog_push_record *r =
		    (const struct eventlog_push_record *)(data + off);
		struct eventlog_event_header hdr;
		struct iovec iov;

		off += sizeof(*r) + r->payload_len;

		provider = eventlog_channel_lookup(chan, r->provider_id);
		if (provider == NULL)
			continue;
		if (!eventlog_subscriber_wants(subscriber, provider,
		    &sub_level, &sub_keywords))
			continue;
		if ((enum eventlog_level)r->level > sub_level ||
		    (r->keywords & sub_keywords) == 0)
			continue;

		us = eventlog_user_stream_get(subscriber, chan->channel_id,
		    stream_id, now);
		if (us == NULL) {
			atomic_add_long(&subscriber->user_dropped_late, 1);
			continue;
		}
		if (ws_promise > us->ws)
			us->ws = ws_promise;
		us->last_push_us = now;

		if (!us->armed && r->timestamp_us < us->join_wc) {
			atomic_add_long(&subscriber->user_dropped_prejoin, 1);
			continue;
		}
		if (r->timestamp_us < us->last_ts) {
			/* Would violate this source's sorted invariant. */
			atomic_add_long(&subscriber->user_dropped_late, 1);
			continue;
		}

		vid = subscriber->u.device.maxcpu + (uint16_t)(us -
		    subscriber->u.device.user_streams);
		hdr.event_length = (uint16_t)(sizeof(hdr) + r->payload_len);
		hdr.cpu = r->cpu;
		hdr.provider_id = provider->provider_id;
		hdr.RESERVED = 0;
		hdr.timestamp = r->timestamp_us;
		hdr.session_id = r->session_id;
		hdr.event_id = r->event_id;
		hdr.thread_id = r->thread_id;
		iov.iov_base = (void *)(uintptr_t)(r + 1);
		iov.iov_len = r->payload_len;
		eventlog_subscriber_write_event_device(subscriber, provider,
		    r->session_id, vid, &hdr, &iov, 1, r->payload_len);
		us->last_ts = r->timestamp_us;
		wrote = true;
	}
	mtx_unlock(&subscriber->u.device.user_lock);

	/* Nudge a blocked reader so it re-evaluates the boundary. */
	if (wrote &&
	    atomic_cmpset_32(&subscriber->u.device.reader_waiting, 1, 0))
		wakeup(subscriber);
}

/*
 * Validate and route a batch of packed user-space provider records (from the
 * submission ring or a PUSH_DUMP ioctl) already copied into kernel memory.
 * The record count is derived by walking the byte stream.  Returns 0 on
 * success or an errno; events may still be selectively dropped per
 * subscriber.
 */
static int
eventlog_user_push(struct eventlog_user_channel *chan, uint16_t stream_id,
    uint64_t watermark_us, uint32_t bytes, const uint8_t *data,
    uint64_t target_subscriber_id)
{
	struct eventlog_subscriber *subscriber;
	struct bintime bt;
	uint64_t now, ws_promise, prev_ts = 0, batch_max = 0;
	uint32_t off, count;

	if (bytes == 0)
		return (0);

	binuptime(&bt);
	now = bintime2us(&bt);

	/*
	 * Validate the batch: every record fits, names a provider registered
	 * on this channel, timestamps are non-decreasing, levels and ids are
	 * sane, and the records exactly fill `bytes`. Reject reserved
	 * framework event ids so user space can't forge session lifecycle
	 * markers.
	 */
	off = 0;
	count = 0;
	while (off < bytes) {
		const struct eventlog_push_record *r;

		if (off + sizeof(*r) > bytes)
			return (EINVAL);
		r = (const struct eventlog_push_record *)(data + off);
		if (r->level > EVENTLOG_LEVEL_TRACE)
			return (EINVAL);
		if (eventlog_channel_lookup(chan, r->provider_id) == NULL)
			return (EINVAL);
		if (r->event_id == EVENTLOG_SESSION_CREATE_ID ||
		    r->event_id == EVENTLOG_SESSION_END_ID ||
		    r->event_id == EVENTLOG_DUMP_COMPLETE_ID ||
		    r->event_id == EVENTLOG_PROVIDER_INFO_ID ||
		    r->event_id == EVENTLOG_PROVIDER_BLOB_ID)
			return (EINVAL);
		if ((size_t)sizeof(struct eventlog_event_header) +
		    r->payload_len > UINT16_MAX)
			return (EINVAL);
		if (off + sizeof(*r) + r->payload_len > bytes)
			return (EINVAL);
		if (r->timestamp_us < prev_ts)
			return (EINVAL); /* not non-decreasing */
		/*
		 * A record far in the future would hold its stream slot
		 * forever, and the merge heap reserves the top values as
		 * sentinels.
		 */
		if (r->timestamp_us > now + EVENTLOG_USER_MAX_FUTURE_US)
			return (EINVAL);
		prev_ts = r->timestamp_us;
		if (r->timestamp_us > batch_max)
			batch_max = r->timestamp_us;
		off += sizeof(*r) + r->payload_len;
		count++;
	}
	if (off != bytes)
		return (EINVAL);

	/*
	 * Clamp the declared watermark so a producer can neither claim to
	 * be ahead of the clock nor behind the data it just delivered.
	 */
	ws_promise = watermark_us;
	if (ws_promise > now)
		ws_promise = now;
	if (ws_promise < batch_max)
		ws_promise = batch_max;

	mtx_lock(&chan->push_lock);
	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_FOREACH(subscriber, &evl.subscribers, link) {
		/*
		 * target_subscriber_id != 0 (a PUSH_DUMP state replay) routes
		 * only to the consumer that requested the dump, so others do
		 * not receive duplicate state.
		 */
		if (target_subscriber_id != 0 &&
		    subscriber->subscriber_id != target_subscriber_id)
			continue;
		eventlog_user_push_to_subscriber(subscriber, chan,
		    stream_id, ws_promise, data, bytes, count, now);
	}
	mtx_unlock(&evl.subscribers_mtx);
	mtx_unlock(&chan->push_lock);
	return (0);
}

/*
 * Set or clear a EVENTLOG_RING_F_* hint bit in every ring header on this
 * channel.  The word is kernel-owned but mmap-visible to the producer, which
 * reads it with a plain load to decide whether an EVENTLOG_IOCTL_KICK is
 * worthwhile.  No-op if no ring has been set up yet.
 */
static void
eventlog_channel_ring_flag(struct eventlog_user_channel *chan, uint32_t bit,
    bool on)
{
	u_int i;

	mtx_lock(&chan->drain_lock);
	for (i = 0; i < chan->nrings; i++) {
		struct eventlog_ring_hdr *hdr = chan->rings[i].kva;

		if (hdr == NULL)
			continue;
		if (on)
			atomic_set_32(&hdr->flags, bit);
		else
			atomic_clear_32(&hdr->flags, bit);
	}
	mtx_unlock(&chan->drain_lock);
}

/*
 * Publish whether any subscriber consumes a provider on this channel.  The
 * producer gates its high-water drain kick on this so a producer with no
 * listener stays zero-syscall instead of kicking drains that only discard.
 */
void
eventlog_channel_publish_consumer(struct eventlog_user_channel *chan)
{
	bool present = false;
	u_int i, n;

	n = atomic_load_acq_int(&chan->nproviders);
	for (i = 0; i < n; i++) {
		if (chan->providers[i] != NULL &&
		    chan->providers[i]->has_subscribers) {
			present = true;
			break;
		}
	}
	eventlog_channel_ring_flag(chan, EVENTLOG_RING_F_CONSUMER_PRESENT,
	    present);
}

/*
 * A device reader is about to block waiting for data.  On the 0->1 edge, mark
 * every live producer ring NEED_WAKEUP so the next published record triggers a
 * kick instead of waiting for the periodic drain poll.  Coarse on purpose: a
 * kick that finds nothing to drain is a cheap no-op.
 */
void
eventlog_reader_block_enter(void)
{
	struct eventlog_user_channel *chan;

	mtx_lock(&evl.user_channels_lock);
	if (evl.blocked_readers++ == 0) {
		LIST_FOREACH(chan, &evl.user_channels, link)
			eventlog_channel_ring_flag(chan,
			    EVENTLOG_RING_F_NEED_WAKEUP, true);
	}
	mtx_unlock(&evl.user_channels_lock);
}

/* The matching wake-up: clear NEED_WAKEUP once the last reader stops waiting. */
void
eventlog_reader_block_exit(void)
{
	struct eventlog_user_channel *chan;

	mtx_lock(&evl.user_channels_lock);
	if (--evl.blocked_readers == 0) {
		LIST_FOREACH(chan, &evl.user_channels, link)
			eventlog_channel_ring_flag(chan,
			    EVENTLOG_RING_F_NEED_WAKEUP, false);
	}
	mtx_unlock(&evl.user_channels_lock);
}

/*
 * Drain one submission ring: snapshot [tail, head) into the channel's
 * private bounce buffer (defeating TOCTOU against a hostile producer), then
 * validate + fan out via eventlog_user_push and publish the new tail.  A
 * garbage/overrun head can never make the kernel read past the ring; such a
 * batch is discarded wholesale and tail resynced to head so a buggy producer
 * cannot wedge its own ring forever.  Caller holds drain_lock.
 */
static void
eventlog_drain_one_ring(struct eventlog_user_channel *chan,
    struct eventlog_user_ring *ring)
{
	struct eventlog_ring_hdr *hdr;
	const uint8_t *ringdata;
	uint64_t head, tail, watermark;
	uint32_t size, mask, navail, t, n1;
	uint16_t stream_id;

	hdr = (struct eventlog_ring_hdr *)ring->kva;
	if (hdr == NULL)
		return;
	size = ring->size;
	mask = size - 1;
	/*
	 * Use kernel-cached data_off / stream_id, never hdr fields: the
	 * producer maps the header read/write and could scribble them to
	 * steer ringdata OOB or demux into another stream.
	 */
	ringdata = (const uint8_t *)ring->kva + ring->data_off;

	tail = hdr->tail;			/* kernel-owned */
	head = atomic_load_acq_64(&hdr->head);	/* published by the producer */
	if (head == tail)
		return;

	navail = (uint32_t)(head - tail);
	if ((head - tail) > (uint64_t)size) {
		/*
		 * Producer overran the ring or head is garbage: we cannot
		 * trust the bytes.  Discard everything and resync.
		 */
		atomic_store_rel_64(&hdr->tail, head);
		return;
	}

	/* Snapshot the linear stream, splitting at the physical wrap. */
	t = (uint32_t)(tail & mask);
	n1 = size - t;
	if (n1 > navail)
		n1 = navail;
	memcpy(chan->drain_buf, ringdata + t, n1);
	if (navail > n1)
		memcpy(chan->drain_buf + n1, ringdata, navail - n1);

	stream_id = ring->stream_id;
	watermark = atomic_load_acq_64(&hdr->watermark_us);

	/*
	 * Fan the snapshot out to all current subscribers.  Whether it
	 * validates or not, we have consumed these bytes from the ring, so
	 * advance tail to the snapshotted head (a later drain handles records
	 * the producer published after our load).
	 */
	(void)eventlog_user_push(chan, stream_id, watermark, navail,
	    chan->drain_buf, 0);
	atomic_store_rel_64(&hdr->tail, head);
}

/*
 * Drain every submission ring on this channel.  KICK and the subscriber
 * read path both come through here, so one ioctl/read consumes the whole fd.
 */
static void
eventlog_drain_channel(struct eventlog_user_channel *chan)
{
	u_int i;

	if (chan->nrings == 0 || chan->closing)
		return;

	mtx_lock(&chan->drain_lock);
	for (i = 0; i < chan->nrings; i++)
		eventlog_drain_one_ring(chan, &chan->rings[i]);
	mtx_unlock(&chan->drain_lock);
}

/*
 * Drain every user-space submission ring, fanning each producer's records
 * out to all subscribers.  Called from the subscriber read path; a global
 * throttle collapses the stampede when many subscribers read at once (a
 * single recent drain has already delivered to every subscriber).  The walk
 * holds a refcount on the current and next channel so a concurrent fd close
 * cannot free a channel out from under us.
 */
void
eventlog_drain_user_channels(void)
{
	static volatile uint64_t last_drain_us;
	struct eventlog_user_channel *chan, *next;
	struct bintime bt;
	uint64_t now, last;

	if (LIST_EMPTY(&evl.user_channels))
		return;

	binuptime(&bt);
	now = bintime2us(&bt);
	last = atomic_load_acq_64(&last_drain_us);
	if (now - last < EVENTLOG_DRAIN_THROTTLE_US)
		return;
	atomic_store_rel_64(&last_drain_us, now);

	mtx_lock(&evl.user_channels_lock);
	chan = LIST_FIRST(&evl.user_channels);
	if (chan != NULL)
		chan->refs++;
	while (chan != NULL) {
		mtx_unlock(&evl.user_channels_lock);

		eventlog_drain_channel(chan);

		mtx_lock(&evl.user_channels_lock);
		next = LIST_NEXT(chan, link);
		if (next != NULL)
			next->refs++;
		if (--chan->refs == 0 && chan->closing)
			wakeup(chan);
		chan = next;
	}
	mtx_unlock(&evl.user_channels_lock);
}

/*
 * Stop drains against a channel and unlink it from the global list: mark it
 * closing so no new drain starts, wait for any in-flight drain to drop its
 * ref, then remove it.  Called from the fd teardown path before the ring and
 * locks are freed.
 */
static void
eventlog_user_channel_unlist_wait(struct eventlog_user_channel *chan)
{
	if (!chan->listed)
		return;
	mtx_lock(&evl.user_channels_lock);
	chan->closing = true;
	while (chan->refs > 0)
		msleep(chan, &evl.user_channels_lock, PWAIT, "evchdrn", 0);
	LIST_REMOVE(chan, link);
	chan->listed = false;
	mtx_unlock(&evl.user_channels_lock);
}

/*
 * Append a control event to a channel's queue and wake its background
 * thread (if any).  Best-effort: returns an errno (and enqueues nothing) if
 * the channel is tearing down or memory is short, in which case the caller
 * unwinds any state it staged for the event.
 */
int
eventlog_channel_enqueue_control(struct eventlog_user_channel *chan,
    uint16_t type, uint16_t provider_id, int32_t value,
    uint64_t subscriber_id)
{
	struct eventlog_control_entry *ce;

	ce = malloc(sizeof(*ce), M_EVENTLOG, M_NOWAIT | M_ZERO);
	if (ce == NULL)
		return (ENOMEM);
	ce->ev.type = type;
	ce->ev.provider_id = provider_id;
	ce->ev.value = value;
	ce->ev.subscriber_id = subscriber_id;

	mtx_lock(&chan->ctrl_lock);
	if (chan->ctrl_closing) {
		mtx_unlock(&chan->ctrl_lock);
		free(ce, M_EVENTLOG);
		return (ESHUTDOWN);
	}
	TAILQ_INSERT_TAIL(&chan->ctrl_q, ce, link);
	if (chan->ctrl_waiters > 0)
		wakeup(&chan->ctrl_q);
	mtx_unlock(&chan->ctrl_lock);
	return (0);
}

/*
 * Register an outstanding state-dump request against `subscriber` and post a
 * DUMP_REQUEST to the user-space provider's channel.  The dump_pending
 * reference is released by the producer's DUMP_DONE, by channel teardown, or
 * by subscriber teardown.  Best-effort: if the request can't be delivered,
 * the reference is unwound here so a draining subscriber never stalls.
 */
void
eventlog_user_dump_request(struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider)
{
	struct eventlog_user_channel *chan = provider->chan;
	struct eventlog_user_dump *ud;

	if (chan == NULL)
		return;

	ud = malloc(sizeof(*ud), M_EVENTLOG, M_NOWAIT | M_ZERO);
	if (ud == NULL)
		return;
	ud->chan = chan;
	ud->provider_id = provider->provider_id;

	mtx_lock(&subscriber->dump_pending_mtx);
	subscriber->dump_pending++;
	TAILQ_INSERT_TAIL(&subscriber->user_dumps, ud, link);
	mtx_unlock(&subscriber->dump_pending_mtx);

	if (eventlog_channel_enqueue_control(chan, EVENTLOG_CONTROL_DUMP_REQUEST,
	    provider->provider_id, 0, subscriber->subscriber_id) != 0) {
		mtx_lock(&subscriber->dump_pending_mtx);
		TAILQ_REMOVE(&subscriber->user_dumps, ud, link);
		if (subscriber->dump_pending > 0 &&
		    --subscriber->dump_pending == 0)
			cv_broadcast(&subscriber->dump_pending_cv);
		mtx_unlock(&subscriber->dump_pending_mtx);
		free(ud, M_EVENTLOG);
	}
}

/*
 * A producer signalled it finished replaying state for (subscriber_id,
 * provider_id).  Synthesise DUMP_COMPLETE for that subscriber and release
 * the outstanding dump.  No-op if the subscriber is gone or the request was
 * already cancelled (e.g. by teardown), so a late/duplicate DUMP_DONE is
 * harmless.
 */
static void
eventlog_user_dump_done(struct eventlog_user_channel *chan,
    uint64_t subscriber_id, uint16_t provider_id)
{
	struct eventlog_subscriber *s, *target = NULL;
	struct eventlog_provider *provider;
	struct eventlog_user_dump *ud, *match = NULL;

	provider = eventlog_channel_lookup(chan, provider_id);
	if (provider == NULL)
		return;

	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_FOREACH(s, &evl.subscribers, link) {
		if (s->subscriber_id == subscriber_id) {
			target = s;
			break;
		}
	}
	if (target != NULL) {
		mtx_lock(&target->dump_pending_mtx);
		TAILQ_FOREACH(ud, &target->user_dumps, link) {
			if (ud->chan == chan && ud->provider_id == provider_id) {
				match = ud;
				break;
			}
		}
		if (match != NULL) {
			TAILQ_REMOVE(&target->user_dumps, match, link);
			if (target->dump_pending > 0 &&
			    --target->dump_pending == 0)
				cv_broadcast(&target->dump_pending_cv);
		}
		mtx_unlock(&target->dump_pending_mtx);
		if (match != NULL)
			eventlog_emit_dump_complete(provider, target);
	}
	mtx_unlock(&evl.subscribers_mtx);

	free(match, M_EVENTLOG);
}

/*
 * Device operations
 */

/*
 * Allocate the per-provider enablement page: an OBJT_PHYS VM object the
 * provider process maps read/write at offset 0, plus a permanent kernel
 * mapping (enable_kva) the framework writes through.  Best effort: on
 * failure the provider works without the cheap mmap gate (the library
 * falls back to always-enabled and the kernel still filters on push).
 */
static int
eventlog_user_enable_alloc(struct eventlog_user_channel *chan)
{
	vm_page_t m;
	void *kva;
	vm_object_t obj;

	kva = kva_alloc(PAGE_SIZE);
	if (kva == NULL)
		return (ENOMEM);
	obj = vm_pager_allocate(OBJT_PHYS, 0, PAGE_SIZE,
	    PROT_READ | PROT_WRITE, 0, curthread->td_ucred);
	if (obj == NULL) {
		kva_free(kva, PAGE_SIZE);
		return (ENOMEM);
	}
	VM_OBJECT_WLOCK(obj);
	m = vm_page_grab(obj, 0, VM_ALLOC_ZERO | VM_ALLOC_WIRED);
	vm_page_valid(m);
	vm_page_xunbusy(m);
	pmap_qenter(kva, &m, 1);
	VM_OBJECT_WUNLOCK(obj);

	chan->enable_obj = obj;
	chan->enable_kva = kva;
	return (0);
}

/*
 * Tear down the enablement page.  The caller must guarantee no further
 * kernel writes through provider->user_enable occur (i.e. the provider has
 * already been destroyed and unbound from all subscribers).
 */
static void
eventlog_user_enable_free(struct eventlog_user_channel *chan)
{
	struct pctrie_iter pages;
	vm_page_t m;

	if (chan->enable_kva != NULL) {
		pmap_qremove(chan->enable_kva, 1);
		kva_free(chan->enable_kva, PAGE_SIZE);
		chan->enable_kva = NULL;
	}
	if (chan->enable_obj != NULL) {
		vm_page_iter_limit_init(&pages, chan->enable_obj, 1);
		VM_OBJECT_WLOCK(chan->enable_obj);
		VM_RADIX_FORALL(m, &pages)
			vm_page_unwire_noq(m);
		VM_OBJECT_WUNLOCK(chan->enable_obj);
		vm_object_deallocate(chan->enable_obj);
		chan->enable_obj = NULL;
	}
}

/*
 * Total wired bytes a ring with the given data region occupies (header +
 * data, rounded to whole pages).  Shared by the allocator and the per-uid
 * quota pre-check so both agree on the charge.
 */
static uint32_t
eventlog_ring_total_bytes(uint32_t data_size)
{
	uint32_t data_off;

	data_off = roundup2((uint32_t)sizeof(struct eventlog_ring_hdr),
	    EVENTLOG_RING_CACHELINE);
	return (roundup2(data_off + data_size, (uint32_t)PAGE_SIZE));
}

/*
 * Charge `bytes` of wired ring memory to `uid`, failing with ENOMEM if it
 * would exceed the per-uid ceiling.  Root (uid 0) is trusted and exempt.
 */
static int
eventlog_ring_quota_charge(uid_t uid, uint64_t bytes)
{
	struct eventlog_ring_quota *q, *nq = NULL;
	u_long cap;
	int error = 0;

	if (uid == 0)
		return (0);
again:
	mtx_lock(&evl.ring_quota_lock);
	LIST_FOREACH(q, &evl.ring_quotas, link)
		if (q->uid == uid)
			break;
	if (q == NULL) {
		if (nq == NULL) {
			mtx_unlock(&evl.ring_quota_lock);
			nq = malloc(sizeof(*nq), M_EVENTLOG, M_WAITOK | M_ZERO);
			nq->uid = uid;
			goto again;
		}
		q = nq;
		nq = NULL;
		LIST_INSERT_HEAD(&evl.ring_quotas, q, link);
	}
	cap = eventlog_user_ring_max_per_uid;
	if (q->bytes + bytes > (uint64_t)cap)
		error = ENOMEM;
	else
		q->bytes += bytes;
	mtx_unlock(&evl.ring_quota_lock);
	if (nq != NULL)
		free(nq, M_EVENTLOG);
	return (error);
}

/* Return `bytes` of wired ring memory to `uid`'s accounting (uid 0 exempt). */
void
eventlog_ring_quota_refund(uid_t uid, uint64_t bytes)
{
	struct eventlog_ring_quota *q;

	if (uid == 0 || bytes == 0)
		return;
	mtx_lock(&evl.ring_quota_lock);
	LIST_FOREACH(q, &evl.ring_quotas, link)
		if (q->uid == uid) {
			q->bytes = q->bytes >= bytes ? q->bytes - bytes : 0;
			break;
		}
	mtx_unlock(&evl.ring_quota_lock);
}

/*
 * Grow the channel's drain bounce buffer so it can snapshot a ring of
 * data_size bytes.  malloc is outside drain_lock; the swap is under it so a
 * concurrent drain cannot free the buffer it is copying into.
 */
static void
eventlog_channel_ensure_drain_buf(struct eventlog_user_channel *chan,
    uint32_t data_size)
{
	uint8_t *nb, *old;

	if (data_size <= chan->drain_buf_size)
		return;
	nb = malloc(data_size, M_EVENTLOG, M_WAITOK);
	mtx_lock(&chan->drain_lock);
	if (data_size > chan->drain_buf_size) {
		old = chan->drain_buf;
		chan->drain_buf = nb;
		chan->drain_buf_size = data_size;
		nb = NULL;
	} else
		old = NULL;
	mtx_unlock(&chan->drain_lock);
	free(nb, M_EVENTLOG);
	free(old, M_EVENTLOG);
}

/*
 * Allocate one submission ring: a multi-page OBJT_PHYS object the provider
 * maps read/write at a distinct mmap_offset, plus a permanent kernel mapping
 * of the same pages.  data_size must already be a clamped power of two.
 * stream_id / mmap_offset / uid are filled in by the caller on insert.
 */
static int
eventlog_user_ring_alloc(struct eventlog_user_ring *ring, uint32_t data_size)
{
	struct eventlog_ring_hdr *hdr;
	vm_object_t obj;
	vm_page_t m;
	void *kva;
	uint32_t data_off, total, npages, i;

	data_off = roundup2((uint32_t)sizeof(struct eventlog_ring_hdr),
	    EVENTLOG_RING_CACHELINE);
	total = eventlog_ring_total_bytes(data_size);
	npages = total / PAGE_SIZE;

	kva = kva_alloc(total);
	if (kva == NULL)
		return (ENOMEM);
	obj = vm_pager_allocate(OBJT_PHYS, 0, total, PROT_READ | PROT_WRITE, 0,
	    curthread->td_ucred);
	if (obj == NULL) {
		kva_free(kva, total);
		return (ENOMEM);
	}
	VM_OBJECT_WLOCK(obj);
	for (i = 0; i < npages; i++) {
		m = vm_page_grab(obj, i, VM_ALLOC_ZERO | VM_ALLOC_WIRED);
		vm_page_valid(m);
		vm_page_xunbusy(m);
		pmap_qenter((void *)((char *)kva + (size_t)i * PAGE_SIZE), &m, 1);
	}
	VM_OBJECT_WUNLOCK(obj);

	memset(ring, 0, sizeof(*ring));
	ring->obj = obj;
	ring->kva = kva;
	ring->size = data_size;
	ring->data_off = data_off;
	ring->total = total;

	hdr = (struct eventlog_ring_hdr *)kva;
	hdr->version = EVENTLOG_RING_VERSION;
	hdr->data_size = data_size;
	hdr->data_offset = data_off;
	return (0);
}

/*
 * Tear down one ring's kernel mapping and VM object, refunding its quota.
 */
static void
eventlog_user_ring_release(struct eventlog_user_ring *ring)
{
	struct pctrie_iter pages;
	vm_page_t m;

	if (ring->kva != NULL) {
		pmap_qremove(ring->kva, ring->total / PAGE_SIZE);
		kva_free(ring->kva, ring->total);
		ring->kva = NULL;
	}
	if (ring->obj != NULL) {
		vm_page_iter_limit_init(&pages, ring->obj,
		    ring->total / PAGE_SIZE);
		VM_OBJECT_WLOCK(ring->obj);
		VM_RADIX_FORALL(m, &pages)
			vm_page_unwire_noq(m);
		VM_OBJECT_WUNLOCK(ring->obj);
		vm_object_deallocate(ring->obj);
		ring->obj = NULL;
		eventlog_ring_quota_refund(ring->uid, ring->total);
		ring->total = 0;
	}
}

/*
 * Tear down every submission ring.  The caller must guarantee no drain is in
 * progress (the channel is unlisted and refs has drained to zero).
 */
static void
eventlog_user_ring_free(struct eventlog_user_channel *chan)
{
	u_int i;

	for (i = 0; i < chan->nrings; i++)
		eventlog_user_ring_release(&chan->rings[i]);
	free(chan->rings, M_EVENTLOG);
	chan->rings = NULL;
	chan->nrings = 0;
	free(chan->drain_buf, M_EVENTLOG);
	chan->drain_buf = NULL;
	chan->drain_buf_size = 0;
}

/*
 * Tear down a provider channel when its fd closes.
 */
void
eventlog_channel_destroy(struct eventlog_user_channel *chan)
{
	struct eventlog_subscriber *s;
	struct eventlog_control_entry *ce;
	u_int i;

	/*
	 * Remove the channel from the drain list and wait for any
	 * in-flight drain to finish, so nothing touches the ring or
	 * providers while we tear them down below.
	 */
	eventlog_user_channel_unlist_wait(chan);

	/*
	 * Stop accepting control events and wake any blocked waiter so
	 * a lingering WAIT_CONTROL returns instead of sleeping forever.
	 */
	mtx_lock(&chan->ctrl_lock);
	chan->ctrl_closing = true;
	if (chan->ctrl_waiters > 0)
		wakeup(&chan->ctrl_q);
	mtx_unlock(&chan->ctrl_lock);

	/*
	 * Cancel state-dump requests still owed by this channel so a
	 * draining subscriber is not left waiting on a producer that
	 * has gone away.
	 */
	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_FOREACH(s, &evl.subscribers, link) {
		struct eventlog_user_dump *ud, *udn;

		mtx_lock(&s->dump_pending_mtx);
		TAILQ_FOREACH_SAFE(ud, &s->user_dumps, link, udn) {
			if (ud->chan != chan)
				continue;
			TAILQ_REMOVE(&s->user_dumps, ud, link);
			if (s->dump_pending > 0 &&
			    --s->dump_pending == 0)
				cv_broadcast(&s->dump_pending_cv);
			free(ud, M_EVENTLOG);
		}
		mtx_unlock(&s->dump_pending_mtx);
	}
	mtx_unlock(&evl.subscribers_mtx);

	/*
	 * Destroy every provider first: each unbinds from all
	 * subscribers so no further enablement updates touch its
	 * ->user_enable slot. Only then is it safe to free the shared
	 * page.
	 */
	for (i = 0; i < chan->nproviders; i++)
		eventlog_provider_destroy(chan->providers[i]);
	eventlog_user_enable_free(chan);
	eventlog_user_ring_free(chan);

	/* Free any control events that were never delivered. */
	while ((ce = TAILQ_FIRST(&chan->ctrl_q)) != NULL) {
		TAILQ_REMOVE(&chan->ctrl_q, ce, link);
		free(ce, M_EVENTLOG);
	}
	mtx_destroy(&chan->drain_lock);
	mtx_destroy(&chan->ctrl_lock);
	mtx_destroy(&chan->push_lock);
	free(chan, M_EVENTLOG);
}

/*
 * The user-space provider ioctls, on a fd that is or becomes a provider
 * channel.
 */
int
eventlog_user_ioctl(struct eventlog_cdev_priv *priv, u_long cmd, caddr_t data,
    struct thread *td)
{
	int error;

	switch (IOCBASECMD(cmd)) {
	case IOCBASECMD(EVENTLOG_IOCTL_REGISTER_PROVIDER): {
		struct eventlog_provider_reg_req *req =
		    (struct eventlog_provider_reg_req *)data;
		struct eventlog_provider_config cfg;
		struct eventlog_user_channel *chan;
		struct eventlog_provider *p;
		void *blobcopy = NULL;
		uint32_t blobsize;
		size_t namelen;
		u_int slot;
		uid_t uid;
		int err;

		if (req->flags != 0)
			return (EINVAL);
		namelen = strnlen(req->name, EVENTLOG_PROVIDER_NAME_MAX);
		if (namelen == 0 || namelen >= EVENTLOG_PROVIDER_NAME_MAX)
			return (EINVAL);

		sx_xlock(&priv->lock);
		/* A fd is a subscriber XOR a provider channel. */
		if (priv->kind == EVENTLOG_CDEV_SUBSCRIBER) {
			err = EEXIST;
			goto reg_out;
		}
		if (priv->kind == EVENTLOG_CDEV_PROVIDER &&
		    priv->u.chan->nproviders >= EVENTLOG_USER_PROVIDERS_PER_FD) {
			err = ENOSPC;
			goto reg_out;
		}

		/*
		 * One provider channel per process for non-root callers:
		 * libeventlog already assumes this, so enforce it here to
		 * stop raw syscalls from opening many fds to multiply
		 * registrations.  Root is exempt, like the ring quota below,
		 * so test harnesses can still model many producers as many
		 * fds in one process.
		 */
		if (priv->kind == EVENTLOG_CDEV_NONE &&
		    td->td_ucred->cr_uid != 0) {
			struct eventlog_user_channel *c;
			pid_t pid = td->td_proc->p_pid;
			bool busy = false;

			mtx_lock(&evl.user_channels_lock);
			LIST_FOREACH(c, &evl.user_channels, link) {
				if (!c->closing && c->owner_pid == pid) {
					busy = true;
					break;
				}
			}
			mtx_unlock(&evl.user_channels_lock);
			if (busy) {
				err = EBUSY;
				goto reg_out;
			}
		}

		/*
		 * Optionally copy in the schema decode blob.  The kernel owns
		 * this copy for the provider's lifetime (freed in
		 * eventlog_provider_destroy) so subscribers can fetch it via
		 * GET_DECODE_BLOB after the producer has handed it over.
		 */
		blobsize = req->decode_blob_size;
		if (req->decode_blob == 0)
			blobsize = 0;
		uid = td->td_ucred->cr_uid;
		if (blobsize != 0) {
			if (blobsize > EVENTLOG_USER_DECODE_BLOB_MAX) {
				err = EFBIG;
				goto reg_out;
			}
			blobcopy = malloc(blobsize, M_EVENTLOG, M_WAITOK);
			if (copyin((const void *)(uintptr_t)req->decode_blob,
			    blobcopy, blobsize) != 0) {
				free(blobcopy, M_EVENTLOG);
				err = EFAULT;
				goto reg_out;
			}
			/* Charge against the same per-uid quota as ring
			 * memory, else this is unbounded kernel memory an
			 * unprivileged producer could pin. */
			err = eventlog_ring_quota_charge(uid, blobsize);
			if (err != 0) {
				free(blobcopy, M_EVENTLOG);
				goto reg_out;
			}
		}

		if (atomic_fetchadd_int(&evl.user_providers, 1) >=
		    (uid == 0 ? eventlog_max_user_providers :
		    eventlog_max_user_providers / 2)) {
			atomic_subtract_int(&evl.user_providers, 1);
			eventlog_ring_quota_refund(uid, blobsize);
			free(blobcopy, M_EVENTLOG);
			err = ENOSPC;
			goto reg_out;
		}

		bzero(&cfg, sizeof(cfg));
		cfg.default_enabled = (req->default_enabled != 0) ? 1 : 0;
		cfg.decode_blob = blobcopy;
		cfg.decode_blob_size = blobsize;
		p = eventlog_provider_create(req->name, &cfg);
		if (p == NULL) {
			atomic_subtract_int(&evl.user_providers, 1);
			eventlog_ring_quota_refund(uid, blobsize);
			free(blobcopy, M_EVENTLOG);
			/* Only failure mode is provider_id exhaustion;
			 * ENOSPC is more specific than ENOMEM here. */
			err = ENOSPC;
			goto reg_out;
		}

		/* First registration on this fd creates the channel. */
		if (priv->kind == EVENTLOG_CDEV_NONE) {
			chan = malloc(sizeof(*chan), M_EVENTLOG,
			    M_WAITOK | M_ZERO);
			mtx_init(&chan->push_lock, "eventlog push", NULL,
			    MTX_DEF);
			mtx_init(&chan->ctrl_lock, "eventlog ctrl", NULL,
			    MTX_DEF);
			mtx_init(&chan->drain_lock, "eventlog drain", NULL,
			    MTX_DEF);
			TAILQ_INIT(&chan->ctrl_q);
			/* Best effort: providers still work without the gate. */
			(void)eventlog_user_enable_alloc(chan);
			/*
			 * Publish on the global list so the subscriber read
			 * path can drain this channel's ring once set up.
			 */
			chan->owner_pid = td->td_proc->p_pid;
			mtx_lock(&evl.user_channels_lock);
			chan->channel_id = ++evl.next_channel_id;
			LIST_INSERT_HEAD(&evl.user_channels, chan, link);
			chan->listed = true;
			mtx_unlock(&evl.user_channels_lock);
			priv->u.chan = chan;
			atomic_store_rel_int(&priv->kind,
			    EVENTLOG_CDEV_PROVIDER);
		} else {
			chan = priv->u.chan;
		}

		/*
		 * provider_create copied the blob pointer into the provider and
		 * derived its schema_id; the provider now owns the copy (freed
		 * in eventlog_provider_destroy).  It may have dropped an oversize
		 * blob, but we already bounded blobsize, so ownership is exact.
		 */
		p->decode_blob_owned = (blobcopy != NULL);
		p->blob_charge_uid = uid;
		p->is_userspace = true;
		p->chan = chan;
		chan->expected_cadence_us = req->expected_cadence_us;

		/*
		 * Assign the provider a 16-byte enable slot in the shared page
		 * and publish its current aggregated enablement (deferred
		 * subscribers may already have bound during
		 * eventlog_provider_create()) under sessions_lock, so we order
		 * against concurrent eventlog_update_provider_enablement.
		 */
		slot = chan->nproviders;
		KASSERT(slot < EVENTLOG_USER_PROVIDERS_PER_FD,
		    ("eventlog: provider slot %u out of range", slot));
		if (chan->enable_kva != NULL) {
			struct eventlog_enable_page *ep =
			    &((struct eventlog_enable_page *)
			    chan->enable_kva)[slot];

			mtx_lock(&p->sessions_lock);
			ep->effective_keywords = p->keywords;
			ep->effective_level = (uint32_t)p->level;
			ep->generation = 1;
			p->user_enable = ep;
			mtx_unlock(&p->sessions_lock);
		}
		chan->providers[slot] = p;
		atomic_store_rel_int(&chan->nproviders, slot + 1);

		/*
		 * A deferred subscriber may have bound during create, before
		 * p->chan was set, so the 0->N transition could not post a
		 * control event then.  Surface the current state now; the
		 * producer's first WAIT_CONTROL drains it.
		 */
		if (p->has_subscribers)
			(void)eventlog_channel_enqueue_control(chan,
			    EVENTLOG_CONTROL_SUBSCRIBERS_CHANGED,
			    p->provider_id, 1, 0);

		req->provider_id = p->provider_id;
		req->enable_offset = (uint16_t)(slot *
		    sizeof(struct eventlog_enable_page));
		req->RESERVED = 0;
		err = 0;
reg_out:
		sx_xunlock(&priv->lock);
		return (err);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_SETUP_RING): {
		struct eventlog_ring_setup_req *req =
		    (struct eventlog_ring_setup_req *)data;
		struct eventlog_user_channel *chan;
		struct eventlog_user_ring tmp;
		struct eventlog_ring_hdr *hdr;
		uint32_t sz;
		u_int idx;
		uid_t uid;

		chan = eventlog_priv_chan(priv);
		if (chan == NULL)
			return (EINVAL);
		if (req->flags != 0)
			return (EINVAL);
		if (chan->nrings >= EVENTLOG_USER_RINGS_MAX)
			return (ENOSPC);

		sz = req->size != 0 ? req->size : EVENTLOG_RING_SIZE_DEFAULT;
		if (sz < EVENTLOG_RING_SIZE_MIN)
			sz = EVENTLOG_RING_SIZE_MIN;
		if (!powerof2(sz))
			sz = 1U << fls(sz);	/* round up to a power of two */
		if (sz > EVENTLOG_RING_SIZE_MAX)
			sz = EVENTLOG_RING_SIZE_MAX;

		/*
		 * Charge the wired ring memory to the caller's uid before
		 * allocating so an unprivileged producer cannot pin more than
		 * its per-uid share of kernel memory.
		 */
		uid = td->td_ucred->cr_uid;
		error = eventlog_ring_quota_charge(uid,
		    eventlog_ring_total_bytes(sz));
		if (error != 0)
			return (error);
		error = eventlog_user_ring_alloc(&tmp, sz);
		if (error != 0) {
			eventlog_ring_quota_refund(uid,
			    eventlog_ring_total_bytes(sz));
			return (error);
		}
		tmp.uid = uid;
		eventlog_channel_ensure_drain_buf(chan, sz);

		mtx_lock(&chan->drain_lock);
		if (chan->rings == NULL) {
			chan->rings = mallocarray(EVENTLOG_USER_RINGS_MAX,
			    sizeof(*chan->rings), M_EVENTLOG,
			    M_NOWAIT | M_ZERO);
			if (chan->rings == NULL) {
				mtx_unlock(&chan->drain_lock);
				eventlog_user_ring_release(&tmp);
				return (ENOMEM);
			}
		}
		if (chan->nrings >= EVENTLOG_USER_RINGS_MAX) {
			mtx_unlock(&chan->drain_lock);
			eventlog_user_ring_release(&tmp);
			return (ENOSPC);
		}
		idx = chan->nrings;
		tmp.stream_id = (uint16_t)idx;
		if (idx >= EVENTLOG_DUMP_STREAM_ID)
			tmp.stream_id++;
		tmp.mmap_offset = EVENTLOG_RING_MMAP_OFFSET +
		    (uint64_t)idx * EVENTLOG_RING_MMAP_STRIDE;
		hdr = (struct eventlog_ring_hdr *)tmp.kva;
		hdr->stream_id = tmp.stream_id;
		chan->rings[idx] = tmp;
		chan->nrings++;
		mtx_unlock(&chan->drain_lock);
		/*
		 * Seed the kernel-owned wakeup hints now that the ring exists:
		 * subscribers may already be bound (deferred at register time)
		 * and a reader may already be blocked.
		 */
		eventlog_channel_publish_consumer(chan);
		mtx_lock(&evl.user_channels_lock);
		if (evl.blocked_readers > 0)
			eventlog_channel_ring_flag(chan,
			    EVENTLOG_RING_F_NEED_WAKEUP, true);
		mtx_unlock(&evl.user_channels_lock);
		req->size = tmp.size;
		req->flags = 0;
		req->mmap_offset = tmp.mmap_offset;
		req->mmap_size = tmp.total;
		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_KICK): {
		struct eventlog_user_channel *chan;

		chan = eventlog_priv_chan(priv);
		if (chan == NULL)
			return (EINVAL);
		/*
		 * Producer-requested drain: snapshot this fd's rings now and
		 * wake any blocked subscriber, shortcutting the periodic poll
		 * for a latency-sensitive or near-full producer.  libeventlog
		 * issues this only when a ring's flags warrant it, so the
		 * steady state stays syscall-free.
		 */
		eventlog_drain_channel(chan);
		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_REPORT_STATS_BASE): {
		size_t base_size = __builtin_offsetof(
		    struct eventlog_report_stats_req, stats);
		u_int ioctl_len = IOCPARM_LEN(cmd);
		struct eventlog_report_stats_req *req =
		    (struct eventlog_report_stats_req *)data;
		struct eventlog_user_channel *chan;
		struct eventlog_provider *p;
		uint32_t k;

		chan = eventlog_priv_chan(priv);
		if (chan == NULL)
			return (EINVAL);
		if (ioctl_len < base_size ||
		    (size_t)ioctl_len < base_size + (size_t)req->count *
		    sizeof(struct eventlog_provider_stat))
			return (EINVAL);

		/*
		 * Fold each provider's delta-since-last-report into the shared
		 * stats counters.  created is monotonic (ignore any decrease);
		 * active/enabled are gauges and may move either way.
		 */
		for (k = 0; k < req->count; k++) {
			struct eventlog_provider_stat *ps = &req->stats[k];
			int64_t d;

			p = eventlog_channel_lookup(chan, ps->provider_id);
			if (p == NULL || p->stats == NULL)
				continue;
			d = (int64_t)(ps->sessions_created -
			    p->reported_created);
			if (d > 0)
				counter_u64_add(p->stats->sessions_created, d);
			d = (int64_t)(ps->sessions_active - p->reported_active);
			if (d != 0)
				counter_u64_add(p->stats->sessions_active, d);
			d = (int64_t)(ps->sessions_enabled -
			    p->reported_enabled);
			if (d != 0)
				counter_u64_add(p->stats->sessions_enabled, d);
			p->reported_created = ps->sessions_created;
			p->reported_active = ps->sessions_active;
			p->reported_enabled = ps->sessions_enabled;
		}
		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_PUSH_DUMP_BASE): {
		size_t base_size =
		    __builtin_offsetof(struct eventlog_push_dump_req, data);
		u_int ioctl_len = IOCPARM_LEN(cmd);
		struct eventlog_push_dump_req *req =
		    (struct eventlog_push_dump_req *)data;
		struct eventlog_user_channel *chan;

		chan = eventlog_priv_chan(priv);
		if (chan == NULL)
			return (EINVAL);
		if (req->subscriber_id == 0)
			return (EINVAL);
		if (ioctl_len < base_size ||
		    (size_t)ioctl_len < base_size + req->bytes)
			return (EINVAL);
		return (eventlog_user_push(chan, req->stream_id,
		    req->watermark_us, req->bytes, req->data,
		    req->subscriber_id));
	}

	case IOCBASECMD(EVENTLOG_IOCTL_DUMP_DONE): {
		struct eventlog_dump_done_req *req =
		    (struct eventlog_dump_done_req *)data;
		struct eventlog_user_channel *chan;

		chan = eventlog_priv_chan(priv);
		if (chan == NULL)
			return (EINVAL);
		if (IOCPARM_LEN(cmd) < sizeof(*req) || req->subscriber_id == 0)
			return (EINVAL);
		eventlog_user_dump_done(chan, req->subscriber_id,
		    req->provider_id);
		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_WAIT_CONTROL_BASE): {
		size_t base = __builtin_offsetof(
		    struct eventlog_wait_control_req, events);
		u_int ioctl_len = IOCPARM_LEN(cmd);
		struct eventlog_wait_control_req *req =
		    (struct eventlog_wait_control_req *)data;
		struct eventlog_user_channel *chan;
		struct eventlog_control_entry *ce;
		uint64_t timeout_us;
		uint32_t capacity, n = 0;
		int werr = 0;

		chan = eventlog_priv_chan(priv);
		if (chan == NULL)
			return (EINVAL);
		if (ioctl_len < base)
			return (EINVAL);
		capacity = req->count;
		if (capacity == 0 || (size_t)ioctl_len < base +
		    (size_t)capacity * sizeof(struct eventlog_control_event))
			return (EINVAL);
		timeout_us = req->timeout_us;
		/* Bound the sleep so ustosbt() can't overflow. */
		if (timeout_us > 3600ULL * 1000000ULL)
			timeout_us = 3600ULL * 1000000ULL;

		mtx_lock(&chan->ctrl_lock);
		if (TAILQ_EMPTY(&chan->ctrl_q) && !chan->ctrl_closing &&
		    timeout_us > 0) {
			chan->ctrl_waiters++;
			werr = msleep_sbt(&chan->ctrl_q, &chan->ctrl_lock,
			    PCATCH, "evlctl", ustosbt(timeout_us), 0, 0);
			chan->ctrl_waiters--;
		}
		while (n < capacity &&
		    (ce = TAILQ_FIRST(&chan->ctrl_q)) != NULL) {
			TAILQ_REMOVE(&chan->ctrl_q, ce, link);
			req->events[n++] = ce->ev;
			free(ce, M_EVENTLOG);
		}
		mtx_unlock(&chan->ctrl_lock);

		req->count = n;
		/* Timeout is success; surface a real interrupt only if we
		 * collected nothing, so the producer can re-arm or exit. */
		if (werr == EWOULDBLOCK)
			werr = 0;
		return (n > 0 ? 0 : werr);
	}

	default:
		return (ENOTTY);
	}
}
