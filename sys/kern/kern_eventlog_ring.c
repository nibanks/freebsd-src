/*-
 * Copyright (c) 2026 Netflix, Inc.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * MEMORY ACCESS AND SYNCHRONIZATION MODEL
 * =======================================
 * Per-CPU single-producer / single-consumer (SPSC) ring buffer: one ring
 * per CPU with two independent byte cursors, head (producer) and tail
 * (consumer), that increase monotonically mod 2^32.  The physical slot for
 * a cursor is (cursor & buffer_mask); buffer_size is a power of two.
 * (head - tail) is the number of bytes held (0 == empty, buffer_size ==
 * full) -- unambiguous because the cursors are monotonic, not wrapped.
 *
 * Concurrency: exactly one producer per CPU and one consumer.  The write
 * path enters via smr_enter() (critical_enter()), which disables preemption
 * and pins the writer to one CPU; the subsystem does not support re-entrant
 * logging on a CPU (a nested eventlog_event_write() would recurse into
 * smr_enter()).  So head has a single writer (the producer) and tail has a
 * single writer (the reader).  Because each cursor has exactly one writer,
 * publication needs only word-sized release stores and acquire loads -- no
 * CAS, no read-modify-write, no 64-bit atomic, and no lock, on every
 * architecture.  head and tail live on separate cache lines, so the
 * producer and consumer never write-share a line.
 *
 * Writer:
 *   (1) Load head (own copy) and acquire-load tail; used = head - tail.
 *   (2) If the record would straddle the physical end, plan to skip the
 *       remaining tail bytes (a PAD record when a header fits, else an
 *       implicit sub-header gap) and place the record at offset 0.
 *   (3) If used + reservation > buffer_size, drop.  Writers NEVER block or
 *       spin on the reader.
 *   (4) memcpy the header + payload at the slot, then publish with a single
 *       release store of the new head.  The reader observes either the old
 *       head (no new data) or the new head (record fully written).
 *
 * Reader (single consumer): acquire-load head; walk complete records from
 * tail in timestamp order (merged across CPUs), copying them out and
 * advancing tail with a release store.  A leading wrap PAD (or sub-header
 * end gap) is skipped by advancing tail to the next buffer boundary.  No
 * swap, no drain handshake: draining is simply tail catching up to head.
 *
 * The cross-CPU timestamp merge (min-heap + epoch/resweep) operates above
 * this layer and is independent of the per-CPU ring mechanics.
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
#include <sys/fcntl.h>
#include <sys/uio.h>
#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/eventlog_var.h>

/* Forward declarations */
static bool eventlog_read_merged(struct eventlog_subscriber *subscriber,
    struct uio *uio, uint64_t read_timestamp);
static void eventlog_copy_events_from_cpu(
    struct eventlog_subscriber *subscriber,
    struct eventlog_percpu_buffer *pcpu_buf, struct uio *uio,
    uint64_t max_timestamp, uint64_t *next_timestamp_out,
    bool *uio_out_of_space_out, bool *announcements_only);

/*
 * Reader-only: advance tail past a leading wrap pad (a zero-length header,
 * or a sub-header gap at the physical end left when a record could not fit).
 * After this returns, the ring is either empty (head == tail) or tail
 * points at a real event that does not straddle the buffer end.  At most
 * one pad sits in [tail, head): the writer never pads at offset 0.
 *
 * Returns the acquire-loaded head observed for this skip, so callers that
 * need head do not have to load it again.
 */
static EVENTLOG_INLINING uint32_t
eventlog_ring_skip_pad(struct eventlog_percpu_buffer *pcpu_buf)
{
	uint32_t size = pcpu_buf->buffer_size;
	uint32_t mask = pcpu_buf->buffer_mask;
	uint32_t head = atomic_load_acq_32(&pcpu_buf->head);
	uint32_t tail = pcpu_buf->tail;
	uint32_t offset = tail & mask;
	struct eventlog_event_header hdr;

	if (head == tail)
		return (head);
	if (size - offset < sizeof(hdr))
		atomic_store_rel_32(&pcpu_buf->tail, tail + (size - offset));
	else {
		memcpy(&hdr, pcpu_buf->buffer + offset, sizeof(hdr));
		if (hdr.event_length == 0)
			atomic_store_rel_32(&pcpu_buf->tail,
			    tail + (size - offset));
	}
	return (head);
}

/*
 * INVARIANTS validation: walk the committed region [tail, head) and verify
 * every record parses cleanly -- valid length, no straddle of the physical
 * end, wrap pads/sub-header gaps accounted for -- and that the walk lands
 * exactly on head.  O(bytes held), so INVARIANTS-only.
 */
#ifdef INVARIANTS
static inline void
eventlog_validate_ring(struct eventlog_percpu_buffer *pcpu, int line)
{
	uint32_t size = pcpu->buffer_size;
	uint32_t mask = pcpu->buffer_mask;
	uint32_t head = atomic_load_acq_32(&pcpu->head);
	uint32_t tail = pcpu->tail;
	uint32_t pos = tail;
	struct eventlog_event_header hdr;

	KASSERT((head - tail) <= size,
	    ("eventlog_validate_ring: used %u > size %u (line %d)",
	    head - tail, size, line));

	while (pos != head) {
		uint32_t offset = pos & mask;
		uint32_t remain = head - pos;

		if (size - offset < sizeof(hdr)) {
			/* Sub-header end gap == implicit wrap. */
			KASSERT((size - offset) <= remain,
			    ("eventlog_validate_ring: gap %u > remain %u (line %d)",
			    size - offset, remain, line));
			pos += (size - offset);
			continue;
		}
		memcpy(&hdr, pcpu->buffer + offset, sizeof(hdr));
		if (hdr.event_length == 0) {
			/* Wrap pad extends to the physical end. */
			KASSERT((size - offset) <= remain,
			    ("eventlog_validate_ring: pad %u > remain %u (line %d)",
			    size - offset, remain, line));
			pos += (size - offset);
			continue;
		}
		KASSERT(hdr.event_length >= sizeof(hdr),
		    ("eventlog_validate_ring: bad event_length %u at %u (line %d)",
		    hdr.event_length, offset, line));
		KASSERT(offset + hdr.event_length <= size,
		    ("eventlog_validate_ring: event straddles end at %u len %u (line %d)",
		    offset, hdr.event_length, line));
		KASSERT(hdr.event_length <= remain,
		    ("eventlog_validate_ring: event overruns head at %u len %u (line %d)",
		    offset, hdr.event_length, line));
		pos += hdr.event_length;
	}
	KASSERT(pos == head,
	    ("eventlog_validate_ring: walk ended at %u != head %u (line %d)",
	    pos, head, line));
}
#define EVENTLOG_VALIDATE_READER(pcpu_buf) \
	eventlog_validate_ring((pcpu_buf), __LINE__)
#else
#define EVENTLOG_VALIDATE_READER(pcpu_buf) do { } while (0)
#endif

static inline uint64_t
eventlog_read_timestamp(const void *buf)
{
	return (((const struct eventlog_event_header *)buf)->timestamp);
}

/*
 * Skip any leading wrap pad and report the oldest unread event's timestamp.
 * Returns EVENTLOG_TIMESTAMP_NONE when the ring is empty.
 */
static EVENTLOG_INLINING uint64_t
eventlog_ring_peek(struct eventlog_percpu_buffer *pcpu_buf)
{
	uint32_t head = eventlog_ring_skip_pad(pcpu_buf);
	uint32_t tail = pcpu_buf->tail;

	if (head == tail)
		return (EVENTLOG_TIMESTAMP_NONE);
	return (eventlog_read_timestamp(
	    pcpu_buf->buffer + (tail & pcpu_buf->buffer_mask)));
}

/*
 * Min-heap of CPU indices ordered by next-event timestamp.
 * heap_cpus[0] is the CPU with minimum timestamp when heap_size > 0.
 * Stored as implicit binary heap: parent at i, children at 2*i+1 and 2*i+2.
 */

/*
 * Insert (cpu, timestamp) into the min-heap. O(log n).
 */
static EVENTLOG_INLINING void
eventlog_heap_insert(struct eventlog_subscriber *subscriber, uint16_t cpu,
    uint64_t timestamp)
{
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint16_t *heap_cpus = subscriber->u.device.heap_cpus;
	uint16_t *heap_size = &subscriber->u.device.heap_size;
	size_t i;

	/* Each source is in the heap at most once. */
	KASSERT(*heap_size < subscriber->u.device.total_sources,
	    ("eventlog: heap full inserting source %u", cpu));
	if (__predict_false(*heap_size >= subscriber->u.device.total_sources))
		return;
	timestamps[cpu] = timestamp;

	if (*heap_size == 0) {
		heap_cpus[0] = cpu;
		*heap_size = 1;
		return;
	}

	/* Add at end, bubble up */
	i = (*heap_size)++;
	heap_cpus[i] = cpu;
	while (i > 0) {
		size_t parent = (i - 1) / 2;
		if (timestamps[heap_cpus[parent]] <= timestamps[cpu])
			break;
		heap_cpus[i] = heap_cpus[parent];
		i = parent;
	}
	heap_cpus[i] = cpu;
}

/*
 * Extract the CPU with minimum timestamp from the heap. Caller must ensure
 * heap_size > 0. O(log n).
 */
static inline void
eventlog_heap_extract_min(struct eventlog_subscriber *subscriber)
{
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint16_t *heap_cpus = subscriber->u.device.heap_cpus;
	uint16_t *heap_size = &subscriber->u.device.heap_size;
	uint16_t replaced;
	size_t i, smallest;

	MPASS(*heap_size > 0);

	timestamps[heap_cpus[0]] = EVENTLOG_TIMESTAMP_NONE;

	if (*heap_size == 1) {
		*heap_size = 0;
		return;
	}

	replaced = heap_cpus[--*heap_size];
	heap_cpus[0] = replaced;
	i = 0;

	/* Heapify down */
	while (1) {
		size_t left = 2 * i + 1;
		size_t right = 2 * i + 2;

		smallest = i;
		if (left < *heap_size &&
		    timestamps[heap_cpus[left]] < timestamps[heap_cpus[smallest]])
			smallest = left;
		if (right < *heap_size &&
		    timestamps[heap_cpus[right]] < timestamps[heap_cpus[smallest]])
			smallest = right;

		if (smallest == i)
			break;

		heap_cpus[i] = heap_cpus[smallest];
		i = smallest;
	}
	heap_cpus[i] = replaced;
}

/*
 * Update the root's timestamp (root key increased) and restore heap property.
 * Replaces extract_min + heap_insert when we only need to update the root CPU.
 * Caller must ensure heap_size > 0.
 */
static inline void
eventlog_heap_update_root(struct eventlog_subscriber *subscriber,
    uint64_t new_timestamp)
{
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint16_t *heap_cpus = subscriber->u.device.heap_cpus;
	uint16_t *heap_size = &subscriber->u.device.heap_size;
	uint16_t root_cpu;
	size_t i, smallest;

	MPASS(*heap_size > 0);

	root_cpu = heap_cpus[0];
	timestamps[root_cpu] = new_timestamp;
	i = 0;

	/* Sift down from root */
	while (1) {
		size_t left = 2 * i + 1;
		size_t right = 2 * i + 2;

		smallest = i;
		if (left < *heap_size &&
		    timestamps[heap_cpus[left]] < timestamps[heap_cpus[smallest]])
			smallest = left;
		if (right < *heap_size &&
		    timestamps[heap_cpus[right]] < timestamps[heap_cpus[smallest]])
			smallest = right;

		if (smallest == i)
			break;

		heap_cpus[i] = heap_cpus[smallest];
		i = smallest;
	}
	heap_cpus[i] = root_cpu;
}

/*
 * Return the second-smallest timestamp (for max_timestamp bound), or UINT64_MAX
 * if heap has fewer than 2 elements.
 */
static inline uint64_t
eventlog_heap_second_min_timestamp(struct eventlog_subscriber *subscriber)
{
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint16_t *heap_cpus = subscriber->u.device.heap_cpus;
	uint16_t heap_size = subscriber->u.device.heap_size;

	if (heap_size < 2)
		return (UINT64_MAX);
	if (heap_size == 2)
		return (timestamps[heap_cpus[1]]);
	return (MIN(timestamps[heap_cpus[1]], timestamps[heap_cpus[2]]));
}

/*
 * Global safety ceiling (L_max) on how long a subscriber's merged stream
 * may be held back waiting for a lagging user-space provider.  The
 * steady-state hold-back self-tunes to the slowest live producer's actual
 * lag; this only bounds the pathological case (a slow or dead producer).
 * Beyond this, the laggard's late events are dropped so the stream
 * progresses.  It is NOT the normal operating latency.
 */
static u_long eventlog_max_holdback_us = 500000;	/* 500 ms */
SYSCTL_ULONG(_kern_eventlog, OID_AUTO, max_holdback_us,
    CTLFLAG_RWTUN, &eventlog_max_holdback_us, 0,
    "Max microseconds the merged stream is held back for a lagging "
    "user-space provider before its late events are dropped");

/*
 * Holdback applied to the read epoch boundary: hold back the last N
 * microseconds of "now" before treating anything as safe to deliver, so a
 * CPU whose commit only becomes visible a few microseconds after another
 * CPU's (ordinary cross-CPU clock/commit-visibility skew) still gets
 * discovered before we've delivered past it. That skew is long-tailed
 * rather than a fixed few microseconds; 20us is the smallest value that
 * reliably eliminates it against cross_cpu_merge_order. Relies on elog(1)
 * sizing its buffer for the symbols/process dump-on-subscribe burst (see
 * ELOG_AUTO_BUFFER_SIZE_FOR_DUMP_PROVIDERS in elog.c) to stay free of
 * added drops. Does not address the much larger buffer-backpressure
 * violations under sustained overload, which remain unfixed.
 */
static u_int eventlog_read_watermark_us = 20;
SYSCTL_UINT(_kern_eventlog, OID_AUTO, read_watermark_us, CTLFLAG_RWTUN,
    &eventlog_read_watermark_us, 0,
    "Microseconds of holdback applied to the read epoch boundary to absorb "
    "cross-CPU clock/commit-visibility skew");

/*
 * Read batching.  A blocking read that finds events waits up to
 * read_batch_us before copying them, so a steady trickle doesn't cost one
 * read(2) per event.  A ring reaching an eighth full completes the read at
 * once.  A reader whose previous read filled its buffer, or that dropped
 * events since its previous read, doesn't wait.
 */
static u_int eventlog_read_batch_us = 2000;
SYSCTL_UINT(_kern_eventlog, OID_AUTO, read_batch_us, CTLFLAG_RWTUN,
    &eventlog_read_batch_us, 0,
    "Max microseconds a blocking read waits for more events once some are "
    "available (0 = return at once)");

/*
 * Fold newly-published sources into the merge heap: for each source not
 * already in the heap, insert it by its next-event timestamp, or mark it
 * EVENTLOG_TIMESTAMP_NONE if it has nothing committed.  Sources already in
 * the heap are known to have data and are skipped.
 *
 * Scans real CPUs [0, maxcpu) plus only the live user streams (via the
 * user_active[] permutation), not the full user_stream_cap tail: with the
 * default 1024-stream cap and no user providers attached, that tail is the
 * overwhelming majority of total_sources and is guaranteed inactive.
 * user_stream_active is an acquire load paired with the release store at
 * activation, so the new stream's ring state is visible with the count; a
 * stale-low read merely defers a just-activated stream to the next call,
 * and only the reader thread shrinks the count (reclaim runs under
 * user_lock in this same thread).
 */
static void
eventlog_discover_sources(struct eventlog_subscriber *subscriber)
{
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint16_t maxcpu = subscriber->u.device.maxcpu;
	uint16_t nuser;
	struct eventlog_percpu_buffer *pcpu_buf;
	uint16_t k;
	int src;

	MPASS(subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE);

	nuser = atomic_load_acq_16(&subscriber->u.device.user_stream_active);
	for (k = 0; k < (uint16_t)(maxcpu + nuser); k++) {
		src = (k < maxcpu) ? k :
		    maxcpu + subscriber->u.device.user_active[k - maxcpu];
		if (timestamps[src] < EVENTLOG_TIMESTAMP_SWEPT)
			continue;	/* In heap */
		pcpu_buf = &subscriber->u.device.percpu_buffers[src];
		uint64_t ts = eventlog_ring_peek(pcpu_buf);
		if (ts != EVENTLOG_TIMESTAMP_NONE)
			eventlog_heap_insert(subscriber, (uint16_t)src, ts);
		else
			timestamps[src] = EVENTLOG_TIMESTAMP_NONE;
	}
}

/*
 * Read events from a device subscriber's buffer.
 * Handles both user-space (UIO_USERSPACE) and kernel (UIO_SYSSPACE) uio.
 */
/*
 * Compute the self-tuning emit boundary B for this read.
 *
 * B always starts at now - read_watermark_us, the small fixed holdback
 * that absorbs ordinary cross-CPU clock/commit-visibility skew (see
 * eventlog_event_write_impl()); with no user-provider streams that is
 * the final result.  Each armed user stream additionally lowers B to
 * its watermark (ws); an unarmed (just-joined) stream holds B at its
 * join point until it catches up (see the late-join protocol).  The
 * global ceiling eventlog_max_holdback_us (L_max) floors B at now -
 * L_max so a slow or dead producer can never stall the merged stream
 * indefinitely; past that, its late events are dropped.
 *
 * Also performs liveness eviction and arming as a side effect, so it is
 * called with user_lock held.
 */

static uint64_t
eventlog_compute_boundary(struct eventlog_subscriber *subscriber, uint64_t now)
{
	struct eventlog_user_stream *us;
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint64_t floor, B;
	uint16_t k, slot, src;

	mtx_assert(&subscriber->u.device.user_lock, MA_OWNED);

	/*
	 * Hold back the last read_watermark_us of "now" even with no user
	 * streams: a CPU whose commit only becomes visible a few
	 * microseconds after another CPU's (ordinary cross-CPU clock/
	 * commit-visibility skew) must still be discovered before we
	 * deliver past it, or its event is silently skipped. See
	 * eventlog_event_write_impl()'s timestamp-capture comment.
	 */
	B = (now > eventlog_read_watermark_us) ?
	    now - eventlog_read_watermark_us : 0;

	floor = (now > eventlog_max_holdback_us) ?
	    now - eventlog_max_holdback_us : 0;

	/* Iterate only live streams via the active permutation. */
	k = 0;
	while (k < subscriber->u.device.user_stream_active) {
		slot = subscriber->u.device.user_active[k];
		us = &subscriber->u.device.user_streams[slot];
		src = subscriber->u.device.maxcpu + slot;

		/*
		 * Reclaim a stream that has been idle well past the holdback
		 * ceiling once its source holds no buffered events (so the
		 * merge cannot reference the freed buffers).  This returns its
		 * ring buffers and frees the slot for reuse.  reclaim swaps the
		 * last live entry into position k, so re-examine k.
		 */
		if (now - us->last_push_us > eventlog_user_idle_reclaim_us &&
		    timestamps[src] >= EVENTLOG_TIMESTAMP_SWEPT) {
			eventlog_user_stream_reclaim(subscriber, slot);
			continue;
		}

		/*
		 * Liveness: a stream that has gone quiet past the ceiling is
		 * declared caught-up to the floor so the stream can progress.
		 */
		if (now - us->last_push_us > eventlog_max_holdback_us) {
			us->armed = true;
			if (us->ws < floor)
				us->ws = floor;
		}

		if (!us->armed) {
			/* Hold at the join point until the stream catches up. */
			if (us->join_wc < B)
				B = us->join_wc;
			if (us->ws >= us->join_wc)
				us->armed = true;
		}
		if (us->armed && us->ws < B)
			B = us->ws;
		k++;
	}

	if (B < floor)
		B = floor;
	return (B);
}

/*
 * True if at least one buffered event is at or below the boundary B and
 * therefore emittable now.  The heap root holds the global minimum
 * head timestamp across all sources.
 */
static inline bool
eventlog_have_emittable(struct eventlog_subscriber *subscriber, uint64_t B)
{
	if (subscriber->u.device.heap_size == 0)
		return (false);
	return (subscriber->u.device.cpu_timestamps[
	    subscriber->u.device.heap_cpus[0]] <= B);
}

/* True if any of the subscriber's rings is at least an eighth full. */
static bool
eventlog_rings_high(struct eventlog_subscriber *subscriber)
{
	struct eventlog_percpu_buffer *pcpu_buf;
	uint16_t maxcpu = subscriber->u.device.maxcpu;
	uint16_t nuser, k;
	int src;

	nuser = atomic_load_acq_16(&subscriber->u.device.user_stream_active);
	for (k = 0; k < (uint16_t)(maxcpu + nuser); k++) {
		src = (k < maxcpu) ? k :
		    maxcpu + subscriber->u.device.user_active[k - maxcpu];
		pcpu_buf = &subscriber->u.device.percpu_buffers[src];
		if (pcpu_buf->buffer != NULL &&
		    atomic_load_acq_32(&pcpu_buf->head) - pcpu_buf->tail >=
		    pcpu_buf->buffer_size / 8)
			return (true);
	}
	return (false);
}

/*
 * Events are available: let more accumulate for up to read_batch_us.  A
 * producer that takes a ring to an eighth full wakes us early.
 */
static int
eventlog_read_batch_wait(struct eventlog_subscriber *subscriber)
{
	uint64_t deadline, now, left;
	int error, to;

	deadline = eventlog_now_us() + eventlog_read_batch_us;
	for (;;) {
		if (eventlog_rings_high(subscriber))
			return (0);
		now = eventlog_now_us();
		if (now >= deadline)
			return (0);
		left = deadline - now;
		if (!LIST_EMPTY(&evl.user_channels) &&
		    left > eventlog_user_drain_poll_us)
			left = eventlog_user_drain_poll_us;
		to = (int)howmany(left * (uint64_t)hz, 1000000);
		atomic_store_rel_32(&subscriber->u.device.reader_waiting,
		    EVENTLOG_READER_BATCHING);
		error = tsleep(subscriber, PCATCH, "evtlogbt", MAX(to, 1));
		atomic_store_rel_32(&subscriber->u.device.reader_waiting,
		    EVENTLOG_READER_IDLE);
		if (error != 0 && error != EWOULDBLOCK)
			return (error);
		eventlog_drain_user_channels();
	}
}

int
eventlog_subscriber_read(struct eventlog_subscriber *subscriber,
    struct uio *uio, int flags)
{
	uint64_t now, B;
	ssize_t resid;
	u_long drops;
	int error = 0;
	int tries;
	bool announcements_only;

	MPASS(subscriber != NULL);
	MPASS(subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE);
	MPASS(uio != NULL);

	if (uio->uio_iovcnt != 1 || uio->uio_resid == 0)
		return (EOPNOTSUPP); /* Only one iovec supported */

	/*
	 * A blocking reader retries for up to ~1s total (matched to the old
	 * plain "hz" single sleep) in short increments, so a missed wakeup
	 * costs at most a short nap rather than a full second of
	 * stale-buffer discovery latency.
	 */
	for (tries = 0; ; tries++) {
		bool have_user;
		int to;

		/*
		 * Pull any records producers have published into their
		 * submission rings into subscriber buffers before we look
		 * for emittable events.
		 */
		eventlog_drain_user_channels();

		/* Pick up newly published data, then check if we have
		 * anything to read. */
		eventlog_discover_sources(subscriber);

		now = eventlog_now_us();
		mtx_lock(&subscriber->u.device.user_lock);
		B = eventlog_compute_boundary(subscriber, now);
		mtx_unlock(&subscriber->u.device.user_lock);

		if (eventlog_have_emittable(subscriber, B))
			break;

		have_user = !LIST_EMPTY(&evl.user_channels);

		if ((flags & FNONBLOCK) || tries >= 100)
			return (EAGAIN);

		/*
		 * Wait for writers to produce data, or for the boundary to
		 * advance (a lagging user stream catching up, or the L_max
		 * floor rising as time passes).  The short base timeout
		 * bounds how stale a missed wakeup can leave us; when
		 * user-space submission rings exist it is shortened further
		 * to user_drain_poll_us so a silently-publishing producer
		 * (zero submit syscalls) is still drained promptly.
		 */
		to = MAX(hz / 100, 1);
		if (have_user) {
			int pt = (int)((eventlog_user_drain_poll_us *
			    (uint64_t)hz) / 1000000ULL);
			if (pt < 1)
				pt = 1;
			if (pt < to)
				to = pt;
			/*
			 * Arm the producer-side kick: while we sleep, a newly
			 * published record wakes us immediately rather than
			 * waiting out the poll timeout.
			 */
			eventlog_reader_block_enter();
		}
		atomic_store_rel_32(&subscriber->u.device.reader_waiting,
		    EVENTLOG_READER_WAITING);
		error = tsleep(subscriber, PCATCH, "evtlogrd", to);
		atomic_store_rel_32(&subscriber->u.device.reader_waiting,
		    EVENTLOG_READER_IDLE);
		if (have_user)
			eventlog_reader_block_exit();
		if (error != 0 && error != EWOULDBLOCK)
			return (error);
	}

	drops = subscriber->dropped_events + subscriber->user_dropped_full;
	if ((flags & FNONBLOCK) == 0 && eventlog_read_batch_us > 0 &&
	    !subscriber->u.device.read_full &&
	    drops == subscriber->u.device.read_drops) {
		error = eventlog_read_batch_wait(subscriber);
		if (error != 0)
			return (error);
		eventlog_discover_sources(subscriber);
		now = eventlog_now_us();
		mtx_lock(&subscriber->u.device.user_lock);
		B = eventlog_compute_boundary(subscriber, now);
		mtx_unlock(&subscriber->u.device.user_lock);
	}

	resid = uio->uio_resid;
	announcements_only = eventlog_read_merged(subscriber, uio, B);
	subscriber->u.device.read_full = (uio->uio_resid < resid / 4);
	subscriber->u.device.read_drops = drops;

	/*
	 * Record the boundary the consumer is now guaranteed to have seen
	 * everything up to; a user stream joining later uses this as its
	 * join point. Announcements are not capture events, so a read that
	 * copied only them does not move the join point -- an announcement
	 * would otherwise make the next real user event unorderable.
	 */
	if (!announcements_only) {
		mtx_lock(&subscriber->u.device.user_lock);
		if (B > subscriber->u.device.consumer_wc)
			subscriber->u.device.consumer_wc = B;
		mtx_unlock(&subscriber->u.device.user_lock);
	}
	return (0);
}

/*
 * Re-sweep sources not in the heap. Called once per eventlog_read_merged()
 * loop iteration -- not just when a CPU is extracted from the heap --
 * because a continuously-busy CPU can stay root indefinitely (refreshed via
 * heap_update_root / direct timestamp writes) without ever being extracted,
 * which would otherwise starve discovery of an idle CPU that becomes
 * non-empty mid-call while other CPUs keep draining past its (older) next
 * timestamp.
 *
 * A CPU is only marked SWEPT (skip until the next read() call) once we've
 * actually peeked a committed timestamp beyond read_timestamp -- per-CPU
 * monotonicity then guarantees nothing earlier can ever land there for
 * this read_timestamp. A CPU with nothing committed yet (head == tail)
 * gives no such guarantee: its writer could commit an overdue event with
 * ts <= read_timestamp moments later, still within this same read() call,
 * so it must stay EVENTLOG_TIMESTAMP_NONE and keep getting re-checked by
 * every subsequent resweep. Marking it SWEPT here was the residual gap
 * that let a quiet CPU's overdue event slip behind busier CPUs' newer
 * ones within a single read().
 *
 * Two cheap outs keep this off the per-batch hot path:
 *
 *  - Sequence gate: a source outside the heap is by construction empty
 *    (NONE) or proven-fresh (SWEPT), and only the writer's
 *    empty->nonempty publish (which bumps commit_seq) can change that, so
 *    when no such publish has landed since the last sweep the full scan is
 *    skipped.  The acquire/release pairing with the writer's head publish
 *    means a sweep that observes a bumped seq also observes the data.
 *
 *  - Live-only scan: real CPUs [0, maxcpu) plus the live user streams
 *    (user_active[] permutation), not the full user_stream_cap tail, which
 *    is guaranteed inactive.  user_stream_active is an acquire load
 *    paired with the release store at activation, so the new stream's
 *    ring state is visible with the count; a stale-low read merely
 *    defers a just-activated stream to the next sweep, and only the
 *    reader thread shrinks the count.
 */
static void
eventlog_resweep_idle_cpus(struct eventlog_subscriber *subscriber,
    uint64_t read_timestamp)
{
	uint64_t *timestamps = subscriber->u.device.cpu_timestamps;
	uint16_t maxcpu = subscriber->u.device.maxcpu;
	uint16_t nuser;
	struct eventlog_percpu_buffer *pcpu_buf;
	uint64_t seq;
	uint16_t k;
	int src;

	seq = atomic_load_acq_64(&subscriber->u.device.commit_seq);
	if (seq == subscriber->u.device.swept_seq)
		return;		/* No empty->nonempty publish since last sweep. */

	nuser = atomic_load_acq_16(&subscriber->u.device.user_stream_active);
	for (k = 0; k < (uint16_t)(maxcpu + nuser); k++) {
		src = (k < maxcpu) ? k :
		    maxcpu + subscriber->u.device.user_active[k - maxcpu];
		if (timestamps[src] != EVENTLOG_TIMESTAMP_NONE)
			continue;	/* In heap or already swept */
		pcpu_buf = &subscriber->u.device.percpu_buffers[src];
		uint64_t ts = eventlog_ring_peek(pcpu_buf);
		if (ts == EVENTLOG_TIMESTAMP_NONE)
			continue;	/* Still nothing committed; recheck next resweep. */
		if (ts <= read_timestamp)
			eventlog_heap_insert(subscriber, (uint16_t)src, ts);
		else
			timestamps[src] = EVENTLOG_TIMESTAMP_SWEPT;
	}

	subscriber->u.device.swept_seq = seq;
}

/*
 * Merge events from all CPUs in timestamp order, copying via uio.
 * Events with timestamps beyond read_timestamp are deferred to the next read.
 * Every loop iteration resweeps idle CPUs (see eventlog_resweep_idle_cpus),
 * so a CPU that becomes non-empty mid-call is folded in before any other
 * CPU is allowed to drain past its next timestamp.
 * Caller must have called eventlog_discover_sources beforehand.
 */
static EVENTLOG_INLINING bool
eventlog_read_merged(struct eventlog_subscriber *subscriber, struct uio *uio,
    uint64_t read_timestamp)
{
	struct eventlog_percpu_buffer *pcpu_buf;
	bool announcements_only = true;

	MPASS(subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE);
	MPASS(subscriber->u.device.heap_size > 0);

	/*
	 * A CPU can become non-empty in the gap between the previous read()
	 * call's last resweep and this call's fresh read_timestamp -- fold
	 * it in before copying anything, or the first batch below could
	 * drain another CPU past it untouched.
	 */
	eventlog_resweep_idle_cpus(subscriber, read_timestamp);

	/* Take lowest timestamp, copy from that CPU, reinsert when drained. */
	while (uio->uio_resid > 0 && subscriber->u.device.heap_size > 0) {
		uint16_t current_cpu = subscriber->u.device.heap_cpus[0];
		uint64_t max_timestamp, effective_max, next_timestamp;
		bool uio_out_of_space;

		pcpu_buf = &subscriber->u.device.percpu_buffers[current_cpu];
		max_timestamp = eventlog_heap_second_min_timestamp(subscriber);
		effective_max = (max_timestamp < read_timestamp) ?
		    max_timestamp : read_timestamp;

		eventlog_copy_events_from_cpu(subscriber, pcpu_buf, uio,
		    effective_max, &next_timestamp, &uio_out_of_space,
		    &announcements_only);

		if (uio_out_of_space)
			break;

		EVENTLOG_VALIDATE_READER(pcpu_buf);
		/* next_timestamp == 0 is copy_events()'s authoritative "this CPU
		 * was drained" signal.  It already re-checked head after the
		 * copy, so 0 means truly empty; anything else is the next
		 * event's timestamp. */
		if (next_timestamp == 0) {
			/* Ring drained and still empty: remove this CPU from
			 * the heap. */
			eventlog_heap_extract_min(subscriber);
		} else if (next_timestamp > read_timestamp) {
			/* Remaining events are past the epoch boundary. */
			eventlog_heap_extract_min(subscriber);
		} else {
			/* Buffer has more data within epoch: update root and sift. */
			MPASS(next_timestamp != 0);
			eventlog_heap_update_root(subscriber, next_timestamp);
		}

		/*
		 * Resweep every iteration, not just when a CPU is extracted
		 * from the heap. A continuously-busy CPU can stay root
		 * indefinitely via the heap_update_root / direct-timestamp-
		 * write paths above without ever being extracted; gating
		 * the resweep on extraction alone lets it monopolize the
		 * loop and starve discovery of an idle CPU that commits an
		 * overdue event mid-call -- the exact violation this heap
		 * is supposed to prevent.
		 */
		eventlog_resweep_idle_cpus(subscriber, read_timestamp);
	}
	return (announcements_only);
}

/*
 * Copy events from a CPU buffer up to a given timestamp threshold.
 * UIO_USERSPACE uses copyout; UIO_SYSSPACE uses bcopy directly.
 * Stops if we run out of space.
 */
static EVENTLOG_INLINING void
eventlog_copy_events_from_cpu(
    struct eventlog_subscriber *subscriber,
    struct eventlog_percpu_buffer *pcpu_buf, struct uio *uio,
    uint64_t max_timestamp, uint64_t *next_timestamp_out,
    bool *uio_out_of_space_out, bool *announcements_only)
{
	uint32_t size = pcpu_buf->buffer_size;
	uint32_t mask = pcpu_buf->buffer_mask;
	uint32_t head, tail, base_offset, avail, bytes_consumed = 0;
	size_t space_avail = uio->uio_resid;
	uint64_t next_timestamp = 0;

	MPASS(pcpu_buf != NULL);
	MPASS(uio != NULL);
	MPASS(next_timestamp_out != NULL);
	MPASS(uio_out_of_space_out != NULL);

	*uio_out_of_space_out = false;

	/* Ensure tail is at a real event (skip any leading wrap pad). */
	head = eventlog_ring_skip_pad(pcpu_buf);
	tail = pcpu_buf->tail;
	base_offset = tail & mask;
	avail = head - tail;

	/* Scan one contiguous run of real events (a batch never crosses the
	 * physical wrap) that fall within max_timestamp and fit in the uio. */
	while (bytes_consumed < avail &&
	    (base_offset + bytes_consumed) < size) {
		struct eventlog_event_header hdr;
		uint32_t offset = base_offset + bytes_consumed;

		/* Sub-header gap before the physical end == implicit wrap; the
		 * next batch's skip_pad reclaims it.  Must check before reading
		 * the header to avoid an out-of-bounds read at the end. */
		if (size - offset < sizeof(struct eventlog_event_header))
			break;

		memcpy(&hdr, pcpu_buf->buffer + offset,
		    sizeof(struct eventlog_event_header));
		if (hdr.event_length == 0)
			break;			/* wrap boundary */
		MPASS(hdr.event_length >= sizeof(struct eventlog_event_header));
		if (hdr.timestamp > max_timestamp)
			break;
		if (bytes_consumed + hdr.event_length > space_avail) {
			*uio_out_of_space_out = true;
			break;
		}
		if (hdr.event_id != EVENTLOG_PROVIDER_INFO_ID &&
		    hdr.event_id != EVENTLOG_PROVIDER_BLOB_ID &&
		    hdr.event_id != EVENTLOG_DUMP_COMPLETE_ID)
			*announcements_only = false;
		bytes_consumed += hdr.event_length;
	}

	/* Copy the contiguous batch into the uio buffer. */
	if (bytes_consumed > 0) {
		const char *src = (const char *)(pcpu_buf->buffer + base_offset);

		if (uio->uio_segflg == UIO_USERSPACE) {
			KASSERT(THREAD_CAN_SLEEP(),
			    ("eventlog copyout in non-sleepable context"));
			if (copyout(src, uio->uio_iov[0].iov_base,
			    bytes_consumed) != 0) {
				*uio_out_of_space_out = true;
				goto out;
			}
			uioadvance(uio, bytes_consumed);
		} else {
			bcopy(src, uio->uio_iov[0].iov_base, bytes_consumed);
			uioadvance(uio, bytes_consumed);
		}

		atomic_store_rel_32(&pcpu_buf->tail, tail + bytes_consumed);
	}

	/* Report the next event's timestamp (across any wrap) for the caller's
	 * heap bookkeeping; 0 means this CPU is now drained. */
	if (!*uio_out_of_space_out) {
		head = eventlog_ring_skip_pad(pcpu_buf);
		if (head != pcpu_buf->tail)
			next_timestamp = eventlog_read_timestamp(
			    pcpu_buf->buffer + (pcpu_buf->tail & mask));
		else
			next_timestamp = 0;
	}

out:
	*next_timestamp_out = next_timestamp;
}

/*
 * Query subscriber statistics.
 */
void
eventlog_subscriber_get_stats(struct eventlog_subscriber *subscriber,
    struct eventlog_stats *stats)
{
	MPASS(subscriber != NULL);
	MPASS(stats != NULL);

	stats->dropped_events = (uint64_t)atomic_load_acq_long(
	    &subscriber->dropped_events);
	stats->user_dropped_full = (uint64_t)atomic_load_acq_long(
	    &subscriber->user_dropped_full);
	stats->user_dropped_prejoin = (uint64_t)atomic_load_acq_long(
	    &subscriber->user_dropped_prejoin);
	stats->user_dropped_late = (uint64_t)atomic_load_acq_long(
	    &subscriber->user_dropped_late);
}
