/*-
 * Copyright (c) 2026 Netflix, Inc.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _SYS_EVENTLOG_VAR_H_
#define _SYS_EVENTLOG_VAR_H_

/*
 * eventlog(9) runtime internals shared by kern_eventlog*.c, which define
 * EVENTLOG_INTERNAL and include this after the headers its types need.
 */

#ifdef EVENTLOG_INTERNAL

/* Used to disable inlining to help debug performance issues via flamegraphs. */
#define EVENTLOG_INLINING	//__noinline

/* Full definition of eventlog_session (<sys/eventlog.h> declares it opaque) */
struct eventlog_session {
	enum eventlog_level effective_level;
	uint32_t effective_keywords;
	/* Private fields - only visible to the runtime */
	struct eventlog_provider *provider;
	LIST_ENTRY(eventlog_session) link;
	uint64_t session_id;	/* Unique identifier (e.g., inp_gencnt for TCP) */
	void *owner;		/* Provider's object, e.g. the TCP inpcb */
	LIST_ENTRY(eventlog_session) enabled_link; /* provider->enabled */
	enum eventlog_level override_level;
	uint32_t override_keywords;
	uint8_t disabled;
	uint8_t has_override;
	uint8_t enabled_listed;
};

/*
 * Shared statistics for all providers with the same name.
 * Reference-counted: created on first provider, freed when last is destroyed.
 * Protected by evl.providers_lock.
 */
struct eventlog_provider_stats {
	int refcount;
	int default_enabled;
	u_long auto_ratio;		/* kern.eventlog.<name>.auto_ratio, if capable */
	volatile u_long auto_ratio_cur;
	LIST_ENTRY(eventlog_provider_stats) link;
	counter_u64_t sessions_created;
	counter_u64_t sessions_active;
	counter_u64_t sessions_enabled;
	struct sysctl_ctx_list sysctl_ctx;
	struct sysctl_oid *sysctl_node;	/* kern.eventlog.<name>; exposed
					 * via eventlog_provider_get_sysctl_node(). */
	char name[EVENTLOG_PROVIDER_NAME_MAX];
};

struct eventlog_user_channel;	/* user-space provider channel (defined below) */

/*
 * One outstanding state-dump request delegated to a user-space provider.
 * Linked on the target subscriber's user_dumps list (under its
 * dump_pending_mtx); identifies the owning channel/provider so the request
 * can be matched by DUMP_DONE or cancelled on channel/subscriber teardown.
 */
struct eventlog_user_dump {
	TAILQ_ENTRY(eventlog_user_dump) link;
	struct eventlog_user_channel *chan;
	uint16_t provider_id;
};

/* Full definition of eventlog_provider */
struct eventlog_provider {
	struct mtx sessions_lock;
	LIST_HEAD(, eventlog_session) sessions;
	/* Enabled sessions, for eventlog_provider_foreach. */
	LIST_HEAD(, eventlog_session) enabled;
	u_int nenabled;
	LIST_ENTRY(eventlog_provider) link;
	struct eventlog_provider_stats *stats;
	/* For is_userspace providers: owning fd channel (control queue). */
	struct eventlog_user_channel *chan;
	eventlog_provider_dump_state_t dump_callback;
	void *dump_callback_arg;
	eventlog_default_changed_t default_changed;
	void *default_changed_arg;
	eventlog_subscribers_changed_t subscribers_changed;
	void *subscribers_changed_arg;
	enum eventlog_level level;
	uint32_t keywords;
	const void *decode_blob;	/* see eventlog_provider_config */
	size_t decode_blob_size;
	/* SHA-256(decode_blob) truncated; content-addressed decode key. */
	uint8_t schema_id[EVENTLOG_DECODE_SCHEMA_ID_LEN];
	bool has_subscribers;		/* tracked under sessions_lock */
	bool is_userspace;		/* registered by a user-space process */
	/*
	 * decode_blob points at a kernel copy this provider owns and must free
	 * on destroy (true for user-space providers, whose blob is copied in
	 * from userland); false when the blob is borrowed immortal static
	 * storage handed in by an in-kernel provider.
	 */
	bool decode_blob_owned;
	/* uid charged decode_blob_size bytes at registration (see
	 * eventlog_ring_quota); refunded on destroy. */
	uid_t blob_charge_uid;
	/*
	 * For user-space providers only: kernel mapping of this provider's
	 * enablement slot within the channel's mmap'd page (NULL otherwise).
	 * eventlog_update_provider_enablement() publishes the aggregated
	 * level/keywords here so the generated _ENABLED() macro can gate
	 * without a system call.  Owned by the fd's struct
	 * eventlog_user_channel, which outlives the window in which this
	 * pointer is dereferenced.
	 */
	struct eventlog_enable_page *user_enable;
	/*
	 * For user-space providers: the session counts this fd last reported
	 * via EVENTLOG_IOCTL_REPORT_STATS.  The handler folds the delta from
	 * these into the shared stats counters; the dtor backs out the last
	 * active/enabled contribution (created stays, being monotonic).
	 */
	uint64_t reported_created;
	uint64_t reported_active;
	uint64_t reported_enabled;
	uint16_t provider_id;		/* Unique ID assigned on registration */
	uint8_t name_len;		/* excluding null terminator */
	char name[EVENTLOG_PROVIDER_NAME_MAX];
};

/* Full definition of eventlog_subscription.
 * CK_SLIST for lock-free traversal in SMR read path. */
struct eventlog_subscription {
	CK_SLIST_ENTRY(eventlog_subscription) link;
	struct eventlog_provider *provider;
	enum eventlog_level level;
	uint32_t keywords;
};

/*
 * Per-CPU single-producer / single-consumer ring buffer.  See "MEMORY
 * ACCESS AND SYNCHRONIZATION MODEL" at the top of kern_eventlog_ring.c;
 * this block documents only the data layout.
 *
 * head/tail are byte cursors that increase monotonically mod 2^32; the
 * physical slot for a cursor is (cursor & buffer_mask), so buffer_size
 * must be a power of two.  (head - tail) is the number of bytes currently
 * held (0 == empty, buffer_size == full); this is unambiguous because the
 * cursors are monotonic rather than wrapped, and buffer_size <= 1 GB keeps
 * the fill level well under 2^31.
 *
 * Exactly one producer per CPU (the SMR critical section pins the writer
 * and disables preemption) and one consumer (the reader).  The producer
 * owns head and only reads tail; the consumer owns tail and only reads
 * head.  Each cursor has a single writer, so publication needs only
 * word-sized release stores / acquire loads -- no CAS, no 64-bit atomic,
 * no lock.  head and tail sit on separate cache lines.
 */

struct eventlog_percpu_buffer {
	uint8_t *buffer;		/* single ring, buffer_size bytes */
	uint32_t buffer_size;		/* power of two */
	uint32_t buffer_mask;		/* buffer_size - 1 */
	volatile uint32_t head;		/* producer cursor (bytes, monotonic) */
	volatile uint32_t __aligned(CACHE_LINE_SIZE) tail; /* consumer cursor */
} __aligned(CACHE_LINE_SIZE);
CTASSERT(offsetof(struct eventlog_percpu_buffer, tail) % CACHE_LINE_SIZE == 0);

/* Sentinel for timestamp: no next-event timestamp. */
#define EVENTLOG_TIMESTAMP_NONE	UINT64_MAX
/* Sentinel: CPU already checked by resweep during this read (skip next time). */
#define EVENTLOG_TIMESTAMP_SWEPT (UINT64_MAX - 1)
/* How far ahead of uptime a user-space record may be stamped. */
#define	EVENTLOG_USER_MAX_FUTURE_US	1000000ULL

/*
 * Per-subscriber bookkeeping for one user-space producer channel.
 *
 * A "stream" is one producer channel's (independent, internally
 * time-ordered) ring.  Its events are buffered in a dedicated
 * pseudo-CPU ring at percpu_buffers[maxcpu + slot] so the
 * normal per-CPU merge machinery handles ordering for free; this
 * struct holds only the watermark/join state the merge needs.
 *
 * armed/join_wc implement the late-join protocol: when a stream first
 * delivers events to a subscriber that is already reading, the
 * subscriber's consumer watermark (consumer_wc) is already ahead of the
 * stream's data.  We record join_wc, drop events older than it
 * (unorderable), and hold the merge boundary at join_wc until the
 * stream's ws catches up, then "arm" it into the normal merge.
 *
 * Protected by subscriber->u.device.user_lock.
 */
struct eventlog_user_stream {
	bool		active;		/* Slot in use */
	bool		armed;		/* Participating in the normal merge */
	uint32_t	channel_id;	/* Owning producer channel */
	uint16_t	stream_id;	/* Producer substream id */
	uint16_t	active_idx;	/* Index into user_active[] while active */
	int16_t		hnext;		/* Next slot in hash bucket, or -1 */
	uint64_t	ws;		/* Watermark: delivered through this ts */
	uint64_t	join_wc;	/* consumer_wc when the stream joined */
	uint64_t	last_ts;	/* Highest ts buffered (monotonicity check) */
	uint64_t	last_push_us;	/* Uptime us of the last push (liveness) */
};

/*
 * Remembered subscription request, used to (re)bind providers that
 * register after the subscriber subscribed.  Recorded for every
 * add_subscription call; consulted by eventlog_provider_create.
 * Protected by evl.subscribers_mtx.
 */
struct eventlog_sub_spec {
	STAILQ_ENTRY(eventlog_sub_spec) link;
	enum eventlog_level level;
	uint32_t keywords;
	uint32_t flags;
	char name[EVENTLOG_PROVIDER_NAME_MAX];
};

/* reader_waiting: wake on any publish, or only at a ring's high water. */
#define	EVENTLOG_READER_IDLE		0
#define	EVENTLOG_READER_WAITING		1
#define	EVENTLOG_READER_BATCHING	2

/* Full definition of eventlog_subscriber (internal only) */
CK_LIST_HEAD(eventlog_subscriber_head, eventlog_subscriber);
struct eventlog_subscriber {
	CK_LIST_ENTRY(eventlog_subscriber) link;
	CK_SLIST_HEAD(, eventlog_subscription) subscriptions;
	STAILQ_HEAD(, eventlog_sub_spec) specs;	/* For late provider binding */
	enum eventlog_subscriber_type type;

	union {
		/* Device-based subscriber: per-CPU buffers */
		struct {
			struct eventlog_percpu_buffer *percpu_buffers;
			uint32_t buffer_size_per_cpu;
			volatile uint32_t reader_waiting;	/* Atomic: EVENTLOG_READER_* */
			bool read_full;		/* Previous read filled 3/4 of the uio */
			u_long read_drops;	/* Drop count at the previous read */
			uint64_t *cpu_timestamps;	/* [total_sources] next-event timestamp per source */
			uint16_t *heap_cpus;	/* Min-heap of source indices by timestamp */
			uint16_t heap_size;	/* Number of sources in heap */
			/*
			 * User-space provider support.  Real CPUs occupy
			 * source indices [0, maxcpu); user streams occupy
			 * [maxcpu, total_sources).  Metadata arrays are sized
			 * to the kern.eventlog.max_user_streams cap at CREATE,
			 * but per-stream ring buffers (in percpu_buffers[] at
			 * the user-stream sources) are allocated lazily on
			 * first push and freed when a stream is reclaimed.  A
			 * compact active-slot list and a (provider,stream)->slot
			 * hash keep push assignment and read-side sweeps O(live
			 * streams), not O(cap).
			 */
			uint16_t maxcpu;		/* mp_maxid + 1 */
			uint16_t total_sources;		/* maxcpu + user_stream_cap */
			uint16_t user_stream_cap;	/* Capacity of user_streams[] (KMAX) */
			uint16_t user_stream_active;	/* Live entries in user_active[] */
			uint32_t user_buffer_size;	/* Per-user-stream buffer size */
			struct eventlog_user_stream *user_streams; /* [user_stream_cap] */
			uint16_t *user_active;		/* [cap] compact live-slot indices */
			int16_t *user_hash;		/* [hash_size] bucket heads, -1 empty */
			uint32_t user_hash_mask;	/* hash_size - 1 */
			struct mtx user_lock;	/* Protects user_streams[] metadata */
			uint64_t consumer_wc;	/* Boundary delivered to consumer so far */
			uint64_t commit_seq;	/* Bumped on empty->nonempty publish */
			uint64_t swept_seq;		/* commit_seq at last resweep */
		} device;
		/* Callback-based subscriber: callback function */
		struct {
			eventlog_callback_t callback;
			void *callback_arg;
		} callback;
	} u;

	/*
	 * Async dump_state coordination. dump_pending counts queued +
	 * in-flight dump tasks targeting this subscriber; destroy/drain
	 * waits on the cv until it hits zero. The mtx covers both fields.
	 */
	struct mtx dump_pending_mtx;
	struct cv dump_pending_cv;
	u_int dump_pending;
	/*
	 * Outstanding state-dump requests delegated to user-space providers,
	 * one per (channel, provider).  Protected by dump_pending_mtx.  The
	 * producer's DUMP_DONE, its channel teardown, or this subscriber's
	 * own teardown clears each entry and drops a dump_pending reference.
	 */
	TAILQ_HEAD(, eventlog_user_dump) user_dumps;
	uint64_t subscriber_id;		/* Stable id echoed in control events */

	/* Statistics */
	volatile u_long dropped_events;
	volatile u_long user_dropped_full;	/* user stream buffer full */
	volatile u_long user_dropped_prejoin;	/* older than join point */
	volatile u_long user_dropped_late;	/* past the lateness ceiling */
};

/*
 * Per-uid wired ring-memory accounting.  Producing is unprivileged, so an
 * untrusted process could otherwise wire arbitrary kernel memory by setting
 * up many large rings; each uid's total is capped (root exempt).
 */
struct eventlog_ring_quota {
	LIST_ENTRY(eventlog_ring_quota) link;
	uid_t uid;
	uint64_t bytes;		/* currently wired ring bytes for this uid */
};

/* Global eventlog state structure */
struct eventlog_user_channel;
struct eventlog_state {
	/* Provider registry */
	LIST_HEAD(, eventlog_provider) providers;
	LIST_HEAD(, eventlog_provider_stats) provider_stats;
	struct mtx providers_lock;	/* Protects providers and provider_stats lists */
	struct sx default_lock;		/* Held across default_changed notifications */
	/* provider_id allocator, range [1, UINT16_MAX]; reclaimed on
	 * eventlog_provider_destroy() instead of an ever-incrementing
	 * counter. provider_id_lock is owned by the unrhdr (subr_unit.c). */
	struct unrhdr *provider_ids;
	struct mtx provider_id_lock;

	/*
	 * User-space provider submission-ring channels, enumerated by the
	 * subscriber read path to drain each producer's ring.  Protected by
	 * user_channels_lock; channels carry a refcount so a drain can run
	 * with the list lock dropped while teardown waits for it.
	 */
	LIST_HEAD(, eventlog_user_channel) user_channels;
	struct mtx user_channels_lock;
	uint32_t next_channel_id;	/* Monotonic; 0 reserved as "none" */
	u_int blocked_readers;		/* Device readers asleep awaiting data */
	u_int user_providers;		/* Live user-space providers */

	/* Per-uid wired ring-memory accounting (see eventlog_ring_quota). */
	LIST_HEAD(, eventlog_ring_quota) ring_quotas;
	struct mtx ring_quota_lock;

	/* System-wide device */
	struct cdev *device;
	smr_t smr;				/* SMR domain for lock-free subscriber iteration */
	u_long reentrant_drops;			/* nested (NMI/interrupt) writes dropped */
	u_long reentrant_stashed;		/* nested writes stashed via scratch and delivered */
	struct mtx subscribers_mtx;		/* Writer-writer exclusion for add/remove */
	struct eventlog_subscriber_head subscribers;
	uint64_t next_subscriber_id;		/* Monotonic; 0 reserved as "none" */

	/* UMA zones */
	uma_zone_t session_zone;

	/*
	 * Dump state. dump_tq is single-threaded so dump callbacks
	 * serialize naturally. While the TQ thread runs a callback it
	 * publishes (dump_thread, dump_target) so eventlog_event_write_impl
	 * can route the callback's events to just the requesting subscriber.
	 * No lock is held: only the TQ thread reads its own publication
	 * (curthread == dump_thread); the destroy barrier is
	 * taskqueue_drain_all() in eventlog_provider_destroy().
	 */
	struct thread *dump_thread;		/* Thread running the dump callback */
	struct eventlog_subscriber *dump_target;	/* Subscriber receiving dump events */
	struct taskqueue *dump_tq;
};

/*
 * Maximum providers a single fd (push channel) may register.  Each gets a
 * 16-byte struct eventlog_enable_page slot within the one mmap'd page
 * (PAGE_SIZE / 16 == 256 slots on a 4 KB page); cap well under that.
 */
#define	EVENTLOG_USER_PROVIDERS_PER_FD	64

/*
 * One submission ring on a user-space provider fd.  SETUP_RING appends
 * another; mmap looks it up by mmap_offset.
 */
struct eventlog_user_ring {
	vm_object_t obj;
	void *kva;
	uint32_t size;		/* data region capacity (power of two) */
	uint32_t data_off;	/* data offset; kernel-set, never re-read from hdr */
	uint32_t total;		/* total mapped bytes (header + data) */
	uint16_t stream_id;	/* kernel-assigned; also written into the header */
	uid_t uid;		/* uid charged for total wired bytes */
	uint64_t mmap_offset;
};

/*
 * User-space provider channel, owned by a /dev/eventlog fd that issued
 * EVENTLOG_IOCTL_REGISTER_PROVIDER. A single fd may register many providers
 * (records carry provider_id); push_lock serializes pushes from the fd so a
 * producer's per-stream timestamp ordering is preserved end to end.
 */
struct eventlog_user_channel {
	uint32_t channel_id;	/* Stable id; keys the subscriber merge stream */
	pid_t owner_pid;	/* Creating process; enforces one channel/pid */
	struct mtx push_lock;
	uint64_t expected_cadence_us;
	u_int nproviders;
	struct eventlog_provider *providers[EVENTLOG_USER_PROVIDERS_PER_FD];
	/*
	 * One-page enablement window shared with the provider process via
	 * mmap(), sliced into one struct eventlog_enable_page slot per
	 * registered provider.  enable_obj backs the user mapping; enable_kva
	 * is the kernel's permanent mapping of the same page, and each
	 * provider's ->user_enable points at its slot.  NULL/0 if allocation
	 * failed (providers still work; the library falls back to
	 * always-enabled).
	 */
	vm_object_t enable_obj;
	void *enable_kva;

	/*
	 * Control queue (kernel -> producer).  Low-frequency events the mmap
	 * gate cannot express: state-dump requests, 0<->N subscriber
	 * transitions, default-tunable changes.  The producer's background
	 * thread drains this via EVENTLOG_IOCTL_WAIT_CONTROL.  ctrl_closing
	 * is set during teardown to wake a blocked waiter and fail further
	 * waits.
	 */
	struct mtx ctrl_lock;
	TAILQ_HEAD(, eventlog_control_entry) ctrl_q;
	int ctrl_waiters;
	bool ctrl_closing;

	/*
	 * Submission rings (EVENTLOG_IOCTL_SETUP_RING).  The producer maps
	 * each ring_obj at its mmap_offset and writes records into it; the
	 * kernel drains [tail, head) under drain_lock into a private bounce
	 * snapshot (drain_buf, sized to the largest ring) and fans it out.
	 * rings is allocated on the first SETUP_RING (a fd may stay ring-less,
	 * e.g. dump-only); nrings counts the entries in use.
	 */
	struct mtx drain_lock;
	struct eventlog_user_ring *rings;
	u_int nrings;
	uint8_t *drain_buf;	/* snapshot bounce buffer (drain_buf_size bytes) */
	uint32_t drain_buf_size;

	/*
	 * Global channel list linkage + teardown sync (evl.user_channels_lock).
	 * refs counts in-flight drains; closing blocks new drains and the
	 * cdevpriv dtor waits for refs to reach zero before freeing.
	 */
	LIST_ENTRY(eventlog_user_channel) link;
	u_int refs;
	bool listed;
	bool closing;
};

/* A queued control event awaiting delivery via WAIT_CONTROL. */
struct eventlog_control_entry {
	TAILQ_ENTRY(eventlog_control_entry) link;
	struct eventlog_control_event ev;
};

/*
 * One /dev/eventlog fd is either a subscriber or a user-space provider,
 * decided by the first CREATE / REGISTER_PROVIDER ioctl. The tagged priv
 * is allocated at open and torn down via cdevpriv on close.
 *
 * lock serializes CREATE and REGISTER_PROVIDER on the fd.  kind is set
 * once, after u, and the subscriber or channel lives until close, so the
 * other ioctls and read() use it without the lock.
 */
enum eventlog_cdev_kind {
	EVENTLOG_CDEV_NONE,
	EVENTLOG_CDEV_SUBSCRIBER,
	EVENTLOG_CDEV_PROVIDER,
};
struct eventlog_cdev_priv {
	struct sx lock;
	u_int kind;		/* enum eventlog_cdev_kind */
	union {
		struct eventlog_subscriber *subscriber;
		struct eventlog_user_channel *chan;
	} u;
};

static inline struct eventlog_user_channel *
eventlog_priv_chan(struct eventlog_cdev_priv *priv)
{
	if (atomic_load_acq_int(&priv->kind) != EVENTLOG_CDEV_PROVIDER)
		return (NULL);
	return (priv->u.chan);
}

static inline struct eventlog_subscriber *
eventlog_priv_subscriber(struct eventlog_cdev_priv *priv)
{
	if (atomic_load_acq_int(&priv->kind) != EVENTLOG_CDEV_SUBSCRIBER)
		return (NULL);
	return (priv->u.subscriber);
}

extern struct eventlog_state evl;
MALLOC_DECLARE(M_EVENTLOG);
SYSCTL_DECL(_kern_eventlog);

static inline uint64_t
eventlog_now_us(void)
{
	struct bintime bt;

	binuptime(&bt);
	return (bintime2us(&bt));
}

/* Round up to a power of two, capped at the 1 GB buffer maximum. */
static inline uint32_t
eventlog_ring_pow2(uint32_t v)
{
	uint32_t p = 1;

	while (p < v && p < (1U << 30))
		p <<= 1;
	return (p);
}

/* kern_eventlog.c */
void eventlog_emit_dump_complete(struct eventlog_provider *provider,
    struct eventlog_subscriber *subscriber);
void eventlog_subscriber_write_event_device(
    struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider, uint64_t session_id, uint16_t src,
    struct eventlog_event_header *hdr, const struct iovec *iov, int iovcnt,
    size_t payload_size);
void eventlog_subscriber_write_event_callback(
    struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider, uint64_t session_id,
    struct eventlog_event_header *hdr, const struct iovec *iov, int iovcnt,
    size_t payload_size);

/* kern_eventlog_user.c */
extern u_int eventlog_max_user_streams;
extern u_int eventlog_user_buffer_size;
extern u_long eventlog_user_idle_reclaim_us;
extern u_long eventlog_user_drain_poll_us;
void eventlog_user_stream_reclaim(struct eventlog_subscriber *subscriber,
    int slot);
void eventlog_channel_publish_consumer(struct eventlog_user_channel *chan);
void eventlog_reader_block_enter(void);
void eventlog_reader_block_exit(void);
void eventlog_drain_user_channels(void);
int eventlog_channel_enqueue_control(struct eventlog_user_channel *chan,
    uint16_t type, uint16_t provider_id, int32_t value,
    uint64_t subscriber_id);
void eventlog_user_dump_request(struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider);
void eventlog_ring_quota_refund(uid_t uid, uint64_t bytes);
void eventlog_channel_destroy(struct eventlog_user_channel *chan);
int eventlog_user_ioctl(struct eventlog_cdev_priv *priv, u_long cmd,
    caddr_t data, struct thread *td);

#endif /* EVENTLOG_INTERNAL */

#endif /* !_SYS_EVENTLOG_VAR_H_ */
