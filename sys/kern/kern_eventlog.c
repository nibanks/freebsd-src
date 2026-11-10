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
#include <sys/sched.h>
#include <sys/queue.h>
#include <sys/ck.h>
#include <sys/smr.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/counter.h>
#include <sys/eventlog.h>
#include <sys/eventlog_subscriber.h>
#include <sys/smp.h>
#include <sys/pcpu.h>	/* zpcpu_get() for the write-path re-entrancy guard */
#include <sys/time.h>
#include <sys/limits.h>
#include <machine/atomic.h>
#include <sys/conf.h>
#include <sys/uio.h>
#include <sys/libkern.h>
#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <crypto/sha2/sha256.h>
#include <sys/eventlog_var.h>

/* Forward declarations */
static void eventlog_session_update_effective(struct eventlog_session *session,
    struct eventlog_provider *provider);
static void eventlog_bind_provider_to_subscribers(struct eventlog_provider *provider);
static void eventlog_unbind_provider_from_subscribers(struct eventlog_provider *provider);
static void eventlog_update_provider_enablement(struct eventlog_provider *provider);
static void eventlog_subscriber_write_event(struct eventlog_subscriber *subscriber,
    struct eventlog_session *session, struct eventlog_event_header *hdr,
    const struct iovec *iov, int iovcnt, size_t payload_size,
    uint16_t event_length, enum eventlog_level level, uint32_t keywords);

MALLOC_DEFINE(M_EVENTLOG, "eventlog", "eventlog subsystem");

/* Single instance of global eventlog state */
struct eventlog_state evl = {
	.providers = LIST_HEAD_INITIALIZER(evl.providers),
	.provider_stats = LIST_HEAD_INITIALIZER(evl.provider_stats),
	.device = NULL,
	.subscribers = CK_LIST_HEAD_INITIALIZER(evl.subscribers),
};

/* Initialize mutexes and SMR */
static void
eventlog_state_init(void *unused)
{
	mtx_init(&evl.providers_lock, "eventlog providers", NULL, MTX_DEF);
	sx_init(&evl.default_lock, "eventlog default");
	mtx_init(&evl.provider_id_lock, "eventlog provider ids", NULL, MTX_DEF);
	evl.provider_ids = new_unrhdr(1, UINT16_MAX, &evl.provider_id_lock);
	evl.smr = smr_create("eventlog", 0, 0);
	mtx_init(&evl.subscribers_mtx, "eventlog subscribers", NULL, MTX_DEF);
	LIST_INIT(&evl.user_channels);
	mtx_init(&evl.user_channels_lock, "eventlog channels", NULL, MTX_DEF);
	LIST_INIT(&evl.ring_quotas);
	mtx_init(&evl.ring_quota_lock, "eventlog ring quota", NULL, MTX_DEF);
}
SYSINIT(eventlog_state_init, SI_SUB_LOCK, SI_ORDER_ANY, eventlog_state_init, NULL);

/*
 * Start the single-threaded dump taskqueue. Serializing dump callbacks
 * lets the (dump_thread, dump_target) publication stay lock-free.  Dumps
 * run at the lowest timeshare priority so that a long one (a provider
 * walking all of its objects) yields its CPU to user threads pinned there.
 */
static void
eventlog_dump_tq_init(void *unused)
{
	int err;

	evl.dump_tq = taskqueue_create("eventlog_dump", M_WAITOK,
	    taskqueue_thread_enqueue, &evl.dump_tq);
	err = taskqueue_start_threads(&evl.dump_tq, 1, PRI_MAX_TIMESHARE,
	    "eventlog_dump taskq");
	if (err != 0)
		panic("eventlog: taskqueue_start_threads failed: %d", err);
}
SYSINIT(eventlog_dump_tq_init, SI_SUB_TASKQ, SI_ORDER_SECOND,
    eventlog_dump_tq_init, NULL);

/* Initialize UMA zone for sessions */
static void
eventlog_session_zone_init(void *unused)
{
	evl.session_zone = uma_zcreate("eventlog_session",
	    sizeof(struct eventlog_session), NULL, NULL, NULL, NULL,
	    UMA_ALIGN_PTR, 0);
}
SYSINIT(eventlog_session_zone, SI_SUB_KMEM, SI_ORDER_ANY,
    eventlog_session_zone_init, NULL);

/* Kernel sysctl node definitions */
SYSCTL_DECL(_kern_eventlog);
SYSCTL_NODE(_kern, OID_AUTO, eventlog, CTLFLAG_RD | CTLFLAG_MPSAFE, NULL,
    "Event log subsystem");

SYSCTL_ULONG(_kern_eventlog, OID_AUTO, reentrant_drops, CTLFLAG_RD,
    &evl.reentrant_drops, 0,
    "Nested (NMI/interrupt/callout) event writes dropped: scratch slot busy "
    "or payload too large to stash");

SYSCTL_ULONG(_kern_eventlog, OID_AUTO, reentrant_stashed, CTLFLAG_RD,
    &evl.reentrant_stashed, 0,
    "Nested (NMI/interrupt/callout) event writes stashed in the per-CPU "
    "scratch slot and delivered when the outer write exits");

/*
 * Find existing shared statistics for a provider name.
 * Caller must hold evl.providers_lock.
 * Returns NULL if no stats exist for this name.
 */
static struct eventlog_provider_stats *
eventlog_provider_stats_find(const char *name)
{
	struct eventlog_provider_stats *stats;

	LIST_FOREACH(stats, &evl.provider_stats, link) {
		if (strcmp(stats->name, name) == 0) {
			stats->refcount++;
			return (stats);
		}
	}
	return (NULL);
}

/*
 * Enable or disable all sessions for a single provider instance.
 * Holds provider->sessions_lock for the entire iteration.
 */
static void
eventlog_provider_set_all_sessions(struct eventlog_provider *provider, int enabled)
{
	struct eventlog_session *session;

	mtx_lock(&provider->sessions_lock);
	LIST_FOREACH(session, &provider->sessions, link) {
		if (session->disabled == (enabled == 0 ? 1 : 0))
			continue;
		counter_u64_add(provider->stats->sessions_enabled,
		    (enabled != 0) ? 1 : -1);
		session->disabled = (enabled == 0) ? 1 : 0;
		eventlog_session_update_effective(session, provider);
	}
	mtx_unlock(&provider->sessions_lock);
}

/*
 * Sysctl handler for kern.eventlog.<name>.default.
 * Values: 0=disabled, 1=enabled, -1=disable all active (set 0),
 *         2=enable all disabled (set 1).
 *
 * The providers are notified from this thread with evl.default_lock held
 * shared; eventlog_provider_destroy() takes it exclusive after unlisting a
 * provider, so none is freed while it is being notified.
 */
static int
sysctl_eventlog_default(SYSCTL_HANDLER_ARGS)
{
	struct eventlog_provider_stats *stats = arg1;
	struct eventlog_provider *provider;
	struct eventlog_provider **matched;
	int cap, nmatched, i, error, val, new_default;

	val = stats->default_enabled;
	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);

	switch (val) {
	case -1:
		new_default = 0;
		break;
	case 0:
	case 1:
		new_default = val;
		break;
	case 2:
		new_default = 1;
		break;
	default:
		return (EINVAL);
	}

	stats->default_enabled = new_default;

	sx_slock(&evl.default_lock);
	cap = 0;
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link)
		if (provider->stats == stats)
			cap++;
	mtx_unlock(&evl.providers_lock);
	if (cap == 0) {
		sx_sunlock(&evl.default_lock);
		return (0);
	}
	matched = mallocarray(cap, sizeof(*matched), M_EVENTLOG, M_WAITOK);

	nmatched = 0;
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link) {
		if (provider->stats == stats && nmatched < cap)
			matched[nmatched++] = provider;
	}
	mtx_unlock(&evl.providers_lock);

	for (i = 0; i < nmatched; i++) {
		if (matched[i]->default_changed != NULL) {
			matched[i]->default_changed(matched[i], val,
			    matched[i]->default_changed_arg);
		} else if (matched[i]->is_userspace && matched[i]->chan != NULL) {
			(void)eventlog_channel_enqueue_control(matched[i]->chan,
			    EVENTLOG_CONTROL_DEFAULT_CHANGED,
			    matched[i]->provider_id, val, 0);
		} else if (val == -1 || val == 2) {
			eventlog_provider_set_all_sessions(matched[i],
			    (val == 2) ? 1 : 0);
		}
	}
	sx_sunlock(&evl.default_lock);
	free(matched, M_EVENTLOG);

	return (0);
}

/*
 * Allocate a new shared statistics structure.  Does not insert into the
 * global list — caller must do that under evl.providers_lock after
 * re-checking for a concurrent creation.  All sleeping allocations
 * (malloc, counter_u64_alloc, sysctl) happen here, outside any lock.
 */
static struct eventlog_provider_stats *
eventlog_provider_stats_alloc(const char *name, int default_enabled,
    uint32_t flags)
{
	struct eventlog_provider_stats *stats;
	struct sysctl_oid *stats_node;
	char tunable_name[64];

	stats = malloc(sizeof(*stats), M_EVENTLOG, M_WAITOK | M_ZERO);
	strlcpy(stats->name, name, EVENTLOG_PROVIDER_NAME_MAX);
	stats->refcount = 1;
	stats->default_enabled = default_enabled;
	/*
	 * Apply the kern.eventlog.<name>.default tunable on top of the
	 * config default. TUNABLE_INT_FETCH leaves the field alone if the
	 * tunable is absent.
	 */
	snprintf(tunable_name, sizeof(tunable_name),
	    "kern.eventlog.%s.default", name);
	TUNABLE_INT_FETCH(tunable_name, &stats->default_enabled);
	stats->sessions_created = counter_u64_alloc(M_WAITOK);
	stats->sessions_active = counter_u64_alloc(M_WAITOK);
	stats->sessions_enabled = counter_u64_alloc(M_WAITOK);

	sysctl_ctx_init(&stats->sysctl_ctx);
	stats_node = SYSCTL_ADD_NODE(&stats->sysctl_ctx,
	    SYSCTL_STATIC_CHILDREN(_kern_eventlog), OID_AUTO, name,
	    CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
	    "Event log provider statistics");
	stats->sysctl_node = stats_node;
	SYSCTL_ADD_COUNTER_U64(&stats->sysctl_ctx, SYSCTL_CHILDREN(stats_node),
	    OID_AUTO, "sessions_created", CTLFLAG_RD, &stats->sessions_created,
	    "Total sessions ever created successfully");
	SYSCTL_ADD_COUNTER_U64(&stats->sysctl_ctx, SYSCTL_CHILDREN(stats_node),
	    OID_AUTO, "sessions_active", CTLFLAG_RD, &stats->sessions_active,
	    "Current active session count");
	SYSCTL_ADD_COUNTER_U64(&stats->sysctl_ctx, SYSCTL_CHILDREN(stats_node),
	    OID_AUTO, "sessions_enabled", CTLFLAG_RD, &stats->sessions_enabled,
	    "Active sessions that are not disabled");
	SYSCTL_ADD_PROC(&stats->sysctl_ctx, SYSCTL_CHILDREN(stats_node),
	    OID_AUTO, "default", CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE,
	    stats, 0, sysctl_eventlog_default, "I",
	    "Default enabled: 0=disabled, 1=enabled, -1=disable all active, 2=enable all disabled");
	if ((flags & EVENTLOG_PROVIDER_AUTO_RATIO) != 0) {
		SYSCTL_ADD_ULONG(&stats->sysctl_ctx, SYSCTL_CHILDREN(stats_node),
		    OID_AUTO, "auto_ratio", CTLFLAG_RW, &stats->auto_ratio,
		    "Auto-enable a random 1 out of N new sessions when not "
		    "already default-enabled (0=off)");
	}

	return (stats);
}

/*
 * Free a provider_stats that was never inserted into the global list
 * (used when a concurrent creator won the race).
 */
static void
eventlog_provider_stats_free(struct eventlog_provider_stats *stats)
{
	sysctl_ctx_free(&stats->sysctl_ctx);
	counter_u64_free(stats->sessions_created);
	counter_u64_free(stats->sessions_active);
	counter_u64_free(stats->sessions_enabled);
	free(stats, M_EVENTLOG);
}

/*
 * Release a reference to shared provider statistics.
 * Removes from the global list when refcount reaches zero, but does NOT
 * free — caller must free outside the lock via eventlog_provider_stats_free.
 * Caller must hold evl.providers_lock.
 * Returns the stats pointer if it should be freed, NULL otherwise.
 */
static struct eventlog_provider_stats *
eventlog_provider_stats_release(struct eventlog_provider_stats *stats)
{
	if (--stats->refcount > 0)
		return (NULL);

	LIST_REMOVE(stats, link);
	return (stats);
}

/*
 * Create and register a new eventlog provider.
 */
struct eventlog_provider*
eventlog_provider_create(const char *name,
    const struct eventlog_provider_config *config)
{
	static const struct eventlog_provider_config empty_config;
	struct eventlog_provider *provider;
	struct eventlog_provider_stats *new_stats = NULL;
	int id;

	MPASS(name != NULL);
	MPASS(strlen(name) < EVENTLOG_PROVIDER_NAME_MAX);

	if (config == NULL)
		config = &empty_config;

	/* Allocate provider structure */
	provider = malloc(sizeof(*provider), M_EVENTLOG, M_WAITOK | M_ZERO);
	strlcpy(provider->name, name, EVENTLOG_PROVIDER_NAME_MAX);
	provider->name_len = strlen(provider->name);
	provider->dump_callback = config->dump_callback;
	provider->dump_callback_arg = config->dump_callback_arg;
	provider->default_changed = config->default_changed;
	provider->default_changed_arg = config->default_changed_arg;
	provider->subscribers_changed = config->subscribers_changed;
	provider->subscribers_changed_arg = config->subscribers_changed_arg;
	provider->decode_blob = config->decode_blob;
	provider->decode_blob_size = config->decode_blob_size;
	/*
	 * Derive the content-addressed schema_id from the (trusted, in-tree)
	 * decode blob.  Oversize blobs are a build error; drop the blob rather
	 * than register an unbounded one.  No blob => schema_id stays zeroed.
	 */
	if (provider->decode_blob != NULL) {
		if (provider->decode_blob_size > EVENTLOG_DECODE_BLOB_MAX) {
			printf("eventlog: provider '%s' decode blob too large "
			    "(%zu > %u), ignoring\n", provider->name,
			    provider->decode_blob_size, EVENTLOG_DECODE_BLOB_MAX);
			provider->decode_blob = NULL;
			provider->decode_blob_size = 0;
		} else {
			uint8_t digest[SHA256_DIGEST_LENGTH];
			SHA256_CTX ctx;

			SHA256_Init(&ctx);
			SHA256_Update(&ctx, provider->decode_blob,
			    provider->decode_blob_size);
			SHA256_Final(digest, &ctx);
			memcpy(provider->schema_id, digest,
			    EVENTLOG_DECODE_SCHEMA_ID_LEN);
		}
	}
	mtx_init(&provider->sessions_lock, "eventlog sessions", NULL, MTX_DEF);
	LIST_INIT(&provider->sessions);
	LIST_INIT(&provider->enabled);

	/* Fast path: check if stats already exist for this name. */
	mtx_lock(&evl.providers_lock);
	provider->stats = eventlog_provider_stats_find(name);
	if (provider->stats != NULL)
		goto insert;
	mtx_unlock(&evl.providers_lock);

	/*
	 * Slow path: allocate stats outside the lock, then re-check.
	 * The first provider for a given name seeds default_enabled and
	 * flags; later providers reuse the existing stats record (the
	 * sysctl surface is shared by name).
	 */
	new_stats = eventlog_provider_stats_alloc(name, config->default_enabled,
	    config->flags);

	mtx_lock(&evl.providers_lock);
	provider->stats = eventlog_provider_stats_find(name);
	if (provider->stats != NULL) {
		/* Another thread created it while we were allocating. */
		mtx_unlock(&evl.providers_lock);
		eventlog_provider_stats_free(new_stats);
		mtx_lock(&evl.providers_lock);
	} else {
		LIST_INSERT_HEAD(&evl.provider_stats, new_stats, link);
		provider->stats = new_stats;
	}

insert:
	/* Assign from the reclaimable pool; alloc_unr() manages its own
	 * lock internally, so calling it under providers_lock is fine. */
	id = alloc_unr(evl.provider_ids);
	if (id == -1) {
		struct eventlog_provider_stats *dead_stats;

		dead_stats = eventlog_provider_stats_release(provider->stats);
		mtx_unlock(&evl.providers_lock);
		if (dead_stats != NULL)
			eventlog_provider_stats_free(dead_stats);
		mtx_destroy(&provider->sessions_lock);
		free(provider, M_EVENTLOG);
		return (NULL);
	}
	provider->provider_id = (uint16_t)id;
	LIST_INSERT_HEAD(&evl.providers, provider, link);
	mtx_unlock(&evl.providers_lock);

	/*
	 * Late binding: attach to any subscriber that already expressed
	 * interest in this name (e.g. a deferred subscription waiting for
	 * a user-space provider to register). Done after dropping
	 * providers_lock to respect lock ordering.
	 */
	eventlog_bind_provider_to_subscribers(provider);

	return (provider);
}

/*
 * Unregister and cleanup an eventlog provider.
 */
void
eventlog_provider_destroy(struct eventlog_provider *provider)
{
	struct eventlog_provider_stats *dead_stats;

	if (provider == NULL)
		return;

	MPASS(LIST_EMPTY(&provider->sessions));

	/*
	 * Back out this fd's last-reported user-session contribution (see
	 * EVENTLOG_IOCTL_REPORT_STATS) so the shared active/enabled gauges
	 * drop when the producer goes away.  created is monotonic and kept.
	 */
	if (provider->reported_active != 0)
		counter_u64_add(provider->stats->sessions_active,
		    -(int64_t)provider->reported_active);
	if (provider->reported_enabled != 0)
		counter_u64_add(provider->stats->sessions_enabled,
		    -(int64_t)provider->reported_enabled);

	/*
	 * Remove from the provider list first so no new subscription
	 * (and therefore no new dump task) can find us.
	 */
	mtx_lock(&evl.providers_lock);
	LIST_REMOVE(provider, link);
	dead_stats = eventlog_provider_stats_release(provider->stats);
	mtx_unlock(&evl.providers_lock);

	/* Wait out a kern.eventlog.<name>.default write that may hold us. */
	sx_xlock(&evl.default_lock);
	sx_xunlock(&evl.default_lock);

	/* Return the id to the pool now that no lookup can find us. */
	free_unr(evl.provider_ids, provider->provider_id);

	/*
	 * Drop any subscriptions still pointing at us so no subscriber
	 * dereferences a freed provider. Subscribers keep their specs, so
	 * a re-registered provider of the same name rebinds automatically.
	 */
	eventlog_unbind_provider_from_subscribers(provider);

	/*
	 * Drain the dump taskqueue: queued or in-flight tasks may still
	 * reference this provider.
	 */
	taskqueue_drain_all(evl.dump_tq);

	if (dead_stats != NULL)
		eventlog_provider_stats_free(dead_stats);

	/*
	 * Free a user-space provider's copied-in decode blob.  Safe here: the
	 * provider is off evl.providers (so GET_DECODE_BLOB can no longer find
	 * it) and has no subscribers, and GET_DECODE_BLOB copies the blob under
	 * providers_lock rather than holding the bare pointer across copyout.
	 */
	if (provider->decode_blob_owned && provider->decode_blob != NULL) {
		free(__DECONST(void *, provider->decode_blob), M_EVENTLOG);
		eventlog_ring_quota_refund(provider->blob_charge_uid,
		    provider->decode_blob_size);
	}
	if (provider->is_userspace)
		atomic_subtract_int(&evl.user_providers, 1);

	mtx_destroy(&provider->sessions_lock);
	free(provider, M_EVENTLOG);
}

/*
 * Auto-ratio selection: 1-in-N counter-modulo sampling, mirroring
 * tcp_log_buf.c's log_auto_ratio. Deliberately a plain counter rather than a
 * hash of session_id, since a hash would bias toward whichever identities
 * happen to land in the selected bucket rather than sampling at random.
 * auto_ratio is 0 unless the provider opted in via EVENTLOG_PROVIDER_AUTO_RATIO,
 * so this is a no-op for every other provider.
 */
static __inline bool
eventlog_provider_selectauto(struct eventlog_provider_stats *stats)
{

	return (stats->auto_ratio != 0 &&
	    (atomic_fetchadd_long(&stats->auto_ratio_cur, 1) %
	    stats->auto_ratio) == 0);
}

/*
 * Create a new eventlog session.
 * Initial enabled state is derived from the provider's default_enabled,
 * falling back to auto_ratio selection when not already default-enabled.
 */
struct eventlog_session*
eventlog_session_create(struct eventlog_provider *provider, uint64_t session_id, bool waitok,
    void *create_payload, size_t create_payload_size)
{
	struct eventlog_session *session;
	bool enabled;

	if (provider == NULL)
		return (NULL);

	session = uma_zalloc(evl.session_zone, (waitok ? M_WAITOK : M_NOWAIT) | M_ZERO);
	if (session == NULL)
		return (NULL);

	enabled = (provider->stats->default_enabled != 0);
	if (!enabled)
		enabled = eventlog_provider_selectauto(provider->stats);

	session->provider = provider;
	session->session_id = session_id;
	session->disabled = enabled ? 0 : 1;

	counter_u64_add(provider->stats->sessions_created, 1);
	counter_u64_add(provider->stats->sessions_active, 1);
	if (enabled)
		counter_u64_add(provider->stats->sessions_enabled, 1);

	/* Add session to provider's list */
	mtx_lock(&provider->sessions_lock);
	LIST_INSERT_HEAD(&provider->sessions, session, link);
	eventlog_session_update_effective(session, provider);
	mtx_unlock(&provider->sessions_lock);

	/* Emit SESSION_CREATE only when enabled (disabled sessions don't need it) */
	if (enabled && provider->level != EVENTLOG_LEVEL_NONE) {
		eventlog_event_write(session, EVENTLOG_SESSION_CREATE_ID,
		    EVENTLOG_LEVEL_INFO, EVENTLOG_KEYWORD_SESSION,
		    create_payload, create_payload_size);
	}

	return (session);
}

/*
 * Destroy an eventlog session.
 */
void
eventlog_session_destroy(struct eventlog_session *session)
{
	struct eventlog_provider *provider;

	if (session == NULL)
		return;

	provider = session->provider;
	MPASS(provider != NULL);

	if (session->disabled == 0) {
		counter_u64_add(provider->stats->sessions_enabled, -1);
		eventlog_event_write(session, EVENTLOG_SESSION_END_ID,
		    EVENTLOG_LEVEL_INFO, EVENTLOG_KEYWORD_SESSION, NULL, 0);
	}

	counter_u64_add(provider->stats->sessions_active, -1);

	/* Remove session from provider's list */
	mtx_lock(&provider->sessions_lock);
	LIST_REMOVE(session, link);
	if (session->enabled_listed) {
		LIST_REMOVE(session, enabled_link);
		provider->nenabled--;
	}
	mtx_unlock(&provider->sessions_lock);

	/* Wait for SMR readers before freeing */
	smr_synchronize(evl.smr);
	uma_zfree(evl.session_zone, session);
}

/*
 * Query provider level and keywords.
 */
enum eventlog_level
eventlog_provider_get_level(struct eventlog_provider *provider)
{
	MPASS(provider != NULL);
	return (provider->level);
}

uint32_t
eventlog_provider_get_keywords(struct eventlog_provider *provider)
{
	MPASS(provider != NULL);
	return (provider->keywords);
}

const void *
eventlog_provider_get_decode_blob(struct eventlog_provider *provider,
    size_t *sizep)
{
	MPASS(provider != NULL);
	if (sizep != NULL)
		*sizep = provider->decode_blob_size;
	return (provider->decode_blob);
}

const uint8_t *
eventlog_provider_get_schema_id(struct eventlog_provider *provider)
{
	MPASS(provider != NULL);
	return (provider->schema_id);
}

/*
 * See sys/eventlog.h. Exposes the EVENTLOG_IOCTL_GET_DECODE_BLOB lookup logic
 * (name/schema_id matching, first-match-wins, ENOENT/EFBIG) for unit testing
 * without going through /dev/eventlog. The ioctl handler itself does not call
 * this: a user-space provider can free its blob on exit, so it copies under
 * providers_lock instead of retaining a pointer past the unlock as this does.
 * Only safe for callers whose blobs are static/immortal, like in-kernel
 * providers.
 */
int
eventlog_lookup_decode_blob(uint8_t lookup_kind, const char *provider_name,
    const uint8_t schema_id[EVENTLOG_DECODE_SCHEMA_ID_LEN],
    const void **blob_out, size_t *sizep_out)
{
	struct eventlog_provider *provider;
	const void *blob = NULL;
	size_t blob_size = 0;

	if (lookup_kind != EVENTLOG_DECODE_LOOKUP_NAME &&
	    lookup_kind != EVENTLOG_DECODE_LOOKUP_SCHEMA_ID)
		return (EINVAL);

	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link) {
		bool match;

		if (provider->decode_blob == NULL)
			continue;
		if (lookup_kind == EVENTLOG_DECODE_LOOKUP_SCHEMA_ID)
			match = memcmp(provider->schema_id, schema_id,
			    EVENTLOG_DECODE_SCHEMA_ID_LEN) == 0;
		else
			match = strcmp(provider->name, provider_name) == 0;
		if (match) {
			blob = provider->decode_blob;
			blob_size = provider->decode_blob_size;
			break;
		}
	}
	mtx_unlock(&evl.providers_lock);

	if (blob == NULL)
		return (ENOENT);
	if (blob_size > EVENTLOG_DECODE_BLOB_MAX)
		return (EFBIG);

	*blob_out = blob;
	*sizep_out = blob_size;
	return (0);
}

int
eventlog_provider_get_default(struct eventlog_provider *provider)
{
	if (provider == NULL)
		return (0);
	return (provider->stats->default_enabled);
}

void
eventlog_provider_set_default(struct eventlog_provider *provider, int value)
{

	MPASS(provider != NULL);
	provider->stats->default_enabled = value;
}

/*
 * Return the auto-generated kern.eventlog.<name> sysctl node and its
 * context list. Children attached by providers are freed with the
 * node, so they must not outlive the provider.
 */
struct sysctl_oid *
eventlog_provider_get_sysctl_node(struct eventlog_provider *provider)
{
	MPASS(provider != NULL);
	return (provider->stats->sysctl_node);
}

struct sysctl_ctx_list *
eventlog_provider_get_sysctl_ctx(struct eventlog_provider *provider)
{
	MPASS(provider != NULL);
	return (&provider->stats->sysctl_ctx);
}

/*
 * Update session's effective_level and effective_keywords from
 * disabled/override/provider, and its membership of provider->enabled.
 * Caller must hold provider->sessions_lock.
 */
static void
eventlog_session_update_effective(struct eventlog_session *session,
    struct eventlog_provider *provider)
{
	if (session->disabled) {
		session->effective_level = EVENTLOG_LEVEL_NONE;
		session->effective_keywords = 0;
	} else if (session->has_override) {
		session->effective_level = session->override_level;
		session->effective_keywords = session->override_keywords;
	} else {
		session->effective_level = provider->level;
		session->effective_keywords = provider->keywords;
	}
	if (session->enabled_listed != !session->disabled) {
		if (session->disabled) {
			LIST_REMOVE(session, enabled_link);
			provider->nenabled--;
		} else {
			LIST_INSERT_HEAD(&provider->enabled, session,
			    enabled_link);
			provider->nenabled++;
		}
		session->enabled_listed = !session->disabled;
	}
}

/*
 * Enable or disable a session.
 */
void
eventlog_session_set_enabled(struct eventlog_session *session, int enabled)
{
	struct eventlog_provider *provider;

	if (session == NULL)
		return;

	/* No change - nothing to do */
	if (session->disabled == (enabled == 0 ? 1 : 0))
		return;

	provider = session->provider;
	MPASS(provider != NULL);

	counter_u64_add(provider->stats->sessions_enabled, (enabled != 0) ? 1 : -1);
	session->disabled = (enabled == 0) ? 1 : 0;

	mtx_lock(&provider->sessions_lock);
	eventlog_session_update_effective(session, provider);
	mtx_unlock(&provider->sessions_lock);
}

int
eventlog_session_is_enabled(struct eventlog_session *session)
{
	return (session != NULL && session->disabled == 0);
}

void
eventlog_session_set_owner(struct eventlog_session *session, void *owner)
{
	atomic_store_rel_ptr((volatile uintptr_t *)&session->owner,
	    (uintptr_t)owner);
}

void *
eventlog_session_get_owner(struct eventlog_session *session)
{
	return ((void *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&session->owner));
}

u_int
eventlog_provider_foreach(struct eventlog_provider *provider,
    eventlog_session_cb_t *cb, void *arg)
{
	struct eventlog_session *session;
	u_int n = 0;

	mtx_lock(&provider->sessions_lock);
	if (cb == NULL) {
		n = provider->nenabled;
	} else {
		LIST_FOREACH(session, &provider->enabled, enabled_link) {
			if (!cb(session, arg))
				break;
			n++;
		}
	}
	mtx_unlock(&provider->sessions_lock);
	return (n);
}

/*
 * Set per-session level/keywords override.
 */
void
eventlog_session_set_filter(struct eventlog_session *session,
    enum eventlog_level level, uint32_t keywords)
{
	struct eventlog_provider *provider;

	if (session == NULL)
		return;

	provider = session->provider;
	MPASS(provider != NULL);

	session->has_override = (level != EVENTLOG_LEVEL_NONE || keywords != 0) ? 1 : 0;
	session->override_level = level;
	session->override_keywords = keywords;

	mtx_lock(&provider->sessions_lock);
	eventlog_session_update_effective(session, provider);
	mtx_unlock(&provider->sessions_lock);
}

/*
 * Per-CPU scratch slot for a same-CPU reentrant write (NMI / interrupt
 * filter / C_DIRECT_EXEC callout landing on a CPU already inside
 * eventlog_event_write_impl()).  Stashed here instead of being dropped;
 * the outer call drains it just before its own smr_exit(), keeping the
 * stashed pointers SMR-protected and its commit after the outer event's.
 *
 * One slot per CPU: only helps a single level of nesting.  A second
 * nested write before the first drains, or a payload over
 * EVENTLOG_SCRATCH_MAX_PAYLOAD, still drops (reentrant_drops).
 */
#define EVENTLOG_SCRATCH_MAX_PAYLOAD	512

enum eventlog_scratch_state {
	EVTLOG_SCRATCH_EMPTY = 0,	/* slot free */
	EVTLOG_SCRATCH_READY,		/* holds a stashed event, awaiting drain */
	EVTLOG_SCRATCH_BUSY,		/* claimed: a fill or a drain is in flight */
};

struct eventlog_write_scratch {
	volatile u_int state;		/* enum eventlog_scratch_state */
	struct eventlog_session *session;
	struct eventlog_event_header hdr;
	enum eventlog_level level;
	uint32_t keywords;
	size_t payload_size;
	uint8_t payload[EVENTLOG_SCRATCH_MAX_PAYLOAD];
};
DPCPU_DEFINE_STATIC(struct eventlog_write_scratch, evl_scratch);

/*
 * Dispatch hdr/iov to evl.dump_target (if a dump is in progress on this
 * thread) or every subscriber.  Caller must hold evl.smr (smr_enter()) on
 * this CPU.
 */
static inline void
eventlog_deliver_event(struct eventlog_session *session,
    struct eventlog_event_header *hdr, const struct iovec *iov, int iovcnt,
    size_t payload_size, enum eventlog_level level, uint32_t keywords)
{
	struct eventlog_subscriber *subscriber;

	if (__predict_false(evl.dump_target != NULL &&
	    curthread == evl.dump_thread)) {
		eventlog_subscriber_write_event(evl.dump_target, session,
		    hdr, iov, iovcnt, payload_size, hdr->event_length,
		    level, keywords);
	} else {
		CK_LIST_FOREACH(subscriber, &evl.subscribers, link) {
			eventlog_subscriber_write_event(subscriber, session,
			    hdr, iov, iovcnt, payload_size, hdr->event_length,
			    level, keywords);
		}
	}
}

/*
 * Try to stash a nested write into this CPU's scratch slot.  Returns false
 * (caller must count a drop) if the payload doesn't fit or the slot is
 * already occupied.  Flattens the iovec into the scratch's own buffer since
 * the caller's iov_base pointers (typically an interrupted NMI/callout's
 * locals) will not survive past this call.
 */
static bool
eventlog_scratch_stash(struct eventlog_session *session,
    struct eventlog_event_header *hdr, const struct iovec *iov, int iovcnt,
    size_t payload_size, enum eventlog_level level, uint32_t keywords)
{
	struct eventlog_write_scratch *scratch = DPCPU_PTR(evl_scratch);
	uint8_t *dst;
	int i;

	if (__predict_false(payload_size > EVENTLOG_SCRATCH_MAX_PAYLOAD))
		return (false);

	if (!atomic_cmpset_int(&scratch->state, EVTLOG_SCRATCH_EMPTY,
	    EVTLOG_SCRATCH_BUSY))
		return (false);

	scratch->session = session;
	scratch->hdr = *hdr;
	scratch->level = level;
	scratch->keywords = keywords;
	scratch->payload_size = payload_size;
	dst = scratch->payload;
	for (i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len > 0) {
			memcpy(dst, iov[i].iov_base, iov[i].iov_len);
			dst += iov[i].iov_len;
		}
	}

	atomic_store_rel_int(&scratch->state, EVTLOG_SCRATCH_READY);
	return (true);
}

/*
 * Drain this CPU's scratch slot if it holds a stashed event.  Must be
 * called after the outer call's own eventlog_deliver_event() and before its
 * smr_exit(), so the stashed pointers are still SMR-protected and the
 * drained event's commit lands after the outer event's own commit.
 */
static void
eventlog_scratch_drain(void)
{
	struct eventlog_write_scratch *scratch = DPCPU_PTR(evl_scratch);
	struct iovec iov;

	if (__predict_false(atomic_cmpset_acq_int(&scratch->state,
	    EVTLOG_SCRATCH_READY, EVTLOG_SCRATCH_BUSY))) {
		iov.iov_base = scratch->payload;
		iov.iov_len = scratch->payload_size;
		eventlog_deliver_event(scratch->session, &scratch->hdr, &iov, 1,
		    scratch->payload_size, scratch->level, scratch->keywords);

		atomic_store_rel_int(&scratch->state, EVTLOG_SCRATCH_EMPTY);
	}
}

/*
 * Write an event directly to all relevant subscribers (internal). The
 * payload is a scatter/gather iovec; scalar callers pass a 1-element iov.
 * payload_size must equal the sum of iov[*].iov_len; the caller is
 * responsible for computing it so the hot path doesn't need to walk the
 * iov twice.
 */
static void
eventlog_event_write_impl(struct eventlog_session *session, uint32_t id,
    enum eventlog_level level, uint32_t keywords,
    const struct iovec *iov, int iovcnt, size_t payload_size)
{
	struct eventlog_event_header hdr;
	struct eventlog_provider *provider;
	size_t total_size;

	MPASS(session != NULL);
	if (__predict_false(session == NULL))
		return;

	provider = session->provider;
	MPASS(provider != NULL);

	MPASS(iovcnt >= 0);
	MPASS(iovcnt == 0 || iov != NULL);

	total_size = sizeof(struct eventlog_event_header) + payload_size;

	if (__predict_false(total_size > UINT16_MAX))
		return;

	hdr.event_length = (uint16_t)total_size;
	hdr.RESERVED = 0;
	hdr.thread_id = (curthread != NULL) ? curthread->td_tid : 0;
	hdr.provider_id = provider->provider_id;
	hdr.session_id = session->session_id;
	hdr.event_id = id;

	/*
	 * Re-entrancy guard.  smr_enter() cannot nest, so if an NMI, interrupt
	 * filter, or C_DIRECT_EXEC callout logs while this CPU is already in an
	 * eventlog SMR section, stash the nested event into the scratch slot.
	 * critical_enter() pins us so the c_seq check, the hdr.cpu/timestamp
	 * capture below, and smr_enter() all agree on the CPU -- which is also
	 * what keeps timestamps non-decreasing per CPU (see
	 * eventlog_read_merged()): nesting can only happen once the capture
	 * below has already run for the outer call, so a stashed event's
	 * timestamp is always later.
	 */
	critical_enter();
	hdr.cpu = PCPU_GET(cpuid);
	hdr.timestamp = eventlog_now_us();
	if (__predict_false(zpcpu_get(evl.smr)->c_seq != SMR_SEQ_INVALID)) {
		if (eventlog_scratch_stash(session, &hdr, iov, iovcnt,
		    payload_size, level, keywords))
			atomic_add_long(&evl.reentrant_stashed, 1);
		else
			atomic_add_long(&evl.reentrant_drops, 1);
		critical_exit();
		return;
	}

	smr_enter(evl.smr);

	eventlog_deliver_event(session, &hdr, iov, iovcnt, payload_size,
	    level, keywords);

	/*
	 * Drain any stashed nested write while still inside the SMR section.
	 */
	eventlog_scratch_drain();

	smr_exit(evl.smr);
	critical_exit();
}

void
eventlog_event_write(struct eventlog_session *session, uint32_t id,
    enum eventlog_level level, uint32_t keywords, void *buffer, size_t length)
{
	struct iovec iov = { .iov_base = buffer, .iov_len = length };

	eventlog_event_write_impl(session, id, level, keywords, &iov, 1, length);
}

void
eventlog_event_write_gather(struct eventlog_session *session, uint32_t id,
    enum eventlog_level level, uint32_t keywords,
    const struct iovec *iov, int iovcnt)
{
	size_t payload_size = 0;
	int i;

	for (i = 0; i < iovcnt; i++)
		payload_size += iov[i].iov_len;
	eventlog_event_write_impl(session, id, level, keywords,
	    iov, iovcnt, payload_size);
}

u_long
eventlog_get_reentrant_drops(void)
{
	return (atomic_load_long(&evl.reentrant_drops));
}

u_long
eventlog_get_reentrant_stashed(void)
{
	return (atomic_load_long(&evl.reentrant_stashed));
}

/* Test hook: ids drained by eventlog_test_drain_provider_ids(). */
static uint16_t *eventlog_test_drained_ids;
static u_int eventlog_test_drained_count;

/*
 * Test hook: drain the provider_id pool to empty so a test can verify
 * exhaustion behavior without registering ~64K real providers. Pair with
 * eventlog_test_release_provider_ids() before anything else registers.
 */
u_int
eventlog_test_drain_provider_ids(void)
{
	uint16_t *ids;
	u_int n;
	int id;

	MPASS(eventlog_test_drained_ids == NULL);
	ids = malloc(UINT16_MAX * sizeof(*ids), M_EVENTLOG, M_WAITOK);
	n = 0;
	while ((id = alloc_unr(evl.provider_ids)) != -1)
		ids[n++] = (uint16_t)id;
	eventlog_test_drained_ids = ids;
	eventlog_test_drained_count = n;
	return (n);
}

/* Test hook: undo eventlog_test_drain_provider_ids(). */
void
eventlog_test_release_provider_ids(void)
{
	u_int i;

	for (i = 0; i < eventlog_test_drained_count; i++)
		free_unr(evl.provider_ids, eventlog_test_drained_ids[i]);
	free(eventlog_test_drained_ids, M_EVENTLOG);
	eventlog_test_drained_ids = NULL;
	eventlog_test_drained_count = 0;
}

/*
 * Create a device-based subscriber with per-CPU buffers plus an
 * auto-managed pool of pseudo-CPU sources for user-space provider streams.
 *
 * Source indices [0, maxcpu) are real CPUs and get their ring buffers
 * allocated up front here (sleepable context).  Indices [maxcpu,
 * total_sources) are user streams: their metadata is sized to the
 * kern.eventlog.max_user_streams cap (cheap), but their ring buffers are
 * allocated lazily on first push (eventlog_user_stream_get) and freed on
 * idle reclaim, so a subscriber pays only for the user streams actually in
 * flight.  The subscriber declares nothing about user streams.
 *
 * The subscriber is automatically added to the global subscribers list.
 * Returns NULL on failure, subscriber pointer on success.
 */
struct eventlog_subscriber *
eventlog_subscriber_create_device(uint32_t buffer_size_per_cpu)
{
	struct eventlog_subscriber *subscriber;
	struct eventlog_percpu_buffer *percpu_buffers;
	uint32_t user_buffer_size, hash_size;
	int src, maxcpu, total;
	u_int cap, i;

	if (buffer_size_per_cpu < EVENTLOG_BUFFER_SIZE_MIN ||
	    buffer_size_per_cpu > EVENTLOG_BUFFER_SIZE_MAX)
		return (NULL);

	maxcpu = mp_maxid + 1;

	/*
	 * Clamp the user-stream cap so that maxcpu + cap stays within the
	 * uint16_t source index space and a slot index still fits the signed
	 * 16-bit hash/active links (which use -1 as the empty sentinel), then
	 * derive a power-of-two hash table at least as large as the cap
	 * (min 64).
	 */
	cap = eventlog_max_user_streams;
	if (cap > (u_int)(UINT16_MAX - maxcpu))
		cap = UINT16_MAX - maxcpu;
	if (cap > INT16_MAX)
		cap = INT16_MAX;
	user_buffer_size = eventlog_user_buffer_size;
	if (user_buffer_size < EVENTLOG_BUFFER_SIZE_MIN)
		user_buffer_size = EVENTLOG_BUFFER_SIZE_MIN;
	else if (user_buffer_size > EVENTLOG_BUFFER_SIZE_MAX)
		user_buffer_size = EVENTLOG_BUFFER_SIZE_MAX;

	for (hash_size = 64; hash_size < cap; hash_size <<= 1)
		;

	/* Allocate subscriber structure */
	subscriber = malloc(sizeof(*subscriber), M_EVENTLOG, M_ZERO | M_WAITOK);
	MPASS(subscriber != NULL);

	CK_SLIST_INIT(&subscriber->subscriptions);
	STAILQ_INIT(&subscriber->specs);
	subscriber->type = EVENTLOG_SUBSCRIBER_TYPE_DEVICE;
	subscriber->u.device.buffer_size_per_cpu = buffer_size_per_cpu;
	subscriber->u.device.reader_waiting = 0;
	subscriber->u.device.heap_size = 0;
	mtx_init(&subscriber->dump_pending_mtx, "eventlog dump pending",
	    NULL, MTX_DEF);
	cv_init(&subscriber->dump_pending_cv, "evl_dump");
	TAILQ_INIT(&subscriber->user_dumps);

	total = maxcpu + cap;
	subscriber->u.device.maxcpu = (uint16_t)maxcpu;
	subscriber->u.device.total_sources = (uint16_t)total;
	subscriber->u.device.user_stream_cap = (uint16_t)cap;
	subscriber->u.device.user_stream_active = 0;
	subscriber->u.device.user_buffer_size = user_buffer_size;
	subscriber->u.device.user_hash_mask = hash_size - 1;
	subscriber->u.device.consumer_wc = 0;
	subscriber->u.device.commit_seq = 0;
	subscriber->u.device.swept_seq = 0;
	mtx_init(&subscriber->u.device.user_lock, "eventlog user streams",
	    NULL, MTX_DEF);

	/* Allocate source buffers (real CPUs + user-stream pseudo-CPUs) */
	percpu_buffers = malloc(sizeof(*percpu_buffers) * total,
	    M_EVENTLOG, M_WAITOK | M_ZERO);
	MPASS(percpu_buffers != NULL);
	subscriber->u.device.percpu_buffers = percpu_buffers;

	/* Allocate cpu_timestamps and heap for merge ordering */
	subscriber->u.device.cpu_timestamps = malloc(sizeof(uint64_t) * total,
	    M_EVENTLOG, M_WAITOK | M_ZERO);
	MPASS(subscriber->u.device.cpu_timestamps != NULL);
	subscriber->u.device.heap_cpus = malloc(sizeof(uint16_t) * total,
	    M_EVENTLOG, M_WAITOK | M_ZERO);
	MPASS(subscriber->u.device.heap_cpus != NULL);
	for (src = 0; src < total; src++)
		subscriber->u.device.cpu_timestamps[src] = EVENTLOG_TIMESTAMP_NONE;

	/*
	 * User-stream metadata: sized to the cap, cheap, no ring buffers yet.
	 * user_active[] is a full permutation of slot indices; entries
	 * [0, user_stream_active) are live and [user_stream_active, cap) are
	 * free, with each slot's active_idx tracking its position.  This makes
	 * activation and reclaim O(1) and lets callers iterate only live slots.
	 */
	subscriber->u.device.user_streams = malloc(
	    sizeof(struct eventlog_user_stream) * cap,
	    M_EVENTLOG, M_WAITOK | M_ZERO);
	MPASS(subscriber->u.device.user_streams != NULL);
	subscriber->u.device.user_active = malloc(sizeof(uint16_t) * cap,
	    M_EVENTLOG, M_WAITOK | M_ZERO);
	MPASS(subscriber->u.device.user_active != NULL);
	for (i = 0; i < cap; i++) {
		subscriber->u.device.user_streams[i].hnext = -1;
		subscriber->u.device.user_streams[i].active_idx = (uint16_t)i;
		subscriber->u.device.user_active[i] = (uint16_t)i;
	}
	subscriber->u.device.user_hash = malloc(sizeof(int16_t) * hash_size,
	    M_EVENTLOG, M_WAITOK);
	MPASS(subscriber->u.device.user_hash != NULL);
	for (i = 0; i < hash_size; i++)
		subscriber->u.device.user_hash[i] = -1;

	/*
	 * Allocate a single power-of-two ring buffer for each real CPU.
	 * User-stream pseudo-sources are left zeroed and populated lazily
	 * on first push.
	 */
	{
		uint32_t ring_size = eventlog_ring_pow2(buffer_size_per_cpu);

		for (src = 0; src < maxcpu; src++) {
			percpu_buffers[src].buffer_size = ring_size;
			percpu_buffers[src].buffer_mask = ring_size - 1;
			percpu_buffers[src].head = 0;
			percpu_buffers[src].tail = 0;
			percpu_buffers[src].buffer = malloc(ring_size,
			    M_EVENTLOG, M_WAITOK | M_ZERO);
			MPASS(percpu_buffers[src].buffer != NULL);
		}
	}

	/* Add subscriber to global list */
	mtx_lock(&evl.subscribers_mtx);
	subscriber->subscriber_id = ++evl.next_subscriber_id;
	CK_LIST_INSERT_HEAD(&evl.subscribers, subscriber, link);
	mtx_unlock(&evl.subscribers_mtx);

	return (subscriber);
}

/*
 * Create a new callback-based subscriber.
 * callback: Function to call when events arrive.
 * callback_arg: Argument to pass to callback function.
 * The subscriber is automatically added to the global subscribers list.
 * Returns NULL on failure, subscriber pointer on success.
 */
struct eventlog_subscriber *
eventlog_subscriber_create_callback(eventlog_callback_t callback, void *callback_arg)
{
	struct eventlog_subscriber *subscriber;

	MPASS(callback != NULL);

	/* Allocate subscriber structure */
	subscriber = malloc(sizeof(*subscriber), M_EVENTLOG, M_ZERO | M_WAITOK);
	MPASS(subscriber != NULL);

	CK_SLIST_INIT(&subscriber->subscriptions);
	STAILQ_INIT(&subscriber->specs);
	subscriber->type = EVENTLOG_SUBSCRIBER_TYPE_CALLBACK;
	subscriber->u.callback.callback = callback;
	subscriber->u.callback.callback_arg = callback_arg;
	mtx_init(&subscriber->dump_pending_mtx, "eventlog dump pending",
	    NULL, MTX_DEF);
	cv_init(&subscriber->dump_pending_cv, "evl_dump");
	TAILQ_INIT(&subscriber->user_dumps);

	/* Add subscriber to global list */
	mtx_lock(&evl.subscribers_mtx);
	subscriber->subscriber_id = ++evl.next_subscriber_id;
	CK_LIST_INSERT_HEAD(&evl.subscribers, subscriber, link);
	mtx_unlock(&evl.subscribers_mtx);

	return (subscriber);
}

/*
 * Async dump_state machinery. One eventlog_dump_task per (subscriber,
 * provider) pair is enqueued on evl.dump_tq; the TQ thread publishes
 * (dump_thread, dump_target), invokes provider->dump_callback, then
 * decrements subscriber->dump_pending and signals dump_pending_cv.
 *
 * Subscriber and provider pointers in the task are kept alive by their
 * destroy paths draining the TQ before freeing memory.
 */
struct eventlog_dump_task {
	struct task task;
	struct eventlog_subscriber *subscriber;
	struct eventlog_provider *provider;
};

/*
 * Synthesise an EVENTLOG_DUMP_COMPLETE_ID event for `subscriber` once
 * `provider`'s dump_callback has finished. session_id is
 * EVENTLOG_SESSION_ID_NONE; the level/keyword filter matches
 * SESSION_CREATE/SESSION_END.
 */
void
eventlog_emit_dump_complete(struct eventlog_provider *provider,
    struct eventlog_subscriber *subscriber)
{
	struct eventlog_event_header hdr;
	struct eventlog_subscription *sub;
	struct iovec iov = { .iov_base = NULL, .iov_len = 0 };
	bool match = false;

	hdr.event_length = (uint16_t)sizeof(hdr);
	hdr.RESERVED = 0;
	hdr.thread_id = (curthread != NULL) ? curthread->td_tid : 0;
	hdr.provider_id = provider->provider_id;
	hdr.session_id = EVENTLOG_SESSION_ID_NONE;
	hdr.event_id = EVENTLOG_DUMP_COMPLETE_ID;

	smr_enter(evl.smr);
	hdr.cpu = PCPU_GET(cpuid);

	/* Timestamp captured post-smr_enter(); see eventlog_event_write_impl(). */
	hdr.timestamp = eventlog_now_us();

	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
		if (sub->provider == provider) {
			if (EVENTLOG_LEVEL_INFO <= sub->level &&
			    (sub->keywords & EVENTLOG_KEYWORD_SESSION) != 0)
				match = true;
			break;
		}
	}

	if (match) {
		if (subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE) {
			eventlog_subscriber_write_event_device(subscriber,
			    provider, EVENTLOG_SESSION_ID_NONE, hdr.cpu, &hdr,
			    &iov, 0, 0);
		} else {
			eventlog_subscriber_write_event_callback(subscriber,
			    provider, EVENTLOG_SESSION_ID_NONE, &hdr, &iov, 0,
			    0);
		}
	}

	smr_exit(evl.smr);
}

static void
eventlog_dump_task_handler(void *context, int pending __unused)
{
	struct eventlog_dump_task *dt = context;
	struct eventlog_subscriber *subscriber = dt->subscriber;
	struct eventlog_provider *provider = dt->provider;

	/* Sleeping between tasks lets static_boost raise our priority. */
	thread_lock(curthread);
	sched_prio(curthread, PRI_MAX_TIMESHARE);
	thread_unlock(curthread);

	/*
	 * No lock around the publication: the single-threaded TQ is the
	 * only writer; other threads' curthread != dump_thread so they
	 * always take the normal subscriber-fanout path regardless of
	 * any torn read.
	 */
	evl.dump_thread = curthread;
	evl.dump_target = subscriber;
	provider->dump_callback(provider, provider->dump_callback_arg);
	eventlog_emit_dump_complete(provider, subscriber);
	evl.dump_target = NULL;
	evl.dump_thread = NULL;

	mtx_lock(&subscriber->dump_pending_mtx);
	KASSERT(subscriber->dump_pending > 0,
	    ("eventlog: dump_pending underflow on %p", subscriber));
	if (--subscriber->dump_pending == 0)
		cv_broadcast(&subscriber->dump_pending_cv);
	mtx_unlock(&subscriber->dump_pending_mtx);

	free(dt, M_EVENTLOG);
}

/*
 * Block until every dump_state task outstanding for this subscriber
 * (queued or running) has finished.
 */
void
eventlog_subscriber_drain_dumps(struct eventlog_subscriber *subscriber)
{

	if (subscriber == NULL)
		return;

	mtx_lock(&subscriber->dump_pending_mtx);
	while (subscriber->dump_pending > 0)
		cv_wait(&subscriber->dump_pending_cv,
		    &subscriber->dump_pending_mtx);
	mtx_unlock(&subscriber->dump_pending_mtx);
}

static void
eventlog_subscriber_disable_task(void *context, int pending __unused)
{
	struct eventlog_subscriber *subscriber = context;
	struct eventlog_subscription *sub;

	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link)
		eventlog_update_provider_enablement(sub->provider);
}

struct eventlog_enable_task {
	struct task task;
	struct eventlog_provider *provider;
};

static void
eventlog_provider_enable_task(void *context, int pending __unused)
{
	struct eventlog_enable_task *et = context;

	eventlog_update_provider_enablement(et->provider);
}

/*
 * Destroy a subscriber and update provider enablement.
 */
void
eventlog_subscriber_destroy(struct eventlog_subscriber *subscriber)
{
	struct eventlog_subscription *sub, *sub_next;
	struct eventlog_user_dump *ud;
	struct task disable_task;

	if (subscriber == NULL)
		return;

	/*
	 * Remove from the global list (making us invisible to control-channel
	 * PUSH_DUMP/DUMP_DONE lookups, which run under subscribers_mtx) and
	 * cancel any outstanding user-provider dump requests in the same
	 * critical section.  Their DUMP_DONE may never arrive, so we drop the
	 * dump_pending references here rather than let drain block forever.
	 *
	 * Once unlisted, a destroyed provider's unbind can no longer drop our
	 * subscriptions, so the enablement walk is queued on dump_tq in the
	 * same critical section: eventlog_provider_destroy() either unbinds
	 * first or drains dump_tq before freeing.
	 */
	TASK_INIT(&disable_task, 0, eventlog_subscriber_disable_task,
	    subscriber);
	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_REMOVE(subscriber, link);
	mtx_lock(&subscriber->dump_pending_mtx);
	while ((ud = TAILQ_FIRST(&subscriber->user_dumps)) != NULL) {
		TAILQ_REMOVE(&subscriber->user_dumps, ud, link);
		if (subscriber->dump_pending > 0)
			subscriber->dump_pending--;
		free(ud, M_EVENTLOG);
	}
	mtx_unlock(&subscriber->dump_pending_mtx);
	taskqueue_enqueue(evl.dump_tq, &disable_task);
	mtx_unlock(&evl.subscribers_mtx);

	/*
	 * Drain kernel-provider dump tasks; they reference this subscriber's
	 * buffers and would UAF if we freed them mid-callback.
	 */
	eventlog_subscriber_drain_dumps(subscriber);

	/* Wait for the provider enablement updates (we're no longer visible) */
	taskqueue_drain(evl.dump_tq, &disable_task);

	/* Wait for all SMR readers before freeing */
	smr_synchronize(evl.smr);

	/* Free subscriptions, buffers, and subscriber */
	CK_SLIST_FOREACH_SAFE(sub, &subscriber->subscriptions, link, sub_next) {
		free(sub, M_EVENTLOG);
	}

	/* Free remembered subscription specs */
	{
		struct eventlog_sub_spec *spec, *spec_next;

		STAILQ_FOREACH_SAFE(spec, &subscriber->specs, link, spec_next)
			free(spec, M_EVENTLOG);
		STAILQ_INIT(&subscriber->specs);
	}

	/* Clean up subscriber based on type */
	if (subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE) {
		int src, total = subscriber->u.device.total_sources;
		struct eventlog_percpu_buffer *percpu_buffers = subscriber->u.device.percpu_buffers;

		if (percpu_buffers != NULL) {
			for (src = 0; src < total; src++) {
				if (percpu_buffers[src].buffer != NULL)
					free(percpu_buffers[src].buffer, M_EVENTLOG);
			}
			free(percpu_buffers, M_EVENTLOG);
		}
		if (subscriber->u.device.cpu_timestamps != NULL)
			free(subscriber->u.device.cpu_timestamps, M_EVENTLOG);
		if (subscriber->u.device.heap_cpus != NULL)
			free(subscriber->u.device.heap_cpus, M_EVENTLOG);
		if (subscriber->u.device.user_streams != NULL)
			free(subscriber->u.device.user_streams, M_EVENTLOG);
		if (subscriber->u.device.user_active != NULL)
			free(subscriber->u.device.user_active, M_EVENTLOG);
		if (subscriber->u.device.user_hash != NULL)
			free(subscriber->u.device.user_hash, M_EVENTLOG);
		mtx_destroy(&subscriber->u.device.user_lock);
	}
	/* Callback subscribers don't need cleanup */

	cv_destroy(&subscriber->dump_pending_cv);
	mtx_destroy(&subscriber->dump_pending_mtx);
	free(subscriber, M_EVENTLOG);
}

/*
 * Enqueue one async dump_state replay for (subscriber, provider).
 *
 * User-space providers replay state out of process: post a DUMP_REQUEST to
 * the owning channel's control queue and let the producer's background
 * thread call its dump callback and PUSH_DUMP the result back scoped to
 * this subscriber.
 *
 * In-kernel providers with a dump_callback get an async task on
 * evl.dump_tq instead. Bumping dump_pending under the subscriber's mtx
 * ensures a racing destroy() either sees the pending count and waits, or
 * finds none yet and our task is still scheduled to fire after the caller
 * returns.
 */
static void
eventlog_enqueue_dump_task(struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider)
{
	struct eventlog_dump_task *dt;

	if (provider->is_userspace) {
		eventlog_user_dump_request(subscriber, provider);
		return;
	}

	if (provider->dump_callback == NULL)
		return;

	dt = malloc(sizeof(*dt), M_EVENTLOG, M_NOWAIT);
	if (dt == NULL)
		return;
	TASK_INIT(&dt->task, 0, eventlog_dump_task_handler, dt);
	dt->subscriber = subscriber;
	dt->provider = provider;

	mtx_lock(&subscriber->dump_pending_mtx);
	subscriber->dump_pending++;
	mtx_unlock(&subscriber->dump_pending_mtx);

	taskqueue_enqueue(evl.dump_tq, &dt->task);
}

/*
 * Subscribe to a single provider. Handles both new subscriptions and
 * updating existing ones.
 *
 * On a brand-new subscription (not an in-place update) and only when
 * the provider has a dump_callback, enqueue one task on evl.dump_tq
 * so the provider can replay current state. Re-subscribing does not
 * re-fire the dump -- see EVENTLOG_IOCTL_TRIGGER_DUMP_STATE for an
 * explicit way to ask for a fresh replay on an existing subscription.
 */
static void
eventlog_subscriber_add_subscription_one(struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider, enum eventlog_level level,
    uint32_t keywords, uint32_t flags)
{
	struct eventlog_subscription *sub, *new_sub;
	struct eventlog_provider *p;
	struct eventlog_enable_task et = { .provider = provider };

	new_sub = malloc(sizeof(*new_sub), M_EVENTLOG, M_WAITOK);
	MPASS(new_sub != NULL);
	new_sub->provider = provider;
	new_sub->level = level;
	new_sub->keywords = keywords;
	TASK_INIT(&et.task, 0, eventlog_provider_enable_task, &et);

	mtx_lock(&evl.subscribers_mtx);

	/*
	 * provider came from an unlocked snapshot of evl.providers.  Bind only
	 * if it is still listed, so its unbind sees this subscription, and
	 * queue the enablement update on dump_tq (drained before the free).
	 */
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(p, &evl.providers, link)
		if (p == provider)
			break;
	mtx_unlock(&evl.providers_lock);
	if (p == NULL) {
		mtx_unlock(&evl.subscribers_mtx);
		free(new_sub, M_EVENTLOG);
		return;
	}

	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
		if (sub->provider == provider) {
			/* Already subscribed - update in place */
			sub->level = level;
			sub->keywords = keywords;
			break;
		}
	}
	if (sub == NULL)
		CK_SLIST_INSERT_HEAD(&subscriber->subscriptions, new_sub, link);

	/* Enable the provider before its dump task runs on the same queue. */
	taskqueue_enqueue(evl.dump_tq, &et.task);
	if (sub == NULL && (flags & EVENTLOG_SUBSCRIPTION_DUMP_STATE) != 0)
		eventlog_enqueue_dump_task(subscriber, provider);

	mtx_unlock(&evl.subscribers_mtx);

	if (sub != NULL)
		free(new_sub, M_EVENTLOG);
	taskqueue_drain(evl.dump_tq, &et.task);
}

/*
 * Add a subscription to a subscriber.
 * Subscribes to ALL providers matching provider_name (multiple providers
 * may share the same name, e.g., different TCP stacks each registering "tcp").
 * Returns 0 on success, error code on failure.
 *
 * `flags` is a bitmask of EVENTLOG_SUBSCRIPTION_* values; unknown bits
 * return EINVAL. With EVENTLOG_SUBSCRIPTION_DUMP_STATE set, every
 * newly-subscribed provider with a dump_callback gets an asynchronous
 * dump enqueued; eventlog_subscriber_drain_dumps() waits for them.
 */
int
eventlog_subscriber_add_subscription(struct eventlog_subscriber *subscriber,
    const char *provider_name, enum eventlog_level level, uint32_t keywords,
    uint32_t flags)
{
	struct eventlog_provider *provider;
	struct eventlog_provider *small[16];
	struct eventlog_provider **matched;
	struct eventlog_sub_spec *spec;
	int nmatched, cap_matched;
	int i;

	MPASS(subscriber != NULL);
	MPASS(provider_name != NULL);

	if ((flags & ~EVENTLOG_SUBSCRIPTION_FLAGS_VALID) != 0)
		return (EINVAL);
	if (strlen(provider_name) >= EVENTLOG_PROVIDER_NAME_MAX)
		return (EINVAL);

	/*
	 * Remember the request so a provider that registers later (e.g. a
	 * user-space provider process) is bound automatically. Allocated
	 * before taking any lock since malloc may sleep.
	 */
	spec = malloc(sizeof(*spec), M_EVENTLOG, M_WAITOK | M_ZERO);
	strlcpy(spec->name, provider_name, EVENTLOG_PROVIDER_NAME_MAX);
	spec->level = level;
	spec->keywords = keywords;
	spec->flags = flags;

	/*
	 * Count matching providers, size a match array (no fixed cap, so all
	 * same-name providers bind), then collect into it.  A small on-stack
	 * array covers the common case without allocating.  Any provider that
	 * registers after the spec is armed binds via the late-binding path.
	 */
	cap_matched = 0;
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link)
		if (strcmp(provider->name, provider_name) == 0)
			cap_matched++;
	mtx_unlock(&evl.providers_lock);

	if (cap_matched <= (int)nitems(small))
		matched = small;
	else
		matched = malloc(cap_matched * sizeof(*matched), M_EVENTLOG,
		    M_WAITOK);

	nmatched = 0;
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link) {
		if (strcmp(provider->name, provider_name) == 0 &&
		    nmatched < cap_matched)
			matched[nmatched++] = provider;
	}
	mtx_unlock(&evl.providers_lock);

	/*
	 * Arm the spec (matched now, or deferred for a future provider) and
	 * bind any providers that already exist.  Subscribing to a name with
	 * no live provider always succeeds; the spec binds when one appears.
	 */
	mtx_lock(&evl.subscribers_mtx);
	STAILQ_INSERT_TAIL(&subscriber->specs, spec, link);
	mtx_unlock(&evl.subscribers_mtx);

	for (i = 0; i < nmatched; i++)
		eventlog_subscriber_add_subscription_one(subscriber,
		    matched[i], level, keywords, flags);

	if (matched != small)
		free(matched, M_EVENTLOG);

	return (0);
}

/*
 * Replace the keyword mask on an existing subscription, leaving its level
 * and dump-state history alone.  The retained spec is updated too, so a
 * same-named provider binding later comes up with the new mask.  Returns
 * ENOENT if this subscriber never subscribed to provider_name.
 */
int
eventlog_subscriber_set_subscription_keywords(
    struct eventlog_subscriber *subscriber, const char *provider_name,
    uint32_t keywords)
{
	struct eventlog_provider *provider;
	struct eventlog_enable_task small[4];
	struct eventlog_enable_task *et;
	struct eventlog_subscription *sub;
	struct eventlog_sub_spec *spec;
	int nmatched, cap_matched;
	int i;
	bool found = false;

	MPASS(subscriber != NULL);
	MPASS(provider_name != NULL);

	if (strlen(provider_name) >= EVENTLOG_PROVIDER_NAME_MAX)
		return (EINVAL);

	/* Size the match array before taking any lock, as malloc may sleep. */
	cap_matched = 0;
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link)
		if (strcmp(provider->name, provider_name) == 0)
			cap_matched++;
	mtx_unlock(&evl.providers_lock);

	if (cap_matched <= (int)nitems(small))
		et = small;
	else
		et = mallocarray(cap_matched, sizeof(*et), M_EVENTLOG,
		    M_WAITOK);

	nmatched = 0;
	mtx_lock(&evl.providers_lock);
	LIST_FOREACH(provider, &evl.providers, link) {
		if (strcmp(provider->name, provider_name) == 0 &&
		    nmatched < cap_matched)
			et[nmatched++].provider = provider;
	}
	mtx_unlock(&evl.providers_lock);

	mtx_lock(&evl.subscribers_mtx);
	STAILQ_FOREACH(spec, &subscriber->specs, link) {
		if (strcmp(spec->name, provider_name) == 0) {
			spec->keywords = keywords;
			found = true;
		}
	}
	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
		if (strcmp(sub->provider->name, provider_name) == 0)
			sub->keywords = keywords;
	}

	/*
	 * The snapshot above was taken unlocked.  As in
	 * eventlog_subscriber_add_subscription_one(), update only providers
	 * still listed, via dump_tq, which eventlog_provider_destroy() drains
	 * before the free.
	 */
	if (!found)
		nmatched = 0;
	mtx_lock(&evl.providers_lock);
	for (i = 0; i < nmatched; i++) {
		LIST_FOREACH(provider, &evl.providers, link)
			if (provider == et[i].provider)
				break;
		et[i].provider = provider;
	}
	mtx_unlock(&evl.providers_lock);
	for (i = 0; i < nmatched; i++) {
		if (et[i].provider == NULL)
			continue;
		TASK_INIT(&et[i].task, 0, eventlog_provider_enable_task,
		    &et[i]);
		taskqueue_enqueue(evl.dump_tq, &et[i].task);
	}
	mtx_unlock(&evl.subscribers_mtx);

	for (i = 0; i < nmatched; i++)
		if (et[i].provider != NULL)
			taskqueue_drain(evl.dump_tq, &et[i].task);

	if (et != small)
		free(et, M_EVENTLOG);

	return (found ? 0 : ENOENT);
}

struct eventlog_announcement {
	struct eventlog_provider_info info;
	uint8_t *blob_payload;		/* NULL: no PROVIDER_BLOB record */
	size_t blob_payload_len;
};

/*
 * Build the provider-announcement records once per bind.  Allocates
 * (M_NOWAIT), so it runs before the SMR section the writes need.
 */
static void
eventlog_announcement_init(struct eventlog_announcement *a,
    struct eventlog_provider *provider)
{
	size_t max_blob;
	uint32_t blob_sz;

	memset(a, 0, sizeof(*a));
	a->info.provider_id = provider->provider_id;
	strlcpy(a->info.name, provider->name, sizeof(a->info.name));
	memcpy(a->info.schema_id, provider->schema_id,
	    EVENTLOG_DECODE_SCHEMA_ID_LEN);

	if (provider->decode_blob == NULL || provider->decode_blob_size == 0)
		return;
	max_blob = (size_t)UINT16_MAX - sizeof(struct eventlog_event_header) -
	    EVENTLOG_DECODE_SCHEMA_ID_LEN - sizeof(uint32_t);
	if (provider->decode_blob_size > max_blob)
		return;

	blob_sz = (uint32_t)provider->decode_blob_size;
	a->blob_payload_len = EVENTLOG_DECODE_SCHEMA_ID_LEN + sizeof(blob_sz) +
	    blob_sz;
	a->blob_payload = malloc(a->blob_payload_len, M_EVENTLOG, M_NOWAIT);
	if (a->blob_payload == NULL)
		return;
	memcpy(a->blob_payload, provider->schema_id,
	    EVENTLOG_DECODE_SCHEMA_ID_LEN);
	memcpy(a->blob_payload + EVENTLOG_DECODE_SCHEMA_ID_LEN, &blob_sz,
	    sizeof(blob_sz));
	memcpy(a->blob_payload + EVENTLOG_DECODE_SCHEMA_ID_LEN + sizeof(blob_sz),
	    provider->decode_blob, blob_sz);
}

static void
eventlog_announcement_write(struct eventlog_provider *provider,
    struct eventlog_subscriber *subscriber, uint32_t event_id,
    void *payload, size_t payload_len)
{
	struct eventlog_event_header hdr;
	struct iovec iov;

	memset(&hdr, 0, sizeof(hdr));
	hdr.event_length = (uint16_t)(sizeof(hdr) + payload_len);
	hdr.thread_id = (curthread != NULL) ? curthread->td_tid : 0;
	hdr.provider_id = provider->provider_id;
	hdr.session_id = EVENTLOG_SESSION_ID_NONE;
	hdr.event_id = event_id;
	hdr.cpu = PCPU_GET(cpuid);
	hdr.timestamp = eventlog_now_us();
	iov.iov_base = payload;
	iov.iov_len = payload_len;
	if (subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE) {
		eventlog_subscriber_write_event_device(subscriber, provider,
		    EVENTLOG_SESSION_ID_NONE, hdr.cpu, &hdr, &iov, 1,
		    payload_len);
	} else {
		eventlog_subscriber_write_event_callback(subscriber, provider,
		    EVENTLOG_SESSION_ID_NONE, &hdr, &iov, 1, payload_len);
	}
}

/*
 * Synthesise EVENTLOG_PROVIDER_INFO_ID and (when the decode blob fits in
 * one record) EVENTLOG_PROVIDER_BLOB_ID into `subscriber`'s stream for a
 * just-bound provider.  Emitted at bind time so a capture is self-
 * describing even if the provider unregisters before the next
 * GET_PROVIDERS poll; elog(1) applies these records to its map/registry
 * and embeds them into the output file.  No level/keyword filter: the
 * subscriber just bound this provider, so it wants the announcement.
 * The caller entered evl.smr while `subscriber` was still on
 * evl.subscribers, which keeps eventlog_subscriber_destroy() from freeing
 * it until smr_exit().
 */
static void
eventlog_emit_provider_announcement(struct eventlog_provider *provider,
    struct eventlog_subscriber *subscriber,
    const struct eventlog_announcement *a)
{
	struct eventlog_provider_info info = a->info;

	eventlog_announcement_write(provider, subscriber,
	    EVENTLOG_PROVIDER_INFO_ID, &info, sizeof(info));
	if (a->blob_payload != NULL)
		eventlog_announcement_write(provider, subscriber,
		    EVENTLOG_PROVIDER_BLOB_ID, a->blob_payload,
		    a->blob_payload_len);
}

/*
 * Bind a freshly-registered provider to every subscriber that has a
 * remembered spec matching its name but is not yet subscribed to it.
 * Uses M_NOWAIT under evl.subscribers_mtx; on allocation failure the
 * binding is skipped (best effort).  Then emit a provider-announcement
 * record into each newly-bound subscriber's stream so the capture names the
 * provider even if it unregisters before the next GET_PROVIDERS poll.
 */
static void
eventlog_bind_provider_to_subscribers(struct eventlog_provider *provider)
{
	struct eventlog_subscriber *subscriber;
	struct eventlog_subscriber *targets_small[16];
	struct eventlog_subscriber **targets;
	struct eventlog_subscription *sub, *new_sub;
	struct eventlog_sub_spec *spec;
	struct eventlog_announcement a;
	uint32_t ntargets = 0, cap_targets = 0;
	bool bound_any = false;
	uint32_t i;

	/*
	 * Count matching unbound subscribers first so the target array can
	 * be sized without growing under the lock.  Over-count is fine (a
	 * concurrent subscribe may bind before we re-walk).
	 */
	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_FOREACH(subscriber, &evl.subscribers, link)
		cap_targets++;
	mtx_unlock(&evl.subscribers_mtx);

	if (cap_targets == 0)
		return;
	if (cap_targets <= nitems(targets_small))
		targets = targets_small;
	else {
		targets = malloc(cap_targets * sizeof(*targets), M_EVENTLOG,
		    M_NOWAIT);
		if (targets == NULL) {
			targets = targets_small;
			cap_targets = nitems(targets_small);
		}
	}

	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_FOREACH(subscriber, &evl.subscribers, link) {
		bool want = false, present = false;
		enum eventlog_level level = EVENTLOG_LEVEL_NONE;
		uint32_t keywords = 0;

		STAILQ_FOREACH(spec, &subscriber->specs, link) {
			if (strcmp(spec->name, provider->name) == 0) {
				want = true;
				level = spec->level;
				keywords = spec->keywords;
				break;
			}
		}
		if (!want)
			continue;

		CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
			if (sub->provider == provider) {
				present = true;
				break;
			}
		}
		if (present)
			continue;

		new_sub = malloc(sizeof(*new_sub), M_EVENTLOG, M_NOWAIT);
		if (new_sub == NULL)
			continue;
		new_sub->provider = provider;
		new_sub->level = level;
		new_sub->keywords = keywords;
		CK_SLIST_INSERT_HEAD(&subscriber->subscriptions, new_sub, link);
		bound_any = true;
		if (ntargets < cap_targets)
			targets[ntargets++] = subscriber;
	}
	if (ntargets > 0)
		eventlog_announcement_init(&a, provider);
	else
		a.blob_payload = NULL;
	/*
	 * Enter SMR before dropping the lock: a subscriber unlinked after
	 * this point is freed only after smr_exit().
	 */
	smr_enter(evl.smr);
	mtx_unlock(&evl.subscribers_mtx);
	for (i = 0; i < ntargets; i++)
		eventlog_emit_provider_announcement(provider, targets[i], &a);
	smr_exit(evl.smr);

	free(a.blob_payload, M_EVENTLOG);
	if (targets != targets_small)
		free(targets, M_EVENTLOG);

	if (bound_any)
		eventlog_update_provider_enablement(provider);
}

/*
 * Remove all subscriptions pointing at a provider being destroyed, so no
 * subscriber dereferences freed memory. Subscribers keep their specs so a
 * re-registered provider of the same name rebinds.
 */
static void
eventlog_unbind_provider_from_subscribers(struct eventlog_provider *provider)
{
	struct eventlog_subscriber *subscriber;
	struct eventlog_subscription *sub, *tmp;
	CK_SLIST_HEAD(, eventlog_subscription) dead =
	    CK_SLIST_HEAD_INITIALIZER(dead);

	mtx_lock(&evl.subscribers_mtx);
	CK_LIST_FOREACH(subscriber, &evl.subscribers, link) {
		CK_SLIST_FOREACH_SAFE(sub, &subscriber->subscriptions, link, tmp) {
			if (sub->provider != provider)
				continue;
			CK_SLIST_REMOVE(&subscriber->subscriptions, sub,
			    eventlog_subscription, link);
			CK_SLIST_INSERT_HEAD(&dead, sub, link);
		}
	}
	mtx_unlock(&evl.subscribers_mtx);

	/* Wait out SMR readers, then free the detached subscriptions. */
	if (!CK_SLIST_EMPTY(&dead)) {
		smr_synchronize(evl.smr);
		while ((sub = CK_SLIST_FIRST(&dead)) != NULL) {
			CK_SLIST_REMOVE_HEAD(&dead, link);
			free(sub, M_EVENTLOG);
		}
	}
}

/*
 * Re-trigger a dump_state replay for every dump-capable provider
 * `subscriber` is currently subscribed to, without adding or changing
 * any subscription. This is what EVENTLOG_IOCTL_TRIGGER_DUMP_STATE
 * dispatches to.
 */
void
eventlog_subscriber_trigger_dump_state(struct eventlog_subscriber *subscriber)
{
	struct eventlog_subscription *sub;

	MPASS(subscriber != NULL);

	/*
	 * Enqueue under evl.subscribers_mtx, as
	 * eventlog_subscriber_add_subscription_one() does.  A provider (and
	 * its user channel) stays allocated while its subscription is listed:
	 * eventlog_provider_destroy() unbinds under this lock before freeing.
	 * The enqueue does not sleep.
	 */
	mtx_lock(&evl.subscribers_mtx);
	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link)
		eventlog_enqueue_dump_task(subscriber, sub->provider);
	mtx_unlock(&evl.subscribers_mtx);
}

/*
 * Update provider enablement based on all active subscribers.
 * Keywords are OR'ed, level is MAX (most verbose) of all subscribers.
 *
 * sessions_lock is held across the recount and per-session update so
 * the subscribers_changed callback fires exactly once per real 0<->N
 * edge. The callback runs after the lock is dropped.
 */
static void
eventlog_update_provider_enablement(struct eventlog_provider *provider)
{
	struct eventlog_session *session;
	struct eventlog_subscriber *subscriber;
	struct eventlog_subscription *sub;
	enum eventlog_level max_level = EVENTLOG_LEVEL_NONE;
	uint32_t or_keywords = 0;
	bool has_subscribers = false;
	bool transitioned = false;

	MPASS(provider != NULL);

	mtx_lock(&provider->sessions_lock);

	smr_enter(evl.smr);
	CK_LIST_FOREACH(subscriber, &evl.subscribers, link) {
		CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
			if (sub->provider == provider) {
				has_subscribers = true;
				or_keywords |= sub->keywords;
				if (sub->level > max_level)
					max_level = sub->level;
			}
		}
	}
	smr_exit(evl.smr);

	if (provider->has_subscribers != has_subscribers) {
		provider->has_subscribers = has_subscribers;
		transitioned = true;
	}

	/* Update provider enablement */
	if (has_subscribers) {
		provider->keywords = or_keywords;
		provider->level = max_level;
	} else {
		/* No subscribers - disable provider */
		provider->keywords = 0;
		provider->level = EVENTLOG_LEVEL_NONE;
	}

	/*
	 * Publish the new enablement to a user-space provider's mmap'd page so
	 * its _ENABLED() macro sees the change with no system call.  Write
	 * keywords before level (release) so a lock-free reader never observes
	 * a higher level paired with stale keywords; the bumped generation
	 * lets readers detect updates.  A momentary mismatch only risks one
	 * spuriously (un)gated event, which the kernel re-filters on push.
	 */
	if (provider->user_enable != NULL) {
		provider->user_enable->effective_keywords = provider->keywords;
		atomic_store_rel_32(&provider->user_enable->effective_level,
		    (uint32_t)provider->level);
		atomic_add_32(&provider->user_enable->generation, 1);
	}

	/* Update all sessions' effective values */
	LIST_FOREACH(session, &provider->sessions, link) {
		eventlog_session_update_effective(session, provider);
	}
	mtx_unlock(&provider->sessions_lock);

	if (transitioned) {
		if (provider->subscribers_changed != NULL)
			provider->subscribers_changed(provider, has_subscribers,
			    provider->subscribers_changed_arg);
		else if (provider->is_userspace && provider->chan != NULL) {
			(void)eventlog_channel_enqueue_control(provider->chan,
			    EVENTLOG_CONTROL_SUBSCRIBERS_CHANGED,
			    provider->provider_id, has_subscribers ? 1 : 0, 0);
			eventlog_channel_publish_consumer(provider->chan);
		}
	}
}

/*
 * Account a dropped device write.  User-space provider streams live at
 * source indices >= maxcpu (the real per-CPU sources occupy [0, maxcpu));
 * attribute their buffer-full drops to user_dropped_full so a stalled
 * user producer is distinguishable from real kernel-CPU overruns.
 */
static inline void
eventlog_count_device_drop(struct eventlog_subscriber *subscriber, uint16_t cpu)
{
	if (cpu >= subscriber->u.device.maxcpu)
		atomic_add_long(&subscriber->user_dropped_full, 1);
	else
		atomic_add_long(&subscriber->dropped_events, 1);
}

/*
 * Write an event to a device-based subscriber's per-source ring (a real
 * per-CPU source, or a user-stream pseudo-source at maxcpu+slot -- see
 * `src` below).  Format: header (includes provider_id, session_id,
 * event_id) + payload.
 *
 * Single producer per source (the SMR critical section pins a real-CPU
 * writer and disables preemption; a user-stream source's user_lock gives
 * the same guarantee).  The producer owns head and only reads tail, so
 * publication is a single release store of head -- no CAS, no lock.  A
 * record never straddles the physical end: if it will not fit, the
 * remaining tail bytes are skipped (marked with a PAD when a header fits)
 * and the record is placed at offset 0.
 */
EVENTLOG_INLINING void
eventlog_subscriber_write_event_device(struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider, uint64_t session_id, uint16_t src,
    struct eventlog_event_header *hdr, const struct iovec *iov, int iovcnt,
    size_t payload_size)
{
	struct eventlog_percpu_buffer *pcpu_buf;
	uint8_t *buf;
	uint32_t size, mask, head, head_old, tail, used, offset, to_end, total;
	uint32_t event_len = (uint32_t)hdr->event_length;
	uint32_t waiting;
	bool wrap = false;
	int i;

	MPASS(subscriber != NULL);
	MPASS(provider != NULL);
	MPASS(hdr != NULL);
	MPASS(subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE);
	MPASS(src < subscriber->u.device.total_sources);
#ifdef INVARIANTS
	size_t expected_length = sizeof(struct eventlog_event_header) + payload_size;
	MPASS(hdr->event_length == expected_length);
	MPASS(hdr->RESERVED == 0);
#endif

	pcpu_buf = &subscriber->u.device.percpu_buffers[src];
	size = pcpu_buf->buffer_size;
	mask = pcpu_buf->buffer_mask;
	MPASS(event_len <= size);

	/* Single producer owns head; only tail is shared with the reader. */
	head = pcpu_buf->head;
	head_old = head;
	tail = atomic_load_acq_32(&pcpu_buf->tail);
	used = head - tail;
	offset = head & mask;
	to_end = size - offset;

	/* If the record would straddle the physical end, account for the
	 * skipped tail bytes as part of the reservation. */
	total = event_len;
	if (event_len > to_end) {
		wrap = true;
		total = to_end + event_len;
	}

	if (__predict_false(used + total > size)) {
		eventlog_count_device_drop(subscriber, src);
		return;
	}

	if (wrap) {
		if (to_end >= sizeof(struct eventlog_event_header)) {
			struct eventlog_event_header pad;

			memset(&pad, 0, sizeof(pad));
			memcpy(pcpu_buf->buffer + offset, &pad, sizeof(pad));
		}
		head += to_end;
		offset = 0;
	}

	/* Write header then payload segments at offset. */
	buf = pcpu_buf->buffer + offset;
	memcpy(buf, hdr, sizeof(struct eventlog_event_header));
	buf += sizeof(struct eventlog_event_header);
	for (i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len > 0) {
			memcpy(buf, iov[i].iov_base, iov[i].iov_len);
			buf += iov[i].iov_len;
		}
	}
	head += event_len;

	/* Publish: a single release store makes the pad (if any) and the
	 * record visible to the reader atomically. */
	atomic_store_rel_32(&pcpu_buf->head, head);

	/* If the ring is empty now that head is visible, this publish is the
	 * empty->nonempty transition the reader's resweep sequence gate keys
	 * on.  Re-check tail post-publish: the entry load can be stale if
	 * the reader drained the ring to empty between our tail load and
	 * the publish, and only a bump after the publish guarantees a
	 * resweep that runs from here on observes this record.  The release
	 * store above orders the record before the bump's release, so a
	 * reader that sees the bumped seq also sees the data. */
	if (__predict_false(atomic_load_acq_32(&pcpu_buf->tail) == head_old))
		atomic_add_rel_64(&subscriber->u.device.commit_seq, 1);

	/* The ring publishes each record immediately, so wake a blocked
	 * reader as soon as data is available (lower latency than the old
	 * batch-on-full wake). */
	waiting = atomic_load_acq_32(&subscriber->u.device.reader_waiting);
	if (__predict_false(waiting != EVENTLOG_READER_IDLE) &&
	    (waiting == EVENTLOG_READER_WAITING ||
	    used + total >= size / 8) &&
	    atomic_cmpset_32(&subscriber->u.device.reader_waiting, waiting,
	    EVENTLOG_READER_IDLE))
		wakeup(subscriber);
}

/*
 * Deliver an event to a callback subscriber. The payload is passed as
 * the same scatter/gather iovec the write path carries internally;
 * callbacks that need a flat payload compact it themselves.
 */
EVENTLOG_INLINING void
eventlog_subscriber_write_event_callback(
    struct eventlog_subscriber *subscriber,
    struct eventlog_provider *provider, uint64_t session_id,
    struct eventlog_event_header *hdr, const struct iovec *iov, int iovcnt,
    size_t payload_size)
{
	MPASS(subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_CALLBACK);
	MPASS(subscriber->u.callback.callback != NULL);

	subscriber->u.callback.callback(hdr, provider->name,
	    provider->name_len, session_id, iov, iovcnt, payload_size,
	    subscriber->u.callback.callback_arg);
}

/*
 * Write an event to a subscriber.
 * Checks if subscriber has matching subscription and level/keywords match.
 * Routes to device or callback handler based on subscriber type.
 */
static void
eventlog_subscriber_write_event(struct eventlog_subscriber *subscriber,
    struct eventlog_session *session, struct eventlog_event_header *hdr,
    const struct iovec *iov, int iovcnt, size_t payload_size,
    uint16_t event_length, enum eventlog_level level, uint32_t keywords)
{
	struct eventlog_subscription *sub;
	struct eventlog_provider *provider;

	MPASS(subscriber != NULL);
	MPASS(session != NULL);
	MPASS(session->provider != NULL);
	MPASS(hdr != NULL);
	MPASS(event_length <= UINT16_MAX);

	provider = session->provider;

	/* Note: Called within SMR read section */
	CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
		if (sub->provider == provider) {
			/* Ensure this subscriber wants this event */
			if (level <= sub->level && (keywords & sub->keywords) != 0) {
				if (subscriber->type == EVENTLOG_SUBSCRIBER_TYPE_DEVICE) {
					eventlog_subscriber_write_event_device(
					    subscriber, provider,
					    session->session_id, hdr->cpu,
					    hdr, iov, iovcnt, payload_size);
				} else {
					eventlog_subscriber_write_event_callback(
					    subscriber, provider,
					    session->session_id,
					    hdr, iov, iovcnt, payload_size);
				}
			}
			return; /* Only one subscription per provider per subscriber */
		}
	}
}
