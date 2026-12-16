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
#include <sys/jail.h>
#include <sys/proc.h>
#include <sys/priv.h>
#include <sys/queue.h>
#include <sys/ck.h>
#include <sys/smr.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/counter.h>
#include <sys/sysproto.h>
#include <sys/eventlog.h>
#include <sys/eventlog_subscriber.h>
#include <sys/time.h>
#include <sys/limits.h>
#include <sys/conf.h>
#include <fs/devfs/devfs.h>
#include <sys/fcntl.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/libkern.h>
#include <sys/ioccom.h>
#include <sys/filio.h>
#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/eventlog_var.h>

/* Forward declarations */
static void eventlog_dev_clear_cdevpriv(void *data);

/*
 * mmap() handler.  Only a registered user-space provider fd may map: the
 * single enablement page at offset 0, or a submission ring at
 * EVENTLOG_RING_MMAP_OFFSET + n * EVENTLOG_RING_MMAP_STRIDE.  Returns the
 * matching shared VM object so the process and kernel share the same memory.
 */
static int
eventlog_dev_mmap_single(struct cdev *dev __unused, vm_ooffset_t *offset,
    vm_size_t size, struct vm_object **object, int nprot)
{
	struct eventlog_cdev_priv *priv;
	struct eventlog_user_channel *chan;
	int error;

	if ((nprot & PROT_EXEC) != 0)
		return (EACCES);
	error = devfs_get_cdevpriv((void **)&priv);
	if (error != 0)
		return (error);
	chan = eventlog_priv_chan(priv);
	if (chan == NULL)
		return (ENXIO);

	if (*offset == 0) {
		if (chan->enable_obj == NULL)
			return (ENXIO);
		if (size > PAGE_SIZE)
			return (EINVAL);
		vm_object_reference(chan->enable_obj);
		*offset = 0;
		*object = chan->enable_obj;
		return (0);
	}
	if (*offset >= EVENTLOG_RING_MMAP_OFFSET) {
		vm_ooffset_t rel = *offset - EVENTLOG_RING_MMAP_OFFSET;
		u_int idx;

		if (rel % EVENTLOG_RING_MMAP_STRIDE == 0) {
			struct eventlog_user_ring *ring;

			idx = (u_int)(rel / EVENTLOG_RING_MMAP_STRIDE);
			/*
			 * Pair with the SETUP_RING publish (rings[] then
			 * nrings++) so a concurrent mmap never reads a ring
			 * slot ahead of its contents.
			 */
			mtx_lock(&chan->drain_lock);
			if (idx >= chan->nrings) {
				mtx_unlock(&chan->drain_lock);
				return (ENXIO);
			}
			ring = &chan->rings[idx];
			if (ring->obj == NULL) {
				mtx_unlock(&chan->drain_lock);
				return (ENXIO);
			}
			if (size > ring->total) {
				mtx_unlock(&chan->drain_lock);
				return (EINVAL);
			}
			vm_object_reference(ring->obj);
			*offset = 0;
			*object = ring->obj;
			mtx_unlock(&chan->drain_lock);
			return (0);
		}
	}
	return (EINVAL);
}

/*
 * Device open handler. The fd becomes a subscriber or a user-space
 * provider on its first CREATE / REGISTER_PROVIDER ioctl.
 * Only prison0 (the host) may open: the eventlog framework is host-global
 * and not safe to expose to jailed processes.
 */
/*
 * Subscribing reads the system-wide event stream (every provider's events,
 * including kernel providers), so it stays privileged even though producing
 * is open to unprivileged processes.  Allow root or members of the operator
 * group, matching the device's historical root:operator ownership.
 */
static int
eventlog_priv_subscribe(struct thread *td)
{
	if (groupmember(GID_OPERATOR, td->td_ucred))
		return (0);
	return (priv_check(td, PRIV_DRIVER));
}

static int
eventlog_dev_open(struct cdev *dev, int flags, int devtype __unused,
    struct thread *td)
{
	struct eventlog_cdev_priv *priv;
	int error;

	if (jailed(td->td_ucred))
		return (EPERM);

	/*
	 * Subscribers only read; user-space providers additionally need a
	 * writable fd so they can mmap the shared enablement page read-write
	 * (the library overlays its private session state on the rest of the
	 * page).  Permit read and write, but never exec/append/truncate.
	 */
	if (flags & (FEXEC | FAPPEND | O_TRUNC))
		return (ENODEV);

	priv = malloc(sizeof(*priv), M_EVENTLOG, M_WAITOK | M_ZERO);
	sx_init(&priv->lock, "eventlog fd");
	priv->kind = EVENTLOG_CDEV_NONE;
	error = devfs_set_cdevpriv(priv, eventlog_dev_clear_cdevpriv);
	if (error != 0) {
		sx_destroy(&priv->lock);
		free(priv, M_EVENTLOG);
		return (error);
	}
	return (0);
}

/*
 * Device close handler.
 */
static int
eventlog_dev_close(struct cdev *dev __unused, int flags __unused,
    int devtype __unused, struct thread *td __unused)
{
	return (0); /* Cleanup is handled by eventlog_dev_clear_cdevpriv */
}

/*
 * Cleanup cdevpriv data when device is closed.
 */
static void
eventlog_dev_clear_cdevpriv(void *data)
{
	struct eventlog_cdev_priv *priv = data;

	if (priv == NULL)
		return;

	switch (priv->kind) {
	case EVENTLOG_CDEV_SUBSCRIBER:
		eventlog_subscriber_destroy(priv->u.subscriber);
		break;
	case EVENTLOG_CDEV_PROVIDER:
		eventlog_channel_destroy(priv->u.chan);
		break;
	case EVENTLOG_CDEV_NONE:
		break;
	}
	sx_destroy(&priv->lock);
	free(priv, M_EVENTLOG);
}

/*
 * Device ioctl handler.
 */
static int
eventlog_dev_ioctl(struct cdev *dev, u_long cmd, caddr_t data, int flags,
    struct thread *td)
{
	struct eventlog_cdev_priv *priv;
	struct eventlog_subscriber *subscriber;
	struct eventlog_subscription_req *sub_req;
	uint32_t i;
	int error;

	error = devfs_get_cdevpriv((void **)&priv);
	if (error != 0)
		return (error);

	switch (IOCBASECMD(cmd)) {
	case IOCBASECMD(FIONBIO):
		/* Non-blocking is decided per-call from the fp flags
		 * eventlog_dev_read() already sees; nothing to store. */
		return (0);

	case IOCBASECMD(EVENTLOG_IOCTL_CREATE_BASE): {
		size_t base_size = __builtin_offsetof(struct eventlog_create_req, subscriptions);
		u_int ioctl_len = IOCPARM_LEN(cmd);
		struct eventlog_create_req *req = (struct eventlog_create_req *)data;

		/* Reading the event stream is privileged; producing is not. */
		error = eventlog_priv_subscribe(td);
		if (error != 0)
			return (error);

		/* Validate request size */
		if (ioctl_len < base_size ||
		    ioctl_len < (base_size + req->count * sizeof(struct eventlog_subscription_req)))
			return (EINVAL);

		if (req->buffer_size_per_cpu < EVENTLOG_BUFFER_SIZE_MIN ||
		    req->buffer_size_per_cpu > EVENTLOG_BUFFER_SIZE_MAX)
			return (EINVAL);

		sx_xlock(&priv->lock);
		if (priv->kind != EVENTLOG_CDEV_NONE) {
			sx_xunlock(&priv->lock);
			return (EEXIST); /* fd already claimed */
		}
		subscriber = eventlog_subscriber_create_device(
		    req->buffer_size_per_cpu);
		if (subscriber == NULL) {
			sx_xunlock(&priv->lock);
			return (EINVAL);
		}

		/* Process each subscription before claiming the fd. */
		for (i = 0; i < req->count; i++) {
			sub_req = &req->subscriptions[i];
			error = eventlog_subscriber_add_subscription(
			    subscriber, sub_req->provider_name, sub_req->level,
			    sub_req->keywords, sub_req->flags);
			if (error != 0) {
				eventlog_subscriber_destroy(subscriber);
				sx_xunlock(&priv->lock);
				return (error);
			}
		}

		priv->u.subscriber = subscriber;
		atomic_store_rel_int(&priv->kind, EVENTLOG_CDEV_SUBSCRIBER);
		sx_xunlock(&priv->lock);
		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_REGISTER_PROVIDER):
	case IOCBASECMD(EVENTLOG_IOCTL_SETUP_RING):
	case IOCBASECMD(EVENTLOG_IOCTL_KICK):
	case IOCBASECMD(EVENTLOG_IOCTL_REPORT_STATS_BASE):
	case IOCBASECMD(EVENTLOG_IOCTL_PUSH_DUMP_BASE):
	case IOCBASECMD(EVENTLOG_IOCTL_DUMP_DONE):
	case IOCBASECMD(EVENTLOG_IOCTL_WAIT_CONTROL_BASE):
		return (eventlog_user_ioctl(priv, cmd, data, td));

	case IOCBASECMD(EVENTLOG_IOCTL_GET_STATS): {
		u_int ioctl_len = IOCPARM_LEN(cmd);
		if (ioctl_len < sizeof(struct eventlog_stats))
			return (EINVAL);
		subscriber = eventlog_priv_subscriber(priv);
		if (subscriber == NULL)
			return (EINVAL);

		eventlog_subscriber_get_stats(subscriber,
		    (struct eventlog_stats *)data);
		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_GET_PROVIDERS_BASE): {
		struct eventlog_get_providers_resp *resp;
		struct eventlog_subscription *sub;
		size_t base = __builtin_offsetof(
		    struct eventlog_get_providers_resp, providers);
		u_int ioctl_len = IOCPARM_LEN(cmd);
		uint32_t capacity, total = 0;

		if (ioctl_len < base)
			return (EINVAL);
		subscriber = eventlog_priv_subscriber(priv);
		if (subscriber == NULL)
			return (EINVAL);

		resp = (struct eventlog_get_providers_resp *)data;
		/* Capacity is bounded by both the caller's count and the
		 * buffer the ioctl actually carries.  Past ~163 entries the
		 * 13-bit IOCPARM_LEN field wraps; prefer GET_PROVIDERS2. */
		capacity = resp->count;
		if (capacity > (ioctl_len - base) /
		    sizeof(struct eventlog_provider_info))
			capacity = (ioctl_len - base) /
			    sizeof(struct eventlog_provider_info);
		resp->RESERVED = 0;

		smr_enter(evl.smr);
		CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
			if (total < capacity) {
				resp->providers[total].provider_id =
				    sub->provider->provider_id;
				strlcpy(resp->providers[total].name,
				    sub->provider->name,
				    EVENTLOG_PROVIDER_NAME_MAX);
				memcpy(resp->providers[total].schema_id,
				    sub->provider->schema_id,
				    EVENTLOG_DECODE_SCHEMA_ID_LEN);
			}
			total++;
		}
		smr_exit(evl.smr);
		/* Report the true total so a truncated caller can retry. */
		resp->count = total;

		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_GET_PROVIDERS2): {
		struct eventlog_get_providers2_req *req =
		    (struct eventlog_get_providers2_req *)data;
		struct eventlog_subscription *sub;
		struct eventlog_provider_info *tmp = NULL;
		uint32_t total = 0, capacity = 0;
		bool probe;

		if (IOCPARM_LEN(cmd) < sizeof(*req))
			return (EINVAL);
		subscriber = eventlog_priv_subscriber(priv);
		if (subscriber == NULL)
			return (EINVAL);

		/*
		 * Size probe (no output buffer) just reports count.  A fetch
		 * copies into a kernel bounce buffer under SMR, then copyout
		 * after the section — same pattern as GET_DECODE_BLOB.
		 */
		probe = (req->buf == 0 || req->buf_size == 0);
		if (!probe) {
			capacity = req->buf_size /
			    sizeof(struct eventlog_provider_info);
			if (capacity == 0)
				return (EINVAL);
			if (capacity > 65536)
				capacity = 65536;
			tmp = malloc(capacity * sizeof(*tmp), M_EVENTLOG,
			    M_WAITOK | M_ZERO);
		}

		smr_enter(evl.smr);
		CK_SLIST_FOREACH(sub, &subscriber->subscriptions, link) {
			if (!probe && total < capacity) {
				tmp[total].provider_id =
				    sub->provider->provider_id;
				strlcpy(tmp[total].name, sub->provider->name,
				    EVENTLOG_PROVIDER_NAME_MAX);
				memcpy(tmp[total].schema_id,
				    sub->provider->schema_id,
				    EVENTLOG_DECODE_SCHEMA_ID_LEN);
			}
			total++;
		}
		smr_exit(evl.smr);

		req->count = total;
		if (probe)
			return (0);
		if (total > capacity) {
			free(tmp, M_EVENTLOG);
			return (ENOSPC);
		}
		error = copyout(tmp, (void *)(uintptr_t)req->buf,
		    (size_t)total * sizeof(*tmp));
		free(tmp, M_EVENTLOG);
		return (error);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_GET_DECODE_BLOB): {
		struct eventlog_get_decode_blob_req *req =
		    (struct eventlog_get_decode_blob_req *)data;
		struct eventlog_provider *provider;
		void *tmp = NULL;
		size_t tmpcap = 0, blob_size = 0;
		bool probe, found = false;

		if (IOCPARM_LEN(cmd) < sizeof(*req))
			return (EINVAL);
		if (req->lookup_kind != EVENTLOG_DECODE_LOOKUP_NAME &&
		    req->lookup_kind != EVENTLOG_DECODE_LOOKUP_SCHEMA_ID)
			return (EINVAL);

		req->provider_name[EVENTLOG_PROVIDER_NAME_MAX - 1] = '\0';

		/*
		 * A size probe (no output buffer) just reports blob_size; a
		 * fetch copies the blob out.  Pre-allocate the bounce buffer
		 * before taking providers_lock (malloc may sleep) so the copy
		 * below can happen under the lock.
		 */
		probe = (req->buf == 0 || req->buf_size == 0);
		if (!probe) {
			tmpcap = req->buf_size;
			if (tmpcap > EVENTLOG_DECODE_BLOB_MAX)
				tmpcap = EVENTLOG_DECODE_BLOB_MAX;
			tmp = malloc(tmpcap, M_EVENTLOG, M_WAITOK);
		}

		/*
		 * Look the provider up on the global list (no subscription
		 * required).  By schema_id this resolves the exact schema that
		 * produced a captured event (durable across reboot or a newer
		 * same-named provider); by name it serves pre-subscription
		 * keyword/event resolution.  Several providers may share a name
		 * (e.g. the default and RACK "tcp" providers); they register
		 * identical blobs, so the first match wins.  A user-space
		 * provider can free its blob on exit, so copy the bytes into the
		 * bounce buffer here under providers_lock rather than retaining
		 * the pointer across the unlock/copyout.
		 */
		mtx_lock(&evl.providers_lock);
		LIST_FOREACH(provider, &evl.providers, link) {
			bool match;

			if (provider->decode_blob == NULL)
				continue;
			if (req->lookup_kind == EVENTLOG_DECODE_LOOKUP_SCHEMA_ID)
				match = memcmp(provider->schema_id,
				    req->schema_id,
				    EVENTLOG_DECODE_SCHEMA_ID_LEN) == 0;
			else
				match = strcmp(provider->name,
				    req->provider_name) == 0;
			if (match) {
				found = true;
				blob_size = provider->decode_blob_size;
				if (!probe && blob_size <= tmpcap)
					memcpy(tmp, provider->decode_blob,
					    blob_size);
				break;
			}
		}
		mtx_unlock(&evl.providers_lock);

		if (!found) {
			free(tmp, M_EVENTLOG);
			return (ENOENT);
		}
		if (blob_size > EVENTLOG_DECODE_BLOB_MAX) {
			free(tmp, M_EVENTLOG);
			return (EFBIG);
		}

		req->blob_size = (uint32_t)blob_size;

		/* Size probe: caller just wanted blob_size. */
		if (probe)
			return (0);

		if (req->buf_size < blob_size) {
			free(tmp, M_EVENTLOG);
			return (ENOSPC);
		}

		/* blob_size <= req->buf_size <= tmpcap, so it was copied. */
		MPASS(tmp != NULL && blob_size <= tmpcap);
		error = copyout(tmp, (void *)(uintptr_t)req->buf, blob_size);
		free(tmp, M_EVENTLOG);
		return (error);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_TRIGGER_DUMP_STATE): {
		subscriber = eventlog_priv_subscriber(priv);
		if (subscriber == NULL)
			return (EINVAL);

		eventlog_subscriber_trigger_dump_state(subscriber);

		return (0);
	}

	case IOCBASECMD(EVENTLOG_IOCTL_SET_SUBSCRIPTION_KEYWORDS): {
		struct eventlog_set_subscription_keywords_req *req =
		    (struct eventlog_set_subscription_keywords_req *)data;

		subscriber = eventlog_priv_subscriber(priv);
		if (subscriber == NULL)
			return (EINVAL);

		req->provider_name[sizeof(req->provider_name) - 1] = '\0';

		return (eventlog_subscriber_set_subscription_keywords(
		    subscriber, req->provider_name, req->keywords));
	}

	default:
		return (ENOTTY);
	}
}

/*
 * Device read handler - reads from subscriber's per-CPU buffers.
 */
static int
eventlog_dev_read(struct cdev *dev, struct uio *uio, int flags)
{
	struct eventlog_cdev_priv *priv;
	struct eventlog_subscriber *subscriber;
	int error;

	error = devfs_get_cdevpriv((void **)&priv);
	if (error != 0)
		return (error);
	subscriber = eventlog_priv_subscriber(priv);
	if (subscriber == NULL)
		return (EINVAL);

	return (eventlog_subscriber_read(subscriber, uio, flags));
}

static struct cdevsw eventlog_cdevsw = {
	.d_version =	D_VERSION,
	.d_open =	eventlog_dev_open,
	.d_close =	eventlog_dev_close,
	.d_read =	eventlog_dev_read,
	.d_ioctl =	eventlog_dev_ioctl,
	.d_mmap_single = eventlog_dev_mmap_single,
	.d_name =	"eventlog",
};

/* Initialize single system-wide eventlog device */
static void
eventlog_device_init(void *unused)
{
	struct make_dev_args mda;
	int error;

	/*
	 * World rw: any process may open the device to register a provider
	 * and produce events into its own submission ring.  Reading the
	 * system-wide event stream is separately gated in-kernel (CREATE
	 * requires root or the operator group; see eventlog_priv_subscribe),
	 * and per-uid ring-memory accounting bounds what an unprivileged
	 * producer can pin.
	 */
	make_dev_args_init(&mda);
	mda.mda_devsw = &eventlog_cdevsw;
	/* uid/gid are vestigial now that mda_mode = 0666 grants world rw;
	 * kept as root:operator (the historical owner:group) for tooling
	 * that still stat(2)s device ownership. */
	mda.mda_uid = UID_ROOT;
	mda.mda_gid = GID_OPERATOR;
	mda.mda_mode = 0666;
	mda.mda_flags = MAKEDEV_CHECKNAME | MAKEDEV_WAITOK;
	error = make_dev_s(&mda, &evl.device, "eventlog");
	if (error != 0) {
		printf("eventlog: failed to create device: %d\n", error);
		return;
	}
}
SYSINIT(eventlog_device, SI_SUB_DRIVERS, SI_ORDER_MIDDLE,
    eventlog_device_init, NULL);
