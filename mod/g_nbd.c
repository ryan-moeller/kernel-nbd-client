/*
 * Copyright (c) 2025-2026 Ryan Moeller
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/bio.h>
#include <sys/capsicum.h>
#include <sys/condvar.h>
#include <sys/counter.h>
#include <sys/devctl.h>
#include <sys/domain.h>
#include <sys/file.h>
#include <sys/kthread.h>
#include <sys/ktr.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/protosw.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/sbuf.h>
#include <sys/sched.h>
#include <sys/sema.h>
#include <sys/sockbuf.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <geom/geom.h>
#include <geom/geom_dbg.h>
#include <geom/geom_disk.h>

#include <machine/atomic.h>

#include <vm/vm_object.h>
#include <vm/vm_page.h>

#include "g_nbd.h"
#include "nbd-protocol.h"

FEATURE(geom_nbd, "GEOM NBD module");

SYSCTL_DECL(_kern_geom);
static SYSCTL_NODE(_kern_geom, OID_AUTO, nbd, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "GEOM NBD configuration");

static enum {
	G_NBD_ERROR,
	G_NBD_WARN,
	G_NBD_INFO,
	G_NBD_DEBUG,
} g_nbd_debug;
SYSCTL_INT(_kern_geom_nbd, OID_AUTO, debug, CTLFLAG_RWTUN, &g_nbd_debug, 0,
    "Debug level");

#define G_NBD_LOG(lvl, ...) \
    _GEOM_DEBUG("GEOM_NBD", g_nbd_debug, (lvl), NULL, __VA_ARGS__)
#define G_NBD_LOGREQ(lvl, bp, ...) \
    _GEOM_DEBUG("GEOM_NBD", g_nbd_debug, (lvl), (bp), __VA_ARGS__)

#define KTR_NBD KTR_SPARE4

#define G_NBD_DEFAULT_MAXPAYLOAD (1 << 25)
static uint32_t maxpayload = G_NBD_DEFAULT_MAXPAYLOAD;
SYSCTL_U32(_kern_geom_nbd, OID_AUTO, maxpayload, CTLFLAG_RWTUN, &maxpayload, 0,
    "Maximum payload size (0 for no limit beyond the server's)");
static u_long sendspace = 1536 * 1024;
SYSCTL_ULONG(_kern_geom_nbd, OID_AUTO, sendspace, CTLFLAG_RWTUN, &sendspace, 0,
    "Default socket send buffer size");
static u_long recvspace = 1536 * 1024;
SYSCTL_ULONG(_kern_geom_nbd, OID_AUTO, recvspace, CTLFLAG_RWTUN, &recvspace, 0,
    "Default socket receive buffer size");

static enum {
	G_NBD_IDENT_FULL,
	G_NBD_IDENT_FALLBACK,
	G_NBD_IDENT_NAME,
} identfmt;
SYSCTL_INT(_kern_geom_nbd, OID_AUTO, identfmt, CTLFLAG_RWTUN, &identfmt, 0,
    "Format of GEOM::ident (0=host:port/name, 1=name||host:port/name, 2=name)");

static SYSCTL_NODE(_kern_geom_nbd, OID_AUTO, stats, CTLFLAG_RW | CTLFLAG_MPSAFE,
    0, "GEOM NBD stats");
static COUNTER_U64_DEFINE_EARLY(g_nbd_write_copied);
SYSCTL_COUNTER_U64(_kern_geom_nbd_stats, OID_AUTO, write_copied, CTLFLAG_RD,
    &g_nbd_write_copied,
    "Number of bytes copied for write bios");
static COUNTER_U64_DEFINE_EARLY(g_nbd_enomems);
SYSCTL_COUNTER_U64(_kern_geom_nbd_stats, OID_AUTO, enomems, CTLFLAG_RD,
    &g_nbd_enomems,
    "Number of times allocation failed");
static COUNTER_U64_DEFINE_EARLY(g_nbd_write_truncs);
SYSCTL_COUNTER_U64(_kern_geom_nbd_stats, OID_AUTO, write_truncs, CTLFLAG_RD,
    &g_nbd_write_truncs,
    "Number of times write limit was truncated to a page boundary");
static COUNTER_U64_DEFINE_EARLY(g_nbd_read_truncs);
SYSCTL_COUNTER_U64(_kern_geom_nbd_stats, OID_AUTO, read_truncs, CTLFLAG_RD,
    &g_nbd_read_truncs,
    "Number of times read limit was truncated to a page boundary");

struct g_nbd_softc;

enum nbd_conn_state {
	NBD_CONN_CONNECTED,
	NBD_CONN_SOFT_DISCONNECTING,
	NBD_CONN_SOFT_DRAINING,
	NBD_CONN_HARD_DISCONNECTING,
	NBD_CONN_CLOSED,
};

struct nbd_conn {
	struct g_nbd_softc	*nc_softc;
	struct socket		*nc_socket;
	enum nbd_conn_state	nc_state;
	bool			nc_client_disconnect;
	uint64_t		nc_seq;
	struct bio_queue	nc_inflight;
	struct bio		*nc_sending;
	struct mtx		nc_inflight_mtx;
	struct cv		nc_send_cv;
	struct cv		nc_receive_cv;
	struct sema		nc_receiver_done;
	SLIST_ENTRY(nbd_conn)	nc_connections;
};

/*
 * FIXME: Requests have no timeout, so a server that never replies to the
 * request that set a barrier holds back the requests behind it forever.
 */
enum nbd_barrier {
	NBD_BARRIER_NONE,
	NBD_BARRIER_MODIFICATIONS,
	NBD_BARRIER_ALL,
};

struct g_nbd_softc {
	const char	*sc_host;
	const char	*sc_port;
	const char	*sc_name;
	const char	*sc_description;
	uint64_t	sc_size;
	union {
		uint32_t	sc_flags;
		struct {
			uint16_t	sc_handshake_flags;
			uint16_t	sc_transmission_flags;
		};
	};
	uint32_t	sc_minblocksize;
	uint32_t	sc_prefblocksize;
	uint32_t	sc_maxpayload;
	u_int		sc_unit;
	bool		sc_tls;
	bool		sc_simple;
	struct g_geom	*sc_geom;
	struct g_provider	*sc_provider;
	struct bio_queue	sc_queue;
	struct mtx	sc_queue_mtx;
	SLIST_HEAD(, nbd_conn)	sc_connections;
	u_int		sc_nconns;
	u_int		sc_nactive;
	struct sx	sc_conns_lock;
	u_int		sc_ninflight;
	u_int		sc_nmodifying;
	enum nbd_barrier	sc_barrier;
};

#define G_NBD_PROC_NAME "gnbd"
static struct proc *g_nbd_proc;
static u_int g_nbd_nconns;
static struct sx g_nbd_lock;
static struct unrhdr *g_nbd_unit;
static u_int g_nbd_tlsmax;

static inline int16_t
bio_to_nbd_cmd(struct bio *bp)
{
	switch (bp->bio_cmd) {
	case BIO_READ: return (NBD_CMD_READ);
	case BIO_WRITE: return (NBD_CMD_WRITE);
	case BIO_DELETE: return (NBD_CMD_TRIM);
	case BIO_FLUSH: return (NBD_CMD_FLUSH);
	default: return (-1);
	}
}

static inline __diagused const char *
bio_cmd_str(struct bio *bp)
{
	switch (bp->bio_cmd) {
#define CASE_STR(c) case c: return (#c)
	CASE_STR(BIO_READ);
	CASE_STR(BIO_WRITE);
	CASE_STR(BIO_DELETE);
	CASE_STR(BIO_GETATTR);
	CASE_STR(BIO_FLUSH);
	CASE_STR(BIO_CMD0);
	CASE_STR(BIO_CMD1);
	CASE_STR(BIO_CMD2);
	CASE_STR(BIO_ZONE);
	CASE_STR(BIO_SPEEDUP);
#undef CASE_STR
	default: return ("[unknown]");
	}
}

#define QUEUE_COOKIE (-1ULL)

static inline void
nbd_inflight_set_cookie(struct bio *bp, uint64_t cookie)
{
	bp->bio_driver1 = (void *)(uintptr_t)cookie;
}

static inline uint64_t
nbd_inflight_get_cookie(struct bio *bp)
{
	return ((uint64_t)(uintptr_t)bp->bio_driver1);
}

static inline void
nbd_inflight_set_refs(struct bio *bp, u_int refs)
{
	bp->bio_driver2 = (void *)(uintptr_t)refs;
}

static inline u_int
nbd_inflight_acquire(struct bio *bp)
{
	return (refcount_acquire((u_int *)&bp->bio_driver2));
}

static inline bool
nbd_inflight_release(struct bio *bp)
{
	return (refcount_release((u_int *)&bp->bio_driver2));
}

static inline void
nbd_inflight_deliver(struct bio *bp, int error)
{
	CTR3(KTR_NBD, "%s cookie=%lu error=%d", __func__,
	    nbd_inflight_get_cookie(bp), error);
	atomic_cmpset_int(&bp->bio_error, 0, error);
	if (nbd_inflight_release(bp))
		g_io_deliver(bp, bp->bio_error);
}

static void
nbd_inflight_free_mext(struct mbuf *m)
{
	struct bio *bp = m->m_ext.ext_arg1;

	CTR2(KTR_NBD, "%s cookie=%lu", __func__, nbd_inflight_get_cookie(bp));
	nbd_inflight_deliver(bp, 0);
}

static inline void
bio_queue_init(struct bio_queue *queue)
{
	TAILQ_INIT(queue);
}

static inline void
bio_queue_insert_tail(struct bio_queue *queue, struct bio *bp)
{
	TAILQ_INSERT_TAIL(queue, bp, bio_queue);
}

static inline void
bio_queue_insert_head(struct bio_queue *queue, struct bio *bp)
{
	TAILQ_INSERT_HEAD(queue, bp, bio_queue);
}

static inline void
bio_queue_remove(struct bio_queue *queue, struct bio *bp)
{
	TAILQ_REMOVE(queue, bp, bio_queue);
}

static inline struct bio *
bio_queue_first(struct bio_queue *queue)
{
	return (TAILQ_FIRST(queue));
}

#define BIO_QUEUE_FOREACH(bp, queue)	TAILQ_FOREACH(bp, queue, bio_queue)

static inline struct bio *
bio_queue_takefirst(struct bio_queue *queue)
{
	struct bio *bp;

	bp = bio_queue_first(queue);
	if (bp != NULL)
		bio_queue_remove(queue, bp);
	return (bp);
}

static inline bool
bio_queue_empty(struct bio_queue *queue)
{
	return (TAILQ_EMPTY(queue));
}

/* Not in FreeBSD 14. */
#ifndef TAILQ_EMPTY_ATOMIC
#define TAILQ_EMPTY_ATOMIC(head) \
	(atomic_load_ptr(&(head)->tqh_first) == NULL)
#endif

static inline bool
bio_queue_empty_atomic(struct bio_queue *queue)
{
	return (TAILQ_EMPTY_ATOMIC(queue));
}

/* q1 <- q2 + q1 */
static inline void
bio_queue_concat_front(struct bio_queue *queue1, struct bio_queue *queue2)
{
	TAILQ_CONCAT(queue2, queue1, bio_queue);
	TAILQ_SWAP(queue2, queue1, bio, bio_queue);
}

static inline void
nbd_conn_enqueue_inflight(struct nbd_conn *nc, struct bio *bp)
{
	CTR4(KTR_NBD, "%s nc=%p bp=%p cookie=%lu", __func__, nc, bp,
	    nc->nc_seq);
	MPASS(bp->bio_resid == 0);
	MPASS(bp->bio_completed == 0);
	if (bp->bio_cmd == BIO_READ)
		bp->bio_resid = bp->bio_length;
	nbd_inflight_set_cookie(bp, nc->nc_seq++);
	mtx_lock(&nc->nc_inflight_mtx);
	bio_queue_insert_tail(&nc->nc_inflight, bp);
	nc->nc_sending = bp;
	mtx_unlock(&nc->nc_inflight_mtx);
	if (__predict_false(nc->nc_seq == QUEUE_COOKIE))
		++nc->nc_seq;
}

static inline void
nbd_conn_clear_sending(struct nbd_conn *nc)
{
	mtx_lock(&nc->nc_inflight_mtx);
	nc->nc_sending = NULL;
	mtx_unlock(&nc->nc_inflight_mtx);
}

static inline bool
bio_is_ordered(struct bio *bp)
{
	return ((bp->bio_flags & BIO_ORDERED) != 0);
}

static inline bool
bio_modifies(struct bio *bp)
{
	return (bp->bio_cmd == BIO_WRITE || bp->bio_cmd == BIO_DELETE);
}

/*
 * An ordered request must wait for all earlier ones to complete, and all later
 * ones must wait for it.  A FLUSH only covers modifications that have
 * completed, so an ordered FLUSH need not wait for reads and later reads need
 * not wait for it, and an unflagged FLUSH only waits for an ordered request
 * that is in progress.
 */
static inline bool
g_nbd_may_take(struct g_nbd_softc *sc, struct bio *bp)
{
	mtx_assert(&sc->sc_queue_mtx, MA_OWNED);
	if (sc->sc_barrier == NBD_BARRIER_ALL)
		return (false);
	if (bio_is_ordered(bp)) {
		if (sc->sc_barrier != NBD_BARRIER_NONE)
			return (false);
		if (bp->bio_cmd == BIO_FLUSH)
			return (sc->sc_nmodifying == 0);
		return (sc->sc_ninflight == 0);
	}
	return (sc->sc_barrier == NBD_BARRIER_NONE || !bio_modifies(bp));
}

/* Account for a request taken from the queue. */
static inline void
g_nbd_acquire(struct g_nbd_softc *sc, struct bio *bp)
{
	mtx_assert(&sc->sc_queue_mtx, MA_OWNED);
	sc->sc_ninflight++;
	if (bio_modifies(bp))
		sc->sc_nmodifying++;
	if (bio_is_ordered(bp)) {
		if (bp->bio_cmd == BIO_FLUSH)
			sc->sc_barrier = NBD_BARRIER_MODIFICATIONS;
		else
			sc->sc_barrier = NBD_BARRIER_ALL;
	}
}

/* Account for an inflight request having completed or been requeued. */
static inline void
g_nbd_release(struct g_nbd_softc *sc, struct bio *bp)
{
	bool wake;

	mtx_assert(&sc->sc_queue_mtx, MA_OWNED);
	MPASS(sc->sc_ninflight > 0);
	sc->sc_ninflight--;
	wake = sc->sc_ninflight == 0;
	if (bio_modifies(bp)) {
		MPASS(sc->sc_nmodifying > 0);
		sc->sc_nmodifying--;
		if (sc->sc_nmodifying == 0)
			wake = true;
	}
	if (bio_is_ordered(bp)) {
		sc->sc_barrier = NBD_BARRIER_NONE;
		wake = true;
	}
	/* The request at the head may have been waiting for this one. */
	if (wake && !bio_queue_empty(&sc->sc_queue))
		wakeup(&sc->sc_queue);
}

static void
nbd_conn_remove_inflight_specific(struct nbd_conn *nc, struct bio *bp)
{
	CTR3(KTR_NBD, "%s bp=%p cookie=%lu", __func__, bp,
	    nbd_inflight_get_cookie(bp));
	mtx_lock(&nc->nc_inflight_mtx);
	bio_queue_remove(&nc->nc_inflight, bp);
	mtx_unlock(&nc->nc_inflight_mtx);
}

#ifdef KTR
static inline const char *
nbd_conn_state_str(enum nbd_conn_state state)
{
	switch (state) {
#define CASE_STR(c) case c: return (#c)
	CASE_STR(NBD_CONN_CONNECTED);
	CASE_STR(NBD_CONN_SOFT_DISCONNECTING);
	CASE_STR(NBD_CONN_SOFT_DRAINING);
	CASE_STR(NBD_CONN_HARD_DISCONNECTING);
	CASE_STR(NBD_CONN_CLOSED);
#undef CASE_STR
	default: return ("[unknown]");
	}
}
#endif

static inline void
nbd_conn_client_disconnect(struct nbd_conn *nc)
{
	sx_assert(&nc->nc_softc->sc_conns_lock, SA_XLOCKED);
	if (atomic_cmpset_int(&nc->nc_state, NBD_CONN_CONNECTED,
	    NBD_CONN_SOFT_DISCONNECTING))
		nc->nc_client_disconnect = true;
}

/*
 * Degrade nc->nc_state if possible, locklessly.
 */
static inline void
nbd_conn_degrade_state(struct nbd_conn *nc, enum nbd_conn_state state)
{
	u_int old;

	KASSERT(NBD_CONN_CONNECTED < state && state < NBD_CONN_CLOSED,
	    ("tried degrading to an invalid state"));

	CTR6(KTR_NBD, "%s nc=%p nc_state=%s (%d) -> state=%s (%d)",
	    __func__, nc, nbd_conn_state_str(nc->nc_state), nc->nc_state,
	    nbd_conn_state_str(state), state);
	/* States only advance. */
	old = atomic_load_int(&nc->nc_state);
	while (old < state) {
		if (atomic_fcmpset_int(&nc->nc_state, &old, state))
			break;
	}
}

static inline bool
nbd_conn_send_ok(struct nbd_conn *nc, struct bio *bp, bool partial)
{
	struct socket *so = nc->nc_socket;
	enum nbd_conn_state state = atomic_load_int(&nc->nc_state);

	/* A partially sent request must be finished before NBD_CMD_DISC. */
	if (__predict_false(state != NBD_CONN_CONNECTED &&
	    !(partial && state == NBD_CONN_SOFT_DISCONNECTING))) {
		CTR5(KTR_NBD, "%s nc=%p bp=%p nc_state=%s (%d)", __func__, nc,
		    bp, nbd_conn_state_str(state), state);
		return (false);
	}
	if (__predict_false(so->so_error != 0)) {
		G_NBD_LOGREQ(G_NBD_WARN, bp, "socket error %d", so->so_error);
		CTR4(KTR_NBD, "%s nc=%p bp=%p so_error=%d", __func__, nc, bp,
		    so->so_error);
		return (false);
	}
	if (__predict_false((so->so_state & SS_ISCONNECTED) == 0)) {
		CTR3(KTR_NBD, "%s nc=%p bp=%p socket not connected", __func__,
		    nc, bp);
		return (false);
	}
	if (__predict_false((so->so_snd.sb_state & SBS_CANTSENDMORE) != 0)) {
		CTR3(KTR_NBD, "%s nc=%p bp=%p socket cannot send more",
		    __func__, nc, bp);
		return (false);
	}
	return (true);
}

static struct mbuf *
nbd_request_mbuf(bool tls, struct nbd_request **reqp)
{
	const size_t needed = sizeof(**reqp);
	struct mbuf *m;

	_Static_assert(needed <= MLEN, "mapped request truncated");
	_Static_assert(MLEN <= PAGE_SIZE, "unmapped request truncated");

	if (tls) {
		m = mb_alloc_ext_plus_pages(needed, M_NOWAIT);
		if (__predict_false(m == NULL))
			return (NULL);
		m->m_epg_last_len = needed;
		m->m_ext.ext_size = PAGE_SIZE;
		*reqp = (void *)PHYS_TO_DMAP(m->m_epg_pa[0]);
	} else {
		m = m_get(M_NOWAIT, MT_DATA);
		if (__predict_false(m == NULL))
			return (NULL);
		*reqp = mtod(m, void *);
	}
	m->m_len = needed;
	return (m);
}

static struct mbuf *
nbd_write_mbufs(struct bio *bp, bool tls, size_t limit, size_t *offset)
{
	vm_ooffset_t start = *offset;
	struct mbuf *m;

	KASSERT(limit > 0, ("%s limit is zero", __func__));
	KASSERT(start < bp->bio_length, ("%s offset %zu out of bounds",
	    __func__, start));

	CTR5(KTR_NBD, "%s cookie=%lu %s limit=%zu *offset=%zu", __func__,
	    nbd_inflight_get_cookie(bp), tls ? "tls" : "notls", limit, start);
	if ((bp->bio_flags & BIO_UNMAPPED) != 0) {
		struct mbuf *d, *m_tail;
		size_t abs = start + bp->bio_ma_offset;
		size_t page_offset = abs & PAGE_MASK;
		size_t resid = bp->bio_length - start;
		size_t len;

		CTR3(KTR_NBD, "%s cookie=%lu unmapped write (%s)", __func__,
		    nbd_inflight_get_cookie(bp), tls ? "tls" : "notls");
		if (resid > limit) {
			/* Reduce limit to end on a page boundary. */
			resid = trunc_page(page_offset + limit) - page_offset;
			counter_u64_add(g_nbd_write_truncs, 1);
		}
		*offset += resid;
		m = m_tail = d = NULL;
		for (int i = OFF_TO_IDX(abs); resid > 0; i++) {
			if (d == NULL) {
				d = mb_alloc_ext_pgs(M_NOWAIT,
#if __FreeBSD_version > 1500026
				    nbd_inflight_free_mext, M_RDONLY);
#else
				    nbd_inflight_free_mext);
#endif
				if (__predict_false(d == NULL)) {
					m_freem(m);
					return (NULL);
				}
				nbd_inflight_acquire(bp);
				d->m_ext.ext_arg1 = bp;
				d->m_epg_1st_off = page_offset;
				if (m == NULL)
					m = d;
			}
			len = MIN(resid, PAGE_SIZE - page_offset);
			MPASS(i < bp->bio_ma_n);
			d->m_epg_pa[d->m_epg_npgs++] =
			    VM_PAGE_TO_PHYS(bp->bio_ma[i]);
			d->m_epg_last_len = len;
			d->m_len += len;
			d->m_ext.ext_size += PAGE_SIZE;
			MBUF_EXT_PGS_ASSERT_SANITY(d);
			if (d->m_epg_npgs == MBUF_PEXT_MAX_PGS || (tls &&
			    d->m_epg_npgs == (g_nbd_tlsmax >> PAGE_SHIFT))) {
				if (m_tail != NULL)
					m_tail->m_next = d;
				m_tail = d;
				d = NULL;
			}
			page_offset = 0;
			resid -= len;
		}
		if (m_tail != NULL)
			m_tail->m_next = d;
	} else if (tls) {
		struct mbuf *d, *m_tail;
		off_t start = *offset;
		c_caddr_t data = bp->bio_data + start;
		size_t resid = bp->bio_length - start;
		size_t len;

		CTR2(KTR_NBD, "%s cookie=%lu mapped write (tls)", __func__,
		    nbd_inflight_get_cookie(bp));
		if (resid > limit) {
			/* Reduce limit to end on a page boundary. */
			resid = trunc_page(limit);
			counter_u64_add(g_nbd_write_truncs, 1);
		}
		*offset += resid;
		m = NULL;
		while (resid > 0) {
			len = MIN(resid, MBUF_PEXT_MAX_PGS * PAGE_SIZE);
			len = MIN(len, g_nbd_tlsmax);
			d = mb_alloc_ext_plus_pages(len, M_NOWAIT);
			if (__predict_false(d == NULL)) {
				m_freem(m);
				return (NULL);
			}
			d->m_len = len;
			d->m_ext.ext_size = d->m_epg_npgs * PAGE_SIZE;
			d->m_epg_last_len =
			    PAGE_SIZE - (d->m_ext.ext_size - len);
			MBUF_EXT_PGS_ASSERT_SANITY(d);
			counter_u64_add(g_nbd_write_copied, len);
			/* XXX: any way to avoid this copy? */
			m_copyback(d, 0, len, data);
			if (m == NULL)
				m = m_tail = d;
			else {
				m_tail->m_next = d;
				m_tail = d;
			}
			data += len;
			resid -= len;
		}
	} else {
		size_t len = MIN(bp->bio_length - start, limit);

		CTR2(KTR_NBD, "%s cookie=%lu mapped write (notls)", __func__,
		    nbd_inflight_get_cookie(bp));
		m = m_get(M_NOWAIT, MT_DATA);
		if (__predict_false(m == NULL))
			return (NULL);
		nbd_inflight_acquire(bp);
		m_extadd(m, bp->bio_data + start, len, nbd_inflight_free_mext,
		    bp, NULL, M_RDONLY, EXT_MOD_TYPE);
		m->m_len = len;
		*offset += len;
	}
	return (m);
}

static inline void
nbd_conn_deliver_inflight(struct nbd_conn *nc, struct bio *bp, int error)
{
	struct g_nbd_softc *sc = nc->nc_softc;

	nbd_conn_remove_inflight_specific(nc, bp);
	mtx_lock(&sc->sc_queue_mtx);
	g_nbd_release(sc, bp);
	mtx_unlock(&sc->sc_queue_mtx);
	nbd_inflight_deliver(bp, error);
}

static inline void
nbd_conn_requeue_inflight(struct nbd_conn *nc, struct bio *bp)
{
	struct g_nbd_softc *sc = nc->nc_softc;

	nbd_conn_remove_inflight_specific(nc, bp);
	nbd_inflight_set_cookie(bp, QUEUE_COOKIE);
	/* Forget any partial reply; the request will be sent from scratch. */
	bp->bio_resid = 0;
	bp->bio_completed = 0;
	bp->bio_error = 0;
	mtx_lock(&sc->sc_queue_mtx);
	bio_queue_insert_head(&sc->sc_queue, bp);
	g_nbd_release(sc, bp);
	mtx_unlock(&sc->sc_queue_mtx);
	wakeup(&sc->sc_queue);
}

static void
nbd_conn_send(struct nbd_conn *nc, struct bio *bp)
{
	struct socket *so = nc->nc_socket;
	struct nbd_request *req;
	struct mbuf *m;
	size_t offset, prev_offset, resid;
	long needed, wanted; /* must be signed */
	uint16_t flags = 0; /* no command flags supported currently */
	int16_t cmd = bio_to_nbd_cmd(bp);
	int error;
	bool tls = nc->nc_softc->sc_tls;

	KASSERT(cmd != -1, ("unsupported bio command queued: %s (%d)",
	    bio_cmd_str(bp), bp->bio_cmd));

	CTR2(KTR_NBD, "%s cookie=%lu", __func__, nbd_inflight_get_cookie(bp));
	m = nbd_request_mbuf(tls, &req);
	if (__predict_false(m == NULL)) {
		counter_u64_add(g_nbd_enomems, 1);
		nbd_conn_deliver_inflight(nc, bp, ENOMEM);
		return;
	}
	req->magic = htobe32(NBD_REQUEST_MAGIC);
	req->flags = htobe16(flags);
	req->command = htobe16(cmd);
	req->cookie = htobe64(nbd_inflight_get_cookie(bp));
	if (cmd == NBD_CMD_FLUSH) {
		/* reserved; MUST be zero */
		req->offset = 0;
		req->length = 0;
	} else {
		req->offset = htobe64(bp->bio_offset);
		req->length = htobe32(bp->bio_length);
	}
	needed = resid = sizeof(*req);
	if (cmd == NBD_CMD_WRITE)
		resid += bp->bio_length;
	offset = prev_offset = 0;
	do {
		if (cmd == NBD_CMD_WRITE) {
			size_t limit = so->so_snd.sb_hiwat - needed;
			struct mbuf *d;

			prev_offset = offset;
			d = nbd_write_mbufs(bp, tls, limit, &offset);
			if (__predict_false(d == NULL)) {
				m_freem(m);
				counter_u64_add(g_nbd_enomems, 1);
				/* We can survive if nothing has been sent. */
				if (prev_offset == 0)
					nbd_conn_deliver_inflight(nc, bp,
					    ENOMEM);
				else
					nbd_conn_degrade_state(nc,
					    NBD_CONN_HARD_DISCONNECTING);
				return;
			}
			if (m == NULL)
				m = d;
			else
				m->m_next = d;
			needed += offset - prev_offset;
		}
		MPASS(m != NULL);
		MPASS(needed == m_length(m, NULL));
		SOCK_SENDBUF_LOCK(so);
		for (;;) {
			if (__predict_false(!nbd_conn_send_ok(nc, bp,
			    prev_offset > 0))) {
				SOCK_SENDBUF_UNLOCK(so);
				G_NBD_LOGREQ(G_NBD_INFO, bp, "%s disconnecting",
				    __func__);
				m_freem(m);
				/* We can survive if nothing has been sent. */
				if (prev_offset == 0 &&
				    atomic_load_int(&nc->nc_state) ==
				    NBD_CONN_SOFT_DISCONNECTING)
					nbd_conn_requeue_inflight(nc, bp);
				else
					nbd_conn_degrade_state(nc,
					    NBD_CONN_HARD_DISCONNECTING);
				return;
			}
			if (sbspace(&so->so_snd) >= needed)
				break;
			/*
			 * Potentially wait for more space than we need, to
			 * reduce how frequently we sleep in exchange for how
			 * long we sleep.  This can also reduce contention for
			 * the sendbuf lock.
			 */
			wanted = MAX(needed, so->so_snd.sb_hiwat / 8);
			MPASS(wanted <= so->so_snd.sb_hiwat);
			so->so_snd.sb_lowat = wanted;
			cv_wait(&nc->nc_send_cv, SOCK_SENDBUF_MTX(so));
			so->so_snd.sb_lowat = so->so_snd.sb_hiwat + 1;
		}
		SOCK_SENDBUF_UNLOCK(so);
		/* Once any of it is sent, the server may reply. */
		if (prev_offset == 0)
			nbd_conn_clear_sending(nc);
		error = sosend(so, NULL, NULL, m, NULL, MSG_DONTWAIT, NULL);
		if (__predict_false(error != 0)) {
			G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s sosend failed (%d)",
			    __func__, error);
			nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
			if (error == ENOMEM)
				counter_u64_add(g_nbd_enomems, 1);
			return;
		}
		resid -= needed;
		needed = 0;
		m = NULL;
	} while (resid > 0);
}

static inline void
nbd_reply_magic_ntoh(uint32_t *magic)
{
	*magic = be32toh(*magic);
}

static inline void
nbd_simple_reply_ntoh(struct nbd_simple_reply *reply)
{
	/* reply->magic = be32toh(reply->magic); */
	reply->error = be32toh(reply->error);
	reply->cookie = be64toh(reply->cookie);
}

static inline void
nbd_structured_reply_ntoh(struct nbd_structured_reply *reply)
{
	/* reply->magic = be32toh(reply->magic); */
	reply->flags = be16toh(reply->flags);
	reply->type = be16toh(reply->type);
	reply->cookie = be64toh(reply->cookie);
	reply->length = be32toh(reply->length);
}

static inline bool
nbd_structured_reply_done(struct nbd_structured_reply *reply)
{
	return ((reply->flags & NBD_REPLY_FLAG_DONE) != 0);
}

static inline bool
nbd_structured_reply_error(struct nbd_structured_reply *reply)
{
	return ((reply->type & NBD_REPLY_TYPE_ERROR_BIT) != 0);
}

static inline int
nbd_error_to_errno(uint32_t error)
{
	switch (error) {
	case NBD_EOVERFLOW: return (EOVERFLOW);
	case NBD_ESHUTDOWN: return (ESHUTDOWN);
	default: return (error);
	}
}

static inline bool
nbd_conn_recv_ok(struct nbd_conn *nc)
{
	struct socket *so = nc->nc_socket;
	enum nbd_conn_state state = atomic_load_int(&nc->nc_state);

	if (__predict_false(state == NBD_CONN_HARD_DISCONNECTING)) {
		CTR4(KTR_NBD, "%s nc=%p nc_state=%s (%d)", __func__, nc,
		    nbd_conn_state_str(nc->nc_state), nc->nc_state);
		return (false);
	}
	if (__predict_false(state == NBD_CONN_SOFT_DRAINING) &&
	    bio_queue_empty_atomic(&nc->nc_inflight)) {
		G_NBD_LOG(G_NBD_INFO, "soft disconnected");
		CTR2(KTR_NBD, "%s nc=%p soft disconnect done", __func__, nc);
		return (false);
	}
	if (__predict_false(so->so_error != 0)) {
		G_NBD_LOG(G_NBD_WARN, "socket error %d", so->so_error);
		CTR3(KTR_NBD, "%s nc=%p so_error=%d", __func__, nc,
		    so->so_error);
		return (false);
	}
	if (__predict_false(so->so_rerror != 0)) {
		G_NBD_LOG(G_NBD_WARN, "socket receive error %d", so->so_rerror);
		CTR3(KTR_NBD, "%s nc=%p so_rerror=%d", __func__, nc,
		    so->so_rerror);
		return (false);
	}
	return (true);
}

static int
nbd_conn_find_inflight(struct nbd_conn *nc, uint64_t cookie, struct bio **bpp)
{
	struct bio *bp;
	int error = 0;

	CTR3(KTR_NBD, "%s nc=%p cookie=%lu", __func__, nc, cookie);
	mtx_lock(&nc->nc_inflight_mtx);
	BIO_QUEUE_FOREACH(bp, &nc->nc_inflight) {
		if (nbd_inflight_get_cookie(bp) == cookie)
			break;
	}
	if (bp == NULL)
		error = ENOENT;
	else if (bp == nc->nc_sending)
		error = EBUSY;
	mtx_unlock(&nc->nc_inflight_mtx);
	*bpp = bp;
	return (error);
}

/* TODO: upstream something like this to FreeBSD? */
static inline bool
sbeof(struct sockbuf *sb)
{
	if ((sb->sb_state & SBS_CANTRCVMORE) == 0)
		return (false);
	/* Received TLS records may still be waiting for decryption. */
	if ((sb->sb_flags & SB_TLS_RX) != 0 &&
	    (sb->sb_tlscc != 0 || sb->sb_tlsdcc != 0))
		return (false);
	return (true);
}

static int
nbd_conn_recv_mbufs(struct nbd_conn *nc, size_t len, struct mbuf **mp)
{
	struct uio uio;
	struct socket *so = nc->nc_socket;
	struct mbuf *m, *m_tail, *m1;
	size_t available, expected;
	int flags, error;

	CTR3(KTR_NBD, "%s nc=%p len=%zu", __func__, nc, len);
	m = NULL;
	while (len > 0) {
		SOCK_RECVBUF_LOCK(so);
		for (;;) {
			if (__predict_false(!nbd_conn_recv_ok(nc))) {
				SOCK_RECVBUF_UNLOCK(so);
				G_NBD_LOG(G_NBD_INFO, "%s disconnecting",
				    __func__);
				nbd_conn_degrade_state(nc,
				    NBD_CONN_HARD_DISCONNECTING);
				m_freem(m);
				return (EIO);
			}
			available = sbavail(&so->so_rcv);
			if (available >= len)
				break;
			if (__predict_false(sbeof(&so->so_rcv))) {
				SOCK_RECVBUF_UNLOCK(so);
				G_NBD_LOG(G_NBD_WARN,
				    "%s connection closed by server", __func__);
				nbd_conn_degrade_state(nc,
				    NBD_CONN_HARD_DISCONNECTING);
				m_freem(m);
				return (EIO);
			}
			/*
			 * XXX: We may have to receive with sbavail() < len if
			 * mb efficiency is very bad.  For example, GCE images
			 * have mtu 1460 on lo0 by default, causing the loopback
			 * interface to pass traffic in JUMBOP mbufs but
			 * utilizing less than half of the space.  With large
			 * buffers, we do not get the safety net of
			 * sb_efficiency making mbmax 8x hiwat, so we can be out
			 * of buffer space and unable to receive more while
			 * being under the low water mark.
			 *
			 * Check if we are out of space here to avoid blocking
			 * the receive thread indefinitely.  It's possible all
			 * space is used by encrypted TLS records and none is
			 * available yet.  If so, we still need to wait for data
			 * to become available.
			 */
			if (available > 0 && sbspace(&so->so_rcv) <= 0)
				break;
			/*
			 * XXX: We may have a complete TLS record in the receive
			 * buffer and not enough space for the next record.  Get
			 * it out of the way.
			 */
			if (so->so_rcv.sb_mbtail != NULL &&
			    (so->so_rcv.sb_mbtail->m_flags & M_EOR) != 0)
				break;
			so->so_rcv.sb_lowat = MIN(len, so->so_rcv.sb_hiwat);
			cv_wait(&nc->nc_receive_cv, SOCK_RECVBUF_MTX(so));
			so->so_rcv.sb_lowat = so->so_rcv.sb_hiwat + 1;
		}
		SOCK_RECVBUF_UNLOCK(so);
		MPASS(available > 0);
		memset(&uio, 0, sizeof(uio));
		uio.uio_resid = expected = MIN(len, available);
		/*
		 * XXX: With MSG_TLSAPPDATA, soreceive() will return
		 * ENXIO when a TLS alert record is received.  This
		 * would have to be decoded by userland.  We will
		 * treat it as a fatal error, which it probably is.
		 * The details of the error will be lost, as we do not
		 * have a userland daemon to understand it.
		 */
		flags = MSG_DONTWAIT | MSG_TLSAPPDATA;
		/*
		 * TODO: Looking at cxgbe, if we pass iovecs in the uio instead
		 * of asking for an mbuf chain then the TOE can do zero-copy DDP
		 * into the bio for reads.  For T6 with crypto offload this can
		 * even work with TLS.  The sockets require TCP_USE_DDP opt set.
		 */
		error = soreceive(so, NULL, &uio, &m1, NULL, &flags);
		if (__predict_false(error != 0)) {
			G_NBD_LOG(G_NBD_ERROR, "%s soreceive failed (%d)",
			    __func__, error);
			nbd_conn_degrade_state(nc,
			    NBD_CONN_HARD_DISCONNECTING);
			switch (error) {
			case ENOMEM:
				counter_u64_add(g_nbd_enomems, 1);
				break;
			case ENXIO:
				/*
				 * Translate the error for an alert record into
				 * something more appropriate.  The device still
				 * exists, but this connection is failing.
				 */
				error = ECONNRESET;
				break;
			}
			m_freem(m);
			return (error);
		}
		MPASS(m1 != NULL);
		if (m == NULL)
			m = m_tail = m1;
		else {
			while (m_tail->m_next != NULL)
				m_tail = m_tail->m_next;
			m_tail->m_next = m1;
			m_tail = m1;
		}
		len -= expected - uio.uio_resid;
	}
	*mp = m;
	return (0);
}

/* Not in releases yet. */
#ifndef VM_PAGE_TO_DMAP
#define	VM_PAGE_TO_DMAP(pg)  (void *)PHYS_TO_DMAP(VM_PAGE_TO_PHYS(pg))
#endif

static inline void
g_nbd_wakeup_senders(struct g_nbd_softc *sc)
{
	mtx_lock(&sc->sc_queue_mtx);
	wakeup(&sc->sc_queue);
	mtx_unlock(&sc->sc_queue_mtx);
}

/*
 * Layout of reply headers is such that magic and cookie fields are at the same
 * offset in both simple and structured replies.  We also have a convenience
 * variant for direct access to the magic field.
 */
union nbd_reply {
	uint32_t magic;
	struct nbd_simple_reply simple;
	struct nbd_structured_reply structured;
};

_Static_assert(offsetof(union nbd_reply, magic) ==
    offsetof(union nbd_reply, simple.magic),
    "fatal union nbd_reply layout");
_Static_assert(offsetof(union nbd_reply, magic) ==
    offsetof(union nbd_reply, structured.magic),
    "fatal union nbd_reply layout");
_Static_assert(offsetof(union nbd_reply, simple.cookie) ==
    offsetof(union nbd_reply, structured.cookie),
    "fatal union nbd_reply layout");

static inline void
nbd_reply_ntoh(union nbd_reply *reply)
{
	if (reply->magic == NBD_SIMPLE_REPLY_MAGIC)
		nbd_simple_reply_ntoh(&reply->simple);
	else
		nbd_structured_reply_ntoh(&reply->structured);
}

static inline bool
nbd_reply_done(union nbd_reply *reply)
{
	return (reply->magic == NBD_SIMPLE_REPLY_MAGIC ||
	    nbd_structured_reply_done(&reply->structured));
}

static inline void
nbd_reply_error_ntoh(struct nbd_reply_error *reply_error)
{
	reply_error->error = be32toh(reply_error->error);
	reply_error->length = be16toh(reply_error->length);
}

static inline void
nbd_reply_error_offset_ntoh(struct nbd_reply_error_offset *reply_error_offset)
{
	reply_error_offset->offset = be64toh(reply_error_offset->offset);
}

static inline void
nbd_conn_complete_inflight(struct nbd_conn *nc, struct bio *bp)
{
	if (__predict_false(bp->bio_resid != 0 && bp->bio_error == 0)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp,
		    "%s incomplete reply (%lu bytes missing)", __func__,
		    bp->bio_resid);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		bp->bio_error = EIO;
	}
	nbd_conn_deliver_inflight(nc, bp, 0);
}

static void
nbd_conn_recv_error(struct nbd_conn *nc, struct nbd_structured_reply *reply,
    struct bio *bp)
{
	char message[NBD_MAX_STRING];
	struct nbd_reply_error reply_error;
	struct nbd_reply_error_offset reply_error_offset;
	struct mbuf *m;
	size_t minlen;
	int error;

	CTR4(KTR_NBD, "%s nc=%p cookie=%lu bp=%p", __func__, nc, reply->cookie,
	    bp);
	minlen = sizeof(reply_error);
	if (reply->type == NBD_REPLY_TYPE_ERROR_OFFSET)
		minlen += sizeof(reply_error_offset);
	if (reply->length < minlen) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp,
		    "%s invalid reply length (%u < %zu)", __func__,
		    reply->length, minlen);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		return;
	}
	error = nbd_conn_recv_mbufs(nc, reply->length, &m);
	if (error != 0) {
		/* On error, drain will requeue the request. */
		return;
	}
	m_copydata(m, 0, sizeof(reply_error), (void *)&reply_error);
	nbd_reply_error_ntoh(&reply_error);
	if (reply_error.error == 0) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s invalid error (0)", __func__);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		m_freem(m);
		return;
	}
	if (reply_error.error == NBD_ESHUTDOWN) {
		nbd_conn_degrade_state(nc, NBD_CONN_SOFT_DISCONNECTING);
		if (nbd_structured_reply_done(reply)) {
			/* The request was not performed, so let it be retried. */
			nbd_conn_requeue_inflight(nc, bp);
			m_freem(m);
			return;
		}
	}
	if (reply_error.length > sizeof(message) ||
	    reply_error.length > (reply->length - minlen)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s invalid error length (%hu)",
		    __func__, reply_error.length);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		m_freem(m);
		return;
	}
	if (reply_error.length > 0) {
		m_copydata(m, sizeof(reply_error), reply_error.length, message);
		/* XXX: There should be better way to log the error message. */
		G_NBD_LOGREQ(G_NBD_WARN, bp, "%s error message: %.*s", __func__,
		    reply_error.length, message);
	}
	if (reply->type == NBD_REPLY_TYPE_ERROR_OFFSET) {
		m_copydata(m, sizeof(reply_error) + reply_error.length,
		    sizeof(reply_error_offset), (void *)&reply_error_offset);
		nbd_reply_error_offset_ntoh(&reply_error_offset);
		/* XXX: This isn't a very useful way to deliver this info. */
		G_NBD_LOGREQ(G_NBD_INFO, bp, "%s error offset: %lu", __func__,
		    reply_error_offset.offset);
	}
	if (nbd_structured_reply_done(reply))
		nbd_conn_deliver_inflight(nc, bp,
		    nbd_error_to_errno(reply_error.error));
	else
		/* More chunks to follow; just set the error. */
		atomic_cmpset_int(&bp->bio_error, 0,
		    nbd_error_to_errno(reply_error.error));
	m_freem(m);
}

static inline void
nbd_reply_offset_data_ntoh(struct nbd_reply_offset_data *reply_offset_data)
{
	reply_offset_data->offset = be64toh(reply_offset_data->offset);
}

static inline bool
bio_range_valid(struct bio *bp, size_t offset, size_t length)
{
	/* Size check. */
	if (length == 0 || length > bp->bio_resid)
		return (false);
	/* Overflow check. */
	if (offset > SIZE_MAX - length)
		return (false);
	/* Boundary check. */
	if (offset + length > bp->bio_length)
		return (false);
	return (true);
}

static int
nbd_conn_recv_offset_data(struct nbd_conn *nc,
    struct nbd_structured_reply *reply, struct bio *bp, size_t *offsetp,
    size_t *lengthp)
{
	struct nbd_reply_offset_data reply_offset_data;
	struct mbuf *m;
	size_t offset, length;
	int error;

	CTR3(KTR_NBD, "%s nc=%p cookie=%lu", __func__, nc, reply->cookie);
	length = sizeof(reply_offset_data);
	if (__predict_false(*lengthp <= length)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp,
		    "%s invalid reply length (%zu <= %zu)", __func__, *lengthp,
		    length);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		return (EIO);
	}
	error = nbd_conn_recv_mbufs(nc, length, &m);
	if (__predict_false(error != 0)) {
		/* On error, drain will requeue the request. */
		return (error);
	}
	m_copydata(m, 0, length, (void *)&reply_offset_data);
	m_freem(m);
	nbd_reply_offset_data_ntoh(&reply_offset_data);
	offset = reply_offset_data.offset - bp->bio_offset;
	length = *lengthp - length;
	if (__predict_false(!bio_range_valid(bp, offset, length))) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s invalid offset data",
		    __func__);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		return (EIO);
	}
	*offsetp = offset;
	*lengthp = length;
	/* The payload will be received in common BIO_READ code below. */
	return (0);
}

static inline void
nbd_reply_offset_hole_ntoh(struct nbd_reply_offset_hole *reply_offset_hole)
{
	reply_offset_hole->offset = be64toh(reply_offset_hole->offset);
	reply_offset_hole->size = be32toh(reply_offset_hole->size);
}

static void
nbd_conn_recv_offset_hole(struct nbd_conn *nc,
    struct nbd_structured_reply *reply, struct bio *bp)
{
	struct nbd_reply_offset_hole reply_offset_hole;
	struct mbuf *m;
	size_t offset, length;
	int error;

	CTR4(KTR_NBD, "%s nc=%p cookie=%lu bp=%p", __func__, nc, reply->cookie,
	    bp);
	length = sizeof(reply_offset_hole);
	if (__predict_false(reply->length != length)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp,
		    "%s invalid reply length (%u != %zu)", __func__,
		    reply->length, length);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		return;
	}
	error = nbd_conn_recv_mbufs(nc, length, &m);
	if (__predict_false(error != 0)) {
		/* On error, drain will requeue the request. */
		return;
	}
	m_copydata(m, 0, length, (void *)&reply_offset_hole);
	m_freem(m);
	nbd_reply_offset_hole_ntoh(&reply_offset_hole);
	offset = reply_offset_hole.offset - bp->bio_offset;
	length = reply_offset_hole.size;
	if (__predict_false(!bio_range_valid(bp, offset, length))) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s invalid offset hole",
		    __func__);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		nbd_conn_deliver_inflight(nc, bp, EIO);
		return;
	}
	if ((bp->bio_flags & BIO_UNMAPPED) != 0) {
		char *vaddr;
		size_t abs = offset + bp->bio_ma_offset;
		size_t page_offset = abs & PAGE_MASK;
		size_t resid = length;
		size_t len;

		CTR3(KTR_NBD, "%s nc=%p cookie=%lu unmapped read hole",
		    __func__, nc, nbd_inflight_get_cookie(bp));
		for (int i = OFF_TO_IDX(abs); resid > 0; i++) {
			len = MIN(resid, PAGE_SIZE - page_offset);
			MPASS(i < bp->bio_ma_n);
			vaddr = VM_PAGE_TO_DMAP(bp->bio_ma[i]);
			memset(vaddr + page_offset, 0, len);
			page_offset = 0;
			resid -= len;
		}
	} else {
		CTR3(KTR_NBD, "%s nc=%p cookie=%lu mapped read hole",
		    __func__, nc, nbd_inflight_get_cookie(bp));
		memset(bp->bio_data + offset, 0, length);
	}
	bp->bio_completed += length;
	bp->bio_resid -= length;
	if (nbd_structured_reply_done(reply))
		nbd_conn_complete_inflight(nc, bp);
}

static void
nbd_conn_recv(struct nbd_conn *nc)
{
	union nbd_reply reply;
	struct mbuf *m;
	struct bio *bp;
	size_t offset, length;
	int error;

	CTR2(KTR_NBD, "%s nc=%p", __func__, nc);
	error = nbd_conn_recv_mbufs(nc, sizeof(reply.magic), &m);
	if (__predict_false(error != 0))
		return;
	CTR2(KTR_NBD, "%s nc=%p received reply", __func__, nc);
	m_copydata(m, 0, sizeof(reply.magic), (void *)&reply.magic);
	m_freem(m);
	nbd_reply_magic_ntoh(&reply.magic);
	switch (reply.magic) {
	case NBD_SIMPLE_REPLY_MAGIC:
		length = sizeof(reply.simple) - sizeof(reply.magic);
		break;
	case NBD_STRUCTURED_REPLY_MAGIC:
		length = sizeof(reply.structured) - sizeof(reply.magic);
		break;
	default:
		G_NBD_LOG(G_NBD_ERROR, "%s received invalid reply", __func__);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		return;
	}
	error = nbd_conn_recv_mbufs(nc, length, &m);
	if (__predict_false(error != 0))
		return;
	m_copydata(m, 0, length, (void *)(&reply.magic + 1));
	m_freem(m);
	nbd_reply_ntoh(&reply);
	error = nbd_conn_find_inflight(nc, reply.simple.cookie, &bp);
	if (__predict_false(error == ENOENT)) {
		G_NBD_LOG(G_NBD_ERROR,
		    "%s did not find inflight bio for cookie %lu", __func__,
		    reply.simple.cookie);
		nbd_conn_degrade_state(nc, NBD_CONN_SOFT_DISCONNECTING);
		g_nbd_wakeup_senders(nc->nc_softc);
		return;
	}
	if (__predict_false(error == EBUSY)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp,
		    "%s received reply before the request was sent", __func__);
		nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
		return;
	}
	if (reply.magic == NBD_STRUCTURED_REPLY_MAGIC) {
		size_t limit;

		/*
		 * Structured replies contain offsets and/or lengths which must
		 * be validated before use for memory access.
		 *
		 * XXX: We enforce a hard limit on length here, but should this
		 * only be enforced at a finer granularity for each reply type?
		 */
		length = reply.structured.length;
		limit = sizeof(struct nbd_reply_offset_data) +
		    nc->nc_softc->sc_maxpayload;
		if (__predict_false(length > limit)) {
			G_NBD_LOGREQ(G_NBD_ERROR, bp,
			    "%s invalid structured reply length (%zu > %zu)",
			    __func__, length, limit);
			nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
			nbd_conn_deliver_inflight(nc, bp, EIO);
			return;
		}
		if (__predict_false(
		    nbd_structured_reply_error(&reply.structured))) {
			G_NBD_LOGREQ(G_NBD_WARN, bp,
			    "%s received structured reply with error",
			    __func__);
			nbd_conn_recv_error(nc, &reply.structured, bp);
			return;
		}
		switch (reply.structured.type) {
		case NBD_REPLY_TYPE_NONE:
			if (__predict_true(length == 0 &&
			    nbd_structured_reply_done(&reply.structured)))
				break;
			G_NBD_LOGREQ(G_NBD_ERROR, bp,
			    "%s invalid NONE reply (length %zu, flags %#x)",
			    __func__, length, reply.structured.flags);
			nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
			nbd_conn_deliver_inflight(nc, bp, EIO);
			return;
		case NBD_REPLY_TYPE_OFFSET_DATA:
			error = nbd_conn_recv_offset_data(nc, &reply.structured,
			    bp, &offset, &length);
			if (__predict_false(error != 0))
				return;
			break;
		case NBD_REPLY_TYPE_OFFSET_HOLE:
			nbd_conn_recv_offset_hole(nc, &reply.structured, bp);
			return;
		default:
			G_NBD_LOGREQ(G_NBD_ERROR, bp,
			    "%s unexpected structured reply type (%hu)",
			    __func__, reply.structured.type);
			nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
			nbd_conn_deliver_inflight(nc, bp, EIO);
			return;
		}
	} else {
		if (__predict_false(reply.simple.error == NBD_ESHUTDOWN)) {
			G_NBD_LOGREQ(G_NBD_INFO, bp,
			    "%s server is shutting down", __func__);
			/* The request was not performed, so let it be retried. */
			nbd_conn_degrade_state(nc, NBD_CONN_SOFT_DISCONNECTING);
			nbd_conn_requeue_inflight(nc, bp);
			return;
		}
		if (__predict_false(reply.simple.error != 0)) {
			G_NBD_LOGREQ(G_NBD_WARN, bp,
			    "%s received reply with error (%d)", __func__,
			    reply.simple.error);
			nbd_conn_deliver_inflight(nc, bp,
			    nbd_error_to_errno(reply.simple.error));
			return;
		}
		offset = 0;
		length = bp->bio_length;
	}
	/* TODO: see comment above soreceive in nbd_conn_recv_mbufs */
	if (bp->bio_cmd == BIO_READ) {
		size_t resid = length;

		/* Perform the read in batches to limit the memory usage. */
		while (resid > 0) {
			/* TODO: this could be tunable, needs profiling */
			size_t limit = MAX(nc->nc_socket->so_rcv.sb_hiwat,
			    PAGE_SIZE);
			size_t len = resid;

			if (len > limit) {
				len = trunc_page(limit);
				counter_u64_add(g_nbd_read_truncs, 1);
			}
			error = nbd_conn_recv_mbufs(nc, len, &m);
			if (__predict_false(error != 0)) {
				/* On error, drain will requeue the request. */
				return;
			}
			CTR3(KTR_NBD, "%s nc=%p cookie=%lu received read data",
			    __func__, nc, nbd_inflight_get_cookie(bp));
			if ((bp->bio_flags & BIO_UNMAPPED) != 0) {
				char *vaddr;
				size_t abs = offset + bp->bio_ma_offset;
				size_t page_offset = abs & PAGE_MASK;
				size_t offset1 = 0;
				size_t resid1 = len;
				size_t len1;

				CTR3(KTR_NBD,
				    "%s nc=%p cookie=%lu unmapped read",
				    __func__, nc, nbd_inflight_get_cookie(bp));
				for (int i = OFF_TO_IDX(abs); resid1 > 0; i++) {
					len1 = MIN(resid1,
					    PAGE_SIZE - page_offset);
					MPASS(i < bp->bio_ma_n);
					vaddr = VM_PAGE_TO_DMAP(bp->bio_ma[i]);
					/* XXX: any way to avoid this copy? */
					m_copydata(m, offset1, len1,
					    vaddr + page_offset);
					page_offset = 0;
					offset1 += len1;
					resid1 -= len1;
				}
			} else {
				CTR3(KTR_NBD, "%s nc=%p cookie=%lu mapped read",
				    __func__, nc, nbd_inflight_get_cookie(bp));
				m_copydata(m, 0, len, bp->bio_data + offset);
			}
			m_freem(m);
			offset += len;
			resid -= len;
		}
	}
	if (bp->bio_cmd == BIO_READ) {
		bp->bio_completed += length;
		bp->bio_resid -= length;
	} else
		bp->bio_completed = bp->bio_length;
	if (nbd_reply_done(&reply))
		nbd_conn_complete_inflight(nc, bp);
}

static inline bool
nbd_conn_soft_disconnect_ok(struct nbd_conn *nc)
{
	struct socket *so = nc->nc_socket;

	if (atomic_load_int(&nc->nc_state) != NBD_CONN_SOFT_DISCONNECTING) {
		CTR4(KTR_NBD, "%s nc=%p nc_state=%s (%d)", __func__, nc,
		    nbd_conn_state_str(nc->nc_state), nc->nc_state);
		return (false);
	}
	if (so->so_error != 0) {
		G_NBD_LOG(G_NBD_WARN, "socket error %d", so->so_error);
		CTR3(KTR_NBD, "%s nc=%p so_error=%d", __func__, nc,
		    so->so_error);
		return (false);
	}
	if ((so->so_state & SS_ISCONNECTED) == 0) {
		CTR2(KTR_NBD, "%s nc=%p socket not connected", __func__, nc);
		return (false);
	}
	if ((so->so_snd.sb_state & SBS_CANTSENDMORE) != 0) {
		CTR2(KTR_NBD, "%s nc=%p socket cannot send more", __func__, nc);
		return (false);
	}
	return (true);
}

static void
nbd_conn_soft_disconnect(struct nbd_conn *nc)
{
	struct socket *so = nc->nc_socket;
	struct nbd_request *req;
	struct mbuf *m;
	long needed; /* must be signed */
	int error;

	CTR2(KTR_NBD, "%s nc=%p", __func__, nc);
	m = nbd_request_mbuf(nc->nc_softc->sc_tls, &req);
	if (m == NULL)
		goto error;
	memset(req, 0, sizeof(*req));
	req->magic = htobe32(NBD_REQUEST_MAGIC);
	req->command = htobe16(NBD_CMD_DISCONNECT);
	needed = sizeof(*req);
	SOCK_SENDBUF_LOCK(so);
	for (;;) {
		if (!nbd_conn_soft_disconnect_ok(nc)) {
			SOCK_SENDBUF_UNLOCK(so);
			G_NBD_LOG(G_NBD_INFO, "%s disconnecting", __func__);
			m_free(m);
			goto error;
		}
		if (sbspace(&so->so_snd) >= needed)
			break;
		MPASS(needed <= so->so_snd.sb_hiwat);
		so->so_snd.sb_lowat = needed;
		cv_wait(&nc->nc_send_cv, SOCK_SENDBUF_MTX(so));
		so->so_snd.sb_lowat = so->so_snd.sb_hiwat + 1;
	}
	SOCK_SENDBUF_UNLOCK(so);
	error = sosend(so, NULL, NULL, m, NULL, MSG_DONTWAIT, NULL);
	if (error != 0) {
		G_NBD_LOG(G_NBD_ERROR, "%s sosend failed (%d)", __func__,
		    error);
		goto error;
	}
	soshutdown(so, SHUT_WR);
	nbd_conn_degrade_state(nc, NBD_CONN_SOFT_DRAINING);
	return;
error:
	nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
}

static inline void
nbd_conn_close(struct nbd_conn *nc)
{
	struct socket *so = nc->nc_socket;

	CTR2(KTR_NBD, "%s nc=%p", __func__, nc);
	atomic_store_int(&nc->nc_state, NBD_CONN_CLOSED);
	SOCK_SENDBUF_LOCK(so);
	soupcall_clear(so, SO_SND);
	SOCK_SENDBUF_UNLOCK(so);
	SOCK_RECVBUF_LOCK(so);
	soupcall_clear(so, SO_RCV);
	SOCK_RECVBUF_UNLOCK(so);
	soclose(so);
}

static inline void
nbd_conn_drain_inflight(struct nbd_conn *nc)
{
	struct g_nbd_softc *sc = nc->nc_softc;
	struct bio *bp;

	CTR2(KTR_NBD, "%s nc=%p", __func__, nc);
	mtx_lock(&nc->nc_inflight_mtx);
	if (!bio_queue_empty(&nc->nc_inflight)) {
		/*
		 * Put the bios back at the front of the queue so they can be
		 * handled by another connection.
		 */
		mtx_lock(&sc->sc_queue_mtx);
		BIO_QUEUE_FOREACH(bp, &nc->nc_inflight) {
			nbd_inflight_set_cookie(bp, QUEUE_COOKIE);
			/* Reset the bio so it can be re-enqueued. */
			bp->bio_resid = 0;
			bp->bio_completed = 0;
			bp->bio_error = 0;
			g_nbd_release(sc, bp);
		}
		bio_queue_concat_front(&sc->sc_queue, &nc->nc_inflight);
		mtx_unlock(&sc->sc_queue_mtx);
		wakeup(&sc->sc_queue);
	}
	mtx_unlock(&nc->nc_inflight_mtx);
}

static inline void
g_nbd_notify_disconnected(struct g_nbd_softc *sc)
{
	struct sbuf *sb;

	sb = sbuf_new_auto();
	sbuf_printf(sb, "geom=%s", sc->sc_geom->name);
	if (sbuf_finish(sb) == 0)
		devctl_notify("GEOM", "NBD", "DISCONNECTED", sbuf_data(sb));
	sbuf_delete(sb);
}

static inline void
g_nbd_remove_conn(struct g_nbd_softc *sc, struct nbd_conn *nc)
{
	bool last;

	KASSERT(nc->nc_state == NBD_CONN_CLOSED,
	    ("tried to remove open connection"));

	CTR3(KTR_NBD, "%s sc=%p nc=%p", __func__, sc, nc);

	sx_xlock(&sc->sc_conns_lock);
	SLIST_REMOVE(&sc->sc_connections, nc, nbd_conn, nc_connections);
	last = --sc->sc_nactive == 0;
	sx_xunlock(&sc->sc_conns_lock);
	if (last)
		wakeup(&sc->sc_nactive);

	sx_xlock(&g_nbd_lock);
	if (--g_nbd_nconns == 0)
		/*
		 * We're exiting the last threads, so the process is dying.
		 * Make sure new connections create a new process.
		 */
		g_nbd_proc = NULL;
	sx_xunlock(&g_nbd_lock);

	sema_destroy(&nc->nc_receiver_done);
	cv_destroy(&nc->nc_receive_cv);
	cv_destroy(&nc->nc_send_cv);
	mtx_destroy(&nc->nc_inflight_mtx);
	g_free(nc);
}

static void
nbd_conn_sender(void *arg)
{
	struct nbd_conn *nc = arg;
	struct g_nbd_softc *sc = nc->nc_softc;
	struct socket *so = nc->nc_socket;
	struct bio *bp;
	bool client_disconnect;

	CTR3(KTR_NBD, "%s sc=%p nc=%p", __func__, sc, nc);

	thread_lock(curthread);
	sched_prio(curthread, PRIBIO);
	thread_unlock(curthread);

	for (;;) {
		/*
		 * TODO: we're taking work before we know whether we will be
		 * able to complete it (due to lack of buffer space).  There
		 * could be another connection with more resources available.
		 * We should be able to leave bios queued until we're ready.
		 * Issue is we only wakeup one thread.
		 */
		mtx_lock(&sc->sc_queue_mtx);
		if (__predict_false(atomic_load_int(&nc->nc_state) !=
		    NBD_CONN_CONNECTED)) {
			mtx_unlock(&sc->sc_queue_mtx);
			break;
		}
		bp = bio_queue_first(&sc->sc_queue);
		if (bp == NULL || !g_nbd_may_take(sc, bp)) {
			mtx_sleep(&sc->sc_queue, &sc->sc_queue_mtx,
			    PRIBIO | PDROP, "gnbd:queue", 0);
			continue;
		}
		bio_queue_remove(&sc->sc_queue, bp);
		g_nbd_acquire(sc, bp);
		mtx_unlock(&sc->sc_queue_mtx);
		/*
		 * Put the bio in the inflight queue before sending the
		 * request to avoid racing with the receiver thread.
		 */
		nbd_inflight_acquire(bp);
		nbd_conn_enqueue_inflight(nc, bp);
		nbd_conn_send(nc, bp);
		nbd_conn_clear_sending(nc);
		/* The receiver may have completed it while we were sending. */
		nbd_inflight_deliver(bp, 0);
	}
	if (atomic_load_int(&nc->nc_state) == NBD_CONN_SOFT_DISCONNECTING)
		nbd_conn_soft_disconnect(nc);
	else
		soshutdown(so, SHUT_RDWR);
	SOCK_RECVBUF_LOCK(so);
	cv_signal(&nc->nc_receive_cv);
	SOCK_RECVBUF_UNLOCK(so);
	sema_wait(&nc->nc_receiver_done);
	nbd_conn_drain_inflight(nc);
	nbd_conn_close(nc);
	/* Only notify of unintentional disconnects. */
	sx_slock(&sc->sc_conns_lock);
	client_disconnect = nc->nc_client_disconnect;
	sx_sunlock(&sc->sc_conns_lock);
	if (!client_disconnect)
		g_nbd_notify_disconnected(sc);
	g_nbd_remove_conn(sc, nc);
	kthread_exit();
}

static void
nbd_conn_receiver(void *arg)
{
	struct nbd_conn *nc = arg;
	struct g_nbd_softc *sc = nc->nc_softc;
	struct socket *so = nc->nc_socket;

	CTR3(KTR_NBD, "%s sc=%p nc=%p", __func__, sc, nc);

	thread_lock(curthread);
	sched_prio(curthread, PSOCK); /* XXX: or PRIBIO? */
	thread_unlock(curthread);

	while (__predict_true(atomic_load_int(&nc->nc_state) <
	    NBD_CONN_SOFT_DRAINING))
		nbd_conn_recv(nc);
	while (atomic_load_int(&nc->nc_state) == NBD_CONN_SOFT_DRAINING &&
	    !bio_queue_empty_atomic(&nc->nc_inflight))
		nbd_conn_recv(nc);
	nbd_conn_degrade_state(nc, NBD_CONN_HARD_DISCONNECTING);
	soshutdown(so, SHUT_WR);
	SOCK_SENDBUF_LOCK(so);
	cv_signal(&nc->nc_send_cv);
	SOCK_SENDBUF_UNLOCK(so);
	g_nbd_wakeup_senders(sc);
	sema_post(&nc->nc_receiver_done);
	kthread_exit();
}

static int
nbd_conn_soupcall_snd(struct socket *so, void *arg, int waitflag __unused)
{
	struct nbd_conn *nc = arg;

	if (sowriteable(so))
		cv_signal(&nc->nc_send_cv);
	return (SU_OK);
}

static int
nbd_conn_soupcall_rcv(struct socket *so, void *arg, int waitflag __unused)
{
	struct nbd_conn *nc = arg;

	if (soreadable(so))
		cv_signal(&nc->nc_receive_cv);
	/*
	 * XXX: We may have to signal with sbavail() < lowat if mb efficiency is
	 * very bad.  For example, GCE images have mtu 1460 on lo0 by default,
	 * causing the loopback interface to pass traffic in JUMBOP mbufs but
	 * utilizing less than half of the space.  With large buffers, we do not
	 * get the safety net of sb_efficiency making mbmax 8x hiwat, so we can
	 * be out of buffer space and unable to receive more while being under
	 * the low water mark.
	 *
	 * Check if we are out of space here to avoid blocking the receive
	 * thread indefinitely.  It's possible all space is used by encrypted
	 * TLS records and none is available yet, so we must still check that
	 * some data is available before signaling the receive thread.
	 */
	else if (sbavail(&so->so_rcv) > 0 && sbspace(&so->so_rcv) <= 0)
		cv_signal(&nc->nc_receive_cv);
	/*
	 * XXX: We may have a complete TLS record in the receive
	 * buffer and not enough space for the next record.  Get
	 * it out of the way.
	 */
	else if (so->so_rcv.sb_mbtail != NULL &&
	    (so->so_rcv.sb_mbtail->m_flags & M_EOR) != 0)
		cv_signal(&nc->nc_receive_cv);
	return (SU_OK);
}

static int
g_nbd_add_conn(struct g_nbd_softc *sc, struct socket *so, const char *name,
    bool first)
{
	struct nbd_conn *nc;
	int error;

	nc = g_malloc(sizeof(*nc), M_WAITOK | M_ZERO);
	nc->nc_softc = sc;
	nc->nc_socket = so;
	nc->nc_state = NBD_CONN_CONNECTED;
	bio_queue_init(&nc->nc_inflight);
	mtx_init(&nc->nc_inflight_mtx, "gnbd:inflight", NULL, MTX_DEF);
	cv_init(&nc->nc_send_cv, "gnbd:send");
	cv_init(&nc->nc_receive_cv, "gnbd:receive");
	sema_init(&nc->nc_receiver_done, 0, "gnbd:receiver_done");

	sx_xlock(&sc->sc_conns_lock);
	SLIST_INSERT_HEAD(&sc->sc_connections, nc, nc_connections);
	sc->sc_nactive++;
	sx_xunlock(&sc->sc_conns_lock);

	SOCK_SENDBUF_LOCK(so);
	so->so_snd.sb_lowat = so->so_snd.sb_hiwat + 1;
	soupcall_set(so, SO_SND, nbd_conn_soupcall_snd, nc);
	SOCK_SENDBUF_UNLOCK(so);
	SOCK_RECVBUF_LOCK(so);
	so->so_rcv.sb_lowat = so->so_rcv.sb_hiwat + 1;
	soupcall_set(so, SO_RCV, nbd_conn_soupcall_rcv, nc);
	SOCK_RECVBUF_UNLOCK(so);

	sx_xlock(&g_nbd_lock);
	g_nbd_nconns++;
	error = kproc_kthread_add(nbd_conn_sender, nc, &g_nbd_proc, NULL, 0, 0,
	    G_NBD_PROC_NAME, "gnbd %s sender", name);
	if (error != 0) {
		sx_xunlock(&g_nbd_lock);
		G_NBD_LOG(G_NBD_ERROR, "%s failed to add sender thread (%d)",
		    __func__, error);
		return (error);
	}
	error = kproc_kthread_add(nbd_conn_receiver, nc, &g_nbd_proc, NULL, 0,
	    0, G_NBD_PROC_NAME, "gnbd %s receiver", name);
	if (error != 0) {
		sx_xunlock(&g_nbd_lock);
		G_NBD_LOG(G_NBD_ERROR, "%s failed to add receiver thread (%d)",
		    __func__, error);
		return (error);
	}
	sx_xunlock(&g_nbd_lock);
	return (0);
}

static struct socket **
g_nbd_ctl_steal_sockets(struct gctl_req *req, int nsockets)
{
	cap_rights_t rights;
	struct thread *td;
	struct socket **sockets, *so;
	struct file *fp;
	long *tidp;
	int *sp;
	int error;

	CTR1(KTR_NBD, "%s", __func__);
	tidp = gctl_get_paraml(req, "thread", sizeof(*tidp));
	if (tidp == NULL) {
		gctl_error(req, "No 'thread' argument.");
		return (NULL);
	}
	sp = gctl_get_paraml(req, "sockets", sizeof(*sp) * nsockets);
	if (sp == NULL) {
		gctl_error(req, "No 'sockets' argument.");
		return (NULL);
	}
	sockets = g_malloc(sizeof(*sockets) * nsockets, M_WAITOK);
	td = tdfind(*tidp, -1);
	if (td == NULL) {
		g_free(sockets);
		gctl_error(req, "Invalid 'thread' argument.");
		return (NULL);
	}
	for (int i = 0; i < nsockets; i++) {
		error = getsock(td, sp[i],
		    cap_rights_init_one(&rights, CAP_SOCK_CLIENT), &fp);
		if (error != 0) {
			PROC_UNLOCK(td->td_proc);
			for (int j = 0; j < i; j++)
				soclose(sockets[j]);
			g_free(sockets);
			gctl_error(req, "Invalid socket (sockets[%d]=%d).",
			    i, sp[i]);
			return (NULL);
		}
		so = fp->f_data;
		if (so->so_type != SOCK_STREAM) {
			fdrop(fp, td);
			PROC_UNLOCK(td->td_proc);
			for (int j = 0; j < i; j++)
				soclose(sockets[j]);
			g_free(sockets);
			gctl_error(req, "Invalid socket type (sockets[%d]=%d).",
			    i, sp[i]);
			return (NULL);
		}
		/*
		 * Invalidate the file to take over the socket reference.
		 * Otherwise, soclose() will disconnect the socket when the
		 * process initiating this request ends and its file descriptors
		 * are closed.
		 */
		fp->f_ops = &badfileops;
		fp->f_data = NULL;
		fdrop(fp, td);
		sockets[i] = so;
	}
	PROC_UNLOCK(td->td_proc);
	/*
	 * Set the buffer reservations while we have the sockets handy.  The
	 * process lock must not be held: freeing sent mbufs can complete a
	 * write under the socket buffer lock, and AIO takes the process lock
	 * after its own, which completion acquires.
	 *
	 * XXX: UNIX domain sockets will stall if our buffers are bigger
	 * than the server's, so we have to keep the defaults.
	 */
	for (int i = 0; i < nsockets; i++) {
		so = sockets[i];
		if (so->so_proto->pr_domain->dom_family == AF_LOCAL)
			continue;
		error = soreserve(so, sendspace, recvspace);
		if (error != 0) {
			for (int j = 0; j < nsockets; j++)
				soclose(sockets[j]);
			g_free(sockets);
			gctl_error(req, "soreserve failed (%d)", error);
			return (NULL);
		}
		so->so_snd.sb_flags |= SB_AUTOSIZE;
		so->so_rcv.sb_flags |= SB_AUTOSIZE;
	}
	return (sockets);
}

static void
g_nbd_ctl_connect(struct gctl_req *req, struct g_class *mp)
{
	struct g_nbd_softc *sc;
	const char *host, *port, *name, *description;
	uint64_t *sizep;
	uint64_t size;
	union {
		uint32_t flags;
		struct {
			uint16_t handshake_flags;
			uint16_t transmission_flags;
		};
	} *flagsp;
	uint32_t *minbsp, *prefbsp, *maxpayloadp;
	uint32_t minbs, prefbs, maxpl;
	int *simplep;
	bool *tlsp;
	bool tls, simple;
	struct socket **sockets;
	struct g_geom *gp;
	struct g_provider *pp;
	intmax_t *cp;
	rlim_t sbsize;
	u_long minspace;
	int unit, nsockets, error;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	unit = alloc_unr(g_nbd_unit);
	if (unit == -1) {
		gctl_error(req, "No free unit numbers.");
		return;
	}
	gp = g_new_geomf(mp, "nbd%d", unit);
	pp = g_provider_by_name(gp->name);
	if (pp != NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "Device '%s' already exists.", pp->name);
		return;
	}
	host = gctl_get_asciiparam(req, "host");
	if (host == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'host' argument.");
		return;
	}
	port = gctl_get_asciiparam(req, "port");
	if (port == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'port' argument.");
		return;
	}
	name = gctl_get_asciiparam(req, "name");
	if (name == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'name' argument.");
		return;
	}
	description = gctl_get_asciiparam(req, "description");
	sizep = gctl_get_paraml(req, "size", sizeof(*sizep));
	if (sizep == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'size' argument.");
		return;
	}
	size = *sizep;
	if (size == 0) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "Invalid 'size' argument.");
		return;
	}
	flagsp = gctl_get_paraml(req, "flags", sizeof(*flagsp));
	if (flagsp == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'flags' argument.");
		return;
	}
	tlsp = gctl_get_paraml(req, "tls", sizeof(*tlsp));
	if (tlsp == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'tls' argument.");
		return;
	}
	tls = *tlsp;
	if (tls && g_nbd_tlsmax == 0) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "kern.ipc.tls.maxlen was not available when "
		   "module loaded");
		return;
	}
	simplep = gctl_get_paraml(req, "simple", sizeof(*simplep));
	if (simplep == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'simple' argument.");
		return;
	}
	simple = *simplep != 0;
	minbsp = gctl_get_paraml(req, "minimum_blocksize", sizeof(*minbsp));
	if (minbsp == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'minimum_blocksize' argument.");
		return;
	}
	minbs = *minbsp;
	/*
	 * Servers may advertise minblocksize as small as 1 byte, but clients
	 * should make requests of at least 512 bytes.  We'll cap the blocksize
	 * at the size of the export, in case the server exports a small file.
	 */
	minbs = MAX(minbs, 512);
	minbs = MIN(minbs, size);
	prefbsp = gctl_get_paraml(req, "preferred_blocksize", sizeof(*prefbsp));
	if (prefbsp == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'preferred_blocksize' argument.");
		return;
	}
	prefbs = *prefbsp;
	if (prefbs == 0)
		prefbs = PAGE_SIZE; /* TODO: default could be tunable */
	prefbs = MAX(prefbs, minbs);
	prefbs = MIN(prefbs, size);
	/*
	 * Observe socket buffer size limits.
	 */
#define BUF_MAX_ADJ(_sz) (((u_quad_t)(_sz)) * MCLBYTES / (MSIZE + MCLBYTES))
	sbsize = MIN(BUF_MAX_ADJ(sb_max), lim_cur(curthread, RLIMIT_SBSIZE));
	maxpayloadp = gctl_get_paraml(req, "maximum_payload",
	    sizeof(*maxpayloadp));
	if (maxpayloadp == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'maximum_payload' argument.");
		return;
	}
	maxpl = *maxpayloadp;
	/* 0 means no limit from the server or the tunable. */
	if (maxpayload != 0 && (maxpl == 0 || maxpl > maxpayload))
		maxpl = maxpayload;
	if (maxpl == 0)
		maxpl = G_NBD_DEFAULT_MAXPAYLOAD;
	/*
	 * The maximum payload need not be a multiple of the block size or the
	 * page size.  Split requests on page boundaries where possible, and
	 * never partway through a block.
	 */
	if (maxpl >= PAGE_SIZE)
		maxpl = rounddown(maxpl, MAX(minbs, PAGE_SIZE));
	else
		maxpl = rounddown(maxpl, minbs);
	if (maxpl == 0) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "Maximum payload smaller than minimum block "
		    "size.");
		return;
	}
	/*
	 * Ensure minimum default sendspace/recvspace sizes can fit the minimum
	 * block size.  Actual sizes should be much higher (up to sbsize).
	 */
	minspace = sizeof(struct nbd_request) + minbs;
	if (sendspace < minspace) {
		G_NBD_LOG(G_NBD_WARN, "kern.geom.nbd.sendspace %lu -> %lu",
		    sendspace, minspace);
		sendspace = minspace;
	}
	if (sendspace > sbsize) {
		G_NBD_LOG(G_NBD_WARN, "kern.geom.nbd.sendspace %lu -> %lu",
		    sendspace, sbsize);
		sendspace = sbsize;
	}
	minspace = sizeof(struct nbd_structured_reply) +
	    sizeof(struct nbd_reply_offset_data) + minbs;
	if (recvspace < minspace) {
		G_NBD_LOG(G_NBD_WARN, "kern.geom.nbd.recvspace %lu -> %lu",
		    recvspace, minspace);
		recvspace = minspace;
	}
	if (recvspace > sbsize) {
		G_NBD_LOG(G_NBD_WARN, "kern.geom.nbd.recvspace %lu -> %lu",
		    recvspace, sbsize);
		recvspace = sbsize;
	}
	cp = gctl_get_paraml(req, "connections", sizeof(*cp));
	if (cp == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "No 'connections' argument.");
		return;
	}
	nsockets = *cp;
	if (nsockets < 1) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "Invalid 'connections' argument.");
		return;
	}
	if ((flagsp->transmission_flags & NBD_FLAG_CAN_MULTI_CONN) == 0 &&
	    nsockets > 1) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		gctl_error(req, "Server doesn't support multiple connections.");
		return;
	}
	sockets = g_nbd_ctl_steal_sockets(req, nsockets);
	if (sockets == NULL) {
		g_destroy_geom(gp);
		free_unr(g_nbd_unit, unit);
		return;
	}
	/* Hide the irrelevant port for Unix-domain sockets. */
	if (sockets[0]->so_proto->pr_domain->dom_family == AF_LOCAL)
		port = "";
	sc = g_malloc(sizeof(*sc), M_WAITOK | M_ZERO);
	sc->sc_host = strdup(host, M_GEOM);
	sc->sc_port = strdup(port, M_GEOM);
	sc->sc_name = strdup(name, M_GEOM);
	if (description != NULL)
		sc->sc_description = strdup(description, M_GEOM);
	sc->sc_size = size;
	sc->sc_flags = flagsp->flags;
	sc->sc_minblocksize = minbs;
	sc->sc_prefblocksize = prefbs;
	sc->sc_maxpayload = maxpl;
	sc->sc_unit = unit;
	sc->sc_tls = tls;
	sc->sc_simple = simple;
	sc->sc_geom = gp;
	sc->sc_nconns = nsockets;
	bio_queue_init(&sc->sc_queue);
	mtx_init(&sc->sc_queue_mtx, "gnbd:queue", NULL, MTX_DEF);
	SLIST_INIT(&sc->sc_connections);
	sx_init(&sc->sc_conns_lock, "gnbd:connections");
	gp->softc = sc;
	pp = g_new_providerf(gp, "%s", gp->name);
	pp->flags |= G_PF_DIRECT_SEND | G_PF_DIRECT_RECEIVE |
	    G_PF_ACCEPT_UNMAPPED;
	pp->mediasize = sc->sc_size;
	pp->sectorsize = sc->sc_minblocksize;
	sc->sc_provider = pp;
	g_error_provider(pp, 0);
	for (int i = 0; i < nsockets; i++) {
		error = g_nbd_add_conn(sc, sockets[i], gp->name, i == 0);
		if (error != 0) {
			soclose(sockets[i]);
			gctl_error(req, "Error adding connection (%d)", error);
			/* Keep going, we're in a recoverable state. */
		}
	}
	g_free(sockets);
	gctl_set_param_err(req, "provider", pp->name, strlen(pp->name) + 1);
}

static inline struct g_geom *
g_nbd_find_geom(struct g_class *mp, const char *name)
{
	struct g_nbd_softc *sc;
	struct g_geom *gp;

	LIST_FOREACH(gp, &mp->geom, geom) {
		sc = gp->softc;
		if (sc == NULL)
			continue;
		if (strcmp(gp->name, name) == 0)
			break;
	}
	return (gp);
}

static void
g_nbd_ctl_scale(struct gctl_req *req, struct g_class *mp)
{
	struct g_nbd_softc *sc;
	struct g_geom *gp;
	const char *name;
	intmax_t *cp;
	struct socket **sockets;
	int *nsocketsp;
	int nconns, nsockets, error;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	name = gctl_get_asciiparam(req, "arg0");
	if (name == NULL) {
		gctl_error(req, "Missing device.");
		return;
	}
	cp = gctl_get_paraml(req, "connections", sizeof(*cp));
	if (cp == NULL) {
		gctl_error(req, "No 'connections' argument.");
		return;
	}
	nconns = *cp;
	if (nconns < 1) {
		gctl_error(req, "Invalid 'connections' argument.");
		return;
	}
	gp = g_nbd_find_geom(mp, name);
	if (gp == NULL) {
		gctl_error(req, "Device '%s' is invalid.", name);
		return;
	}
	sc = gp->softc;
	if ((sc->sc_transmission_flags & NBD_FLAG_CAN_MULTI_CONN) == 0 &&
	    nconns > 1) {
		gctl_error(req, "Server doesn't support multiple connections.");
		return;
	}
	sx_xlock(&sc->sc_conns_lock);
	sc->sc_nconns = nconns;
	if (sc->sc_nactive == nconns) {
		sx_xunlock(&sc->sc_conns_lock);
		return;
	}
	if (sc->sc_nactive > nconns) {
		struct nbd_conn *nc;
		int n = sc->sc_nactive;

		SLIST_FOREACH(nc, &sc->sc_connections, nc_connections) {
			nbd_conn_client_disconnect(nc);
			if (--n == nconns)
				break;
		}
		sx_xunlock(&sc->sc_conns_lock);
		g_nbd_wakeup_senders(sc);
		/* The sender threads will take care of the cleanup. */
		return;
	}
	sx_xunlock(&sc->sc_conns_lock);
	if (gctl_get_param(req, "nsockets", NULL) == NULL) {
		gctl_error(req, "Connections changed during request, try again.");
		return;
	}
	nsocketsp = gctl_get_paraml(req, "nsockets", sizeof(nsockets));
	if (nsocketsp == NULL) {
		gctl_error(req, "No 'nsockets' argument.");
		return;
	}
	nsockets = *nsocketsp;
	sockets = g_nbd_ctl_steal_sockets(req, nsockets);
	if (sockets == NULL)
		return;
	for (int i = 0; i < nsockets; i++) {
		error = g_nbd_add_conn(sc, sockets[i], gp->name, false);
		if (error != 0) {
			soclose(sockets[i]);
			gctl_error(req, "Error adding connection (%d)", error);
			/* Keep going, we're in a recoverable state. */
		}
	}
	g_free(sockets);
}

static inline void
g_nbd_drain_queue(struct g_nbd_softc *sc)
{
	struct bio *bp;

	CTR2(KTR_NBD, "%s sc=%p", __func__, sc);
	mtx_lock(&sc->sc_queue_mtx);
	while ((bp = bio_queue_takefirst(&sc->sc_queue)) != NULL)
		nbd_inflight_deliver(bp, ENXIO);
	mtx_unlock(&sc->sc_queue_mtx);
}

static inline void
g_nbd_free(struct g_nbd_softc *sc)
{
	KASSERT(sc->sc_nactive == 0, ("tried to free with connections"));
	KASSERT(bio_queue_empty(&sc->sc_queue),
	    ("tried to free with bios in queue"));
	KASSERT(sc->sc_ninflight == 0 && sc->sc_nmodifying == 0,
	    ("tried to free with inflight bios"));
	g_topology_assert();

	CTR2(KTR_NBD, "%s sc=%p", __func__, sc);
	g_wither_geom(sc->sc_geom, ENXIO);
	free_unr(g_nbd_unit, sc->sc_unit);
	sx_destroy(&sc->sc_conns_lock);
	mtx_destroy(&sc->sc_queue_mtx);
	g_free(__DECONST(char *, sc->sc_description));
	g_free(__DECONST(char *, sc->sc_name));
	g_free(__DECONST(char *, sc->sc_port));
	g_free(__DECONST(char *, sc->sc_host));
	g_free(sc);
}

static void
g_nbd_destroy(struct g_nbd_softc *sc)
{
	struct nbd_conn *nc;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	/* Prevent another thread from racing when we drop the lock below. */
	sc->sc_geom->softc = NULL;
	/*
	 * Drop topology_lock before unbounded gnbd:destroy sleep.  Nothing
	 * below needs the lock until we get to g_nbd_free().
	 */
	g_topology_unlock();
	g_wither_provider(sc->sc_provider, ENXIO);
	sx_xlock(&sc->sc_conns_lock);
	sc->sc_nconns = 0;
	SLIST_FOREACH(nc, &sc->sc_connections, nc_connections)
		nbd_conn_client_disconnect(nc);
	g_nbd_wakeup_senders(sc);
	while (sc->sc_nactive > 0)
		sx_sleep(&sc->sc_nactive, &sc->sc_conns_lock, PRIBIO,
		    "gnbd:destroy", 0);
	sx_xunlock(&sc->sc_conns_lock);
	g_nbd_drain_queue(sc);
	/*
	 * Must return with topology_lock held and g_nbd_free() needs it for
	 * g_wither_geom(), so retake the lock here.
	 */
	g_topology_lock();
	g_nbd_free(sc);
}

static void
g_nbd_ctl_disconnect(struct gctl_req *req, struct g_class *mp)
{
	struct g_geom *gp;
	const char *name;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	name = gctl_get_asciiparam(req, "arg0");
	if (name == NULL) {
		gctl_error(req, "Missing device.");
		return;
	}
	gp = g_nbd_find_geom(mp, name);
	if (gp == NULL) {
		gctl_error(req, "Device '%s' is invalid.", name);
		return;
	}
	g_nbd_destroy(gp->softc);
}

static void
g_nbd_ctl_config(struct gctl_req *req, struct g_class *mp, const char *verb)
{
	uint32_t *version;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	version = gctl_get_paraml(req, "version", sizeof(*version));
	if (version == NULL) {
		gctl_error(req, "No 'version' argument.");
		return;
	}
	if (*version != G_NBD_VERSION) {
		gctl_error(req, "Userland and kernel parts are out of sync.");
		return;
	}

	if (strcmp(verb, "connect") == 0) {
		g_nbd_ctl_connect(req, mp);
		return;
	} else if (strcmp(verb, "scale") == 0) {
		g_nbd_ctl_scale(req, mp);
		return;
	} else if (strcmp(verb, "disconnect") == 0) {
		g_nbd_ctl_disconnect(req, mp);
		return;
	}

	gctl_error(req, "Unknown verb.");
}

static int
g_nbd_ctl_destroy(struct gctl_req *req __unused, struct g_class *mp __unused,
    struct g_geom *gp)
{
	struct g_nbd_softc *sc = gp->softc;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	g_nbd_destroy(sc);
	return (0);
}

static void
g_nbd_init(struct g_class *mp __unused)
{
	size_t sz;

	CTR1(KTR_NBD, "%s", __func__);
	sx_init(&g_nbd_lock, "GEOM NBD connections");
	g_nbd_unit = new_unrhdr(0, INT_MAX, NULL);
	sz = sizeof(g_nbd_tlsmax);
	if (kernel_sysctlbyname(curthread, "kern.ipc.tls.maxlen",
	    &g_nbd_tlsmax, &sz, NULL, 0, NULL, 0) != 0)
		g_nbd_tlsmax = 0;
}

static void
g_nbd_fini(struct g_class *mp __unused)
{
	CTR1(KTR_NBD, "%s", __func__);
	KASSERT(g_nbd_nconns == 0, ("connections still running"));
	delete_unrhdr(g_nbd_unit);
	sx_destroy(&g_nbd_lock);
}

static inline bool
g_nbd_limit(struct g_nbd_softc *sc, struct bio *bp)
{
	off_t maxsz = sc->sc_maxpayload;

	if (bp->bio_length <= maxsz)
		return (false);
	bp->bio_length = maxsz;
	if ((bp->bio_flags & BIO_UNMAPPED) != 0)
		bp->bio_ma_n =
		    howmany(bp->bio_ma_offset + bp->bio_length, PAGE_SIZE);
	return (true);
}

static inline void
g_nbd_issue(struct g_nbd_softc *sc, struct bio *bp)
{
	bool first;

	nbd_inflight_set_cookie(bp, QUEUE_COOKIE);
	nbd_inflight_set_refs(bp, 1);
	mtx_lock(&sc->sc_queue_mtx);
	first = bio_queue_empty(&sc->sc_queue);
	bio_queue_insert_tail(&sc->sc_queue, bp);
	mtx_unlock(&sc->sc_queue_mtx);
	if (first)
		wakeup_one(&sc->sc_queue);
}

static void
g_nbd_done(struct bio *bp)
{
	struct bio *pbp;
	u_int inbed;

	pbp = bp->bio_parent;
	/*
	 * An error is set only once on the parent.  If there are multiple
	 * children with errors, the first to make it here wins.  We use atomic
	 * operations to guard against multiple child bios completing on
	 * different threads without contending for a lock.  See sys/geom/notes.
	 */
	atomic_cmpset_int(&pbp->bio_error, 0, bp->bio_error);
	atomic_add_64(&pbp->bio_completed, bp->bio_completed);
	inbed = atomic_fetchadd_int(&pbp->bio_inbed, 1) + 1;
	if (pbp->bio_children == inbed)
		g_io_deliver(pbp, pbp->bio_error);
	g_destroy_bio(bp);
}

static inline void
g_nbd_advance(struct bio *bp, off_t offset)
{
	bp->bio_offset += offset;
	bp->bio_length -= offset;
	if ((bp->bio_flags & BIO_UNMAPPED) != 0) {
		off_t abs = bp->bio_ma_offset + offset;

		bp->bio_ma += abs / PAGE_SIZE;
		bp->bio_ma_offset = abs % PAGE_SIZE;
		bp->bio_ma_n = howmany(bp->bio_ma_offset + bp->bio_length,
		    PAGE_SIZE);
	} else {
		bp->bio_data += offset;
	}
}

static inline int
g_nbd_format_ident_full(struct g_nbd_softc *sc, struct bio *bp)
{
	if (snprintf(bp->bio_data, bp->bio_length, "%s:%s/%s",
	    sc->sc_host, sc->sc_port, sc->sc_name) >= bp->bio_length)
		return (EFAULT);
	return (0);
}

static inline int
g_nbd_format_ident_name(struct g_nbd_softc *sc, struct bio *bp)
{
	if (snprintf(bp->bio_data, bp->bio_length, "%s", sc->sc_name)
	    >= bp->bio_length)
		return (EFAULT);
	return (0);
}

static inline int
g_nbd_handleattr_ident(struct g_nbd_softc *sc, struct bio *bp)
{
	int error = 0;

	if (strcmp(bp->bio_attribute, "GEOM::ident") != 0)
		return (0);
	memset(bp->bio_data, 0, bp->bio_length);
	switch (identfmt) {
	default:
	case G_NBD_IDENT_FULL:
		error = g_nbd_format_ident_full(sc, bp);
		break;
	case G_NBD_IDENT_FALLBACK:
		if (strcmp(sc->sc_name, "") == 0)
			error = g_nbd_format_ident_full(sc, bp);
		else
			error = g_nbd_format_ident_name(sc, bp);
		break;
	case G_NBD_IDENT_NAME:
		error = g_nbd_format_ident_name(sc, bp);
		break;
	}
	if (__predict_true(error == 0))
		bp->bio_completed = bp->bio_length;
	g_io_deliver(bp, error);
	return (1);
}

static void
g_nbd_start(struct bio *bp)
{
	struct g_geom *gp = bp->bio_to->geom;
	struct g_nbd_softc *sc = gp->softc;
	struct bio *bp1, *bp2;
	off_t offset;

	CTR2(KTR_NBD, "%s bp=%p", __func__, bp);
	if (__predict_false(sc == NULL)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s softc NULL", __func__);
		g_io_deliver(bp, ENXIO);
		return;
	}
	/*
	 * XXX: Nothing seems to ever set this flag, and most GEOM
	 * classes never check for it.  Assume we will never see a bio
	 * with it for now.
	 */
	if (__predict_false((bp->bio_flags & BIO_VLIST) != 0)) {
		G_NBD_LOGREQ(G_NBD_ERROR, bp, "%s BIO_VLIST not implemented",
		    __func__);
		g_io_deliver(bp, EFAULT);
		return;
	}
	switch (bp->bio_cmd) {
	case BIO_DELETE:
	case BIO_FLUSH:
	case BIO_WRITE:
		if ((sc->sc_transmission_flags & NBD_FLAG_READ_ONLY) != 0) {
			G_NBD_LOGREQ(G_NBD_INFO, bp, "%s device is read only",
			    __func__);
			g_io_deliver(bp, EPERM);
			return;
		}
	}
	switch (bp->bio_cmd) {
	case BIO_DELETE:
		if ((sc->sc_transmission_flags & NBD_FLAG_SEND_TRIM) == 0) {
			G_NBD_LOGREQ(G_NBD_INFO, bp, "%s TRIM unsupported",
			    __func__);
			g_io_deliver(bp, EOPNOTSUPP);
			return;
		}
		break;
	case BIO_FLUSH:
		if ((sc->sc_transmission_flags & NBD_FLAG_SEND_FLUSH) == 0) {
			G_NBD_LOGREQ(G_NBD_INFO, bp, "%s FLUSH unsupported",
			    __func__);
			g_io_deliver(bp, EOPNOTSUPP);
			return;
		}
		break;
	case BIO_READ:
	case BIO_WRITE:
		bp1 = g_clone_bio(bp);
		if (__predict_false(bp1 == NULL)) {
			counter_u64_add(g_nbd_enomems, 1);
			g_io_deliver(bp, ENOMEM);
			return;
		}
		offset = 0;
		bp2 = NULL;
		for (;;) {
			if (g_nbd_limit(sc, bp1)) {
				offset += bp1->bio_length;
				/* Grab next bio now to avoid race. */
				bp2 = g_clone_bio(bp);
				if (__predict_false(bp2 == NULL)) {
					counter_u64_add(g_nbd_enomems, 1);
					bp->bio_error = ENOMEM;
				}
			}
			bp1->bio_done = g_nbd_done;
			bp1->bio_to = bp->bio_to;
			g_nbd_issue(sc, bp1);
			if (bp2 == NULL)
				break;
			bp1 = bp2;
			bp2 = NULL;
			g_nbd_advance(bp1, offset);
		}
		return;
	case BIO_GETATTR:
		if (g_handleattr_int(bp, "GEOM::candelete",
		    (sc->sc_transmission_flags & NBD_FLAG_SEND_TRIM) != 0))
			return;
		if (g_handleattr_uint16_t(bp, "GEOM::rotation_rate",
		    (sc->sc_transmission_flags & NBD_FLAG_ROTATIONAL) != 0 ?
		    DISK_RR_UNKNOWN : DISK_RR_NON_ROTATING))
			return;
		if (g_nbd_handleattr_ident(sc, bp) != 0)
			return;
		if (sc->sc_description != NULL &&
		    g_handleattr_str(bp, "GEOM::descr", sc->sc_description))
			return;
		G_NBD_LOGREQ(G_NBD_INFO, bp, "%s unsupported attribute",
		    __func__);
		g_io_deliver(bp, ENOIOCTL);
		return;
	default:
		G_NBD_LOGREQ(G_NBD_INFO, bp, "%s unsupported operation",
		    __func__);
		g_io_deliver(bp, EOPNOTSUPP);
		return;
	}
	g_nbd_issue(sc, bp);
}

static void
g_nbd_dumpconf(struct sbuf *sb, const char *indent, struct g_geom *gp,
    struct g_consumer *cp, struct g_provider *pp)
{
	struct g_nbd_softc *sc;

	g_topology_assert();

	CTR1(KTR_NBD, "%s", __func__);
	if (pp != NULL)
		return;
	sc = gp->softc;
	if (sc == NULL)
		return;
	sbuf_printf(sb, "%s<State>%s</State>\n", indent,
	    sc->sc_nactive == sc->sc_nconns ? "CONNECTED" :
	    sc->sc_nactive > 0 ? "DEGRADED" : "DISCONNECTED");
	sbuf_printf(sb, "%s<Host>%s</Host>\n", indent, sc->sc_host);
	sbuf_printf(sb, "%s<Port>%s</Port>\n", indent, sc->sc_port);
	sbuf_printf(sb, "%s<Name>%s</Name>\n", indent, sc->sc_name);
	if (sc->sc_description != NULL)
		sbuf_printf(sb, "%s<Description>%s</Description>\n", indent,
		    sc->sc_description);
	sbuf_printf(sb, "%s<Size>%lu</Size>\n", indent, sc->sc_size);
#define NBD_FLAG(id) { NBD_FLAG_ ## id, #id }
	sbuf_printf(sb, "%s<HandshakeFlags>", indent);
	if (sc->sc_handshake_flags == 0)
		sbuf_cat(sb, "NONE");
	else {
		const struct { uint16_t flag; const char *name; } flags[] = {
			NBD_FLAG(FIXED_NEWSTYLE),
			NBD_FLAG(NO_ZEROES),
		};
		uint16_t unknown, check = 0;

		for (int i = 0; i < nitems(flags); i++) {
			if ((sc->sc_handshake_flags & flags[i].flag) != 0) {
				if (check != 0)
					sbuf_cat(sb, ", ");
				sbuf_cat(sb, flags[i].name);
				check |= flags[i].flag;
			}
		}
		unknown = sc->sc_handshake_flags & ~check;
		if (unknown != 0) {
			if (check != 0)
				sbuf_cat(sb, ", ");
			sbuf_printf(sb, "0x%x", unknown);
		}
	}
	sbuf_cat(sb, "</HandshakeFlags>\n");
	sbuf_printf(sb, "%s<TransmissionFlags>", indent);
	if (sc->sc_transmission_flags == 0)
		sbuf_cat(sb, "NONE");
	else {
		const struct { uint16_t flag; const char *name; } flags[] = {
			NBD_FLAG(HAS_FLAGS),
			NBD_FLAG(READ_ONLY),
			NBD_FLAG(SEND_FLUSH),
			NBD_FLAG(SEND_FUA),
			NBD_FLAG(ROTATIONAL),
			NBD_FLAG(SEND_TRIM),
			NBD_FLAG(SEND_WRITE_ZEROES),
			NBD_FLAG(SEND_DF),
			NBD_FLAG(CAN_MULTI_CONN),
			NBD_FLAG(SEND_RESIZE),
			NBD_FLAG(SEND_CACHE),
			NBD_FLAG(SEND_FAST_ZERO),
			NBD_FLAG(BLOCK_STATUS_PAYLOAD),
		};
		uint16_t unknown, check = 0;

		for (int i = 0; i < nitems(flags); i++) {
			if ((sc->sc_transmission_flags & flags[i].flag) != 0) {
				if (check != 0)
					sbuf_cat(sb, ", ");
				sbuf_cat(sb, flags[i].name);
				check |= flags[i].flag;
			}
		}
		unknown = sc->sc_transmission_flags & ~check;
		if (unknown != 0) {
			if (check != 0)
				sbuf_cat(sb, ", ");
			sbuf_printf(sb, "0x%x", unknown);
		}
	}
	sbuf_cat(sb, "</TransmissionFlags>\n");
#undef NBD_FLAG
	sbuf_printf(sb, "%s<MinimumBlocksize>%u</MinimumBlocksize>\n", indent,
	    sc->sc_minblocksize);
	sbuf_printf(sb, "%s<PreferredBlocksize>%u</PreferredBlocksize>\n",
	    indent, sc->sc_prefblocksize);
	sbuf_printf(sb, "%s<MaximumPayload>%u</MaximumPayload>\n", indent,
	    sc->sc_maxpayload);
	sbuf_printf(sb, "%s<TLS>%s</TLS>\n", indent, sc->sc_tls ? "yes" : "no");
	sbuf_printf(sb, "%s<Simple>%s</Simple>\n", indent,
	    sc->sc_simple ? "yes" : "no");
	sbuf_printf(sb, "%s<Connections>%u</Connections>\n", indent,
	    sc->sc_nconns);
	sbuf_printf(sb, "%s<ActiveConnections>%u</ActiveConnections>\n", indent,
	    sc->sc_nactive);
}

static struct g_class g_nbd_class = {
	.name = G_NBD_CLASS_NAME,
	.version = G_VERSION,
	.ctlreq = g_nbd_ctl_config,
	.destroy_geom = g_nbd_ctl_destroy,
	.init = g_nbd_init,
	.fini = g_nbd_fini,
	.start = g_nbd_start,
	.dumpconf = g_nbd_dumpconf,
	.access = g_std_access,
};

DECLARE_GEOM_CLASS(g_nbd_class, g_nbd);
MODULE_VERSION(geom_nbd, 0);
