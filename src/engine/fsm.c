// SPDX-License-Identifier: GPL-2.0
/* fsm.c - RFC 5880 state machine and control-packet TX. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "bfd_shared.h"
#include "bfd_auth.h"
#include "util.h"
#include "log.h"
#include "session.h"
#include "fsm.h"
#include "dplane.h"
#include "ktx.h"

int tx_sock = -1, tx6_sock = -1;
uint16_t tx_sock_port, tx6_sock_port;

/* TTL 255 (RFC 5881 s5) and CS6, on every socket that sends control packets. */
void tx_sockopts(int fd, int family)
{
	int hops = 255, tos = BFD_TOS;

	if (family == AF_INET6) {
		setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops));
		setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos));
	} else {
		setsockopt(fd, IPPROTO_IP, IP_TTL, &hops, sizeof(hops));
		setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
	}
}

/* Tests replace this to fail sends. */
ssize_t (*fsm_send_hook)(int fd, const void *buf, size_t len, const struct sockaddr *dst,
			 socklen_t dlen) = NULL;

static ssize_t fsm_send(int fd, const void *buf, size_t len, const struct sockaddr *dst,
			socklen_t dlen)
{
	if (fsm_send_hook)
		return fsm_send_hook(fd, buf, len, dst, dlen);
	return sendto(fd, buf, len, 0, dst, dlen);
}

/* RFC 5881 s4: 49152-65535. Binds fd to port on local (NULL: any), or if
 * another socket holds it, to the highest free port below the slot block,
 * away from bfdd's from 49152 up. A link-local address needs ifindex.
 * Returns the port, or 0.
 */
uint16_t tx_bind(int fd, int family, const struct bfd_addr *local, uint32_t ifindex, uint16_t port)
{
	for (int p = port; p >= 49152; p = p >= SRC_PORT ? SRC_PORT - 1 : p - 1) {
		int rc;

		if (family == AF_INET6) {
			struct sockaddr_in6 sa6 = { .sin6_family = AF_INET6,
						    .sin6_port = htons((uint16_t)p) };

			if (local) {
				memcpy(&sa6.sin6_addr, local->b, 16);
				sa6.sin6_scope_id = scope_of(local, ifindex);
			}
			rc = bind(fd, (void *)&sa6, sizeof(sa6));
		} else {
			struct sockaddr_in sa = { .sin_family = AF_INET,
						  .sin_port = htons((uint16_t)p) };

			if (local)
				memcpy(&sa.sin_addr.s_addr, &local->b[12], 4);
			rc = bind(fd, (void *)&sa, sizeof(sa));
		}
		if (!rc)
			return (uint16_t)p;
		if (errno != EADDRINUSE)
			return 0;
	}
	errno = EADDRINUSE;
	return 0;
}

/* TX sockets bound to the session's local address and SRC_PORT + slot, so the
 * peer can demux your_disc 0. Stored as fd+1: 0 not opened, -1 bind failed,
 * retried after SLOT_RETRY_US in case the address was not up yet.
 */
#define SLOT_RETRY_US 1000000ull
static int slot_tx[SESSIONS_CEIL];
static struct bfd_addr slot_tx_ip[SESSIONS_CEIL];
/* A link-local local address is bound on this interface. */
static uint32_t slot_tx_scope[SESSIONS_CEIL];
static uint16_t slot_tx_port[SESSIONS_CEIL];
static uint64_t slot_tx_retry_us[SESSIONS_CEIL];

static int slot_sock(int slot, const struct session *s, uint16_t *port)
{
	uint32_t scope = scope_of(&s->local, s->ifindex);
	int same = !memcmp(&slot_tx_ip[slot], &s->local, 16) && slot_tx_scope[slot] == scope;

	if (slot_tx[slot] > 0 && same) {
		*port = slot_tx_port[slot];
		return slot_tx[slot] - 1;
	}
	if (slot_tx[slot] < 0 && same && now_us() < slot_tx_retry_us[slot])
		return -1; /* caller uses fallback */
	if (slot_tx[slot] > 0)
		close(slot_tx[slot] - 1); /* slot reused, or the local moved */
	slot_tx[slot] = 0;
	slot_tx_ip[slot] = s->local;
	slot_tx_scope[slot] = scope;
	int fd;

	if (s->family == AF_INET6) {
		fd = socket(AF_INET6, SOCK_DGRAM, 0);
		if (fd < 0)
			/* Out of fds: fall back; a later call retries. */
			return -1;
		int on = 1;

		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
	} else {
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd < 0)
			/* Out of fds: fall back; a later call retries. */
			return -1;
	}
	tx_sockopts(fd, s->family);

	uint16_t p = tx_bind(fd, s->family, &s->local, s->ifindex, (uint16_t)(SRC_PORT + slot));

	if (!p) {
		log_err("slot %d: bind port %d: %s - sending from the fallback socket\n", slot,
			SRC_PORT + slot, strerror(errno));
		close(fd);
		slot_tx[slot] = -1;
		slot_tx_retry_us[slot] = now_us() + SLOT_RETRY_US;
		return -1;
	}
	if (p != SRC_PORT + slot)
		log_err("slot %d: port %d is taken; sending from %u\n", slot, SRC_PORT + slot, p);
	slot_tx[slot] = fd + 1;
	slot_tx_port[slot] = p;
	*port = p;
	return fd;
}

/* Transition log lines per session per second before summarising. */
#define BFD_LOG_BURST 5

void state_transition(struct session *s, int newstate, int diag, uint64_t t, const char *why)
{
	sess_wake(s);
	if (s->state == newstate)
		return;

	/* Rate-limited: a forger can flap an unauthenticated session per
	 * packet. The transition and notify still happen.
	 */
	if (t - s->log_win_us >= 1000000ull) {
		if (s->log_suppressed)
			log_info("[%llu] lid=%u %u more transition(s) suppressed in the last second\n",
				 (unsigned long long)t, s->lid, s->log_suppressed);
		s->log_win_us = t;
		s->log_n = 0;
		s->log_suppressed = 0;
	}
	if (s->log_n < BFD_LOG_BURST) {
		log_info("[%llu] lid=%u %s -> %s (%s)\n", (unsigned long long)t, s->lid,
			 bfd_state_str(s->state), bfd_state_str(newstate), why);
		s->log_n++;
	} else {
		s->log_suppressed++;
	}
	s->state = newstate;
	s->diag = diag;
	if (newstate == ST_UP)
		s->up_events++;
	else if (newstate == ST_DOWN)
		s->down_events++;
	s->last_transition_us = t;
	if (newstate == ST_DOWN && diag == 1 && s->last_rx_us) {
		/* Before detect_iv_us is reset, so a sweep Down is counted too. */
		uint64_t silent = t - s->last_rx_us;
		uint64_t budget = (uint64_t)(s->r_mult ? s->r_mult : s->detect_mult) *
				  s->detect_iv_us;

		s->last_detect_us = (uint32_t)silent;
		s->last_overshoot_us = silent > budget ? (uint32_t)(silent - budget) : 0;
	}
	snprintf(s->last_reason, sizeof(s->last_reason), "%s", why);
	if (newstate == ST_DOWN)
		s->detect_iv_us = 0;
	if (newstate == ST_UP || newstate == ST_DOWN) {
		s->polling = 0;
		s->applied_tx_us = s->min_tx_us;
	}
	/* Each return to Up renegotiates demand. */
	s->demand_announced = 0;
	s->just_up = (newstate == ST_UP);
	s->next_tx_us = t;
	dp_notify_state(s);
}

void fsm_rx(struct session *s, const struct bfd_ctrl_pkt *p, uint64_t t)
{
	sess_wake(s);
	int ps = (p->flags >> 6) & 3;

	s->rx_pkts++;
	s->rx_bytes += p->len;

	/* dp_notify_state reads the session: assign, then notify. */
	uint32_t ntx = ntohl(p->min_tx), nrx = ntohl(p->min_rx);
	uint32_t nec = ntohl(p->min_echo_rx);
	uint8_t nfl = p->flags & 0x3f;
	int rparams_changed = (ntx != s->r_min_tx || nrx != s->r_min_rx || nec != s->r_min_echo ||
			       nfl != s->r_flags || p->detect_mult != s->r_mult);

	s->rdisc = ntohl(p->my_disc);
	s->r_state = ps;
	s->r_min_rx = nrx;
	s->r_min_tx = ntx;
	s->r_min_echo = nec;
	s->r_mult = p->detect_mult;
	s->r_flags = nfl;

	/* Only in Up; below Up, state_transition notifies. */
	if (s->state == ST_UP && rparams_changed)
		dp_notify_state(s);

	/* RFC 5880 s6.8.3: a decrease applies once traffic paces at the new
	 * interval.
	 */
	{
		uint32_t cand = s->r_min_tx > s->min_rx_us ? s->r_min_tx : s->min_rx_us;

		if (!s->detect_iv_us || cand >= s->detect_iv_us ||
		    (s->last_rx_us && t - s->last_rx_us <= cand))
			s->detect_iv_us = cand;
	}

	s->last_rx_us = t;
	if ((p->flags & F_F) && s->polling) {
		s->polling = 0;
		s->applied_tx_us = s->min_tx_us;
	}

	/* RFC 5880 s6.8.6: discarded here, so a Poll goes unanswered. */
	if (s->admin_down)
		return;
	if (p->flags & F_P)
		s->send_final = 1;

	if (ps == ST_ADMINDOWN) {
		if (s->state != ST_DOWN)
			state_transition(s, ST_DOWN, 3, t, "peer AdminDown");
		return;
	}
	switch (s->state) {
	case ST_DOWN:
		if (ps == ST_DOWN)
			state_transition(s, ST_INIT, s->diag, t, "peer sent Down");
		else if (ps == ST_INIT)
			state_transition(s, ST_UP, 0, t, "peer sent Init");
		break;
	case ST_INIT:
		if (ps == ST_INIT || ps == ST_UP)
			state_transition(s, ST_UP, 0, t, "peer up");
		break;
	case ST_UP:
		if (ps == ST_DOWN)
			state_transition(s, ST_DOWN, 3, t, "peer sent Down");
		break;
	}
}

void fsm_detect(struct session *s, uint64_t t)
{
	/* RFC 5880 s6.7: forget bfd.AuthSeqKnown after twice the detection
	 * time, so a restarted peer can resync.
	 */
	if (s->auth_present && s->auth_rx_seen && s->last_rx_us) {
		uint64_t iv = s->detect_iv_us
				      ? s->detect_iv_us
				      : (s->r_min_tx > s->min_rx_us ? s->r_min_tx : s->min_rx_us);
		uint8_t mult = s->r_mult ? s->r_mult : s->detect_mult;

		if (iv && t - s->last_rx_us > 2ull * mult * iv && use_ktx)
			ktx_sync(s, t);
		if (iv && t - s->last_rx_us > 2ull * mult * iv) {
			s->auth_rx_seen = 0;
			s->auth_rx_seq = 0;
		}
	}

	/* RFC 5880 s6.8.1: bfd.RemoteDiscr is zeroed once a Detection Time
	 * passes without a packet. Kept, a passive peer that restarted drops
	 * every packet naming its old discriminator. Up does it below, on the
	 * timeout; the program's last sighting counts too.
	 */
	if (s->rdisc && s->state != ST_UP && !demand_detect_held(s)) {
		uint64_t div = s->detect_iv_us
				       ? s->detect_iv_us
				       : (s->r_min_tx > s->min_rx_us ? s->r_min_tx : s->min_rx_us);
		uint8_t dmult = s->r_mult ? s->r_mult : s->detect_mult;
		uint64_t seen = s->last_rx_us > s->ktx_seen_us ? s->last_rx_us : s->ktx_seen_us;

		if (div && seen && t > seen && t - seen > (uint64_t)dmult * div)
			s->rdisc = 0;
	}

	if (s->state == ST_DOWN || s->state == ST_ADMINDOWN || !s->last_rx_us)
		return;
	/* We asked the peer to stop, so its silence is not a fault. */
	if (demand_detect_held(s))
		return;
	uint64_t iv = s->detect_iv_us;

	if (!iv)
		iv = s->r_min_tx > s->min_rx_us ? s->r_min_tx : s->min_rx_us;
	int64_t sd = (int64_t)(t - s->last_rx_us);

	if (sd < 0)
		sd = 0;
	uint8_t mult = s->r_mult ? s->r_mult : s->detect_mult;
	uint64_t budget = (uint64_t)mult * iv;

	/* The sweep detects what the kernel sees; for those this is a backstop
	 * at twice the budget. A session whose packets bypass the program, such
	 * as multihop arriving elsewhere, keeps the plain budget, as does every
	 * session when the sweep never armed. Its state is read only when the
	 * plain budget has run out.
	 */
	if (use_ktx && ktx_events_fd() >= 0 && s->ktx_seen_us &&
	    s->last_rx_us <= s->ktx_seen_us + iv && (uint64_t)sd > budget) {
		ktx_sweep_refresh();
		if (ktx_sweep_ok())
			budget *= 2;
	}

	/* The kernel's view is read only now, when it could save the session. */
	if ((uint64_t)sd > budget && use_ktx) {
		ktx_sync(s, t);
		if (s->state == ST_DOWN || s->state == ST_ADMINDOWN)
			return;
		/* The Final ending our Poll may be what it brought. */
		if (demand_detect_held(s))
			return;
		sd = t > s->last_rx_us ? (int64_t)(t - s->last_rx_us) : 0;
		budget = (uint64_t)mult * iv;
		/* The sync may have been the kernel's first sighting. */
		if (ktx_events_fd() >= 0 && s->ktx_seen_us &&
		    s->last_rx_us <= s->ktx_seen_us + iv && (uint64_t)sd > budget) {
			ktx_sweep_refresh();
			if (ktx_sweep_ok())
				budget *= 2;
		}
	}
	if ((uint64_t)sd > budget) {
		log_debug("[%llu] lid=%u DETECT TIMEOUT (silent %.1fms)\n", (unsigned long long)t,
			  s->lid, sd / 1000.0);
		s->rdisc = 0;
		state_transition(s, ST_DOWN, 1, t, "detect timeout");
	}
}

/* --demand-poll-us; 0 disables the periodic poll. */
uint64_t demand_poll_us = BFD_DEMAND_POLL_US_DEFAULT;

/* Begin a Poll sequence (RFC 5880 s6.8.3). */
void fsm_start_poll(struct session *s, uint64_t t)
{
	s->poll_seq++;
	s->polling = 1;
	/* The program acks the Final against its copy, so it holds the Poll
	 * before the Poll can leave.
	 */
	ktx_mirror(s);
	/* Now, not at the next periodic slot: the clock below starts now. */
	s->next_tx_us = t;

	/* The peer was silent because we asked: restart detection now, as bfdd
	 * does.
	 */
	if (s->demand)
		s->last_rx_us = t;
}

/* One control packet, without the pacing, so teardown can use it. */
static void tx_one(struct session *s)
{
	__u8 buf[BFD_MAX_LEN] = { 0 };
	struct bfd_ctrl_pkt o = { 0 };
	unsigned int olen = BFD_MIN_LEN;
	int announcing = 0;
	ssize_t sent;

	o.vers_diag = (1 << 5) | (s->diag & 0x1f);
	o.flags = (s->state << 6) | (s->send_final ? F_F : (s->polling ? F_P : 0));
	/* Only a packet that left spends the announcement quota. */
	if (demand_bit_out(s)) {
		o.flags |= F_D;
		announcing = s->demand_announced < DEMAND_ANNOUNCE_N;
	}
	o.detect_mult = s->detect_mult;
	o.len = BFD_MIN_LEN;
	o.my_disc = htonl(s->wire_disc);
	o.your_disc = htonl(s->rdisc);
	o.min_tx = htonl(s->state == ST_UP ? s->min_tx_us : (uint32_t)SLOW_TX_US);
	o.min_rx = htonl(s->min_rx_us);
	o.min_echo_rx = htonl(s->min_echo_rx_us);

	/* RFC 5880 s6.7: with no sendable key send nothing; the peer must
	 * reject an unauthenticated packet.
	 */
	if (s->auth_present) {
		if (!s->auth_type) {
			if (!s->auth_gap_warned) {
				s->auth_gap_warned = 1;
				log_err("lid=%u must authenticate and has no key to send under; nothing sent until one becomes sendable\n",
					s->lid);
			}
			s->send_final = 0;
			s->just_up = 0;
			return;
		}
		o.flags |= BFD_F_AUTH;
		o.len = bfd_auth_pkt_len(s->auth_type, s->auth_keylen);
		memcpy(buf, &o, BFD_MIN_LEN);
		olen = bfd_auth_build(buf, s->auth_type, s->auth_keyid, s->auth_key, s->auth_keylen,
				      s->auth_kpad, s->auth_flags, auth_seq_next(s));
		if (!olen) {
			log_err("lid=%u cannot build its authentication section; nothing sent\n",
				s->lid);
			s->send_final = 0;
			s->just_up = 0;
			return;
		}
	} else {
		memcpy(buf, &o, BFD_MIN_LEN);
	}

	/* The program replies from tx_port, so both planes share one. */
	int txfd = slot_sock((int)(s - sessions), s, &s->tx_port);

	if (txfd < 0) {
		txfd = s->family == AF_INET6 ? tx6_sock : tx_sock;
		s->tx_port = s->family == AF_INET6 ? tx6_sock_port : tx_sock_port;
	}
	tx_last_mark(s, now_us() * 1000);
	if (s->family == AF_INET6) {
		struct sockaddr_in6 dst = { .sin6_family = AF_INET6,
					    .sin6_port = htons(s->is_mhop ? BFD_PORT_MHOP
									  : BFD_PORT_1HOP) };
		memcpy(&dst.sin6_addr, s->peer.b, 16);
		dst.sin6_scope_id = scope_of(&s->peer, s->ifindex);
		sent = fsm_send(txfd, buf, olen, (void *)&dst, sizeof(dst));
	} else {
		struct sockaddr_in dst = { .sin_family = AF_INET,
					   .sin_port = htons(s->is_mhop ? BFD_PORT_MHOP
									: BFD_PORT_1HOP) };
		memcpy(&dst.sin_addr.s_addr, &s->peer.b[12], 4);
		sent = fsm_send(txfd, buf, olen, (void *)&dst, sizeof(dst));
	}

	/* A failed send must not clear a pending Final, just_up or the demand
	 * quota.
	 */
	if (sent != (ssize_t)olen) {
		s->tx_fail++;
		log_debug("lid=%u send failed: %s\n", s->lid, strerror(errno));
		return;
	}

	if (announcing)
		s->demand_announced++;
	s->tx_pkts++;
	s->send_final = 0;
	s->just_up = 0;
}

/* RFC 5880 s6.8.16: AdminDown on teardown, three times since nothing
 * retransmits once the slot is freed. Not for dp_hold orphans.
 */
void fsm_announce_down(struct session *s)
{
	if (!s->used || !s->wire_disc || s->state == ST_ADMINDOWN)
		return;

	/* Not via state_transition: bfdd asked for this. */
	s->state = ST_ADMINDOWN;
	s->diag = 7; /* Administratively Down */
	s->send_final = 0;
	s->polling = 0;

	for (int i = 0; i < 3; i++)
		tx_one(s);
}

/* RFC 5880 s6.8.7: the larger of our rate and the peer's Required Min RX; 1s
 * below Up.
 */
static uint64_t tx_interval(const struct session *s)
{
	uint64_t ours = s->state == ST_UP ? s->applied_tx_us : SLOW_TX_US;

	return ours > s->r_min_rx ? ours : s->r_min_rx;
}

/* Advance next_tx_us by one jittered interval. The holds call it too, so the
 * schedule keeps rolling.
 */
static void tx_reschedule(struct session *s, uint64_t t)
{
	uint64_t iv = tx_interval(s), span;

	/* RFC 5880 s6.8.7: 75-100% of the interval, 75-90% if detect_mult is 1.
	 * The 1s slow rate is jittered too.
	 */
	span = s->detect_mult == 1 ? iv * 3 / 20 : iv / 4;
	iv = iv * 3 / 4 + (random() % (span + 1));

	s->next_tx_us = t + iv;
}

void fsm_tx(struct session *s, uint64_t t)
{
	if (s->admin_down && s->state != ST_ADMINDOWN)
		state_transition(s, ST_ADMINDOWN, 7, t, "admin shutdown");

	/* RFC 5880 s6.8.7: passive stays silent until bfd.RemoteDiscr is known. */
	if (s->passive && !s->rdisc) {
		if (t >= s->next_tx_us)
			tx_reschedule(s, t);
		return;
	}

	/* RFC 5880 s6.6: detection is held while demanding, so poll to verify
	 * the path, once per demand_poll_us and never faster than the detect
	 * budget.
	 */
	if (demand_poll_us && demand_detect_held(s) && s->last_rx_us && !demand_announce_due(s)) {
		uint64_t iv = s->detect_iv_us;
		uint8_t mult = s->r_mult ? s->r_mult : s->detect_mult;
		uint64_t every;

		if (!iv)
			iv = s->r_min_tx > s->min_rx_us ? s->r_min_tx : s->min_rx_us;
		every = (uint64_t)mult * iv;
		if (every < demand_poll_us)
			every = demand_poll_us;
		if (t - s->last_rx_us >= every && use_ktx)
			ktx_sync(s, t);
		if (t - s->last_rx_us >= every) {
			log_debug("[%llu] lid=%u demand poll (unverified %.1fms)\n",
				  (unsigned long long)t, s->lid, (t - s->last_rx_us) / 1000.0);
			s->demand_polls++;
			fsm_start_poll(s, t);
		}
	}

	/* RFC 5880 s6.8.7: the peer demands, or wants no packets; hold periodic
	 * TX.
	 */
	if (demand_tx_held(s) || zero_rx_tx_held(s)) {
		if (t >= s->next_tx_us)
			tx_reschedule(s, t);
		return;
	}

	if (s->last_rx_us && s->next_tx_us > t + tx_interval(s))
		s->next_tx_us = t + tx_interval(s);

	int due = (t >= s->next_tx_us) || s->send_final;
	/* A periodic packet, which a fast-path reply can stand in for. */
	int fast = use_ktx && !s->ktx_uncovered && ktx_answers(s) && !s->send_final &&
		   !s->just_up && !demand_announce_due(s);

	if (fast) {
		/* The fast path replies only at the peer's pace; transmit from
		 * here if that is slower than our rate. last_ktx_us is 0 until
		 * its first reply.
		 */
		uint64_t pace = s->applied_tx_us > s->r_min_rx ? s->applied_tx_us : s->r_min_rx;

		if (due && t - s->last_ktx_us >= pace)
			ktx_sync(s, t);
		if (t - s->last_ktx_us < pace)
			due = 0;
	}
	if (!due)
		return;

	/* The program answered for us since, or is answering now. */
	if (fast && !tx_last_claim(s, t * 1000, tx_interval(s) * 500)) {
		if (t >= s->next_tx_us)
			tx_reschedule(s, t);
		return;
	}

	tx_one(s);

	if (t >= s->next_tx_us)
		tx_reschedule(s, t);
}

/* When fsm_tx next has anything to do, mirroring its checks: early costs a
 * visit, late would miss a transmission.
 */
uint64_t fsm_tx_next_at(const struct session *s, uint64_t t)
{
	uint64_t at = s->next_tx_us;

	if (s->send_final || s->just_up || (s->admin_down && s->state != ST_ADMINDOWN) ||
	    demand_announce_due(s))
		return t;
	if (demand_poll_us && demand_detect_held(s) && s->last_rx_us) {
		uint64_t iv = s->detect_iv_us;
		uint8_t mult = s->r_mult ? s->r_mult : s->detect_mult;
		uint64_t every;

		if (!iv)
			iv = s->r_min_tx > s->min_rx_us ? s->r_min_tx : s->min_rx_us;
		every = (uint64_t)mult * iv;
		if (every < demand_poll_us)
			every = demand_poll_us;
		if (s->last_rx_us + every < at)
			at = s->last_rx_us + every;
	}
	/* Overdue but held back while the fast path answers: due again once
	 * its replies are a pace old.
	 */
	if (at <= t && use_ktx && !s->ktx_uncovered && ktx_answers(s)) {
		uint64_t pace = s->applied_tx_us > s->r_min_rx ? s->applied_tx_us : s->r_min_rx;

		at = s->last_ktx_us + pace;
	}
	return at > t ? at : t;
}
