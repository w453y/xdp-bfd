// SPDX-License-Identifier: GPL-2.0
/* ktx_load.c - load bfd_xdp.o, check its ABI, set tunables, attach. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <net/if.h>
#include <sys/mman.h>
#include <linux/if_link.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <bpf/bpf.h>

#include "bfd_shared.h"
#include "bfd_abi.h"
#include "objpath.h"
#include "util.h"
#include "log.h"
#include "ktx.h"

const char *ktx_obj_path; /* --bpf-obj, or NULL to search */
/* Generic (skb) mode is for drivers without native XDP, and for testing. */
unsigned int ktx_xdp_flags = XDP_FLAGS_DRV_MODE;
/* 0 keeps the compiled default. */
__u64 ktx_sweep_ns;
/* 0 disables the gate. */
__u64 ktx_deadman_ns = BFD_DEADMAN_NS_DEFAULT;
/* --spread-pass */
int ktx_spread_pass;
/* mmapped so a beat is a plain store. */
static __u64 *ktx_hb;
uint64_t *ktx_seq_mem;
uint64_t *ktx_txlast_mem;
/* Closing a link fd detaches. link_fd -1 is a flags attach, which outlives us. */
#define KTX_MAX_IFACES 8
struct ktx_iface {
	int ifindex;
	int link_fd;
	const char *mode;
};
static struct ktx_iface ktx_ifaces[KTX_MAX_IFACES];
static int ktx_niface;
/* The --kernel-tx interface; others attach on demand. */
int ktx_ifindex;
static struct bpf_program *ktx_prog;

int ktx_cfg_fd = -1;
int sess_fd = -1, echo_peers_fd = -1;
int echo_disc_fd = -1;
int disc_fd = -1;
int stats_fd = -1;
int sweep_fd = -1;
int ktx_flags_fd = -1;
static struct bpf_object *bpf_obj;

/* The same clock as bpf_ktime_get_ns. */
void ktx_heartbeat(uint64_t now)
{
	if (ktx_hb)
		*ktx_hb = now * 1000ull;
}

static const struct {
	const char *type;
	const char *name;
	size_t off;
} abi_members[] = {
#define ABI_MEMBER(t, f) { #t, #f, offsetof(struct t, f) },
	BFD_ABI_MEMBERS(ABI_MEMBER)
#undef ABI_MEMBER
};

/* Every member at our offset, and no member we lack: same-size reorders too. */
static int ktx_abi_members(const struct btf *btf, __s32 id, const char *type, const char *path)
{
	const struct btf_type *bt = btf__type_by_id(btf, id);
	const struct btf_member *bm = btf_members(bt);
	unsigned int n = btf_vlen(bt), ours = 0, k, i;
	int bad = 0;

	for (i = 0; i < sizeof(abi_members) / sizeof(abi_members[0]); i++)
		ours += !strcmp(abi_members[i].type, type);
	for (k = 0; k < n; k++) {
		const char *name = btf__name_by_offset(btf, bm[k].name_off);
		size_t off = btf_member_bit_offset(bt, k) / 8;

		for (i = 0; i < sizeof(abi_members) / sizeof(abi_members[0]); i++)
			if (!strcmp(abi_members[i].type, type) &&
			    !strcmp(abi_members[i].name, name))
				break;
		if (i == sizeof(abi_members) / sizeof(abi_members[0])) {
			log_err("kernel-tx: %s has %s.%s, this engine does not\n", path, type,
				name);
			bad = 1;
		} else if (abi_members[i].off != off) {
			log_err("kernel-tx: %s has %s.%s at offset %zu, this engine at %zu\n",
				path, type, name, off, abi_members[i].off);
			bad = 1;
		}
	}
	if (n != ours) {
		log_err("kernel-tx: %s has %u members in %s, this engine %u\n", path, n, type,
			ours);
		bad = 1;
	}
	return bad;
}

/* Refuse an object whose shared structs or enum-sized maps differ from ours,
 * going by its BTF. Without BTF it loads with a warning.
 */
static int ktx_abi_check(struct bpf_object *o, const char *path)
{
	static const struct {
		const char *name;
		size_t sz;
	} want[] = {
		{ "session_key", sizeof(struct session_key) },
		{ "session_state", sizeof(struct session_state) },
		{ "tx_cfg", sizeof(struct tx_cfg) },
		{ "bfd_event", sizeof(struct bfd_event) },
		{ "bfd_ctrl_pkt", sizeof(struct bfd_ctrl_pkt) },
		{ "xdp_auth_key", sizeof(struct xdp_auth_key) },
	};
	static const struct {
		const char *map;
		__u32 n;
	} counts[] = {
		{ "bfd_stats", BFD_STAT_MAX },
		{ "tunables", BFD_TUNE_MAX },
		{ "auth_seq", BFD_MAX_SESSIONS },
		{ "tx_last", BFD_MAX_SESSIONS },
	};
	struct btf *btf = bpf_object__btf(o);
	int bad = 0;

	if (!btf) {
		log_err("kernel-tx: %s carries no BTF, ABI not checked\n", path);
	} else {
		for (unsigned int i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
			__s32 id = btf__find_by_name_kind(btf, want[i].name, BTF_KIND_STRUCT);
			__s64 got;

			if (id < 0) {
				log_err("kernel-tx: %s has no BTF record of struct %s, so it predates this check\n",
					path, want[i].name);
				bad = 1;
				continue;
			}
			got = btf__resolve_size(btf, id);
			if (got < 0) {
				log_err("kernel-tx: %s has an unresolvable struct %s (%lld)\n",
					path, want[i].name, (long long)got);
				bad = 1;
			} else if (got != (__s64)want[i].sz) {
				log_err("kernel-tx: %s was built with %s at %lld bytes, this engine has %zu\n",
					path, want[i].name, (long long)got, want[i].sz);
				bad = 1;
			}
			bad |= ktx_abi_members(btf, id, want[i].name, path);
		}
	}

	for (unsigned int i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
		struct bpf_map *m = bpf_object__find_map_by_name(o, counts[i].map);
		__u32 got;

		if (!m) {
			log_err("kernel-tx: %s has no map %s\n", path, counts[i].map);
			bad = 1;
			continue;
		}
		got = bpf_map__max_entries(m);
		if (got != counts[i].n) {
			log_err("kernel-tx: %s sizes %s for %u entries, this engine expects %u\n",
				path, counts[i].map, got, counts[i].n);
			bad = 1;
		}
	}

	if (bad)
		log_err("kernel-tx: refusing to load %s - rebuild both halves from the same tree\n",
			path);
	return bad ? -1 : 0;
}

/* The per-session maps, sized to --max-sessions; the object has the default. */
static int ktx_size_maps(struct bpf_object *o)
{
	static const char *const per_session[] = {
		"bfd_sessions", "tx_config", "echo_peers", "echo_disc",
		"our_discs",	"auth_seq",  "tx_last",
	};

	for (size_t i = 0; i < sizeof(per_session) / sizeof(per_session[0]); i++) {
		struct bpf_map *m = bpf_object__find_map_by_name(o, per_session[i]);

		if (!m || bpf_map__set_max_entries(m, (__u32)sess_max)) {
			log_err("kernel-tx: cannot size %s to %d sessions\n", per_session[i],
				sess_max);
			return -1;
		}
	}
	return 0;
}

/* Opened, checked and loaded; with --pin, over what a previous engine left. */
static struct bpf_object *ktx_open(const char *obj)
{
	struct bpf_object *o = bpf_object__open_file(obj, NULL);

	if (!o || ktx_abi_check(o, obj) || ktx_size_maps(o) || ktx_pin_prepare(o))
		goto fail;
	if (!bpf_object__load(o))
		return o;
	if (!ktx_reused)
		goto fail;
	if (ktx_pin_taking_over) {
		ktx_pin_refuse(0);
		goto fail;
	}
	/* Pins from this build that no longer fit: start over without them. */
	bpf_object__close(o);
	ktx_pin_discard();
	o = bpf_object__open_file(obj, NULL);
	if (o && !ktx_size_maps(o) && !ktx_pin_prepare(o) && !bpf_object__load(o))
		return o;
fail:
	if (o)
		bpf_object__close(o);
	return NULL;
}

/* 0 if written. */
static int ktx_tune_set(int fd, __u32 key, __u64 val)
{
	if (fd < 0)
		return -1;
	return bpf_map_update_elem(fd, &key, &val, 0) ? -1 : 0;
}

int ktx_load(void)
{
	int tune_fd;

	if (bpf_obj)
		return 0;

	const char *obj = bfd_obj_path(ktx_obj_path);

	/* ktx_load may be called again. */
	bpf_obj = ktx_open(obj);
	if (!bpf_obj) {
		log_err("%s load failed\n", obj);
		return -1;
	}

	/* Both planes draw the auth TX sequence from here; without it they
	 * would reuse numbers.
	 */
	{
		int sq_fd = bpf_object__find_map_fd_by_name(bpf_obj, "auth_seq");
		void *m = MAP_FAILED;

		if (sq_fd >= 0)
			m = mmap(NULL, (size_t)sess_max * sizeof(uint64_t), PROT_READ | PROT_WRITE,
				 MAP_SHARED, sq_fd, 0);
		if (m == MAP_FAILED) {
			log_err("kernel-tx: auth_seq not mapped (%s)\n", strerror(errno));
			bpf_object__close(bpf_obj);
			bpf_obj = NULL;
			return -1;
		}
		ktx_seq_mem = m;
	}

	/* Without it the program also answers the peer's replies to us. */
	{
		int tl_fd = bpf_object__find_map_fd_by_name(bpf_obj, "tx_last");
		void *m = MAP_FAILED;

		if (tl_fd >= 0)
			m = mmap(NULL, (size_t)sess_max * sizeof(uint64_t), PROT_READ | PROT_WRITE,
				 MAP_SHARED, tl_fd, 0);
		if (m == MAP_FAILED) {
			log_err("kernel-tx: tx_last not mapped (%s)\n", strerror(errno));
			bpf_object__close(bpf_obj);
			bpf_obj = NULL;
			return -1;
		}
		ktx_txlast_mem = m;
	}

	/* Before attach, so the first packet cannot arm the sweeper on the
	 * default. Always written, as below: pinned tunables are the previous
	 * engine's, and 0 is the default.
	 */
	tune_fd = bpf_object__find_map_fd_by_name(bpf_obj, "tunables");
	if (ktx_tune_set(tune_fd, BFD_TUNE_SWEEP_NS, ktx_sweep_ns)) {
		if (ktx_sweep_ns)
			log_err("kernel-tx: sweep interval NOT applied, running the compiled default\n");
		ktx_sweep_ns = 0;
	}

	/* Map first, so a failed mmap leaves no bound. */
	if (ktx_deadman_ns) {
		int hb_fd = bpf_object__find_map_fd_by_name(bpf_obj, "heartbeat");
		void *m = MAP_FAILED;

		if (hb_fd >= 0)
			m = mmap(NULL, sysconf(_SC_PAGESIZE), PROT_READ | PROT_WRITE, MAP_SHARED,
				 hb_fd, 0);
		if (m == MAP_FAILED) {
			log_err("kernel-tx: heartbeat not mapped (%s), dead-man gate disarmed\n",
				strerror(errno));
			ktx_deadman_ns = 0;
		} else {
			ktx_hb = m;
			/* Fresh before the first pass. */
			ktx_heartbeat(now_us());
		}
	}

	/* On failure disarm, so the log matches what is in force. Written as
	 * 0 too, which turns off a bound a previous engine pinned.
	 */
	if (ktx_tune_set(tune_fd, BFD_TUNE_DEADMAN_NS, ktx_deadman_ns)) {
		if (ktx_deadman_ns)
			log_err("kernel-tx: dead-man bound NOT applied, the fast path will answer for a wedged engine\n");
		ktx_deadman_ns = 0;
	}

	/* Always written: a takeover without the option turns it off. */
	{
		int cpu_fd = bpf_object__find_map_fd_by_name(bpf_obj, "pass_cpus");
		__u64 n = 0;

		if (ktx_spread_pass) {
			long online = sysconf(_SC_NPROCESSORS_ONLN);
			struct bpf_cpumap_val v = { .qsize = BFD_PASS_QSIZE };

			if (online > BFD_PASS_CPUS_MAX)
				online = BFD_PASS_CPUS_MAX;
			/* A CPU that cannot be added passes in place. */
			for (__u32 c = 0; cpu_fd >= 0 && c < (__u32)online; c++)
				if (!bpf_map_update_elem(cpu_fd, &c, &v, 0))
					n = c + 1;
			if (!n)
				log_err("kernel-tx: --spread-pass NOT applied (%s), other traffic is passed in place\n",
					strerror(errno));
		}
		if (ktx_tune_set(tune_fd, BFD_TUNE_SPREAD_CPUS, n))
			n = 0;
		if (n)
			log_info("kernel-tx: other traffic spread over %llu CPUs\n",
				 (unsigned long long)n);
	}

	ktx_prog = bpf_object__find_program_by_name(bpf_obj, "bfd_observer");
	if (!ktx_prog) {
		log_err("bfd_observer not found in %s\n", obj);
		return -1;
	}

	/* From the object, so every attached interface shares one set. */
	ktx_cfg_fd = bpf_object__find_map_fd_by_name(bpf_obj, "tx_config");
	sess_fd = bpf_object__find_map_fd_by_name(bpf_obj, "bfd_sessions");
	echo_peers_fd = bpf_object__find_map_fd_by_name(bpf_obj, "echo_peers");
	echo_disc_fd = bpf_object__find_map_fd_by_name(bpf_obj, "echo_disc");
	disc_fd = bpf_object__find_map_fd_by_name(bpf_obj, "our_discs");
	ktx_flags_fd = bpf_object__find_map_fd_by_name(bpf_obj, "prog_flags");
	stats_fd = bpf_object__find_map_fd_by_name(bpf_obj, "bfd_stats");
	sweep_fd = bpf_object__find_map_fd_by_name(bpf_obj, "sweep_map");

	/* Optional: fsm_detect covers detection without it. */
	ktx_events_init(bpf_object__find_map_fd_by_name(bpf_obj, "bfd_events"),
			bpf_object__find_map_fd_by_name(bpf_obj, "bfd_changes"));

	if (ktx_deadman_ns)
		log_info("kernel-tx: dead-man gate at %lluus\n",
			 (unsigned long long)(ktx_deadman_ns / 1000));
	else
		log_info(
			"kernel-tx: dead-man gate off, the fast path will answer for a wedged engine\n");

	if (ktx_sweep_ns)
		log_info("kernel-tx: sweep interval %lluus (default %lluus)\n",
			 (unsigned long long)(ktx_sweep_ns / 1000),
			 (unsigned long long)(BFD_SWEEP_NS_DEFAULT / 1000));

	return 0;
}

int ktx_covers(int ifindex)
{
	for (int i = 0; i < ktx_niface; i++)
		if (ktx_ifaces[i].ifindex == ifindex)
			return 1;
	return 0;
}

/* Another program, in either mode, or another engine's link. */
static int ktx_xdp_busy(int err)
{
	return err == -EBUSY || err == -EEXIST;
}

/* Idempotent. */
int ktx_attach_if(int ifindex, const char *ifname)
{
	if (ktx_covers(ifindex))
		return 0;
	if (ktx_load())
		return -1;
	if (ktx_niface == KTX_MAX_IFACES) {
		log_err("kernel-tx: %s not attached, already on %d interfaces\n", ifname,
			ktx_niface);
		return -1;
	}

	unsigned int flags = ktx_xdp_flags;
	const char *mode = (flags & XDP_FLAGS_SKB_MODE) ? "generic" : "native";
	int fd = ktx_pin_take_link(ifindex, bpf_program__fd(ktx_prog));

	if (fd >= 0) {
		ktx_ifaces[ktx_niface].ifindex = ifindex;
		ktx_ifaces[ktx_niface].link_fd = fd;
		ktx_ifaces[ktx_niface].mode = "pinned";
		ktx_niface++;
		log_info("kernel-tx: took over the program on %s from the previous engine\n",
			 ifname);
		return 0;
	}

	/* bpf_link detaches on exit, even on SIGKILL. Fall back to generic
	 * mode, then to a flags attach.
	 */
	LIBBPF_OPTS(bpf_link_create_opts, lopts, .flags = flags);
	fd = bpf_link_create(bpf_program__fd(ktx_prog), ifindex, BPF_XDP, &lopts);

	if (fd < 0 && !ktx_xdp_busy(fd) && !(flags & XDP_FLAGS_SKB_MODE)) {
		flags = XDP_FLAGS_SKB_MODE;
		mode = "generic";
		lopts.flags = flags;
		fd = bpf_link_create(bpf_program__fd(ktx_prog), ifindex, BPF_XDP, &lopts);
	}
	/* Never over another program: its owner's traffic depends on it. */
	if (ktx_xdp_busy(fd)) {
		log_err("kernel-tx: %s already has an XDP program; not replacing it\n", ifname);
		return -1;
	}
	if (fd < 0) {
		if (bpf_xdp_attach(ifindex, bpf_program__fd(ktx_prog),
				   flags | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL)) {
			log_err("%s XDP attach failed on %s%s\n", mode, ifname,
				errno == EBUSY || errno == EEXIST
					? ": another XDP program is attached"
					: "");
			return -1;
		}
		log_err("kernel-tx: bpf_link unavailable (%s), attached with flags - the program will OUTLIVE this process\n",
			strerror(-fd));
	}

	ktx_ifaces[ktx_niface].ifindex = ifindex;
	ktx_ifaces[ktx_niface].link_fd = fd;
	ktx_ifaces[ktx_niface].mode = mode;
	ktx_niface++;
	ktx_pin_link(ifindex, fd);

	log_info("kernel-tx: XDP attached to %s (%s mode, %s)\n", ifname, mode,
		 fd >= 0 ? "link" : "flags");
	return 0;
}

int ktx_attach(const char *ifname)
{
	int ifindex = if_nametoindex(ifname);

	if (!ifindex) {
		perror("ifname");
		return -1;
	}

	if (ktx_attach_if(ifindex, ifname))
		return -1;
	ktx_ifindex = ifindex;
	return 0;
}
