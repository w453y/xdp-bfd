# Line-card BFD for plain Linux: an XDP fast path vs userspace scheduling

*Code, packet captures and analysis: https://github.com/w453y/xdp-bfd*

## 1. The problem

BFD is the failure detector under BGP, OSPF and IS-IS. Two routers exchange small UDP packets at a negotiated interval. If one side misses enough of them (typically 3 packets in 30ms at aggressive timers), it declares the link dead and the routing protocol withdraws routes. A BFD that sends late is worse than no BFD, because a false timeout tears down routes over a working link.

The common view is that software BFD can't hold aggressive timers under CPU load. That is why people configure 3x300ms instead of 3x10ms, why SONiC's software BFD documentation caps timers at 300ms, and why hardware routers run BFD on line cards. Juniper dedicates an offload CPU with DPDK flow filters on the vSRX.

I wanted to measure the failure modes, find out why userspace BFD fails, and see whether plain Linux on a commodity NIC can get line-card behaviour with XDP. This is a lab project, a few weeks of evenings on a Proxmox testbed. Every claim is backed by a packet capture in the repo.

## 2. Measuring the folklore

The testbed is three Ubuntu 26.04 VMs (kernel 7.0, virtio-net with multiqueue) on an isolated Proxmox bridge: a device under test (DUT), an FRR peer, and a load generator that ended up mostly unused because the load that matters is on the DUT. Timing comes from tcpdump on the hypervisor bridge, which sees wire times regardless of what the guests believe. Section 3 shows why that matters.

Baseline: FRR 10.5.1 bfdd, one single-hop session at 3x10ms (30ms detect time), and an escalating stress-ng ladder on the DUT. Gaps are DUT-to-peer inter-packet times from the host capture. Nominal spacing with RFC jitter is 7.5-10ms.

| Level | Load | p50 | p99 | max gap | session |
|---|---|---|---|---|---|
| L1 | 4x CPU hogs (fair sched) | 8.81 | 10.03 | ~10ms | survived |
| L2 | 8x CPU + context-switch/yield churn | 8.73 | 10.03 | 750ms | flapped |
| L3 | CPU + timer/timerfd/hrtimer pressure | 8.82 | 10.16 | 970ms | 44 flaps in 120s |
| L4 | 4x SCHED_FIFO prio-50 hogs | 8.82 | 287 | 960ms | flapped hard, ~40% of packets never sent |

The 970ms is not the worrying number. The p99 is: 10.16ms in the run that flapped 44 times. The starvation events are a handful per hundred seconds, so percentile monitoring does not see them. A dashboard of p99 packet spacing would have shown a healthy daemon. Percentile-based alerting finds this failure only after the routing protocol withdraws.

## 3. First surprise: the folklore is (partly) wrong

Before writing kernel code I wrote the simplest userspace BFD daemon I could: 160 lines, one thread, recv() with a 2ms timeout as the loop clock, the RFC 5880 state machine and nothing else. I expected it to fail the way bfdd did.

It didn't. Under the timer/hrtimer stress that flapped bfdd 44 times in 120 seconds, it had 0 flaps and a p99 gap of 13ms against the 30ms budget, in two runs.

The reason is CFS. A task that wakes 500 times a second, works for microseconds and sleeps accumulates almost no vruntime, so when it wakes it preempts the CPU hogs almost at once. bfdd is a heavy event loop serving zebra IPC, config and many timers, waking on exact intervals, and the timer-subsystem stress hit exactly that wakeup path. Userspace as a category was not the problem. The wakeup path was.

SCHED_FIFO is different. Four real-time priority hogs on four vCPUs broke the naive loop: 25 flaps in 60 seconds, max TX gap 324ms. RT throttling leaves normal tasks about 50ms per second when RT work saturates the CPUs, and no CFS-friendly design helps with that. On a loaded router, forwarding, softirq storms and other RT work outranking the BFD daemon is the normal case.

During those RT runs, the naive daemon's own log showed zero detect timeouts. The peer's packets had queued in the socket buffer while the daemon was starved. When it got CPU, it drained the backlog and its state machine saw a smooth stream of arrivals. The peer, on the wire, saw 300ms of silence and correctly declared the session dead. Process logs are wrong exactly when they matter, so every number here comes from the hypervisor bridge.

## 4. The TX bake-off

Five transmit designs under the same conditions: 4x SCHED_FIFO prio-50 hogs, 60 seconds, the 3x10ms session, wire capture.

| TX backend | flaps | p50 | p99 | max gap |
|---|---|---|---|---|
| FRR bfdd | continuous | 8.8 | 287 | 960ms |
| naive userspace loop | 25 | 10.0 | 12.0 | 324ms |
| userspace + chrt -f 90 + pinned core | 0 | 10.0 | 13.0 | 15.0ms |
| SO_TXTIME + etf qdisc, one packet in flight | 48 | 10.0 | 13.2 | 1517ms |
| SO_TXTIME + etf qdisc, pipelined 5 deep | 48 | 10.0 | 10.1 | 994ms |
| XDP RX-clocked (section 5) | 0 | 8.75 | 11.0 | 12.5ms |

![Gap survival function by backend](03-results-frr-hardening/benchmarks/charts/gap-survival.png)

The chrt row works completely, but only because the daemon at RT priority 90 outranks the prio-50 hogs. On a real router, forwarding, softirq processing and other components compete for the same priorities, and a priority race between the failure detector and the data plane is not a design.

The etf rows are the most useful failure in the project. SO_TXTIME lets userspace queue a packet with a future launch time, and the etf qdisc releases it at that time via hrtimer, so wire timing no longer depends on when userspace ran. The pipelined variant had the best p99 of every backend (10.1ms) and flapped 48 times.

The qdisc dropped zero packets. etf sent every packet it was given; a starved daemon gives it nothing. Timestamping fixes jitter, not liveness. A five-deep pipeline buys 50ms. The max gaps cluster at 915-995ms, which is the RT throttle's pattern of ~50ms of CPU once per second. A deeper pipeline is a second of pre-built packets carrying frozen, possibly stale protocol state. etf's tolerance equals pipeline depth, and depth is bounded by state staleness.

Two traps from this phase. First, a software etf qdisc drops every packet on its band that lacks a launch timestamp, including ARP. Install it on all queues and the interface goes dark once neighbour resolution fails. Scope the tc filter to the timestamped flow and remove the qdisc after the experiment. Second, pipelining splits traffic into urgent (handshake, Poll answers) and pipelined (steady state) classes, and a packet in the wrong class gets second-scale latency with no loss. My first pipelined build scheduled Poll Finals a second into the future and produced a periodic renegotiation loop. Both bugs were invisible in logs and obvious in the pcap.

## 5. RX-clocked TX: the design

To survive RT starvation without priority privileges, transmit has to leave userspace. XDP is an ingress hook and cannot originate a packet. bpf_timer callbacks have no packet context, so there is nothing to XDP_TX from a timer; this is still true on kernel 7.0. BPF_PROG_RUN with live frames is triggered by a userspace syscall, which brings the scheduler back into the loop.

So the engine does not originate. In steady state the peer sends a packet every 10ms, and each one is a packet context. The engine rewrites it in place: swap the MAC and IP addresses, set our source port, rebuild the 24-byte BFD payload from a config map that userspace keeps current, and return XDP_TX. The reply leaves ~30 microseconds after arrival, entirely in softirq. If the received packet has Poll set, the reply sets Final.

Our transmit clock is now the peer's. There is no timer to service and no wakeup to miss. SCHED_FIFO hogs at 100% on every core don't stop the replies, because softirq preempts them. The wire shows it: every userspace backend in the bake-off had a p50 gap of 10.00ms (its own timer), and the XDP path has 8.75ms, the peer's RFC-jittered distribution echoed.

Detection needs the mirror trick, because XDP can't see silence either. One global bpf_timer sweeps the session map every 5ms, compares now minus last-seen with each session's negotiated detect time, and pushes an event to userspace through a ring buffer when a session goes quiet. Detection landed at 33-34ms against the 30ms detect time under full stress. For months I said the extra came from sweep quantisation. That was wrong: lowering the sweep from 5ms to 1ms made the overshoot grow, and a 100ms sweep gave a 2.58ms maximum, which a 100ms quantiser cannot do. The cause was the userspace loop's tick, and at 200us the overshoot is 0.3% of the budget. The other claim, that detection is independent of userspace, was also wrong. The sweep runs regardless, but the state transition and the notification to bfdd do not, so starving the loop still delays detection. Making the kernel the authoritative detector needs a ringbuf consumer, which is not written.

The sweep and userspace grew the same bug. The sweep snapshots now and then walks sessions, and a packet on another CPU can stamp last-seen newer than now. Unsigned subtraction wraps to 18 quintillion milliseconds, above any detect time, and the result is a phantom session-down. I fixed it with a signed-delta guard in the kernel sweep, then three weeks later wrote the same bug into the userspace map-polling path and got the same 18-quintillion log line.

Userspace keeps what doesn't need to be fast: the RFC 5880 state machine, session bring-up, the 1-second slow rate the RFC requires while a session is down, and exactly one packet at the transition to Up. My first version suppressed all userspace TX on entering Up. But the transition is often triggered by a packet carrying the peer's Poll, and the Final answering it was the suppressed packet. The kernel couldn't send it either: the triggering packet was already consumed, and XDP only replies when the next packet arrives, which the peer, waiting on its unanswered Poll, sent at the 1-second slow rate. The result was a stable failure loop with a 32.6ms period. The logs showed a healthy state machine; the pcap showed the missing packet.

RX-clocked TX requires a peer with its own clock. I assumed for a long time that two RX-clocked engines facing each other would echo each other into silence. Measured, it is the opposite. Two engines with kernel TX on both sides push 690223 packets in five seconds against a configured 10ms interval, about 660 times the configured rate, and it does not decay. The sessions stay Up while the link saturates. Nothing in that loop has a clock: each bounce provokes the next immediately, bounded only by how fast two XDP programs process frames. Against bfdd it is safe because bfdd is timer-driven. The design assumes an asynchronous peer, and that assumption is now measured.

## 6. Results

The full stress ladder plus a five-minute soak against the XDP path, at ordinary process priority, against stock FRR:

| Level | p50 | p99 | max | flaps |
|---|---|---|---|---|
| L1 fair CPU | 8.97 | 10.03 | 13.3 | 0 |
| L2 sched churn | 8.83 | 10.01 | 12.0 | 0 |
| L3 timer storm | 8.72 | 10.11 | 28.0 | 1 |
| L4 RT hogs | 8.72 | 10.01 | 11.5 | 0 |
| 5-min soak | 8.77 | 10.01 | 10.7 | 0 |

The one flap: under the hrtimer storm, one echoed reply out of about 66,000 was delayed 28ms by softirq latency, and the peer's 30ms detect timer fired. From the capture: the peer's Down arrived, userspace saw it in the map within 3ms, transitioned, and answered the peer's re-establishment Poll with Final 74 microseconds after it arrived. Down, Init, Up, Poll, Final in 3.8 milliseconds. Total session downtime across eleven minutes of load: under 4ms. Under the same L3 stress, bfdd flapped 44 times.

So it is not immune. Kernel-path TX is immune to scheduler starvation but shares fate with softirq latency. Under extreme timer pressure it grazed the detect budget once and recovered in less than one packet interval.

The last step was making FRR drive it. bfdd has a distributed-BFD mode that delegates session processing to an external dataplane over bfddp, a small TCP/unix socket protocol meant for vendor dataplanes. It took one shim. bfdd creates and owns the sessions, assigns discriminators, and shows state and counters. Packets ride the XDP path, and `show bfd peers` and `show bfd peers counters` report packet counts read from a BPF map. Same SCHED_FIFO stress against the FRR-driven session: 0 flaps, p50 8.99, p99 11.01, max 13.01ms, uptime unbroken in FRR's own CLI. Putting FRR in the control loop cost nothing.

The integration found an FRR bug. bfdd's unix transport for that socket (`--dplaneaddr unixc:`) failed every connect with EINVAL. strace showed connect(2) given an address length of 112, above sizeof(struct sockaddr_un) (110), which the kernel's AF_UNIX validation rejects. The client init stored the size of a sockaddr union (padded to 112 by sockaddr_in6 alignment) instead of the caller's real address length. The logic was unchanged since the feature was added, so unix client mode had likely never worked on Linux. Reported as FRRouting/frr#22608; merged as #22621, reviewed by the original author of the dplane code.

## 7. Limitations and roadmap

At the time of writing: single-hop, IPv4 only, no authentication, echo or demand mode. IPv6 and echo have since landed (m7 and m8 below). Sessions dropped and re-established across a bfdd restart: the dataplane tore them down on control-plane disconnect and bfdd re-added them on reconnect, which is correct but not hitless. RX-clocked TX needs an asynchronously clocked peer. All numbers are from VMs. The stress ran inside the guest and hit every backend the same way, so the comparisons hold, but the absolute figures needed a bare-metal reproduction, the first item on the roadmap. After that: multi-session hardening, IPv6, and session continuity across control-plane restarts if operators asked for it.

### After the writeup: m5 hardening

These were done and checked on the wire on the m5-hardening branch. Evidence: [m5-hardening](03-results-frr-hardening/m5-hardening/) and [benchmarks](03-results-frr-hardening/benchmarks/).

- `--dp-hold` keeps sessions live across a bfdd restart (orphan, adopt, reconcile, per Rafael Zalamena's guidance on the FRR dev list). Two back-to-back FRR restarts, zero peer-visible events. The default is still drop-and-recreate.
- Self-initiated Poll sequences on parameter change (RFC 5880 s6.8.3), plus transitional TX, so a mid-session timer change no longer flaps either side.
- Validation: GTSM TTL 255, your_disc demux (s6.8.6), config-gated session creation, all rejects XDP_DROP so they never reach userspace. Spoofing and injection tested from a third host.
- Kernel XDP_TX replies counted per packet; remote timers synced live so FRR shows the negotiated values.
- Maps and daemon handle 64 sessions. At the time only single-session runs were benchmarked.

Open when that was written: authentication and demand mode (RFC 5880 s6.4/6.6/6.7), multihop, IPv6, the async-peer requirement of RX-clocked TX, and bare-metal numbers. IPv6, echo, multihop and authentication are covered below.

### After m5: review and ABI fixes (abi-refactor)

An external review of the three source files, with each point answered on the wire. The BPF map value structs existed as three hand-synced copies, which corrupts silently once one side gains a field, so they became one shared header. Two flagged edges were real. IP-options packets to the BFD port reached userspace unvalidated, because the options push the UDP header past the GTSM and discriminator checks; they are now dropped in XDP. A bfddp framing error reset the buffer but kept reading the stream, which can resync onto arbitrary bytes; it is now a clean connection drop that `--dp-hold` turns into a hitless reconnect. Two RFC fixes came with it: the s6.8.7 jitter cap at 90% when detect_mult is 1, and trimming an over-length echoed frame to 24 BFD bytes with a recomputed checksum. Each change was checked with an injection harness and a capture. None touched the steady-state path, so the numbers above stand. The rejected suggestions and the reasons are in [abi-refactor](03-results-frr-hardening/abi-refactor/).

### IPv6 (m7)

Dual-stack landed in five steps on the m7-abi-key branch, each with a v4 regression check. The first widened the session key to two 16-byte addresses with v4 stored v4-mapped (::ffff:a.b.c.d), so both families share one hash map and one fast path. That step carried no v6 code and was proven on the live v4 session (10k-packet regression run). The v6 parser applies GTSM as hop_limit 255 and does not walk extension headers. The v6 reply recomputes the mandatory UDP checksum as a 34-word fold over the swapped pseudo-header, and the fold must finish before `bpf_xdp_adjust_tail` invalidates the packet pointers.

The measurement repeats the bake-off on one box. At 3x300ms under the L3+L4 ladder, v4 on kernel TX had 0 flaps while v6 transmitting from userspace had 19, with TX gaps to 1900ms: the RT throttle's ~950ms/s starvation exceeding the 900ms detect budget. With the kernel v6 reply: 0 flaps, TX max 300.5ms, the same as v4. The m5 spoof checks pass on v6 from a third host.

The scale work found FRR bugs. bfdd's dataplane client stranded sessions when the registration burst overflowed its 8KB output buffer, with software BFD already disabled and no retry (FRRouting/frr#22638). The fix, FRRouting/frr#22645, is merged to master. On the reproducer, unpatched delivers 58 of 128 registrations and patched 128/128; against this engine a reconnect registers 64 of 64 instead of 40. With it, 32 v4 + 32 v6 sessions at 3x10ms through L3+L4 had zero flaps and per-slot max TX gaps in one 13-14.5ms band. Two more bugs sit in the same client file. A clean bfdd shutdown sends at most one buffer of DELETEs: none under 10.5.1, 58 of 64 after #22645, so SIGKILL was more hitless than a clean stop. And `show bfd peers counters` resets the dataplane connection every other sweep, because consumed input-buffer space is never reclaimed: a 64-session sweep parks 5120 dead bytes and the next fills the buffer at reply 39. Both fixes are in review (FRRouting/frr#22691 / #22692 and #22693 / #22694). Together: six consecutive sweeps, 384/384 replies, zero resets, and all 64 DELETEs on a clean restart. Details are in [m7-ipv6](05-ipv6-echo-multihop/m7-ipv6/) and [m6-multisession](04-from-1-to-8192-sessions/m6-multisession/).

### Echo mode (m8)

In echo, the originator sends a packet addressed to itself, the neighbour's forwarding plane loops it back without its BFD daemon seeing it, and the originator times the round trip. XDP cannot originate a packet, and bpf_clone_redirect exists only for TC and lwt. TC never sees anything at the echo cadence because control packets are XDP_TX'd past it, and moving the control bounce into TC would put skb allocation in the hot path. So the reflector, which has the neighbour's packet in hand, runs in XDP (MAC swap, TTL decrement, checksum recompute, XDP_TX), and the originator runs in userspace over a raw socket. The reflector is a production feature: it lets a host with ip_forward=0, whose stack would discard the echo as a martian, take part in echo, and it is gated on a map of echo-active peers so it is not an amplification vector. The originator is a diagnostic.

Returned echoes are demuxed on the discriminator in the payload, not by address and port as the design proposed: the return is addressed to our own address, which names no session. Returns arrive at TTL 254, so the GTSM check dropped every one of them until a narrow exception was added, first on v4 and again on v6. I had kept the originator v4 only on an untested inference from FRR's behaviour. A ten-line injector showed that neighbours loop self-addressed v6 too (ten injected, ten returned at hop limit 254), and the v6 originator then got back 295 of 295, every payload byte-identical.

Echo detection is advisory and stays that way. With userspace TX a local stall looks the same as a path failure, so it never feeds the state machine. Disabling forwarding on the neighbour flips echo liveness while all 64 control sessions stay up. Under load, echo TX stalled for 2.6 seconds at a time while the loss counter read zero and liveness read healthy, because both are driven by transmit. An independently sampled inter-send gap showed it: 13 ms idle against a 10 ms interval.

At 64 sessions flap count stopped working as a metric: it ranged from 0 to 20 across runs of identical code, partly because a `debug bfd peer` line had persisted in the neighbour's config. The per-session maximum transmit gap replaced it. The always-on echo additions cost less than roughly 5 ms of median: the reference build spans 22.3 to 27.1 ms across two runs and the echo build sits at 23.2.

Upstream: for an offloaded session bfdd never negotiates the echo interval against the neighbour's advertisement, so the dataplane gets the local value (FRRouting/frr#22804, fix #22805). The engine had both matching bugs: it reported the neighbour's advertisement as zero, and advertised its own echo receive interval as zero, which the RFC reads as "cannot receive echo packets". With both fixed, the neighbour advertises 200 ms against a local 50 ms and the wire cadence moves from 50 to 200. The reflector then answered a stock FRR neighbour: 433 echoes, 433 reflected, 12 microseconds minimum turnaround. Details are in [m8-echo](05-ipv6-echo-multihop/m8-echo/).

### Multihop (m9)

Multihop packets cross routers, so the receiver enforces a configured minimum TTL instead of 255. One comparison changes from `== 255` to `>= minimum`. To keep the cheap GTSM drop before any session lookup, one bit in a flags map says whether any multihop session exists. When it is clear the parser is unchanged, byte for byte. When it is set, a below-255 packet is judged after the config lookup and dropped unless its session exists and admits the TTL. The test that matters: a packet at TTL 200 aimed at a single-hop session is still dropped while multihop is active elsewhere on the box.

The first TTL tests passed and validated nothing, because the injector sent to UDP 3784 and RFC 5883 multihop runs on 4784. The capture showed the neighbour sending to 4784 and the engine replying to 3784. The in-place bounce also had to send multihop replies at 255 rather than at the decremented received TTL, or the session would come up in one direction only. On IPv6 the multihop socket leaves out IPV6_MINHOPCOUNT, which the single-hop socket sets to 255, and XDP enforces the per-session minimum. Both families were validated above and below the minimum, with single-hop sessions still strict at 255 and an injected below-255 packet reflected at 255. Details are in [m9-multihop](05-ipv6-echo-multihop/m9-multihop/).

### Authentication (m10)

XDP has no way to compute a keyed digest: bpf_crypto_* is skcipher only, with no hashing and no HMAC in the BTF. Leaving authenticated sessions in userspace would remove the engine's property from exactly the sessions an operator chose to protect, so HMAC-SHA1 is in the tree, in one header both planes include. Getting it past the verifier and under the 512-byte stack, which is charged per call chain, took call boundaries the optimiser would otherwise remove, no unrolled byte loops, pre-padded blocks instead of a runtime length, a per-CPU scratch map and shared buffers: 656 bytes down to under 512, at 262915 instructions and 3153 states. Ten vectors, four of them RFC 2202's own, are checked on the host and through the kernel. Variable-length simple passwords go through bpf_xdp_load_bytes and bpf_xdp_store_bytes, which bounds-check the length in the kernel. Details are in [m10-auth](06-demand-auth-restart/m10-auth/).

RFC 5880 also discards a bare packet on a session that has a key. Without that rule a peer strips authentication by not offering it and the session stays up. So acceptance depends on the session, and the program looks the session up before validating the header, keyed on addresses the parser has already read.

An IPv6 bug looked like an authentication bug: 58 flaps in 30 seconds with both authentication counters flat. The payload part of the IPv6 UDP checksum was assembled into big-endian words while the other terms were read from memory, and a ones-complement sum is byte-order agnostic only when every term is accumulated the same way. IPv4 sends no UDP checksum, so only v6 broke.

The receive window broke under restart. It had no upper edge, used a linear comparison where the RFC asks for an unsigned 32-bit circular one, and was never forgotten. RFC 5880 clears bfd.AuthSeqKnown after twice the detection time without a packet so the sequence can resynchronise after a remote restart, and bfdd seeds its transmit sequence randomly. Two of eight authenticated sessions stuck after a peer restart while all fifty-six unauthenticated ones came back; adding only the upper bound made it seven of eight. The resync belongs in the sweep, because a rejected packet dies in the driver and userspace never sees it. The sweep then returned early for a session under demand hold before reaching the window ageing, so a peer that restarted during demand silence was rejected in the driver indefinitely while the session reported Up: 115 Down packets from the peer across 100 seconds, none answered, with auth-bad at 3074 against 2 received packets. It is the same defect as the bfdd fix FRRouting/frr#23281, on the other side of the wire.

Key chains hand over on a clock, so the data plane gets the whole chain with each key's send and accept periods. An offloaded session is not on bfdd's per-packet path, and the chain has no expiry hook. A meticulous keyed-SHA1 session at 50 ms, watched across 329 seconds and 14977 frames, moved from key id 2 to key id 3 within one frame pair: every frame Up, largest gap 51.1 ms.

Upstream: three fixes and one report. The fixes are the sequence-window defect in bfdd, a keychain with no usable key running the session unauthenticated instead of refusing it, and a your_disc == 0 test against session state rather than the packet's State field. The report has no patch: bfdd computes an HMAC where RFC 5880 section 6.7.4 specifies a plain SHA1 with the key in the digest field. The two do not interoperate. The engine follows bfdd, because changing it would break every deployed FRR.

The restart measurement covered six sessions across a peer restart and an engine restart, captured on the hypervisor bridge. Authentication does not show in the recovery times: 64 of 64 up at both ends before and after, one down event per watched session, auth-bad zero. Demand mode does. The symmetric-demand session took 951 ms to recover from a peer restart, because nothing detected anything and recovery followed the restarted peer's one-second slow timer. On an engine restart the demand cases finished in under a millisecond and the async ones took 125 to 566 ms. Changing the key on one end took down seven of eight authenticated sessions as intended and left the eighth, demanding at both ends, Up. Neither side transmits, so nothing is rejected. Authentication cannot protect a session that has agreed to stop sending.

## 8. Coda: method

Every bug in this project was found by a packet capture, and none by a log: the Init loop from a stale transmit schedule after timer renegotiation, the socket buffer convincing a starved daemon that packets were on time, the etf qdisc dropping ARP, the pipeline scheduling Poll answers a second ahead, the suppressed Final, and the same timestamp race written twice on two sides of the kernel boundary. All of them had healthy logs. Several came from the project's own tooling and design decisions, including ones I was confident about.

The method: an observer outside the system under test (the hypervisor saw what the guests could not), distributions over averages (p99 fine with max fatal is invisible otherwise), and no claim, the folklore's, a reviewer's or my own, left untested when a tcpdump could settle it. The repo has the capture behind every number for that reason.
