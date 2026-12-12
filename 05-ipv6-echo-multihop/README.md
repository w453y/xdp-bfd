# Part 5: IPv6, echo, and multihop

Blog: [Building xdp-bfd, part 5](https://w453y.me/writing/xdp-bfd-5-ipv6-echo-multihop/) (2026-08-03, updated 2026-09-26)
Milestones:
- m7 IPv6, [m7-ipv6/](m7-ipv6/), was `milestones/07-ipv6` (main `8553613`, PR #4, 2026-07-18)
- m8 echo, [m8-echo/](m8-echo/), was `milestones/08-echo` (main `2993873`, PR #5, 2026-07-25)
- m9 multihop, [m9-multihop/](m9-multihop/), was `milestones/09-multihop` (main `d107f18`, PR #6, 2026-07-26)

Writeup: [IPv6](../writeup.md#after-the-review-pass-ipv6-milestones07-ipv6), [echo](../writeup.md#after-ipv6-echo-mode-milestones08-echo), [multihop](../writeup.md#after-echo-multihop-milestones09-multihop)

## Question

Do IPv6, echo (RFC 5880 s6.4) and multihop (RFC 5883) fit the RX-clocked design, and where do they not?

## Finding

**IPv6.** The session key widened to two 16-byte addresses, v4 stored v4-mapped, so both families share one map and one fast path. Before the v6 kernel reply existed, both families ran L3+L4 at 3x300ms on the same box: v4 (kernel reply) 0 flaps, v6 (userspace reply) 19 flaps with gaps up to 1900 ms. With the v6 kernel reply: 0 flaps, max 300.5 ms. Mixed scale, 32 v4 and 32 v6 at 3x10ms through L3+L4: 0 flaps in either family.

**FRR bugs from the IPv6 work.** Clean bfdd shutdown never drained its DELETEs (58 of 64 arrive after #22645), and `show bfd peers counters` reset the dataplane connection on every second sweep. Reported and fixed as FRRouting/frr#22691/#22692 and #22693/#22694, each with an engine-free reproducer.

**Echo.** XDP reflects a neighbour's echo (MAC swap, TTL decrement, checksum, `XDP_TX`); userspace originates local echoes over a raw socket, because XDP cannot create a packet. The engine had advertised Required Min Echo RX of 0, which tells peers not to send echoes; with that fixed, a stock FRR neighbour sent 433 echoes and got 433 back, turnaround 12 us minimum, 30 us average. Echo failure is reported, never fed to the state machine, because a starved originator looks the same as a broken path. Under load the originator stalled for 2.6 s at a time while the loss counter stayed at 0; found by measuring the send interval. Upstream: bfdd never negotiates echo rate for an offloaded session, FRRouting/frr#22804, fix #22805.

**Multihop.** Single-hop keeps the TTL 255 check in the parser, before any lookup. Multihop sessions accept TTL at or above a per-session minimum. The first test passed and validated nothing: it sent to port 3784, not 4784. The kernel reply now restores TTL to 255 on the way out, and the v6 multihop socket leaves out `IPV6_MINHOPCOUNT` so XDP enforces the minimum.

## Where the series, the branch and main disagree

1. **v6 echo origination.** The m8 README says the originator stays v4 only because a neighbour will not loop a self-addressed v6 packet. [07-checking-my-own-work/investigations/v6-echo/README.md](../07-checking-my-own-work/investigations/v6-echo/README.md) measured it and retracts that: it loops when the neighbour forwards v6.
2. **28 IPv6 echo sessions flapping after an FRR restart** (blog, September): not on this branch. `main` PR #20 (`5270d5d`, 2026-09-25) returns a v6 echo that an FRR peer sends to us. The blog links the FRR echo-socket fix as still in review.
3. **PR status.** writeup.md says #22692 and #22694 are in review. Both merged (2026-08-14 and 2026-08-17, from Abdul's notes; not re-checked on GitHub for this file).
4. **Branch names.** writeup.md and the m7 README cite branch `m7-abi-key`; the m8 README cites `dev`. Neither exists now.

## Since then

- Echo in CS6 and bfdd's unmarked v6 echo come back in part 10.

## Evidence

Folder READMEs: [07-ipv6](m7-ipv6/README.md), [08-echo](m8-echo/README.md), [09-multihop](m9-multihop/README.md)

22 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m7-ipv6/README.md](m7-ipv6/README.md) | `milestones/07-ipv6/README.md` | notes | 13.9 KB |
| [m7-ipv6/abi-regress-v4.pcap](m7-ipv6/abi-regress-v4.pcap) | `milestones/07-ipv6/abi-regress-v4.pcap` | capture | 2.3 MB |
| [m7-ipv6/dplane_counters_sink.py](m7-ipv6/dplane_counters_sink.py) | `milestones/07-ipv6/dplane_counters_sink.py` | Python | 2.3 KB |
| [m7-ipv6/m7-scale-mixed-window.pcap.gz](m7-ipv6/m7-scale-mixed-window.pcap.gz) | `milestones/07-ipv6/m7-scale-mixed-window.pcap.gz` | capture, gzip | 22.8 MB |
| [m7-ipv6/spoof6.py](m7-ipv6/spoof6.py) | `milestones/07-ipv6/spoof6.py` | Python | 1.6 KB |
| [m7-ipv6/v6-L34-baseline.pcap](m7-ipv6/v6-L34-baseline.pcap) | `milestones/07-ipv6/v6-L34-baseline.pcap` | capture | 329.9 KB |
| [m7-ipv6/v6-L34-ktx.pcap](m7-ipv6/v6-L34-ktx.pcap) | `milestones/07-ipv6/v6-L34-ktx.pcap` | capture | 298.3 KB |
| [m7-ipv6/v6-userspace-tx.pcap](m7-ipv6/v6-userspace-tx.pcap) | `milestones/07-ipv6/v6-userspace-tx.pcap` | capture | 121.3 KB |
| [m8-echo/README.md](m8-echo/README.md) | `milestones/08-echo/README.md` | notes | 30.0 KB |
| [m8-echo/echo-loop-reference.pcap](m8-echo/echo-loop-reference.pcap) | `milestones/08-echo/echo-loop-reference.pcap` | capture | 1.6 KB |
| [m8-echo/echo-reflect-host.pcap](m8-echo/echo-reflect-host.pcap) | `milestones/08-echo/echo-reflect-host.pcap` | capture | 844 B |
| [m8-echo/echo-stress.pcap](m8-echo/echo-stress.pcap) | `milestones/08-echo/echo-stress.pcap` | capture | 156.8 KB |
| [m8-echo/echo_inject.py](m8-echo/echo_inject.py) | `milestones/08-echo/echo_inject.py` | Python | 1.7 KB |
| [m8-echo/m8a-real-peer.pcap](m8-echo/m8a-real-peer.pcap) | `milestones/08-echo/m8a-real-peer.pcap` | capture | 69.4 KB |
| [m8-echo/m8b-gap-dev.pcap.gz](m8-echo/m8b-gap-dev.pcap.gz) | `milestones/08-echo/m8b-gap-dev.pcap.gz` | capture, gzip | 12.5 MB |
| [m8-echo/m8b-gap-main-run1.pcap.gz](m8-echo/m8b-gap-main-run1.pcap.gz) | `milestones/08-echo/m8b-gap-main-run1.pcap.gz` | capture, gzip | 12.5 MB |
| [m8-echo/m8b-gap-main-run2.pcap.gz](m8-echo/m8b-gap-main-run2.pcap.gz) | `milestones/08-echo/m8b-gap-main-run2.pcap.gz` | capture, gzip | 12.5 MB |
| [m8-echo/m8b-gap-tables.txt](m8-echo/m8b-gap-tables.txt) | `milestones/08-echo/m8b-gap-tables.txt` | text | 4.8 KB |
| [m9-multihop/README.md](m9-multihop/README.md) | `milestones/09-multihop/README.md` | notes | 7.2 KB |
| [m9-multihop/m9-establish-4784.pcap](m9-multihop/m9-establish-4784.pcap) | `milestones/09-multihop/m9-establish-4784.pcap` | capture | 5.9 KB |
| [m9-multihop/m9-v4-ttl-restore.pcap](m9-multihop/m9-v4-ttl-restore.pcap) | `milestones/09-multihop/m9-v4-ttl-restore.pcap` | capture | 18.0 KB |
| [m9-multihop/m9-v6-hoplimit-restore.pcap](m9-multihop/m9-v6-hoplimit-restore.pcap) | `milestones/09-multihop/m9-v6-hoplimit-restore.pcap` | capture | 9.4 KB |
