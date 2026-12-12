# Part 4: from 1 session to 8192

Blog: [Building xdp-bfd, part 4](https://w453y.me/writing/xdp-bfd-4-from-1-to-8192-sessions/) (2026-07-26, updated 2026-09-25)
Milestone: m6 multi-session, [m6-multisession/](m6-multisession/), was `milestones/06-multisession` (main commit `a26d838`, PR #3, 2026-07-13)
Writeup: no section. The FRR buffer bug from this milestone is told inside [After the review pass: IPv6](../writeup.md#after-the-review-pass-ipv6-milestones07-ipv6).

## Question

What breaks when the engine runs more than one session, and where does scaling stop?

## Finding (July, on this branch)

- m6 changes: sessions demuxed by {peer, local} address pair, one source port per session, single-writer map ownership (the kernel acks a Final through `final_seq` instead of clearing userspace's `tx_cfg`), and `alive` transitions by compare-and-swap.
- 2 sessions: 0 flaps under L3 each; killing FRR on one peer took that session down in 31.2 ms while the other stayed Up ([kill-isolation.txt](m6-multisession/kill-isolation.txt)). 200 forged packets with IP options from a third host: all rejected, both sessions untouched ([spoof-2sess.txt](m6-multisession/spoof-2sess.txt)).
- 16 sessions: 0 flaps under L3, a mass kill of 8 detected in 30.5-32.8 ms ([scale-16.txt](m6-multisession/scale-16.txt)).
- 64 sessions ([scale-64.txt](m6-multisession/scale-64.txt)): five bugs. Source ports from 49152 collided with bfdd's own allocator; AdminDown had no exit; INADDR_ANY sourcing broke address demux; reconcile tore down sessions on a stable reconnect; and bfdd's dataplane client lost every registration after its 8 KB output buffer filled (40 of 64 registered). The last is FRR's: reported as FRRouting/frr#22638, fixed in #22645, with a reproducer that needs no dataplane ([dplane_sink.py](m6-multisession/dplane_sink.py), [reproduce-scale.md](m6-multisession/reproduce-scale.md)).
- Under L3 at 64 sessions, 19 sessions flapped together from one late RX softirq and recovered in about 50 ms. That is the false-flap boundary of a shared softirq, quantified.

## Finding (September, on main only)

The blog post's second half is the September scale work. None of its evidence is on this branch; it went straight to `main`:

| Blog claim | main |
|---|---|
| 1024 sessions as default; userspace 16.8% of a core before, 2.1% after waking only on work | `a559553` (1024 sessions), PR #15 `event-loop` (`2a68a98`, `0be116c`), merged 2026-09-24 |
| `--max-sessions` up to 8192 | PR #17 (`b0fd283`) |
| 2048 / 4096 / 8192 sessions at 3.8% / 6.2% / 12.1% CPU, 38 flaps at 8192 caused by the peer bfdd at 53% of a core | PR #18 "scale in CI" (`a9f5540`); the table itself is not committed anywhere |
| config race fixed by locking `tx_config`, about 37 ns per reply | `befda72` |
| source ports moved into RFC 5881's range | `b413644` |
| host lost ARP at 4096 sessions (neighbour table full) | not recorded |

[07-checking-my-own-work/investigations/main-loop/README.md](../07-checking-my-own-work/investigations/main-loop/README.md) (August) is the groundwork for the event-loop change: what the loop did per pass and why a tick under one jiffy did nothing.

## Where the series, the branch and main disagree

1. **Source ports.** The blog says per-session ports started at 49152 and collided with bfdd. The m6 README says they moved to 65472 + slot after the 64-session run. `main` now uses `BFD_SRC_PORT = 65536 - BFD_MAX_SESSIONS`, 64512-65535 at the default 1024, and [reproduction.md](../reproduction.md) still says 65472-65535.
2. **Session count.** writeup.md's m5 section says "Multi-session capable (64)". `main` defaults to 1024 and allows 8192.
3. **Evidence names.** The m6 README's file list leaves out `bfd-m6-16sess-L3.pcap` (65 MB), `scale-16.txt`, `scale-64.txt`, `reproduce-scale.md`, `dplane_sink.py` and both `64sess` captures. All are in the table below.

## Since then

- FRRouting/frr#22645 is merged to master. Part 8 of the series puts bfdd's per-connection limit at about 58 sessions on releases without it.

## Evidence

Folder README: [m6-multisession/README.md](m6-multisession/README.md)

13 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m6-multisession/README.md](m6-multisession/README.md) | `milestones/06-multisession/README.md` | notes | 4.2 KB |
| [m6-multisession/bfd-m6-16sess-L3.pcap](m6-multisession/bfd-m6-16sess-L3.pcap) | `milestones/06-multisession/bfd-m6-16sess-L3.pcap` | capture | 62.3 MB |
| [m6-multisession/bfd-m6-2sess-L3.pcap](m6-multisession/bfd-m6-2sess-L3.pcap) | `milestones/06-multisession/bfd-m6-2sess-L3.pcap` | capture | 11.2 MB |
| [m6-multisession/bfd-m6-64sess-flapwindow.pcap.gz](m6-multisession/bfd-m6-64sess-flapwindow.pcap.gz) | `milestones/06-multisession/bfd-m6-64sess-flapwindow.pcap.gz` | capture, gzip | 2.8 MB |
| [m6-multisession/bfd-m6-64sess-killwindow.pcap.gz](m6-multisession/bfd-m6-64sess-killwindow.pcap.gz) | `milestones/06-multisession/bfd-m6-64sess-killwindow.pcap.gz` | capture, gzip | 2.3 MB |
| [m6-multisession/dplane_sink.py](m6-multisession/dplane_sink.py) | `milestones/06-multisession/dplane_sink.py` | Python | 1.4 KB |
| [m6-multisession/gaps-m6-49152.txt](m6-multisession/gaps-m6-49152.txt) | `milestones/06-multisession/gaps-m6-49152.txt` | text | 274.0 KB |
| [m6-multisession/gaps-m6-49153.txt](m6-multisession/gaps-m6-49153.txt) | `milestones/06-multisession/gaps-m6-49153.txt` | text | 274.2 KB |
| [m6-multisession/kill-isolation.txt](m6-multisession/kill-isolation.txt) | `milestones/06-multisession/kill-isolation.txt` | text | 447 B |
| [m6-multisession/reproduce-scale.md](m6-multisession/reproduce-scale.md) | `milestones/06-multisession/reproduce-scale.md` | notes | 4.7 KB |
| [m6-multisession/scale-16.txt](m6-multisession/scale-16.txt) | `milestones/06-multisession/scale-16.txt` | text | 1.4 KB |
| [m6-multisession/scale-64.txt](m6-multisession/scale-64.txt) | `milestones/06-multisession/scale-64.txt` | text | 2.8 KB |
| [m6-multisession/spoof-2sess.txt](m6-multisession/spoof-2sess.txt) | `milestones/06-multisession/spoof-2sess.txt` | text | 263 B |
