# Part 2: getting transmit out of userspace

Blog: [Building xdp-bfd, part 2](https://w453y.me/writing/xdp-bfd-2-getting-tx-out-of-userspace/) (2026-07-10)
Milestones: m2 observer, [m2-observer/](m2-observer/), was part of `milestones/01-baseline` (main commit `d11cd76`); m3 TX bake-off, [m3-tx-bakeoff/](m3-tx-bakeoff/), was `milestones/02-tx-bakeoff` (main commit `e4290f8`, 2026-07-07)
Writeup: [section 4](../writeup.md#4-the-tx-bake-off), [section 5](../writeup.md#5-rx-clocked-tx-the-design)

## Question

Which transmit design keeps a 3x10ms session up under four SCHED_FIFO hogs at priority 50, without running the BFD process at real-time priority?

## Finding

| TX design | flaps | p50 | p99 | max gap |
|---|---|---|---|---|
| FRR bfdd | continuous | 8.8 | 287 | 960 ms |
| simple daemon | 25 | 10.0 | 12.0 | 324 ms |
| simple daemon, `chrt -f 90`, pinned core | 0 | 10.0 | 13.0 | 15.0 ms |
| SO_TXTIME + etf, one packet queued | 48 | 10.0 | 13.2 | 1517 ms |
| SO_TXTIME + etf, five queued | 48 | 10.0 | 10.1 | 994 ms |
| XDP reply (RX-clocked) | 0 | 8.75 | 11.0 | 12.5 ms |

- Real-time priority works only while nothing more important needs the CPU.
- etf delivered every packet it was given; the starved daemon gave it none for about a second at a time. A deeper queue would carry stale session state.
- XDP cannot originate a packet and a `bpf_timer` callback has no packet. The engine instead rewrites the peer's packet into the reply and returns `XDP_TX`, about 30 us after arrival. Poll gets Final in the same pass.
- A `bpf_timer` sweep marks silent sessions; userspace takes them down and tells bfdd. Detection was 33-34 ms against a 30 ms budget under L3.
- Two bugs found in captures, not logs: an unsigned timestamp subtraction that wrapped to about 18 quintillion ms (fixed with a signed delta, then written again in userspace three weeks later), and a 32.6 ms Init loop from a suppressed Final at the Up transition.
- The chart for the table above is [03-results-frr-hardening/benchmarks/charts/gap-survival.png](../03-results-frr-hardening/benchmarks/charts/gap-survival.png).

## Where the series, the branch and main disagree

1. **Detection overshoot.** The blog post (dated 2026-07-10) already says the extra 3-4 ms came from the userspace loop, not the 5 ms sweep. The branch reached that in August: [07-checking-my-own-work/investigations/sweep-ladder/README.md](../07-checking-my-own-work/investigations/sweep-ladder/README.md) and [07-checking-my-own-work/investigations/tick-ladder/README.md](../07-checking-my-own-work/investigations/tick-ladder/README.md). The post was revised after its date without an "updated" note.
2. **Two engines facing each other.** The post and writeup.md section 5 state that two engines exchanged about 690,000 packets in 5 s. That run is [07-checking-my-own-work/investigations/symmetric-ktx/README.md](../07-checking-my-own-work/investigations/symmetric-ktx/README.md), dated 2026-09-02. [07-checking-my-own-work/m11-review-hardening/README.md](../07-checking-my-own-work/m11-review-hardening/README.md) section 1 re-measured it and the storm did not reproduce: 850 packets with the gate off, while the sessions flapped 348 to 494 times per run. So two engines facing each other still do not hold sessions, as part 10 of the series says, but the 690,000-packet storm has been recorded once.
3. **Ringbuf consumer.** writeup.md section 5 says the kernel sweep pushes events through a ring buffer and that the consumer is "still not written". `main` has one (`src/engine/ktx.c`).
4. **Starved detection.** writeup.md section 5 says starving the loop delays detection anyway. [07-checking-my-own-work/investigations/starved-detection/README.md](../07-checking-my-own-work/investigations/starved-detection/README.md) measures it.

## Since then

- `main` keeps the same split: XDP replies and sweeps, userspace runs the state machine, bring-up and the slow rate while Down.

## Scripts that do not run as committed

- [03-results-frr-hardening/benchmarks/charts/make_chart.py](../03-results-frr-hardening/benchmarks/charts/make_chart.py) reads `/mnt/user-data/uploads/`, and five of its six inputs (`cdf-bfd-m3-*.txt`) are not on the branch. The gap data can be rebuilt from the m3 captures below.

## Evidence

Folder README: [m3-tx-bakeoff/README.md](m3-tx-bakeoff/README.md). The m2 observer is described in [01-why-software-bfd-flaps/m1-baseline/README.md](../01-why-software-bfd-flaps/m1-baseline/README.md).

22 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m2-observer/bfd-m2-observer-test.pcap](m2-observer/bfd-m2-observer-test.pcap) | `milestones/01-baseline/bfd-m2-observer-test.pcap` | capture | 3.8 MB |
| [m2-observer/events.csv](m2-observer/events.csv) | `milestones/01-baseline/events.csv` | CSV | 1019 B |
| [m2-observer/observer.csv](m2-observer/observer.csv) | `milestones/01-baseline/observer.csv` | CSV | 33.9 KB |
| [m3-tx-bakeoff/README.md](m3-tx-bakeoff/README.md) | `milestones/02-tx-bakeoff/README.md` | notes | 993 B |
| [m3-tx-bakeoff/bfd-m3-ktx-L4.pcap](m3-tx-bakeoff/bfd-m3-ktx-L4.pcap) | `milestones/02-tx-bakeoff/bfd-m3-ktx-L4.pcap` | capture | 2.2 MB |
| [m3-tx-bakeoff/bfd-m3-naive-L4.pcap](m3-tx-bakeoff/bfd-m3-naive-L4.pcap) | `milestones/02-tx-bakeoff/bfd-m3-naive-L4.pcap` | capture | 1.4 MB |
| [m3-tx-bakeoff/bfd-m3-naive.pcap](m3-tx-bakeoff/bfd-m3-naive.pcap) | `milestones/02-tx-bakeoff/bfd-m3-naive.pcap` | capture | 3.2 MB |
| [m3-tx-bakeoff/bfd-m3-rt.pcap](m3-tx-bakeoff/bfd-m3-rt.pcap) | `milestones/02-tx-bakeoff/bfd-m3-rt.pcap` | capture | 1.7 MB |
| [m3-tx-bakeoff/bfd-m3-txtime-L4.pcap](m3-tx-bakeoff/bfd-m3-txtime-L4.pcap) | `milestones/02-tx-bakeoff/bfd-m3-txtime-L4.pcap` | capture | 1.9 MB |
| [m3-tx-bakeoff/bfd-m3-txtime-pipe-L4.pcap](m3-tx-bakeoff/bfd-m3-txtime-pipe-L4.pcap) | `milestones/02-tx-bakeoff/bfd-m3-txtime-pipe-L4.pcap` | capture | 1.8 MB |
| [m3-tx-bakeoff/m3-ktx-L4-log.txt](m3-tx-bakeoff/m3-ktx-L4-log.txt) | `milestones/02-tx-bakeoff/m3-ktx-L4-log.txt` | text | 127 B |
| [m3-tx-bakeoff/m3-naive-L4-log.txt](m3-tx-bakeoff/m3-naive-L4-log.txt) | `milestones/02-tx-bakeoff/m3-naive-L4-log.txt` | text | 4.0 KB |
| [m3-tx-bakeoff/m3-naive-log.txt](m3-tx-bakeoff/m3-naive-log.txt) | `milestones/02-tx-bakeoff/m3-naive-log.txt` | text | 0 B |
| [m3-tx-bakeoff/m3-rt-log.txt](m3-tx-bakeoff/m3-rt-log.txt) | `milestones/02-tx-bakeoff/m3-rt-log.txt` | text | 0 B |
| [m3-tx-bakeoff/m3-txtime-L4-log.txt](m3-tx-bakeoff/m3-txtime-L4-log.txt) | `milestones/02-tx-bakeoff/m3-txtime-L4-log.txt` | text | 4.0 KB |
| [m3-tx-bakeoff/m3-txtime-pipe-L4-log.txt](m3-tx-bakeoff/m3-txtime-pipe-L4-log.txt) | `milestones/02-tx-bakeoff/m3-txtime-pipe-L4-log.txt` | text | 4.0 KB |
| [m3-tx-bakeoff/m3-window.txt](m3-tx-bakeoff/m3-window.txt) | `milestones/02-tx-bakeoff/m3-window.txt` | text | 22 B |
| [m3-tx-bakeoff/m3L4-window.txt](m3-tx-bakeoff/m3L4-window.txt) | `milestones/02-tx-bakeoff/m3L4-window.txt` | text | 11 B |
| [m3-tx-bakeoff/m3ktx-window.txt](m3-tx-bakeoff/m3ktx-window.txt) | `milestones/02-tx-bakeoff/m3ktx-window.txt` | text | 22 B |
| [m3-tx-bakeoff/m3rt-window.txt](m3-tx-bakeoff/m3rt-window.txt) | `milestones/02-tx-bakeoff/m3rt-window.txt` | text | 22 B |
| [m3-tx-bakeoff/m3tt-window.txt](m3-tx-bakeoff/m3tt-window.txt) | `milestones/02-tx-bakeoff/m3tt-window.txt` | text | 22 B |
| [m3-tx-bakeoff/m3ttp-window.txt](m3-tx-bakeoff/m3ttp-window.txt) | `milestones/02-tx-bakeoff/m3ttp-window.txt` | text | 22 B |
