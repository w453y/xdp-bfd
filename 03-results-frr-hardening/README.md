# Part 3: results, FRR, and hardening

Blog: [Building xdp-bfd, part 3](https://w453y.me/writing/xdp-bfd-3-plugging-into-frr/) (2026-07-19, updated 2026-09-24)
Milestones:
- m4 FRR dataplane, [m4-frr-dataplane/](m4-frr-dataplane/), was `milestones/03-frr-dataplane` (main commit `4f22749`, 2026-07-07)
- m5 hardening, [m5-hardening/](m5-hardening/), was `milestones/04-hardening` (main `7311f8e`, PR #1, 2026-07-11)
- shared ABI refactor, [abi-refactor/](abi-refactor/), was `milestones/05-abi-refactor` (main `bd9d367`, PR #2, 2026-07-12)
- benchmarks on the m5-hardening binary, [benchmarks/](benchmarks/), was `benchmarks/` at the root

Writeup: [section 6](../writeup.md#6-results), [section 7](../writeup.md#7-limitations-and-roadmap), [Since this writeup: the m5-hardening work](../writeup.md#since-this-writeup-the-m5-hardening-work), [After m5: a review-and-hardening pass](../writeup.md#after-m5-a-review-and-hardening-pass-milestones05-abi-refactor)

## Question

Does the RX-clocked path hold the whole stress ladder at normal priority, can stock FRR drive it, and does it reject packets it should not answer?

## Finding

| Level | p50 | p99 | max | flaps |
|---|---|---|---|---|
| L1 fair CPU | 8.97 | 10.03 | 13.3 | 0 |
| L2 sched churn | 8.83 | 10.01 | 12.0 | 0 |
| L3 timer storm | 8.72 | 10.11 | 28.0 | 1 |
| L4 RT hogs | 8.72 | 10.01 | 11.5 | 0 |
| 5 min soak | 8.77 | 10.01 | 10.7 | 0 |

- The L3 flap: one reply held 28 ms in softirq against a 30 ms budget. The session was back Up in 3.8 ms. Downtime across eleven minutes of load: under 4 ms. bfdd flapped 44 times under the same L3.
- FRR in control (m4): bfdd owns sessions over bfddp, packets ride XDP, counters come from a BPF map. Under L4: 0 flaps, p50 8.99, p99 11.01, max 13.01 ms.
- bfdd's unix dataplane socket failed with EINVAL (address length 112 against 110). Reported as FRRouting/frr#22608, fixed in #22621.
- m5: `--dp-hold` keeps sessions across a bfdd restart (design from Rafael Zalamena), self-initiated Poll on parameter change, GTSM TTL 255, your_disc demux, sessions created only by bfdd, every reject an `XDP_DROP`. Spoofing tested from a third host.
- Shared ABI: three hand-synced copies of the map structs became one header. Packets with IP options are now dropped in XDP; a bfddp framing error closes the connection instead of resyncing.
- [benchmarks/README.md](benchmarks/README.md): on the m5 binary, stock bfdd 107 flaps across L3 and L4 against 0 for xdp-bfd, plus detection latency and pacing at idle.

## Where the series, the branch and main disagree

1. **Restarts.** writeup.md section 7 says sessions drop and re-establish across a bfdd restart. The m5 section right below it says `--dp-hold` fixed that. The blog post adds that `--dp-hold` does not cover a clean FRR stop, where bfdd sends deletes; the branch records the cause in part 5's IPv6 milestone (clean shutdown drains 58 of 64 DELETEs after #22645).
2. **Unix socket.** writeup.md says the fix was merged. Part 8 of the series says released FRR still needs TCP, because the fix is only on master.
3. **The ~1000-session mesh** the blog post uses to find the clean-stop gap is not on this branch.
4. **Labels.** This part's text says m4 and m5; the directories are `03-frr-dataplane` and `04-hardening`. The headings in `04-hardening` and `05-abi-refactor` still name branches `m5-hardening` and `refactor-shared-abi`, which no longer exist. Commit hashes cited in `05-abi-refactor/README.md` were squashed into `bd9d367`.
5. **Flap counts.** 44 (part 1, L3 alone) and 107 (benchmarks, L3 and L4 in one window) are different windows, not a contradiction; [benchmarks/README.md](benchmarks/README.md) says so.

## Since then

- `main` keeps `--dp-hold`, the validation rules and the shared header (`include/bfd_shared.h`).
- writeup.md section 7's roadmap (bare metal, multi-session, IPv6, continuity across restarts) was done in parts 4, 5, 6 and 9.

## Scripts that do not run as committed

- [benchmarks/tools/check.py](benchmarks/tools/check.py) needs tcpdump, through `bfdwire.py`; the dependency is not documented. Re-implemented in stdlib during the 2026-12 review, it reproduced results 1 and 3; result 2 differed by 0.06 ms at p50 and 0.18 ms at p99, which `check.py` itself warns about.
- [benchmarks/charts/make_chart.py](benchmarks/charts/make_chart.py) reads `/mnt/user-data/uploads/`; see part 2.

## Evidence

Folder READMEs: [m4-frr-dataplane](m4-frr-dataplane/README.md), [m5-hardening](m5-hardening/README.md), [abi-refactor](abi-refactor/README.md), [benchmarks](benchmarks/README.md)

47 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [abi-refactor/L1.txt](abi-refactor/L1.txt) | `milestones/05-abi-refactor/L1.txt` | text | 22 B |
| [abi-refactor/L2.txt](abi-refactor/L2.txt) | `milestones/05-abi-refactor/L2.txt` | text | 22 B |
| [abi-refactor/L3.txt](abi-refactor/L3.txt) | `milestones/05-abi-refactor/L3.txt` | text | 22 B |
| [abi-refactor/L4.txt](abi-refactor/L4.txt) | `milestones/05-abi-refactor/L4.txt` | text | 22 B |
| [abi-refactor/README.md](abi-refactor/README.md) | `milestones/05-abi-refactor/README.md` | notes | 12.0 KB |
| [abi-refactor/bad_frame.py](abi-refactor/bad_frame.py) | `milestones/05-abi-refactor/bad_frame.py` | Python | 1.2 KB |
| [abi-refactor/hold.txt](abi-refactor/hold.txt) | `milestones/05-abi-refactor/hold.txt` | text | 22 B |
| [abi-refactor/regress-abi.pcap](abi-refactor/regress-abi.pcap) | `milestones/05-abi-refactor/regress-abi.pcap` | capture | 11.9 MB |
| [abi-refactor/spoof_long.py](abi-refactor/spoof_long.py) | `milestones/05-abi-refactor/spoof_long.py` | Python | 1.1 KB |
| [abi-refactor/spoof_options.py](abi-refactor/spoof_options.py) | `milestones/05-abi-refactor/spoof_options.py` | Python | 1.0 KB |
| [abi-refactor/trim.pcap](abi-refactor/trim.pcap) | `milestones/05-abi-refactor/trim.pcap` | capture | 4.0 MB |
| [benchmarks/README.md](benchmarks/README.md) | `benchmarks/README.md` | notes | 5.1 KB |
| [benchmarks/bench1-bfdd-107flaps.pcap](benchmarks/bench1-bfdd-107flaps.pcap) | `benchmarks/bench1-bfdd-107flaps.pcap` | capture | 5.3 MB |
| [benchmarks/bench1-xdpbfd-0flaps.pcap](benchmarks/bench1-xdpbfd-0flaps.pcap) | `benchmarks/bench1-xdpbfd-0flaps.pcap` | capture | 3.9 MB |
| [benchmarks/bench2-bfdd-detect.pcap](benchmarks/bench2-bfdd-detect.pcap) | `benchmarks/bench2-bfdd-detect.pcap` | capture | 2.4 MB |
| [benchmarks/bench2-detect-dist.pcap](benchmarks/bench2-detect-dist.pcap) | `benchmarks/bench2-detect-dist.pcap` | capture | 2.2 MB |
| [benchmarks/bench3-bfdd-pacing.pcap](benchmarks/bench3-bfdd-pacing.pcap) | `benchmarks/bench3-bfdd-pacing.pcap` | capture | 1.1 MB |
| [benchmarks/bench3-pacing.pcap](benchmarks/bench3-pacing.pcap) | `benchmarks/bench3-pacing.pcap` | capture | 1.1 MB |
| [benchmarks/charts/bfd-final-matrix.pcap](benchmarks/charts/bfd-final-matrix.pcap) | `benchmarks/charts/bfd-final-matrix.pcap` | capture | 14.0 MB |
| [benchmarks/charts/final-matrix-windows.txt](benchmarks/charts/final-matrix-windows.txt) | `benchmarks/charts/final-matrix-windows.txt` | text | 1.6 KB |
| [benchmarks/charts/fm-gaps.txt](benchmarks/charts/fm-gaps.txt) | `benchmarks/charts/fm-gaps.txt` | text | 2.0 MB |
| [benchmarks/charts/gap-survival.png](benchmarks/charts/gap-survival.png) | `benchmarks/charts/gap-survival.png` | image | 181.6 KB |
| [benchmarks/charts/gap-survival.svg](benchmarks/charts/gap-survival.svg) | `benchmarks/charts/gap-survival.svg` | image | 136.4 KB |
| [benchmarks/charts/make_chart.py](benchmarks/charts/make_chart.py) | `benchmarks/charts/make_chart.py` | Python | 3.1 KB |
| [benchmarks/mode_a.sh](benchmarks/mode_a.sh) | `benchmarks/mode_a.sh` | shell | 279 B |
| [benchmarks/mode_b.sh](benchmarks/mode_b.sh) | `benchmarks/mode_b.sh` | shell | 441 B |
| [benchmarks/tools/bfdwire.py](benchmarks/tools/bfdwire.py) | `benchmarks/tools/bfdwire.py` | Python | 5.0 KB |
| [benchmarks/tools/check.py](benchmarks/tools/check.py) | `benchmarks/tools/check.py` | Python | 3.1 KB |
| [m4-frr-dataplane/README.md](m4-frr-dataplane/README.md) | `milestones/03-frr-dataplane/README.md` | notes | 384 B |
| [m4-frr-dataplane/bfd-m4-dplane-L4.pcap](m4-frr-dataplane/bfd-m4-dplane-L4.pcap) | `milestones/03-frr-dataplane/bfd-m4-dplane-L4.pcap` | capture | 1.7 MB |
| [m4-frr-dataplane/m4-window.txt](m4-frr-dataplane/m4-window.txt) | `milestones/03-frr-dataplane/m4-window.txt` | text | 22 B |
| [m5-hardening/README.md](m5-hardening/README.md) | `milestones/04-hardening/README.md` | notes | 8.4 KB |
| [m5-hardening/bfd-m5-minrx.pcap](m5-hardening/bfd-m5-minrx.pcap) | `milestones/04-hardening/bfd-m5-minrx.pcap` | capture | 2.5 MB |
| [m5-hardening/bfd-m5b-poll.pcap](m5-hardening/bfd-m5b-poll.pcap) | `milestones/04-hardening/bfd-m5b-poll.pcap` | capture | 2.3 MB |
| [m5-hardening/bfd-m5c-race.pcap](m5-hardening/bfd-m5c-race.pcap) | `milestones/04-hardening/bfd-m5c-race.pcap` | capture | 2.6 MB |
| [m5-hardening/bfd-m5d-poll-tx.pcap](m5-hardening/bfd-m5d-poll-tx.pcap) | `milestones/04-hardening/bfd-m5d-poll-tx.pcap` | capture | 1.9 MB |
| [m5-hardening/bfd-m5e-poll-tx.pcap](m5-hardening/bfd-m5e-poll-tx.pcap) | `milestones/04-hardening/bfd-m5e-poll-tx.pcap` | capture | 2.2 MB |
| [m5-hardening/bfd-m5f-persist.pcap](m5-hardening/bfd-m5f-persist.pcap) | `milestones/04-hardening/bfd-m5f-persist.pcap` | capture | 5.8 MB |
| [m5-hardening/bfd-m5g-persist.pcap](m5-hardening/bfd-m5g-persist.pcap) | `milestones/04-hardening/bfd-m5g-persist.pcap` | capture | 2.3 MB |
| [m5-hardening/m5-window.txt](m5-hardening/m5-window.txt) | `milestones/04-hardening/m5-window.txt` | text | 22 B |
| [m5-hardening/m5b-window.txt](m5-hardening/m5b-window.txt) | `milestones/04-hardening/m5b-window.txt` | text | 22 B |
| [m5-hardening/m5c-window.txt](m5-hardening/m5c-window.txt) | `milestones/04-hardening/m5c-window.txt` | text | 22 B |
| [m5-hardening/m5d-window.txt](m5-hardening/m5d-window.txt) | `milestones/04-hardening/m5d-window.txt` | text | 22 B |
| [m5-hardening/m5e-window.txt](m5-hardening/m5e-window.txt) | `milestones/04-hardening/m5e-window.txt` | text | 22 B |
| [m5-hardening/m5f-window.txt](m5-hardening/m5f-window.txt) | `milestones/04-hardening/m5f-window.txt` | text | 22 B |
| [m5-hardening/m5g-window.txt](m5-hardening/m5g-window.txt) | `milestones/04-hardening/m5g-window.txt` | text | 22 B |
| [m5-hardening/spoof.py](m5-hardening/spoof.py) | `milestones/04-hardening/spoof.py` | Python | 2.0 KB |
