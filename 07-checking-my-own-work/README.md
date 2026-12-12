# Part 7: checking my own work

Blog: [Building xdp-bfd, part 7](https://w453y.me/writing/xdp-bfd-7-checking-my-own-work/) (2026-09-15, updated 2026-09-24)
On this branch:
- the outside review, 2026-08-16, summarised in [review/README.md](review/README.md) (implemented on main as `4f80b69`, PR #8, 2026-09-03)
- ten investigations from 2026-08 and early 2026-09, [investigations/](investigations/), was `investigations/` at the root
- m11 two reviews, [m11-review-hardening/](m11-review-hardening/), was `milestones/11-review-hardening` (main `db432e8`, PR #10, 2026-09-14)
- the measurement scripts in `tools/measure/` and `tools/retired-rigs/`

Writeup: no section.

## Question

Most of the engine runs in the kernel and most of its tests were written by the same person. What do an outside reviewer, a fuzzer and a re-check of old measurements find?

## Finding

**The outside review.** It read the tree at `8b8282e` and wrote four documents: a 20-finding code review, an architecture assessment, a testing plan and a proposal for running the engine on both ends. All 20 findings were real. The one that mattered most: `bpf_xdp_attach` leaves the program attached when the process dies, so after a SIGKILL XDP kept answering from a frozen config. Now attached through a `bpf_link`, which the kernel removes with its owner. Another: XDP and userspace validated packets separately; a packet claiming 200 bytes with 24 present was dropped by one and accepted by the other.

**The ten investigations.**

| Investigation | Date | Finding |
|---|---|---|
| [wedged-ktx](investigations/wedged-ktx/README.md) | 2026-08-30 | With userspace stopped, kernel TX kept sessions Up: 57 for 60 s, and 55 of 64 through a 15 s stop. The basis for the dead-man gate. |
| [dp-fuzz](investigations/dp-fuzz/README.md) | 2026-08-26 | A fuzzer found `dp_read` reading 42 bytes past a 4096-byte buffer. The triggering input is kept as a test. |
| [netns-rig](investigations/netns-rig/README.md) | | A rig for the userspace receive path. `IP_MINTTL` does nothing on a UDP socket, so the userspace TTL check never worked. |
| [multi-interface](investigations/multi-interface/README.md) | | What happened to a session on an interface the fast path was not attached to. |
| [starved-detection](investigations/starved-detection/README.md) | | Detection latency when the userspace loop is starved. |
| [sweep-ladder](investigations/sweep-ladder/README.md) | 2026-08-17 | The sweep interval does not set detection latency. |
| [tick-ladder](investigations/tick-ladder/README.md) | | The loop tick does; a tick under one jiffy did nothing until the wait changed. |
| [main-loop](investigations/main-loop/README.md) | 2026-08 | What the loop did per pass and the four changes to it. Groundwork for part 4's event loop. |
| [symmetric-ktx](investigations/symmetric-ktx/README.md) | 2026-09-02 | Two engines face to face: 690,223 packets in 5 s. Did not reproduce in m11; see part 2. |
| [v6-echo](investigations/v6-echo/README.md) | | Retracts the m8 claim that a neighbour will not loop a self-addressed v6 echo. |

**m11, two more reviews.** One from a colleague reading `main` cold, one re-review of the earlier review branch. Results:
- The dead-man gate: the engine writes a heartbeat each loop pass and XDP stops answering when it goes stale, so a frozen engine lets peers time out. Same 15 s stop: 55 sessions carried with the gate off, 0 with it on (1 s bound).
- The pacing gate for the two-engine storm was dropped because the storm did not reproduce.
- A demanding session now checks its own path with a Poll (RFC 5880 s6.6).
- The engine refuses a kernel object built against a different ABI.
- Four defects were found by tests being wrong. One was the wedged-ktx instrument itself, which printed "the wedged-but-alive concern is unfounded" while 55 sessions were being carried.

## On main only

| Blog claim | main |
|---|---|
| A pre-push hook ran a bad-packet script from a moved path; its "couldn't parse, skipping" branch exited 0, so every push passed for weeks | `b5ec26f` "the gate that was failing open" (2026-09-20), `61304bf` |
| One validation function shared by XDP and userspace | PR #8 and `b6a09c9` (2026-09-18) |
| XDP fuzzing, about 10 million inputs, no violations; about 28 CI checks per PR; four test layers | `main` tests and CI; not recorded here |
| Sending three times faster than the RFC allows at 300 ms against a 100 ms peer | `7645574` and `1ec44f6` (2026-09-23/24) |

## Where the series, the branch and main disagree

1. **The four review documents** were never committed. `review/README.md` is a summary; [main-loop](investigations/main-loop/README.md), [tick-ladder](investigations/tick-ladder/README.md), [starved-detection](investigations/starved-detection/README.md) and [symmetric-ktx](investigations/symmetric-ktx/README.md) cite `02-architecture`, `03-testing` and `04-symmetric-deployment.md`, which are not on the branch.
2. **Dead-man bound.** m11 sets 1 s. Part 9 found that too tight on hardware; `main` PR #25 defaults to 3 s.
3. **Dates.** The blog is dated 2026-09-15 but describes work to the end of September.
4. **Branch names.** dp-fuzz, wedged-ktx, symmetric-ktx and m11 cite `review-fixes`; netns-rig cites "the review branch". Neither exists now.
5. **Evidence the folder READMEs do not name:** `dp-fuzz/repro-before-fix.txt` and `repro-after-fix.txt`; all four files in `m11-review-hardening`. The generating script for the t+15 s and t+45 s samples in symmetric-ktx is not committed.

## Scripts that do not run as committed

- Investigation READMEs point to `tests/sweep_ladder.py`, `tests/starved_detection.py` and `tests/wedged_ktx.py`; they are now in [tools/measure/](../tools/measure/). `tests/v6_echo_wire.py` and `tests/netns_userspace.py` are on `main` under `tests/testbed/`.
- `mode_b_opt.sh` (cited by sweep-ladder, v6-echo and `sweep_ladder.py`) is on neither branch; the nearest is [03-results-frr-hardening/benchmarks/mode_b.sh](../03-results-frr-hardening/benchmarks/mode_b.sh). `tests/lib/lab.py`, imported by `sweep_ladder.py`, was removed from `main` in `0bc2e10`.
- [tools/retired-rigs/poll_final.py](../tools/retired-rigs/poll_final.py) imports `inject_matrix`, which is on `main` at `tests/testbed/inject_matrix.py`.
- [tools/retired-rigs/dp_hold.py](../tools/retired-rigs/dp_hold.py) calls bare `sudo vtysh`, the distro-binary problem m11 section 5 describes.
- [tools/measure/starved_detection.py](../tools/measure/starved_detection.py) parses tcpdump's BFD decode, which `03-results-frr-hardening/benchmarks/tools/bfdwire.py` notes breaks on tcpdump 4.99.4.

## Evidence

Folder READMEs: [review](review/README.md), [m11-review-hardening](m11-review-hardening/README.md), [tools](../tools/README.md), [tools/measure/README.md](../tools/measure/README.md)

54 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [investigations/dp-fuzz/README.md](investigations/dp-fuzz/README.md) | `investigations/dp-fuzz/README.md` | notes | 15.7 KB |
| [investigations/dp-fuzz/repro-after-fix.txt](investigations/dp-fuzz/repro-after-fix.txt) | `investigations/dp-fuzz/repro-after-fix.txt` | text | 625 B |
| [investigations/dp-fuzz/repro-before-fix.txt](investigations/dp-fuzz/repro-before-fix.txt) | `investigations/dp-fuzz/repro-before-fix.txt` | text | 3.7 KB |
| [investigations/main-loop/README.md](investigations/main-loop/README.md) | `investigations/main-loop/README.md` | notes | 6.3 KB |
| [investigations/multi-interface/README.md](investigations/multi-interface/README.md) | `investigations/multi-interface/README.md` | notes | 5.4 KB |
| [investigations/multi-interface/after-attach-ens20.pcap](investigations/multi-interface/after-attach-ens20.pcap) | `investigations/multi-interface/after-attach-ens20.pcap` | capture | 16.0 KB |
| [investigations/multi-interface/after-fix-ens20.pcap](investigations/multi-interface/after-fix-ens20.pcap) | `investigations/multi-interface/after-fix-ens20.pcap` | capture | 16.0 KB |
| [investigations/multi-interface/before-attach-ens20.pcap](investigations/multi-interface/before-attach-ens20.pcap) | `investigations/multi-interface/before-attach-ens20.pcap` | capture | 101.6 KB |
| [investigations/netns-rig/README.md](investigations/netns-rig/README.md) | `investigations/netns-rig/README.md` | notes | 4.2 KB |
| [investigations/starved-detection/README.md](investigations/starved-detection/README.md) | `investigations/starved-detection/README.md` | notes | 6.9 KB |
| [investigations/starved-detection/exploratory/starve.pcap](investigations/starved-detection/exploratory/starve.pcap) | `investigations/starved-detection/exploratory/starve.pcap` | capture | 1.1 MB |
| [investigations/starved-detection/sample-01.pcap](investigations/starved-detection/sample-01.pcap) | `investigations/starved-detection/sample-01.pcap` | capture | 24.0 KB |
| [investigations/starved-detection/sample-02.pcap](investigations/starved-detection/sample-02.pcap) | `investigations/starved-detection/sample-02.pcap` | capture | 21.8 KB |
| [investigations/starved-detection/sample-03.pcap](investigations/starved-detection/sample-03.pcap) | `investigations/starved-detection/sample-03.pcap` | capture | 21.6 KB |
| [investigations/starved-detection/sample-04.pcap](investigations/starved-detection/sample-04.pcap) | `investigations/starved-detection/sample-04.pcap` | capture | 21.9 KB |
| [investigations/starved-detection/sample-05.pcap](investigations/starved-detection/sample-05.pcap) | `investigations/starved-detection/sample-05.pcap` | capture | 21.2 KB |
| [investigations/starved-detection/sample-06.pcap](investigations/starved-detection/sample-06.pcap) | `investigations/starved-detection/sample-06.pcap` | capture | 21.7 KB |
| [investigations/starved-detection/sample-07.pcap](investigations/starved-detection/sample-07.pcap) | `investigations/starved-detection/sample-07.pcap` | capture | 21.3 KB |
| [investigations/starved-detection/sample-08.pcap](investigations/starved-detection/sample-08.pcap) | `investigations/starved-detection/sample-08.pcap` | capture | 26.5 KB |
| [investigations/starved-detection/sample-09.pcap](investigations/starved-detection/sample-09.pcap) | `investigations/starved-detection/sample-09.pcap` | capture | 21.8 KB |
| [investigations/starved-detection/sample-10.pcap](investigations/starved-detection/sample-10.pcap) | `investigations/starved-detection/sample-10.pcap` | capture | 21.6 KB |
| [investigations/starved-detection/samples.json](investigations/starved-detection/samples.json) | `investigations/starved-detection/samples.json` | JSON | 434 B |
| [investigations/sweep-ladder/README.md](investigations/sweep-ladder/README.md) | `investigations/sweep-ladder/README.md` | notes | 4.9 KB |
| [investigations/sweep-ladder/run-100ms.txt](investigations/sweep-ladder/run-100ms.txt) | `investigations/sweep-ladder/run-100ms.txt` | text | 555 B |
| [investigations/sweep-ladder/run-20260817-1156.txt](investigations/sweep-ladder/run-20260817-1156.txt) | `investigations/sweep-ladder/run-20260817-1156.txt` | text | 2.1 KB |
| [investigations/symmetric-ktx/README.md](investigations/symmetric-ktx/README.md) | `investigations/symmetric-ktx/README.md` | notes | 4.7 KB |
| [investigations/symmetric-ktx/rates.txt](investigations/symmetric-ktx/rates.txt) | `investigations/symmetric-ktx/rates.txt` | text | 176 B |
| [investigations/tick-ladder/README.md](investigations/tick-ladder/README.md) | `investigations/tick-ladder/README.md` | notes | 6.4 KB |
| [investigations/tick-ladder/detection-2000-1000-500.txt](investigations/tick-ladder/detection-2000-1000-500.txt) | `investigations/tick-ladder/detection-2000-1000-500.txt` | text | 2.1 KB |
| [investigations/tick-ladder/detection-500-200.txt](investigations/tick-ladder/detection-500-200.txt) | `investigations/tick-ladder/detection-500-200.txt` | text | 1.5 KB |
| [investigations/tick-ladder/detection-timerfd.txt](investigations/tick-ladder/detection-timerfd.txt) | `investigations/tick-ladder/detection-timerfd.txt` | text | 2.8 KB |
| [investigations/tick-ladder/loop-gaps-timerfd.json](investigations/tick-ladder/loop-gaps-timerfd.json) | `investigations/tick-ladder/loop-gaps-timerfd.json` | JSON | 456 B |
| [investigations/tick-ladder/loop-gaps.json](investigations/tick-ladder/loop-gaps.json) | `investigations/tick-ladder/loop-gaps.json` | JSON | 671 B |
| [investigations/v6-echo/README.md](investigations/v6-echo/README.md) | `investigations/v6-echo/README.md` | notes | 5.3 KB |
| [investigations/v6-echo/parse.txt](investigations/v6-echo/parse.txt) | `investigations/v6-echo/parse.txt` | text | 722 B |
| [investigations/v6-echo/v6echo-forward.pcap](investigations/v6-echo/v6echo-forward.pcap) | `investigations/v6-echo/v6echo-forward.pcap` | capture | 58.8 KB |
| [investigations/v6-echo/v6echo-noforward.pcap](investigations/v6-echo/v6echo-noforward.pcap) | `investigations/v6-echo/v6echo-noforward.pcap` | capture | 29.4 KB |
| [investigations/wedged-ktx/README.md](investigations/wedged-ktx/README.md) | `investigations/wedged-ktx/README.md` | notes | 9.1 KB |
| [investigations/wedged-ktx/loop-rate-baseline.txt](investigations/wedged-ktx/loop-rate-baseline.txt) | `investigations/wedged-ktx/loop-rate-baseline.txt` | text | 35 B |
| [investigations/wedged-ktx/run-10s.txt](investigations/wedged-ktx/run-10s.txt) | `investigations/wedged-ktx/run-10s.txt` | text | 406 B |
| [investigations/wedged-ktx/run-60s.txt](investigations/wedged-ktx/run-60s.txt) | `investigations/wedged-ktx/run-60s.txt` | text | 406 B |
| [m11-review-hardening/README.md](m11-review-hardening/README.md) | `milestones/11-review-hardening/README.md` | notes | 16.9 KB |
| [m11-review-hardening/abi-skew.txt](m11-review-hardening/abi-skew.txt) | `milestones/11-review-hardening/abi-skew.txt` | text | 2.2 KB |
| [m11-review-hardening/deadman-ab.txt](m11-review-hardening/deadman-ab.txt) | `milestones/11-review-hardening/deadman-ab.txt` | text | 1.8 KB |
| [m11-review-hardening/demand-poll-ab.txt](m11-review-hardening/demand-poll-ab.txt) | `milestones/11-review-hardening/demand-poll-ab.txt` | text | 1.4 KB |
| [m11-review-hardening/loop-gap-histogram.txt](m11-review-hardening/loop-gap-histogram.txt) | `milestones/11-review-hardening/loop-gap-histogram.txt` | text | 1.5 KB |
| [review/README.md](review/README.md) | `review/README.md` | notes | 7.3 KB |
| [/tools/README.md](../tools/README.md) | `tools/README.md` | notes | 891 B |
| [/tools/measure/README.md](../tools/measure/README.md) | `tools/measure/README.md` | notes | 2.7 KB |
| [/tools/measure/starved_detection.py](../tools/measure/starved_detection.py) | `tools/measure/starved_detection.py` | Python | 6.9 KB |
| [/tools/measure/sweep_ladder.py](../tools/measure/sweep_ladder.py) | `tools/measure/sweep_ladder.py` | Python | 9.4 KB |
| [/tools/measure/wedged_ktx.py](../tools/measure/wedged_ktx.py) | `tools/measure/wedged_ktx.py` | Python | 7.8 KB |
| [/tools/retired-rigs/dp_hold.py](../tools/retired-rigs/dp_hold.py) | `tools/retired-rigs/dp_hold.py` | Python | 3.7 KB |
| [/tools/retired-rigs/poll_final.py](../tools/retired-rigs/poll_final.py) | `tools/retired-rigs/poll_final.py` | Python | 3.8 KB |
