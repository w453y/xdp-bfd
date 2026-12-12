# xdp-bfd, in the order it happened

This branch is the research record behind [xdp-bfd](https://github.com/w453y/xdp-bfd): every capture, log, script and note from the first stress test on 2026-07-06 to the attack runs on bare metal on 2026-10-03. The code lives on `main`; user documentation lives in the [wiki](https://github.com/w453y/xdp-bfd/wiki).

This folder adds a reading order. It follows the ten-part blog series [Building xdp-bfd](https://w453y.me/writing/series/line-card-bfd/). Each part has a folder here whose README states the question, the answer, where the evidence sits on this branch, what changed on `main` since, and where the series, the branch and `main` disagree.

Nothing outside `series/` was moved or edited to make this. Every link points at a file where it already sits.

## The question

Software BFD at 3x10ms is widely treated as unreliable under CPU load, which is why routers push it to line cards. Part 1 measured why it fails. The rest of the project tested whether XDP on a plain Linux host can give line-card behaviour: replies that do not depend on userspace being scheduled.

## The answer, in one paragraph

Transmit has to leave userspace. XDP cannot originate a packet, so the engine rewrites each received control packet into its reply and returns `XDP_TX` (RX-clocked TX, part 2). FRR's bfdd keeps the control plane and drives the engine over bfddp (part 3). On four physical machines, 1022 sessions held under the real-time load that made stock bfdd flap 18,910 times (part 9), and with per-attack limits, floods at line rate took down only the session they targeted, except one whose collateral came from bfdd sending its IPv6 echo unmarked, a bug since sent to FRR (part 10). The design assumes a peer with its own clock, such as bfdd; two engines facing each other do not hold sessions (part 2).

## The ten parts

| Part | Blog post | Dates on the branch | Milestones and evidence | Finding |
|---|---|---|---|---|
| 1 | [Why does software BFD flap?](https://w453y.me/writing/xdp-bfd-1-why-software-bfd-flaps/) | 2026-07-06 | [01-why-software-bfd-flaps](01-why-software-bfd-flaps/) | bfdd flaps 44 times in 120 s under timer load; a 160-line daemon survives it but not SCHED_FIFO load. |
| 2 | [Getting transmit out of userspace](https://w453y.me/writing/xdp-bfd-2-getting-tx-out-of-userspace/) | 2026-07-06 to 07-07 | [02-transmit-out-of-userspace](02-transmit-out-of-userspace/) | Of five transmit designs, only reflecting the peer's packet in XDP survives SCHED_FIFO load at normal priority. |
| 3 | [Results, FRR, and hardening](https://w453y.me/writing/xdp-bfd-3-plugging-into-frr/) | 2026-07-07 to 07-12 | [03-results-frr-hardening](03-results-frr-hardening/) | Full ladder: one flap, healed in 3.8 ms. bfdd drives the engine over bfddp at no cost. |
| 4 | [From 1 session to 8192](https://w453y.me/writing/xdp-bfd-4-from-1-to-8192-sessions/) | 2026-07-13 (64 sessions) | [04-from-1-to-8192-sessions](04-from-1-to-8192-sessions/) | 64 sessions found five bugs, one in FRR. The September scale work is on `main`, not here. |
| 5 | [IPv6, echo, and multihop](https://w453y.me/writing/xdp-bfd-5-ipv6-echo-multihop/) | 2026-07-18 to 07-26 | [05-ipv6-echo-multihop](05-ipv6-echo-multihop/) | Where the transmit clock lives decides stability: v6 from userspace 19 flaps, from the kernel 0. |
| 6 | [Demand mode, auth and hitless restarts](https://w453y.me/writing/xdp-bfd-6-auth-and-hitless-restart/) | 2026-09-10 (auth) | [06-demand-auth-restart](06-demand-auth-restart/) | SHA1 inside XDP within the 512-byte stack. Demand mode and `--pin` have no evidence here. |
| 7 | [Checking my own work](https://w453y.me/writing/xdp-bfd-7-checking-my-own-work/) | 2026-08-16 to 09-14 | [07-checking-my-own-work](07-checking-my-own-work/) | An outside review, ten investigations and two review rounds: the fast path outlived the engine, and a fuzzer found a 42-byte over-read. |
| 8 | [Shipping it](https://w453y.me/writing/xdp-bfd-8-shipping-it/) | 2026-09 | [08-shipping-it](08-shipping-it/) | Packaging lives on `main`; only the support-matrix harness is here. |
| 9 | [Running it on real hardware](https://w453y.me/writing/xdp-bfd-9-real-hardware/) | 2026-09-30 | [09-real-hardware](09-real-hardware/) | Bare metal found three bugs the VMs hid; then 0 flaps on 1022 sessions. |
| 10 | [Under attack](https://w453y.me/writing/xdp-bfd-10-under-attack/) | 2026-09 to 10-03 | [10-under-attack](10-under-attack/) | Per-attack limits keep a flood to its target; the hostile hour went from 165,028 down events to 4,148. |

The ten investigations in part 7 were done between parts 5 and 6 in time, and parts 2, 4 and 5 link the ones that test their claims.

## The rest of the branch

| Path | What it is | Covered in |
|---|---|---|
| [../writeup.md](../writeup.md) | The long writeup, written in July and extended through auth. Holds parts 1, 2, 3, 5 and most of 6. | parts 1-6 link its sections |
| [../reproduction.md](../reproduction.md) | How the VM testbed was built and run, as of the auth milestone. | [reproduction-main-2026-12.md](reproduction-main-2026-12.md) lists what differs on `main` today |
| [../milestones/](../milestones/) | One folder per milestone. Directory numbers do not match the milestone labels for 01-05, see below. | parts 1-6, 9, 10 |
| [../investigations/](../investigations/) | Ten investigations from the review period. | part 7 |
| [../review/](../review/) | Summary of the 2026-08 outside review. | part 7 |
| [../benchmarks/](../benchmarks/) | Headline captures and the charts, measured on the m5-hardening binary. | part 3 |
| [../tools/](../tools/) | Measurement scripts, the support-matrix harness, retired rigs. | parts 7, 8, 10 |
| [../branding/social-preview.png](../branding/social-preview.png) | Repository social preview image. | |
| [../README.md](../README.md) | The branch's original index. | |

## Labels against directories

| Label in the text | Directory |
|---|---|
| m1 (baseline), m2 (observer) | `milestones/01-baseline` |
| m3 (TX bake-off) | `milestones/02-tx-bakeoff` |
| m4 (FRR dataplane) | `milestones/03-frr-dataplane` |
| m5, m5b to m5g (hardening) | `milestones/04-hardening` |
| refactor-shared-abi | `milestones/05-abi-refactor` |
| m6 to m12 | `milestones/06-multisession` to `milestones/12-bare-metal` |
| M9 in `tools/measure/m9-flood.py` and `tools/matrix/m9-flood.md` | a flood benchmark label, not milestone m9 (multihop); see part 10 |
| m1 to m4 inside `milestones/12-bare-metal` | the four bare-metal machines, not milestones |

## Method

Every number here comes from a capture taken outside the system under test: the hypervisor bridge for the VM work, a mirror port with NIC timestamps for bare metal. Process logs were not used for timing, because part 1 showed a starved daemon logging zero timeouts while its peer saw 300 ms of silence. See [writeup.md section 8](../writeup.md#8-coda-method).
