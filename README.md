# xdp-bfd research record

Captures, logs, scripts and notes behind [xdp-bfd](https://github.com/w453y/xdp-bfd), from the first stress test on 2026-07-06 to the bare-metal attack runs on 2026-10-03. Code is on `main`. User documentation is in the [wiki](https://github.com/w453y/xdp-bfd/wiki).

The folders follow the ten-part blog series [Building xdp-bfd](https://w453y.me/writing/series/line-card-bfd/). Each part README gives the question, the result, corrections against the series and `main`, and a table of its files with their pre-2026-12-12 paths.

Files were moved here on 2026-12-12 with `git mv`; `git log --follow` keeps their history. The previous README is [archive-overview.md](archive-overview.md).

## Question

Software BFD at 3x10ms is treated as unreliable under CPU load, which is why routers run it on line cards. Part 1 measures why it fails. The rest tests whether XDP on a plain Linux host gives line-card behaviour: replies that do not wait for userspace to be scheduled.

## Result

Transmit has to leave userspace. XDP cannot originate a packet, so the engine rewrites each received control packet into its reply and returns `XDP_TX` (RX-clocked TX, part 2). FRR's bfdd keeps the control plane and drives the engine over bfddp (part 3). On four physical machines, 1022 sessions held under the real-time load that made stock bfdd flap 18,910 times (part 9). With per-attack limits, line-rate floods took down only the targeted session, except one arm whose collateral came from bfdd sending its IPv6 echo unmarked; that fix is sent to FRR (part 10). The design needs a peer with its own transmit clock, such as bfdd. Two engines facing each other do not hold sessions (part 2).

## The ten parts

| Part | Blog post | Dates | Folder | Result |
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

The part 7 investigations were done between parts 5 and 6. Parts 2, 4 and 5 link the ones that test their claims.

## The rest of the branch

| Path | What it is | Covered in |
|---|---|---|
| [writeup.md](writeup.md) | The long writeup, written in July and extended through auth. Holds parts 1, 2, 3, 5 and most of 6. | parts 1-6 link its sections |
| [reproduction.md](reproduction.md) | How the VM testbed was built and run, as of the auth milestone. | [reproduction-main-2026-12.md](reproduction-main-2026-12.md) lists what differs on `main` today |
| [tools/](tools/) | Measurement scripts used by the investigations, and two retired rigs. | part 7 |
| [archive-overview.md](archive-overview.md) | The branch's previous README, by milestone and investigation. | |
| [branding/social-preview.png](branding/social-preview.png) | Repository social preview image. | |

## Where things were

| Was | Now |
|---|---|
| `milestones/01-baseline` | [01-why-software-bfd-flaps/m1-baseline/](01-why-software-bfd-flaps/m1-baseline/), except the three m2 observer files, now in [02-transmit-out-of-userspace/m2-observer/](02-transmit-out-of-userspace/m2-observer/) |
| `milestones/02-tx-bakeoff` | [02-transmit-out-of-userspace/m3-tx-bakeoff/](02-transmit-out-of-userspace/m3-tx-bakeoff/) |
| `milestones/03-frr-dataplane` | [03-results-frr-hardening/m4-frr-dataplane/](03-results-frr-hardening/m4-frr-dataplane/) |
| `milestones/04-hardening` | [03-results-frr-hardening/m5-hardening/](03-results-frr-hardening/m5-hardening/) |
| `milestones/05-abi-refactor` | [03-results-frr-hardening/abi-refactor/](03-results-frr-hardening/abi-refactor/) |
| `benchmarks/` | [03-results-frr-hardening/benchmarks/](03-results-frr-hardening/benchmarks/) |
| `milestones/06-multisession` | [04-from-1-to-8192-sessions/m6-multisession/](04-from-1-to-8192-sessions/m6-multisession/) |
| `milestones/07-ipv6`, `08-echo`, `09-multihop` | [05-ipv6-echo-multihop/](05-ipv6-echo-multihop/) `m7-ipv6/`, `m8-echo/`, `m9-multihop/` |
| `milestones/10-auth` | [06-demand-auth-restart/m10-auth/](06-demand-auth-restart/m10-auth/) |
| `review/`, `investigations/`, `milestones/11-review-hardening` | [07-checking-my-own-work/](07-checking-my-own-work/) `review/`, `investigations/`, `m11-review-hardening/` |
| `tools/matrix/` | [08-shipping-it/support-matrix/](08-shipping-it/support-matrix/), except `m9-flood.md` |
| `milestones/12-bare-metal` | [09-real-hardware/m12-bare-metal/](09-real-hardware/m12-bare-metal/), except the attack runs |
| attack runs and scripts from `milestones/12-bare-metal` | [10-under-attack/m12-floods/](10-under-attack/m12-floods/), same `runs/`, `analysis/`, `tools/` layout |
| `tools/measure/m9-flood.py`, `tools/matrix/m9-flood.md` | [10-under-attack/vm-floods/](10-under-attack/vm-floods/) |
| `README.md` | [archive-overview.md](archive-overview.md) |
| `series/` (added 2026-12-12) | the part READMEs, this README and [reproduction-main-2026-12.md](reproduction-main-2026-12.md) |

Older text uses the old labels: m1 and m2 were in `01-baseline`, m3 in `02-tx-bakeoff`, m4 in `03-frr-dataplane`, m5 to m5g in `04-hardening`. "M9" in `m9-flood.py` and `m9-flood.md` labels a flood benchmark, not milestone m9 (multihop). Inside m12, m1 to m4 are machine names.

## Method

Every number comes from a capture taken outside the system under test: the hypervisor bridge for the VMs, a mirror port with NIC timestamps for bare metal. Process logs are not used for timing; part 1 has a starved daemon logging zero timeouts while its peer saw 300 ms of silence. See [writeup.md section 8](writeup.md#8-coda-method).
