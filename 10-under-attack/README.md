# Part 10: under attack

Blog: [Building xdp-bfd, part 10](https://w453y.me/writing/xdp-bfd-10-under-attack/) (2026-10-03)
On this branch:
- VM floods on the 64-session mesh: [vm-floods/](vm-floods/), was `tools/measure/m9-flood.py` and `tools/matrix/m9-flood.md`. "M9" here is the flood benchmark's label, not milestone m9 (multihop).
- Hardware floods, the hostile hour and the key-holder review: [m12-floods/](m12-floods/), split out of `milestones/12-bare-metal` with its `runs/`, `analysis/` and `tools/` layout kept (fixes on main PR #30 and #32, FRR #23495 and #23496)

Writeup: no section. The blog's closing retrospective matches [writeup.md section 8](../writeup.md#8-coda-method): nearly every bug was found in a capture, almost none in a log.

## Question

What can an attacker on the link do to the engine, and can a flood aimed at one session take down others?

## Threat model

Plain BFD is cleartext and replayable, so an on-link attacker without a key can always kill a session it targets. The goal is narrower: authenticated sessions cannot be forged, and a flood costs only the session it targets.

## Finding

**VM floods** ([vm-floods/m9-flood.md](vm-floods/m9-flood.md)). Cost is measured in nanoseconds per frame on the attached program, since packets per second describe the injector (virtio tops out near 700k pps). Before the fix, valid BFD from an unknown pair at full rate took the mesh from 64 to 61 sessions. With XDP dropping anything not valid for a known session, all 64 stayed up. The blog adds the auth failure budget: after 8 bad digests within one detection time, packets are dropped without hashing until it passes.

**1024 sessions** (blog only). Three floods got past basic filtering: a real session's discriminators from an unknown address (221 sessions down), spoofed echo filling the transmit queue used by real replies, and a real session with timers changing in every packet. Each got its own rate limit. Covered on `main` by `c7922f9` ("budget what a forger can make us pass up or reflect").

**Hardware floods** ([analysis/flood-hw.txt](m12-floods/analysis/flood-hw.txt)), 1.24M frames/s, one arm at a time, packaged engine, full mesh:

| arm | frames/s at XDP | ns/frame | sessions that flapped |
|---|---|---|---|
| A non-BFD UDP | 1.21M | 19 | 0 |
| B valid BFD, TTL 64 | 1.19M | 213 | 0 |
| C malformed BFD | 1.23M | 67 | 0 |
| D valid BFD, unknown pair | 1.19M | 213 | 0 |
| E real pair, wrong your_disc | 1.12M | 293 | 0 |
| F bad auth at one session | 1.03M | 301 | 37-48 |
| G echo from a known peer | 1.19M | 263 | 1, the target |
| H moved address, real discriminator | 1.18M | 274 | 1, the target |
| I real pair, churning timers | 1.20M | 304 | 1, the target |

The engine used 3-5% of a core throughout. F's collateral came from the switch: its CS6 queue is strict priority, and bfdd sends its IPv6 echo unmarked, so those echoes shared the flood's queue ([analysis/F-flood.txt](m12-floods/analysis/F-flood.txt)). Fixed in FRR as FRRouting/frr#23495 (`bfdd-echo6-tclass`); a second bug, echo sockets never opened for sessions enabled after startup, is #23496.

**The hostile hour.** Line-rate flood rotating through five attack types, plus a FIFO 99 hog, CPU and timer load, and memory to 110% with swap. Down events counted on the peer:

| run | engine | down events |
|---|---|---|
| H1 | void: NIC timestamping every packet left one queue at 200k frames/s | 108,165 |
| H2 | `main` | 165,028 |
| H3 | `--spread-pass` | 68,231 |
| H4 | `--spread-pass`, flow control off, UDP hashed on ports | 4,148 |

The engine held its deadline reservation, took no major fault and the dead-man gate never held. The receive path failed in three layers: non-BFD traffic run up the stack on the RX CPU (`--spread-pass`, PR #30, redirects it to other CPUs), one queue filling the I210's shared buffer and dropping on all four (flow control off turns on per-queue drop), and memory pressure slowing the program's own map accesses. The remaining down events are mostly the 3x10ms class under memory thrash.

**A neighbour that holds the key.** Valid digests skip the failure budget, and each costs a full HMAC: 2632 ns a frame against 68 on the drop path. PR #32 budgets verifies before the digest at twice the rate the peer may send, refunding a failed verify so a forger without the key cannot spend the real peer's share: 267 ns a frame. On real traffic, 2.76M authenticated packets in five minutes never hit the limit; 68 of 68 authenticated sessions stayed Up.

## Where the series, the branch and main disagree

1. **HMAC.** The blog says keyed SHA1 is implemented as HMAC, matching bfdd. `main` PR #38 (2026-10-31) added RFC 5880 s6.7.4 SHA1 beside it. See part 6.
2. **FRR status.** The blog counts 11 merged FRR fixes and six open as of 2026-10-03. Not re-checked for this file.
3. **The 1024-session floods** and the VM-mesh numbers for the auth budget (half a million bad packets hashed 248 times) are in the blog and on `main`, not on this branch.
4. **M9.** `m9-flood.md` sat in `tools/matrix/` but is not a support-matrix arm, and that folder's README does not mention it. It now sits in `vm-floods/` with the script it describes.

## Scripts that do not run as committed

- [vm-floods/m9-flood.py](vm-floods/m9-flood.py) builds the old arms C and D; `m9-flood.md` says the corrected arms differ, so the committed script cannot reproduce the corrected tables.
- [m12-floods/tools/flood_hw.py](m12-floods/tools/flood_hw.py) loads `/home/w453y/testbed/m9_frames_hw.py`; the file sits beside it.
- [hsoak.sh](m12-floods/tools/hsoak.sh) writes to `tools/runs/`; [iso.sh](m12-floods/tools/iso.sh), [iso2.sh](m12-floods/tools/iso2.sh) and `hsoak.sh` read `/tmp/fA.cfg` to `/tmp/fE.cfg`, which nothing on the branch writes (`flood_hw.py` writes `/tmp/f.cfg`).

## Evidence

Folder READMEs: [09-real-hardware/m12-bare-metal/README.md](../09-real-hardware/m12-bare-metal/README.md) (sections "Later the same day", "Under attack", "A neighbour that holds the key"), [tools/measure/README.md](../tools/measure/README.md) The m12 README names these files by their paths inside `milestones/12-bare-metal`; [m12-floods/](m12-floods/) keeps that layout (`runs/`, `analysis/`, `tools/`).

25 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m12-floods/analysis/F-flood.txt](m12-floods/analysis/F-flood.txt) | `milestones/12-bare-metal/analysis/F-flood.txt` | text | 5.7 KB |
| [m12-floods/analysis/flood-hw.txt](m12-floods/analysis/flood-hw.txt) | `milestones/12-bare-metal/analysis/flood-hw.txt` | text | 3.0 KB |
| [m12-floods/runs/H1-hostile-hour/flood.txt](m12-floods/runs/H1-hostile-hour/flood.txt) | `milestones/12-bare-metal/runs/H1-hostile-hour/flood.txt` | text | 2.7 KB |
| [m12-floods/runs/H1-hostile-hour/log](m12-floods/runs/H1-hostile-hour/log) | `milestones/12-bare-metal/runs/H1-hostile-hour/log` | log | 2.3 KB |
| [m12-floods/runs/H1-hostile-hour/samples](m12-floods/runs/H1-hostile-hour/samples) | `milestones/12-bare-metal/runs/H1-hostile-hour/samples` | text | 12.8 KB |
| [m12-floods/runs/H1-hostile-hour/stress.txt](m12-floods/runs/H1-hostile-hour/stress.txt) | `milestones/12-bare-metal/runs/H1-hostile-hour/stress.txt` | text | 2.3 KB |
| [m12-floods/runs/H2-hostile-hour/flood.txt](m12-floods/runs/H2-hostile-hour/flood.txt) | `milestones/12-bare-metal/runs/H2-hostile-hour/flood.txt` | text | 2.7 KB |
| [m12-floods/runs/H2-hostile-hour/log](m12-floods/runs/H2-hostile-hour/log) | `milestones/12-bare-metal/runs/H2-hostile-hour/log` | log | 2.2 KB |
| [m12-floods/runs/H2-hostile-hour/samples](m12-floods/runs/H2-hostile-hour/samples) | `milestones/12-bare-metal/runs/H2-hostile-hour/samples` | text | 13.0 KB |
| [m12-floods/runs/H2-hostile-hour/stress.txt](m12-floods/runs/H2-hostile-hour/stress.txt) | `milestones/12-bare-metal/runs/H2-hostile-hour/stress.txt` | text | 2.5 KB |
| [m12-floods/runs/H3-hostile-hour-spread/flood.txt](m12-floods/runs/H3-hostile-hour-spread/flood.txt) | `milestones/12-bare-metal/runs/H3-hostile-hour-spread/flood.txt` | text | 2.7 KB |
| [m12-floods/runs/H3-hostile-hour-spread/log](m12-floods/runs/H3-hostile-hour-spread/log) | `milestones/12-bare-metal/runs/H3-hostile-hour-spread/log` | log | 2.3 KB |
| [m12-floods/runs/H3-hostile-hour-spread/samples](m12-floods/runs/H3-hostile-hour-spread/samples) | `milestones/12-bare-metal/runs/H3-hostile-hour-spread/samples` | text | 12.9 KB |
| [m12-floods/runs/H3-hostile-hour-spread/stress.txt](m12-floods/runs/H3-hostile-hour-spread/stress.txt) | `milestones/12-bare-metal/runs/H3-hostile-hour-spread/stress.txt` | text | 2.3 KB |
| [m12-floods/runs/H4-hostile-hour-all-fixes/flood.txt](m12-floods/runs/H4-hostile-hour-all-fixes/flood.txt) | `milestones/12-bare-metal/runs/H4-hostile-hour-all-fixes/flood.txt` | text | 2.7 KB |
| [m12-floods/runs/H4-hostile-hour-all-fixes/log](m12-floods/runs/H4-hostile-hour-all-fixes/log) | `milestones/12-bare-metal/runs/H4-hostile-hour-all-fixes/log` | log | 2.4 KB |
| [m12-floods/runs/H4-hostile-hour-all-fixes/samples](m12-floods/runs/H4-hostile-hour-all-fixes/samples) | `milestones/12-bare-metal/runs/H4-hostile-hour-all-fixes/samples` | text | 12.9 KB |
| [m12-floods/runs/H4-hostile-hour-all-fixes/stress.txt](m12-floods/runs/H4-hostile-hour-all-fixes/stress.txt) | `milestones/12-bare-metal/runs/H4-hostile-hour-all-fixes/stress.txt` | text | 2.3 KB |
| [m12-floods/tools/flood_hw.py](m12-floods/tools/flood_hw.py) | `milestones/12-bare-metal/tools/flood_hw.py` | Python | 4.6 KB |
| [m12-floods/tools/hsoak.sh](m12-floods/tools/hsoak.sh) | `milestones/12-bare-metal/tools/hsoak.sh` | shell | 2.8 KB |
| [m12-floods/tools/iso.sh](m12-floods/tools/iso.sh) | `milestones/12-bare-metal/tools/iso.sh` | shell | 1018 B |
| [m12-floods/tools/iso2.sh](m12-floods/tools/iso2.sh) | `milestones/12-bare-metal/tools/iso2.sh` | shell | 1.2 KB |
| [m12-floods/tools/m9_frames_hw.py](m12-floods/tools/m9_frames_hw.py) | `milestones/12-bare-metal/tools/m9_frames_hw.py` | Python | 5.8 KB |
| [vm-floods/m9-flood.md](vm-floods/m9-flood.md) | `tools/matrix/m9-flood.md` | notes | 12.5 KB |
| [vm-floods/m9-flood.py](vm-floods/m9-flood.py) | `tools/measure/m9-flood.py` | Python | 11.8 KB |
