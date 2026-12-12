# Part 6: demand mode, auth and hitless restarts

Blog: [Building xdp-bfd, part 6](https://w453y.me/writing/xdp-bfd-6-auth-and-hitless-restart/) (2026-09-06, updated 2026-09-27)
Milestone: m10 authentication, [m10-auth/](m10-auth/), was `milestones/10-auth` (recorded on this branch 2026-09-10 as `8c00c0f`; code on main `1beae5c`, PR #9, 2026-09-14)
Writeup: [After multihop: authentication](../writeup.md#after-multihop-authentication-milestones10-auth)

## Question

Can the engine do the three RFC 5880 features it lacked in August: authentication inside XDP, demand mode, and a restart that peers do not see?

## Finding: authentication (on this branch)

- The kernel gives XDP no hash function (`bpf_crypto_*` is skcipher only), so SHA1 is carried in one header that both planes include, and all three auth types bfdd can send run in the program.
- The 512-byte BPF stack: standard SHA1 keeps 80 words of schedule; the program keeps 16 and derives the rest. writeup.md records three attempts before the verifier accepted it.
- The digest follows bfdd (an HMAC), not RFC 5880 s6.7.4, so it interoperates with FRR. Reported upstream without a patch: FRRouting/frr#23274.
- Stock bfdd cannot hand a key to a data plane (`bfddp_session_msg` has a `TODO` where the key goes) and still reports auth enabled. The extension written for this, every key in the chain with send and accept lifetimes, is FRRouting/frr#23331.
- Bugs found on the way: an IPv6 UDP checksum assembled in the wrong byte order (58 flaps in 30 s with both auth counters flat), and a receive window with no upper edge, linear comparison and no ageing, which left a session Up against a restarted peer ([demand-deadlock.pcap](m10-auth/demand-deadlock.pcap): 115 unanswered Down packets in 100 s).
- Three more FRR patches from this milestone: #23281 (sequence window), #23282 (keychain with no usable key ran unauthenticated), #23284 (your_disc 0 tested against session state; merged).
- Closing run: six mesh sessions across a peer restart and an engine restart; auth made no difference to recovery time ([flap-eventA.pcap.gz](m10-auth/flap-eventA.pcap.gz), [flap-eventB.pcap.gz](m10-auth/flap-eventB.pcap.gz)). A key roll is in [keyroll.pcap.gz](m10-auth/keyroll.pcap.gz).

## Finding: demand mode and restarts (on main only)

| Blog claim | main | Evidence on this branch |
|---|---|---|
| Demand mode: XDP stops replying while the peer demands, userspace sends a Poll once a second, the bit is announced three times before going quiet | `2563bbd`, 2026-09-03 | [milestones/11-review-hardening/demand-poll-ab.txt](../07-checking-my-own-work/m11-review-hardening/demand-poll-ab.txt) and m11 section 3 (the Poll check). Part 9 found three more demand bugs on hardware. |
| `--pin`: pinned maps and XDP link survive the process; the new process swaps the program and the old one exits. Old design 1022 flaps on a restart at 1024 sessions, `--pin` 0; old process gone in 13 ms, new one in about 12 ms | PR #16 (`dd1c88e`, 2026-09-24), packaging in PR #19 and #22 | none; part 9 measures the packaged handover at 10-31 ms |
| bfdd sends current and future keys; the engine switches on expiry | FRRouting/frr#23331 (above) | m10 README section 9 |
| 68 authenticated sessions up on the mesh; 1024-session final mesh | not recorded | none |

## Where the series, the branch and main disagree

1. **HMAC or RFC SHA1.** The blog and the m10 README say the engine follows bfdd's HMAC. `main` PR #38 (`b724eb0`, 2026-10-31) does both: HMAC towards bfdd and RFC 5880 s6.7.4 SHA1 towards other implementations. Part 10 of the series, dated 2026-10-03, still says HMAC only.
2. **Dates.** The blog is dated 2026-09-06; the branch records auth on 2026-09-10, `main` merged it on 2026-09-14, and `--pin` on 2026-09-24. The post's 2026-09-27 update covers them.
3. **writeup.md section 7** still lists authentication and demand mode as open.

## Scripts that do not run as committed

- [eventA.sh](m10-auth/eventA.sh) and [eventB.sh](m10-auth/eventB.sh) expect `snap_engine.py` and `snap_peer.sh` in `/tmp` on the hosts and write `/tmp/A_engine_t0.json` and `/tmp/eventA.pcap`. The committed results carry other names (`eventA-engine-t0.json`, `flap-eventA.pcap.gz`).

## Evidence

Folder README: [m10-auth/README.md](m10-auth/README.md)

17 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m10-auth/README.md](m10-auth/README.md) | `milestones/10-auth/README.md` | notes | 24.1 KB |
| [m10-auth/demand-deadlock.pcap](m10-auth/demand-deadlock.pcap) | `milestones/10-auth/demand-deadlock.pcap` | capture | 12.4 KB |
| [m10-auth/eventA-engine-t0.json](m10-auth/eventA-engine-t0.json) | `milestones/10-auth/eventA-engine-t0.json` | JSON | 2.1 KB |
| [m10-auth/eventA-engine-t1.json](m10-auth/eventA-engine-t1.json) | `milestones/10-auth/eventA-engine-t1.json` | JSON | 2.1 KB |
| [m10-auth/eventA-peer-t0.txt](m10-auth/eventA-peer-t0.txt) | `milestones/10-auth/eventA-peer-t0.txt` | text | 924 B |
| [m10-auth/eventA-peer-t1.txt](m10-auth/eventA-peer-t1.txt) | `milestones/10-auth/eventA-peer-t1.txt` | text | 918 B |
| [m10-auth/eventA.sh](m10-auth/eventA.sh) | `milestones/10-auth/eventA.sh` | shell | 2.5 KB |
| [m10-auth/eventB-engine-t1.json](m10-auth/eventB-engine-t1.json) | `milestones/10-auth/eventB-engine-t1.json` | JSON | 2.1 KB |
| [m10-auth/eventB.sh](m10-auth/eventB.sh) | `milestones/10-auth/eventB.sh` | shell | 1.9 KB |
| [m10-auth/flap-eventA.pcap.gz](m10-auth/flap-eventA.pcap.gz) | `milestones/10-auth/flap-eventA.pcap.gz` | capture, gzip | 327.4 KB |
| [m10-auth/flap-eventB.pcap.gz](m10-auth/flap-eventB.pcap.gz) | `milestones/10-auth/flap-eventB.pcap.gz` | capture, gzip | 431.9 KB |
| [m10-auth/keyroll.pcap.gz](m10-auth/keyroll.pcap.gz) | `milestones/10-auth/keyroll.pcap.gz` | capture, gzip | 485.6 KB |
| [m10-auth/snap_engine.py](m10-auth/snap_engine.py) | `milestones/10-auth/snap_engine.py` | Python | 830 B |
| [m10-auth/snap_peer.sh](m10-auth/snap_peer.sh) | `milestones/10-auth/snap_peer.sh` | shell | 1.1 KB |
| [m10-auth/timeline-eventA.txt](m10-auth/timeline-eventA.txt) | `milestones/10-auth/timeline-eventA.txt` | text | 2.5 KB |
| [m10-auth/timeline-eventB.txt](m10-auth/timeline-eventB.txt) | `milestones/10-auth/timeline-eventB.txt` | text | 2.7 KB |
| [m10-auth/timeline.sh](m10-auth/timeline.sh) | `milestones/10-auth/timeline.sh` | shell | 1.1 KB |
