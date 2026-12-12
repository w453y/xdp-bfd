# Part 9: running it on real hardware

Blog: [Building xdp-bfd, part 9](https://w453y.me/writing/xdp-bfd-9-real-hardware/) (2026-09-30, updated 2026-10-01)
Milestone: m12 bare metal, [m12-bare-metal/](m12-bare-metal/), was `milestones/12-bare-metal` (recorded on this branch as `b4f5deb`, 2026-09-30, and later commits to 2026-10-03; fixes on main PR #23 to #28)
Writeup: no section. writeup.md section 7 still lists bare metal as future work.

This part covers m12's rig, ladder, three hardware-only bugs, the package, reply latency and the priority race. m12's flood and hostile-hour runs are in [part 10](../10-under-attack/).

## Question

Do the VM results hold on physical NICs with no hypervisor, at the session count the engine now ships for?

## Finding

- Rig: four machines on a dedicated switch. In m12's text, m1 runs the engine and FRR, m2 is the FRR peer with every session in software, m3 generates load, m4 only captures (switch mirror, NIC timestamps). i5-12500, Intel I210 with native XDP, Ubuntu 26.04, kernel 7.0. These m1-m4 are machine names, not milestones.
- Mesh: 1022 sessions, 40 of them at 3x10ms. Ladder scaled to 12 threads. L3 did nothing to either implementation; everything happened in L4.

| run | DUT | flaps | sessions |
|---|---|---|---|
| A1 | stock bfdd | 18,910 | 957 |
| B1 | engine as on the VMs (normal priority, dead-man 1 s) | 698 | 213 |
| B4a | with #24 and #25, unit priority 10 | 957 | 957, once each |
| B9 | `main` `fc32c4f` (#23 to #26), `SCHED_FIFO` 60 | 0 | 0 |

- Stock bfdd stalled for up to 2.5 s and kept flapping for 1625 more events after the stress stopped. In B9 the 3x10ms sessions' largest gap was 20.2 ms against 30.
- Three things the VMs hid:
  1. The dead-man gate tripped on a live engine: real-time load leaves normal tasks about one turn a second, gaps of 1.05 to 2.1 s. Default bound now 3 s (#25).
  2. A demanding session timed out its own answered Poll; three causes, all fixed (#24).
  3. The packaged unit ran the engine at `SCHED_FIFO` 10, below the priority-50 load, so 957 sessions dropped once each. Now 60 (#26).
- Also: control packets now go out as CS6 (#23).
- The package as installed: `systemctl reload` never worked (a process-name check) and an upgrade stopped the engine before installing. Fixed in #27; `dpkg -i` over a running 1024-session engine then handed over in 10 to 31 ms with 0 sessions down on the peer. The packaged engine ran the ladder with 0 flaps at about 2% of a core (B10).
- Reply latency: XDP builds a reply in about 1.5 us, but replies left the wire 118 us after the peer's packet at p50 and 248 us at p99 (B0; the blog rounds to 250). Interrupt moderation and C-states alone changed little; PCIe ASPM on the NIC link was the cause. ASPM off: 33 us. Detection is in milliseconds, so this does not move it.
- The priority race: a priority-99 hog against the engine at 60 gave 959 down events (R1). With a `SCHED_DEADLINE` reservation of 1 ms in 10 ms, 0 (R2); 0.2 ms in 10 ms was enough (R3). If the kernel refuses the reservation the engine logs why and stays at 60 (#28).

The blog and m12 agree on these numbers.

## Where the series, the branch and main disagree

1. **Part 8's hitless reload and upgrade.** The blog for part 8 says they work; this part shows they did not until #27.
2. **writeup.md section 7** and `03-results-frr-hardening/benchmarks/README.md` call the VM absolutes provisional until bare metal. This part is that run.
3. **Evidence m12's README does not name:** in `tools/`, `hwts.py` and `soak.sh`. Run B10 has analysis but no `runs/` folder; B12 has `runs/` and no analysis, and its log says "no engine" where the text says "with a data plane". C1, R1 to R6 and S1 have runs only. `lat-L0r` and `lat-L4-itr0-poll` are not in the latency table.
4. **Full captures.** m12's README says the full captures (4 to 6 million packets each) are kept offline. Only the four 10 s L4 extracts in `captures/` are on the branch.

## Scripts that do not run as committed

- [tools/run.sh](m12-bare-metal/tools/run.sh) writes to `tools/runs/`, not the sibling `runs/` folder the results are in.

## Evidence

Folder README: [m12-bare-metal/README.md](m12-bare-metal/README.md). The m12 README names the hostile-hour runs (`runs/H1` to `runs/H4`), `F-flood.txt`, `flood-hw.txt` and the flood scripts by their old relative paths; those files are now in [10-under-attack/m12-floods/](../10-under-attack/m12-floods/), with the same layout.

97 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m12-bare-metal/README.md](m12-bare-metal/README.md) | `milestones/12-bare-metal/README.md` | notes | 21.9 KB |
| [m12-bare-metal/analysis/A0-bfdd-idle.txt](m12-bare-metal/analysis/A0-bfdd-idle.txt) | `milestones/12-bare-metal/analysis/A0-bfdd-idle.txt` | text | 4.0 KB |
| [m12-bare-metal/analysis/A1-bfdd-ladder.txt](m12-bare-metal/analysis/A1-bfdd-ladder.txt) | `milestones/12-bare-metal/analysis/A1-bfdd-ladder.txt` | text | 8.9 KB |
| [m12-bare-metal/analysis/B0-xdp-idle.txt](m12-bare-metal/analysis/B0-xdp-idle.txt) | `milestones/12-bare-metal/analysis/B0-xdp-idle.txt` | text | 4.2 KB |
| [m12-bare-metal/analysis/B1-xdp-ladder.txt](m12-bare-metal/analysis/B1-xdp-ladder.txt) | `milestones/12-bare-metal/analysis/B1-xdp-ladder.txt` | text | 5.8 KB |
| [m12-bare-metal/analysis/B10-packaged-ladder.txt](m12-bare-metal/analysis/B10-packaged-ladder.txt) | `milestones/12-bare-metal/analysis/B10-packaged-ladder.txt` | text | 4.0 KB |
| [m12-bare-metal/analysis/B2-xdp-nodeadman-ladder.txt](m12-bare-metal/analysis/B2-xdp-nodeadman-ladder.txt) | `milestones/12-bare-metal/analysis/B2-xdp-nodeadman-ladder.txt` | text | 5.9 KB |
| [m12-bare-metal/analysis/B3-xdp-deadman2s-ladder.txt](m12-bare-metal/analysis/B3-xdp-deadman2s-ladder.txt) | `milestones/12-bare-metal/analysis/B3-xdp-deadman2s-ladder.txt` | text | 6.0 KB |
| [m12-bare-metal/analysis/B4a-xdp-fifo10-ladder.txt](m12-bare-metal/analysis/B4a-xdp-fifo10-ladder.txt) | `milestones/12-bare-metal/analysis/B4a-xdp-fifo10-ladder.txt` | text | 5.8 KB |
| [m12-bare-metal/analysis/B4b-xdp-fifo51-ladder.txt](m12-bare-metal/analysis/B4b-xdp-fifo51-ladder.txt) | `milestones/12-bare-metal/analysis/B4b-xdp-fifo51-ladder.txt` | text | 4.1 KB |
| [m12-bare-metal/analysis/B4c-xdp-fifo60-ladder.txt](m12-bare-metal/analysis/B4c-xdp-fifo60-ladder.txt) | `milestones/12-bare-metal/analysis/B4c-xdp-fifo60-ladder.txt` | text | 4.1 KB |
| [m12-bare-metal/analysis/B5-xdp-demandfix-2s-ladder.txt](m12-bare-metal/analysis/B5-xdp-demandfix-2s-ladder.txt) | `milestones/12-bare-metal/analysis/B5-xdp-demandfix-2s-ladder.txt` | text | 5.8 KB |
| [m12-bare-metal/analysis/B6-xdp-demandfix2-2s-ladder.txt](m12-bare-metal/analysis/B6-xdp-demandfix2-2s-ladder.txt) | `milestones/12-bare-metal/analysis/B6-xdp-demandfix2-2s-ladder.txt` | text | 5.7 KB |
| [m12-bare-metal/analysis/B7-xdp-demandfix3-2s-ladder.txt](m12-bare-metal/analysis/B7-xdp-demandfix3-2s-ladder.txt) | `milestones/12-bare-metal/analysis/B7-xdp-demandfix3-2s-ladder.txt` | text | 5.4 KB |
| [m12-bare-metal/analysis/B9-main-fc32c4f-fifo60-ladder.txt](m12-bare-metal/analysis/B9-main-fc32c4f-fifo60-ladder.txt) | `milestones/12-bare-metal/analysis/B9-main-fc32c4f-fifo60-ladder.txt` | text | 4.1 KB |
| [m12-bare-metal/analysis/latency.txt](m12-bare-metal/analysis/latency.txt) | `milestones/12-bare-metal/analysis/latency.txt` | text | 4.6 KB |
| [m12-bare-metal/captures/A1-bfdd-ladder-L4-10s.pcap.gz](m12-bare-metal/captures/A1-bfdd-ladder-L4-10s.pcap.gz) | `milestones/12-bare-metal/captures/A1-bfdd-ladder-L4-10s.pcap.gz` | capture, gzip | 3.2 MB |
| [m12-bare-metal/captures/B1-xdp-ladder-L4-10s.pcap.gz](m12-bare-metal/captures/B1-xdp-ladder-L4-10s.pcap.gz) | `milestones/12-bare-metal/captures/B1-xdp-ladder-L4-10s.pcap.gz` | capture, gzip | 4.4 MB |
| [m12-bare-metal/captures/B4a-xdp-fifo10-ladder-L4-10s.pcap.gz](m12-bare-metal/captures/B4a-xdp-fifo10-ladder-L4-10s.pcap.gz) | `milestones/12-bare-metal/captures/B4a-xdp-fifo10-ladder-L4-10s.pcap.gz` | capture, gzip | 1.5 MB |
| [m12-bare-metal/captures/B9-main-fc32c4f-fifo60-ladder-L4-10s.pcap.gz](m12-bare-metal/captures/B9-main-fc32c4f-fifo60-ladder-L4-10s.pcap.gz) | `milestones/12-bare-metal/captures/B9-main-fc32c4f-fifo60-ladder-L4-10s.pcap.gz` | capture, gzip | 4.5 MB |
| [m12-bare-metal/runs/A0-bfdd-idle/log](m12-bare-metal/runs/A0-bfdd-idle/log) | `milestones/12-bare-metal/runs/A0-bfdd-idle/log` | log | 326 B |
| [m12-bare-metal/runs/A1-bfdd-ladder/log](m12-bare-metal/runs/A1-bfdd-ladder/log) | `milestones/12-bare-metal/runs/A1-bfdd-ladder/log` | log | 446 B |
| [m12-bare-metal/runs/A1-bfdd-ladder/stress-L3.txt](m12-bare-metal/runs/A1-bfdd-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/A1-bfdd-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/A1-bfdd-ladder/stress-L4.txt](m12-bare-metal/runs/A1-bfdd-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/A1-bfdd-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B0-xdp-idle/log](m12-bare-metal/runs/B0-xdp-idle/log) | `milestones/12-bare-metal/runs/B0-xdp-idle/log` | log | 492 B |
| [m12-bare-metal/runs/B1-xdp-ladder/log](m12-bare-metal/runs/B1-xdp-ladder/log) | `milestones/12-bare-metal/runs/B1-xdp-ladder/log` | log | 612 B |
| [m12-bare-metal/runs/B1-xdp-ladder/stress-L3.txt](m12-bare-metal/runs/B1-xdp-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B1-xdp-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B1-xdp-ladder/stress-L4.txt](m12-bare-metal/runs/B1-xdp-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B1-xdp-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B12-lab-combined/log](m12-bare-metal/runs/B12-lab-combined/log) | `milestones/12-bare-metal/runs/B12-lab-combined/log` | log | 351 B |
| [m12-bare-metal/runs/B12-lab-combined/stress-L3.txt](m12-bare-metal/runs/B12-lab-combined/stress-L3.txt) | `milestones/12-bare-metal/runs/B12-lab-combined/stress-L3.txt` | text | 601 B |
| [m12-bare-metal/runs/B12-lab-combined/stress-L4.txt](m12-bare-metal/runs/B12-lab-combined/stress-L4.txt) | `milestones/12-bare-metal/runs/B12-lab-combined/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/B2-xdp-nodeadman-ladder/log](m12-bare-metal/runs/B2-xdp-nodeadman-ladder/log) | `milestones/12-bare-metal/runs/B2-xdp-nodeadman-ladder/log` | log | 635 B |
| [m12-bare-metal/runs/B2-xdp-nodeadman-ladder/stress-L3.txt](m12-bare-metal/runs/B2-xdp-nodeadman-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B2-xdp-nodeadman-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B2-xdp-nodeadman-ladder/stress-L4.txt](m12-bare-metal/runs/B2-xdp-nodeadman-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B2-xdp-nodeadman-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B3-xdp-deadman2s-ladder/log](m12-bare-metal/runs/B3-xdp-deadman2s-ladder/log) | `milestones/12-bare-metal/runs/B3-xdp-deadman2s-ladder/log` | log | 641 B |
| [m12-bare-metal/runs/B3-xdp-deadman2s-ladder/stress-L3.txt](m12-bare-metal/runs/B3-xdp-deadman2s-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B3-xdp-deadman2s-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B3-xdp-deadman2s-ladder/stress-L4.txt](m12-bare-metal/runs/B3-xdp-deadman2s-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B3-xdp-deadman2s-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B4a-xdp-fifo10-ladder/log](m12-bare-metal/runs/B4a-xdp-fifo10-ladder/log) | `milestones/12-bare-metal/runs/B4a-xdp-fifo10-ladder/log` | log | 620 B |
| [m12-bare-metal/runs/B4a-xdp-fifo10-ladder/stress-L3.txt](m12-bare-metal/runs/B4a-xdp-fifo10-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B4a-xdp-fifo10-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B4a-xdp-fifo10-ladder/stress-L4.txt](m12-bare-metal/runs/B4a-xdp-fifo10-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B4a-xdp-fifo10-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B4b-xdp-fifo51-ladder/log](m12-bare-metal/runs/B4b-xdp-fifo51-ladder/log) | `milestones/12-bare-metal/runs/B4b-xdp-fifo51-ladder/log` | log | 616 B |
| [m12-bare-metal/runs/B4b-xdp-fifo51-ladder/stress-L3.txt](m12-bare-metal/runs/B4b-xdp-fifo51-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B4b-xdp-fifo51-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B4b-xdp-fifo51-ladder/stress-L4.txt](m12-bare-metal/runs/B4b-xdp-fifo51-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B4b-xdp-fifo51-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B4c-xdp-fifo60-ladder/log](m12-bare-metal/runs/B4c-xdp-fifo60-ladder/log) | `milestones/12-bare-metal/runs/B4c-xdp-fifo60-ladder/log` | log | 616 B |
| [m12-bare-metal/runs/B4c-xdp-fifo60-ladder/stress-L3.txt](m12-bare-metal/runs/B4c-xdp-fifo60-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B4c-xdp-fifo60-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B4c-xdp-fifo60-ladder/stress-L4.txt](m12-bare-metal/runs/B4c-xdp-fifo60-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B4c-xdp-fifo60-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/log](m12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/log) | `milestones/12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/log` | log | 642 B |
| [m12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/stress-L3.txt](m12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/stress-L4.txt](m12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B5-xdp-demandfix-2s-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/log](m12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/log) | `milestones/12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/log` | log | 643 B |
| [m12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/stress-L3.txt](m12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/stress-L4.txt](m12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B6-xdp-demandfix2-2s-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/log](m12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/log) | `milestones/12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/log` | log | 645 B |
| [m12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/stress-L3.txt](m12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/stress-L4.txt](m12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B7-xdp-demandfix3-2s-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/log](m12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/log) | `milestones/12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/log` | log | 624 B |
| [m12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/stress-L3.txt](m12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/stress-L3.txt` | text | 593 B |
| [m12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/stress-L4.txt](m12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/B9-main-fc32c4f-fifo60-ladder/stress-L4.txt` | text | 555 B |
| [m12-bare-metal/runs/C1-deadline-prio99-floodD/log](m12-bare-metal/runs/C1-deadline-prio99-floodD/log) | `milestones/12-bare-metal/runs/C1-deadline-prio99-floodD/log` | log | 590 B |
| [m12-bare-metal/runs/C1-deadline-prio99-floodD/stress-L4.txt](m12-bare-metal/runs/C1-deadline-prio99-floodD/stress-L4.txt) | `milestones/12-bare-metal/runs/C1-deadline-prio99-floodD/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/R1-fifo60-vs-prio99/log](m12-bare-metal/runs/R1-fifo60-vs-prio99/log) | `milestones/12-bare-metal/runs/R1-fifo60-vs-prio99/log` | log | 555 B |
| [m12-bare-metal/runs/R1-fifo60-vs-prio99/stress-L4.txt](m12-bare-metal/runs/R1-fifo60-vs-prio99/stress-L4.txt) | `milestones/12-bare-metal/runs/R1-fifo60-vs-prio99/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/R2-deadline-1of10-vs-prio99/log](m12-bare-metal/runs/R2-deadline-1of10-vs-prio99/log) | `milestones/12-bare-metal/runs/R2-deadline-1of10-vs-prio99/log` | log | 563 B |
| [m12-bare-metal/runs/R2-deadline-1of10-vs-prio99/stress-L4.txt](m12-bare-metal/runs/R2-deadline-1of10-vs-prio99/stress-L4.txt) | `milestones/12-bare-metal/runs/R2-deadline-1of10-vs-prio99/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/R3-deadline-02of10-vs-prio99/log](m12-bare-metal/runs/R3-deadline-02of10-vs-prio99/log) | `milestones/12-bare-metal/runs/R3-deadline-02of10-vs-prio99/log` | log | 564 B |
| [m12-bare-metal/runs/R3-deadline-02of10-vs-prio99/stress-L4.txt](m12-bare-metal/runs/R3-deadline-02of10-vs-prio99/stress-L4.txt) | `milestones/12-bare-metal/runs/R3-deadline-02of10-vs-prio99/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/R4-deadline-005of10-vs-prio99/log](m12-bare-metal/runs/R4-deadline-005of10-vs-prio99/log) | `milestones/12-bare-metal/runs/R4-deadline-005of10-vs-prio99/log` | log | 565 B |
| [m12-bare-metal/runs/R4-deadline-005of10-vs-prio99/stress-L4.txt](m12-bare-metal/runs/R4-deadline-005of10-vs-prio99/stress-L4.txt) | `milestones/12-bare-metal/runs/R4-deadline-005of10-vs-prio99/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/R5-deadline-1of10-ladder/log](m12-bare-metal/runs/R5-deadline-1of10-ladder/log) | `milestones/12-bare-metal/runs/R5-deadline-1of10-ladder/log` | log | 618 B |
| [m12-bare-metal/runs/R5-deadline-1of10-ladder/stress-L3.txt](m12-bare-metal/runs/R5-deadline-1of10-ladder/stress-L3.txt) | `milestones/12-bare-metal/runs/R5-deadline-1of10-ladder/stress-L3.txt` | text | 601 B |
| [m12-bare-metal/runs/R5-deadline-1of10-ladder/stress-L4.txt](m12-bare-metal/runs/R5-deadline-1of10-ladder/stress-L4.txt) | `milestones/12-bare-metal/runs/R5-deadline-1of10-ladder/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/R6-packaged-deadline-vs-prio99/log](m12-bare-metal/runs/R6-packaged-deadline-vs-prio99/log) | `milestones/12-bare-metal/runs/R6-packaged-deadline-vs-prio99/log` | log | 595 B |
| [m12-bare-metal/runs/R6-packaged-deadline-vs-prio99/stress-L4.txt](m12-bare-metal/runs/R6-packaged-deadline-vs-prio99/stress-L4.txt) | `milestones/12-bare-metal/runs/R6-packaged-deadline-vs-prio99/stress-L4.txt` | text | 563 B |
| [m12-bare-metal/runs/S1-soak-main-5b8e73f/log](m12-bare-metal/runs/S1-soak-main-5b8e73f/log) | `milestones/12-bare-metal/runs/S1-soak-main-5b8e73f/log` | log | 6.0 KB |
| [m12-bare-metal/runs/lat-L0-default/log](m12-bare-metal/runs/lat-L0-default/log) | `milestones/12-bare-metal/runs/lat-L0-default/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L0r-default-after/log](m12-bare-metal/runs/lat-L0r-default-after/log) | `milestones/12-bare-metal/runs/lat-L0r-default-after/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L1-itr0/log](m12-bare-metal/runs/lat-L1-itr0/log) | `milestones/12-bare-metal/runs/lat-L1-itr0/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L2-c1e/log](m12-bare-metal/runs/lat-L2-c1e/log) | `milestones/12-bare-metal/runs/lat-L2-c1e/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L3-itr0-c1e/log](m12-bare-metal/runs/lat-L3-itr0-c1e/log) | `milestones/12-bare-metal/runs/lat-L3-itr0-c1e/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L4-itr0-poll/log](m12-bare-metal/runs/lat-L4-itr0-poll/log) | `milestones/12-bare-metal/runs/lat-L4-itr0-poll/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L5r-aspmoff/log](m12-bare-metal/runs/lat-L5r-aspmoff/log) | `milestones/12-bare-metal/runs/lat-L5r-aspmoff/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L6r-aspmoff-itr0/log](m12-bare-metal/runs/lat-L6r-aspmoff-itr0/log) | `milestones/12-bare-metal/runs/lat-L6r-aspmoff-itr0/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L7r-aspmoff-c1e/log](m12-bare-metal/runs/lat-L7r-aspmoff-c1e/log) | `milestones/12-bare-metal/runs/lat-L7r-aspmoff-c1e/log` | log | 1.5 KB |
| [m12-bare-metal/runs/lat-L8r-aspmoff-itr0-c1e/log](m12-bare-metal/runs/lat-L8r-aspmoff-itr0-c1e/log) | `milestones/12-bare-metal/runs/lat-L8r-aspmoff-itr0-c1e/log` | log | 1.5 KB |
| [m12-bare-metal/tools/bfdcap.py](m12-bare-metal/tools/bfdcap.py) | `milestones/12-bare-metal/tools/bfdcap.py` | Python | 6.8 KB |
| [m12-bare-metal/tools/classmap.json](m12-bare-metal/tools/classmap.json) | `milestones/12-bare-metal/tools/classmap.json` | JSON | 37.8 KB |
| [m12-bare-metal/tools/flaps.py](m12-bare-metal/tools/flaps.py) | `milestones/12-bare-metal/tools/flaps.py` | Python | 3.0 KB |
| [m12-bare-metal/tools/hwts.py](m12-bare-metal/tools/hwts.py) | `milestones/12-bare-metal/tools/hwts.py` | Python | 623 B |
| [m12-bare-metal/tools/icmplat.py](m12-bare-metal/tools/icmplat.py) | `milestones/12-bare-metal/tools/icmplat.py` | Python | 912 B |
| [m12-bare-metal/tools/icmpsplit.py](m12-bare-metal/tools/icmpsplit.py) | `milestones/12-bare-metal/tools/icmpsplit.py` | Python | 1005 B |
| [m12-bare-metal/tools/lat.sh](m12-bare-metal/tools/lat.sh) | `milestones/12-bare-metal/tools/lat.sh` | shell | 2.2 KB |
| [m12-bare-metal/tools/mode_a.sh](m12-bare-metal/tools/mode_a.sh) | `milestones/12-bare-metal/tools/mode_a.sh` | shell | 567 B |
| [m12-bare-metal/tools/mode_b.sh](m12-bare-metal/tools/mode_b.sh) | `milestones/12-bare-metal/tools/mode_b.sh` | shell | 1.1 KB |
| [m12-bare-metal/tools/run.sh](m12-bare-metal/tools/run.sh) | `milestones/12-bare-metal/tools/run.sh` | shell | 2.5 KB |
| [m12-bare-metal/tools/rxts.py](m12-bare-metal/tools/rxts.py) | `milestones/12-bare-metal/tools/rxts.py` | Python | 1.5 KB |
| [m12-bare-metal/tools/soak.sh](m12-bare-metal/tools/soak.sh) | `milestones/12-bare-metal/tools/soak.sh` | shell | 1.0 KB |
| [m12-bare-metal/tools/turn.sh](m12-bare-metal/tools/turn.sh) | `milestones/12-bare-metal/tools/turn.sh` | shell | 589 B |
