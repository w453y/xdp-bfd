# Part 8: shipping it

Blog: [Building xdp-bfd, part 8](https://w453y.me/writing/xdp-bfd-8-shipping-it/) (2026-09-22, updated 2026-09-27)
On this branch: the support-matrix harness and two recorded arms, [support-matrix/](support-matrix/), was `tools/matrix/` (from `main` `b6a09c9`, 2026-09-18; moved here 2026-09-21)
Writeup: no section.

## Question

Can xdp-bfd be installed and run by someone else, without root, and on which kernels and FRR releases?

## Finding (on this branch)

[support-matrix/run-arm.sh](support-matrix/run-arm.sh) answers, for one distro, in order: does the native clang build the BPF object, does the engine build against that distro's gcc and libbpf, do the host suites pass, does a prebuilt object load, and does a session come up. The object is built once on a build host and the engine is built on the arm, which is how the package is shaped.

Two arms are recorded:

| Arm | Kernel | clang | Native BPF build | Prebuilt object | Session |
|---|---|---|---|---|---|
| [m1-debian12](support-matrix/m1-debian12.json) | 6.1.0-53 | 14.0.6 | fails: unsupported atomic operations in `src/xdp/sweep.h` | loads | up, native XDP via link |
| [m1c-debian12-backports](support-matrix/m1c-debian12-backports.json) | 6.12.95 | 14.0.6 | fails the same way | loads | up, native XDP via link |

[support-matrix/README.md](support-matrix/README.md) lists four ways the first run produced plausible but false rows, and the cluster details needed to rebuild the VMs.

## Finding (on main only)

| Blog claim | main |
|---|---|
| Debian, Ubuntu and Fedora packages; a dedicated user with four capabilities, not root | packaging in `b6a09c9`, PR #19 and #22 |
| Kernel support judged by whether the object loads; most 6.1 and later load, AlmaLinux 9 (5.14) loads, Debian 11 and Ubuntu 22.04 stock kernels do not | `b6a09c9`; later PR #35 |
| Built with clang 20 at first, clang 17 after a 32-bit atomic became 64-bit | later PR #35 |
| FRR: 13 releases plus master tested; 10.1.2 is the oldest that works; released FRR needs TCP for bfddp and passes about 58 sessions per connection | not recorded here; see [part 3](../03-results-frr-hardening/) and [part 4](../04-from-1-to-8192-sessions/) for the FRR bugs |
| VyOS hands sessions over with a blank local address; the engine now fills in the kernel's chosen source | not recorded here |
| `systemctl reload` and package upgrades hand over with `--pin` | PR #19, #22; did not work on a real install until PR #27, see [part 9](../09-real-hardware/) |
| README cut from 786 to 266 words, the rest moved to the wiki | the [wiki](https://github.com/w453y/xdp-bfd/wiki) |

## Where the series, the branch and main disagree

1. **clang and kernels.** The blog says the build needs clang 17. Both recorded arms run clang 14.0.6 and fail to build the object natively, which fits. `main`'s wiki (Requirements) still says clang 17 or later and Linux 6.1 or later. `main` PR #35 (`b1ff22c`, 2026-10-23), "load on 6.1 and 6.8 kernels with any supported clang", came after the blog; whether it changes the blog's kernel list (Ubuntu 22.04 stock failing) was not checked with a build here.
2. **Hitless reload.** The blog says reload and upgrade are hitless. Part 9 found neither worked on hardware.
3. **M9.** `m9-flood.md` sat in `tools/matrix/` but is a flood benchmark, not a matrix arm. It is now in [10-under-attack/vm-floods/](../10-under-attack/vm-floods/). `support-matrix/README.md` still calls the folder `tools/matrix/`.

## Scripts that do not run as committed

- [support-matrix/run-arm.sh](support-matrix/run-arm.sh) sets `SRC_ROOT` to two levels above itself, which on this branch is the branch root with no Makefile, so every build step fails. It needs a `main` checkout.

## Evidence

Folder README: [support-matrix/README.md](support-matrix/README.md)

4 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [support-matrix/README.md](support-matrix/README.md) | `tools/matrix/README.md` | notes | 3.1 KB |
| [support-matrix/m1-debian12.json](support-matrix/m1-debian12.json) | `tools/matrix/m1-debian12.json` | JSON | 1012 B |
| [support-matrix/m1c-debian12-backports.json](support-matrix/m1c-debian12-backports.json) | `tools/matrix/m1c-debian12-backports.json` | JSON | 1.0 KB |
| [support-matrix/run-arm.sh](support-matrix/run-arm.sh) | `tools/matrix/run-arm.sh` | shell | 7.1 KB |
