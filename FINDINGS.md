# dnsmasq-ts — findings

Findings surfaced by the honest traffic-generation suite against OpenWrt
dnsmasq 2.93 + OpenWrt patches (branch `openwrt-2.93`), daemon built with
ASan+UBSan. Each finding is reproducible from the generator (seed + family +
index) or from the described input.

## startup-align — misaligned `union all_addr` access in `iface_check()` (UBSan)

- **Severity:** low. **64-bit-only** and **startup-only** (see below), so it
  is not remotely triggerable; a latent correctness/portability UB rather than
  an attack surface. It is real UB on x86-64 (UBSan-confirmed) and can fault on
  a 64-bit strict-alignment target when the address lands misaligned.
- **Arch scope (corrected):** the required alignment comes from the pointers
  *inside* `union all_addr`, so it is **8 bytes on 64-bit (LP64) only**. On
  32-bit MIPS/ARM pointers are 4 bytes, `union all_addr` needs only 4-byte
  alignment, and a 4-byte-aligned `sin_addr` satisfies it — **no bug on 32-bit
  OpenWrt targets**. The QEMU check confirmed this: the 32-bit `mips`
  trap-build does not fault; the fault is a 64-bit concern (`aarch64`,
  `mips64`, `sparc64`).
- **When it fires (corrected):** at **startup**, during local-address
  enumeration (`network.c:524/528` on the interface/address walk), *before any
  packet is received* — verified on x86-64: the UBSan line appears in the
  daemon's log immediately after "started", prior to any query. The earlier
  "every received packet" note was wrong; UBSan prints once per source
  location, which masked that it is a one-shot startup event.
- **Where:** `src/network.c:136`, in `iface_check()`:
  `tmp->addr.in.sin_addr.s_addr == addr->addr4.s_addr` — reading
  `addr->addr4` through a `union all_addr *`.
- **Why:** `union all_addr` contains pointers (`struct blockdata *`,
  `struct crec *`, …), so it requires **8-byte alignment**. Several callers
  pass a pointer cast from a 4-byte-aligned `sin_addr`/`sin6_addr`:
  - `src/network.c:524` `iface_check(AF_INET,  (union all_addr *)&addr->in.sin_addr, …)`
  - `src/network.c:528` `iface_check(AF_INET6, (union all_addr *)&addr->in6.sin6_addr, …)`
  - `src/dhcp.c:343`    `iface_check(AF_INET,  (union all_addr *)&iface_addr, …)`
  `&sin_addr` sits at offset 4 inside `struct sockaddr_in` (family 2 + port 2),
  so it is 4-byte but not 8-byte aligned. The cast and the subsequent member
  read are undefined behaviour.
- **UBSan report (x86-64):**
  `network.c:136:48: runtime error: member access within misaligned address
  0x… for type 'union all_addr', which requires 8 byte alignment`
- **Reached by:** local-address enumeration at daemon startup (one shot).
- **Fix direction:** do not reinterpret a bare `sin_addr` as a whole
  `union all_addr`. Either pass the address through a properly aligned
  `union all_addr` local (copy the 4/16 bytes in), or change `iface_check()`
  to take the concrete address type it actually reads for each family.
- **Regression:** tracked by `dns/dns_fuzz` (charted as `known_ub_f1`, counted
  but whitelisted so it does not mask other findings). A dedicated iteration
  that asserts this verdict (TRC `FAILED` while open → `PASSED` when fixed)
  is to be added.

## ecs-align — misaligned `struct subnet_opt` access in ECS parsing (UBSan)

- **Severity:** the serious one. **Remotely reachable by a single crafted
  query** and **confirmed to crash the daemon on a strict-alignment target**
  (see the QEMU proof below). Any client whose query carries an EDNS0 OPT with
  an `edns-client-subnet` option (code 8) reaches it on the normal
  receive/forward-decision path — no special dnsmasq config required (verified
  against the default self-answering config). Unlike startup-align it needs **only
  2-byte alignment**, so it bites 32-bit targets too.
- **Where:** `src/edns0.c:486`, in `check_source()`:
  `else if (((struct subnet_opt *)p)->source_netmask != 0)` — `p` is a raw
  `unsigned char *` into the packet, pointing at the ECS option body at an
  arbitrary byte offset; it is cast to `struct subnet_opt *` (which starts with
  `u16 family`, so requires 2-byte alignment) and a member is read.
- **Path:** `receive_query` → `add_edns0_config` → `add_source_addr`
  (default-config `else` branch) → `check_source(..., peer=NULL)`, which scans
  the OPT for an ECS option and, on the code-8 option, performs the misaligned
  cast. Fires only when the option body lands at an **odd address**, i.e. for
  roughly half of qname lengths — so a trivial length sweep guarantees a hit.
- **UBSan report (x86-64):**
  `edns0.c:486:38: runtime error: member access within misaligned address 0x…
  for type 'struct subnet_opt', which requires 2 byte alignment`
- **QEMU reality proof (headline): ecs-align is a remote crash on every main OpenWrt
  architecture.** This exact tree is cross-built, static, per target, with the
  alignment violation turned into a hard trap
  (`-fsanitize=alignment -fsanitize-undefined-trap-on-error`), run under
  `qemu-<arch>-static` in the default self-answer config, and sent a crafted
  ECS query (qname-length sweep → the option body lands at an odd offset). The
  x86-64 base build silently fixes the access up; the strict-arch build faults.
  Confirmed crash (SIGTRAP/SIGILL) on:

  | arch | width | ecs-align (remote ECS) | startup-align (startup) |
  |------|-------|-----------------|--------------|
  | mips (BE)   | 32 | **crash** | not a bug (4-byte align) |
  | mipsel (LE) | 32 | **crash** | not a bug |
  | arm (v7)    | 32 | **crash** | not a bug |
  | mips64 (BE) | 64 | **crash** | **crash** |
  | mips64el    | 64 | **crash** | no (addr landed aligned) |
  | aarch64     | 64 | **crash** | no (addr landed aligned) |
  | sparc64     | 64 | **crash** | no (addr landed aligned) |

  ecs-align reproduces on all seven; startup-align is 64-bit-only and address-layout-dependent,
  reproducing reliably on mips64. Lab harness: per-file trap builds via
  `~/aob/build-arch-trap.sh`, matrix via `~/aob/qemu-reality2.py`; in the suite
  this is `dns/dns_arch_reality` (built by `tools/build-arch.sh`).
- **Reached by:** `dns_fuzz` family `edns` (OPT RR, option code 8) —
  deterministic (seed `0xd1a5a5a5c0ffee11`); and by a hand-crafted ECS query
  with an odd-offset option body.
- **Fix direction:** do not cast the packet pointer to `struct subnet_opt`;
  read the fields via `GETSHORT`/byte reads, or `memcpy` into an aligned
  `struct subnet_opt` before access (the function already has an aligned
  `opt` local it could reuse).

## Finding class

startup-align and ecs-align are the same latent class: **a packet/address byte pointer cast to an
over-aligned struct, then a member read**. This is invisible on the x86-64 dev
host and only bites on dnsmasq's real deployment targets (OpenWrt MIPS/ARM),
which is exactly what makes it hard to catch without architecture-aware testing.
`dns/dns_fuzz` whitelists the whole misaligned-access class (charted per family
as `align_ub`) so the depth-hunt keeps looking for spatial/temporal memory bugs
(guarded by ASan), while this class is enumerated here. A sweep for sibling
cast sites and architecture-true regressions (running the binary under a
strict-alignment QEMU or with `-fno-sanitize-recover`) is the next step.

<!-- New findings appended below as the response-path, TCP and DHCP groups grow. -->
