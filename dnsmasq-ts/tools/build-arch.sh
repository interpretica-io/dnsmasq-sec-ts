#!/bin/bash
# Cross-build strict-alignment "reality" binaries for dnsmasq-ts.
#
# The alignment findings (startup-align, ecs-align) are invisible on the x86-64 development host
# but real on dnsmasq's deployment architectures.  To prove that under QEMU we
# cross-build the *same* source tree for a strict-alignment 64-bit architecture
# with the alignment check turned into a hard trap
# (-fsanitize=alignment -fsanitize-undefined-trap-on-error): no sanitiser
# runtime is needed, the binary is static, and a misaligned access executes an
# illegal instruction (SIGILL) under qemu-<arch>-static.
#
# To attribute a trap to one finding we trap ONE translation unit at a time and
# leave the rest fixing-up:
#   dnsmasq-<arch>-base        every TU normal      -> control, never traps
#   dnsmasq-<arch>-trap-net    only network.c traps -> isolates startup-align
#   dnsmasq-<arch>-trap-edns   only edns0.c traps   -> isolates ecs-align
#
# Output: $WORK/arch/<arch>/dnsmasq-{base,trap-net,trap-edns}
# Gated on toolchain + qemu availability; absent tools are skipped (the arch
# reality test then TEST_SKIPs).  Idempotent.
#
# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
# Author: Maxim Menshikov <maxim.menshikov@interpretica.io>
set -euo pipefail

WORK="${WORK:-${HOME}/aob/dnsmasq-ts-build}"
DNSMASQ_SRC="${DNSMASQ_SRC:-${HOME}/aob/dnsmasq-src}"
TRAP="-fsanitize=alignment -fsanitize-undefined-trap-on-error"
BASEC='-Wall -W -O2 -DVERSION="UNKNOWN"'

# arch-tag : cross-cc : qemu-user binary.  The main OpenWrt deployment
# architectures (plus sparc64 as a strict-alignment control), both widths.
ARCHES=(
    "mips:mips-linux-gnu-gcc:qemu-mips-static"
    "mipsel:mipsel-linux-gnu-gcc:qemu-mipsel-static"
    "mips64:mips64-linux-gnuabi64-gcc:qemu-mips64-static"
    "mips64el:mips64el-linux-gnuabi64-gcc:qemu-mips64el-static"
    "aarch64:aarch64-linux-gnu-gcc:qemu-aarch64-static"
    "arm:arm-linux-gnueabihf-gcc:qemu-arm-static"
    "riscv64:riscv64-linux-gnu-gcc:qemu-riscv64-static"
    "sparc64:sparc64-linux-gnu-gcc:qemu-sparc64-static"
)

built_any=0
for entry in "${ARCHES[@]}"; do
    tag="${entry%%:*}"; rest="${entry#*:}"; cc="${rest%%:*}"; qemu="${rest##*:}"
    if ! command -v "${cc}" >/dev/null 2>&1; then
        echo "build-arch.sh: ${tag}: no ${cc}, skipping"; continue
    fi
    if ! command -v "${qemu}" >/dev/null 2>&1 && [ ! -x "/usr/bin/${qemu}" ]; then
        echo "build-arch.sh: ${tag}: no ${qemu}, skipping"; continue
    fi
    out="${WORK}/arch/${tag}"; mkdir -p "${out}"

    if [ -x "${out}/dnsmasq-trap-edns" ] && \
       [ -z "$(find "${DNSMASQ_SRC}/src" -newer "${out}/dnsmasq-trap-edns" -name '*.[ch]' -print -quit)" ]; then
        echo "build-arch.sh: ${tag}: up to date"; built_any=1; continue
    fi

    echo "build-arch.sh: ${tag}: building base + per-file trap builds"
    make -C "${DNSMASQ_SRC}" -s clean >/dev/null 2>&1 || true
    make -C "${DNSMASQ_SRC}" -s -j"$(nproc)" CC="${cc}" LDFLAGS="-static" >/dev/null 2>&1
    cp "${DNSMASQ_SRC}/src/dnsmasq" "${out}/dnsmasq-base"

    # trap only network.c (startup-align): recompile that object with the trap flags
    # (now newer than its .c, so `make` relinks without recompiling it plain).
    ( cd "${DNSMASQ_SRC}/src" && ${cc} ${BASEC} ${TRAP} -c network.c -o network.o )
    make -C "${DNSMASQ_SRC}" -s CC="${cc}" LDFLAGS="-static" >/dev/null 2>&1
    cp "${DNSMASQ_SRC}/src/dnsmasq" "${out}/dnsmasq-trap-net"
    ( cd "${DNSMASQ_SRC}/src" && ${cc} ${BASEC} -c network.c -o network.o )

    # trap only edns0.c (ecs-align)
    ( cd "${DNSMASQ_SRC}/src" && ${cc} ${BASEC} ${TRAP} -c edns0.c -o edns0.o )
    make -C "${DNSMASQ_SRC}" -s CC="${cc}" LDFLAGS="-static" >/dev/null 2>&1
    cp "${DNSMASQ_SRC}/src/dnsmasq" "${out}/dnsmasq-trap-edns"
    ( cd "${DNSMASQ_SRC}/src" && ${cc} ${BASEC} -c edns0.c -o edns0.o )

    echo "build-arch.sh: ${tag}: staged in ${out}"
    built_any=1
done

make -C "${DNSMASQ_SRC}" -s clean >/dev/null 2>&1 || true
[ "${built_any}" = 1 ] || echo "build-arch.sh: no strict-arch toolchain available (arch reality test will skip)"
exit 0
