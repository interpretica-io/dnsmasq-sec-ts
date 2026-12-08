#!/bin/bash
# Build the dnsmasq binary under test for dnsmasq-ts.
#
# Produces $WORK/dnsmasq-asan: the real OpenWrt dnsmasq 2.93 + patches
# (branch openwrt-2.93 of $DNSMASQ_SRC), compiled with ASan+UBSan and DNSSEC
# so that a memory error committed while parsing crafted/random traffic is
# reported (and a hard fault kills the job).  Idempotent: it rebuilds only
# when the binary is missing or older than the newest source file.
#
# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
# Author: Maxim Menshikov <maxim.menshikov@interpretica.io>
set -euo pipefail

WORK="${WORK:-${HOME}/aob/dnsmasq-ts-build}"
DNSMASQ_SRC="${DNSMASQ_SRC:-${HOME}/aob/dnsmasq-src}"
OUT="${WORK}/dnsmasq-asan"

mkdir -p "${WORK}"

# Stage the helper senders (DHCP/TFTP fuzz) next to the binary so a test can
# find them under $WORK regardless of where the suite source lives on the
# agent.  Done unconditionally (cheap) before the up-to-date short-circuit.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
cp -f "${SELF_DIR}"/*_send.py "${WORK}/" 2>/dev/null || true

if [ ! -d "${DNSMASQ_SRC}/src" ]; then
    echo "build.sh: dnsmasq source not found at ${DNSMASQ_SRC}" >&2
    exit 1
fi

# up to date?  (binary newer than every source file)
if [ -x "${OUT}" ] && \
   [ -z "$(find "${DNSMASQ_SRC}/src" -newer "${OUT}" -name '*.[ch]' -print -quit)" ]; then
    echo "build.sh: ${OUT} is up to date"
    "${OUT}" --version 2>&1 | sed -n '1,2p' || true
    exit 0
fi

echo "build.sh: building dnsmasq-asan from ${DNSMASQ_SRC}"
make -C "${DNSMASQ_SRC}" -s clean >/dev/null 2>&1 || true
make -C "${DNSMASQ_SRC}" -s -j"$(nproc)" \
    COPTS="-DHAVE_DNSSEC" \
    CFLAGS="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fsanitize-recover=all" \
    LDFLAGS="-fsanitize=address,undefined"

cp "${DNSMASQ_SRC}/src/dnsmasq" "${OUT}"
echo "build.sh: staged ${OUT}"
"${OUT}" --version 2>&1 | sed -n '1,2p' || true
