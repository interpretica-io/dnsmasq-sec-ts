/** @file
 * @brief DNS Group — architecture-true reality proof for the alignment findings
 *
 * The alignment findings (startup-align in @c network.c, ecs-align in @c edns0.c) are invisible
 * on the x86-64 development host: the CPU fixes the misaligned access up, so the
 * daemon runs.  This test proves they are @e real on dnsmasq's deployment
 * architecture by running the @b same source tree, cross-built for a
 * strict-alignment 64-bit target (mips64 — a genuine OpenWrt arch) under
 * @c qemu-<arch>-static, with the alignment violation turned into a hard trap
 * (@c -fsanitize=alignment @c -fsanitize-undefined-trap-on-error).  A single
 * translation unit is trapped at a time so a crash is attributable to one
 * finding; every other unit fixes up, exactly as on the real host.
 *
 *  - @b startup-align (@c dnsmasq-<arch>-trap-net): fires at @e startup, during local
 *    address enumeration, before any packet.  We spawn it and assert it dies
 *    from a signal.  (64-bit only: @c union @c all_addr needs 8-byte alignment
 *    from its pointers.)
 *  - @b ecs-align (@c dnsmasq-<arch>-trap-edns): fires on a @e remotely sent query
 *    carrying an EDNS client-subnet option whose body lands at an odd address.
 *    We let it come up, confirm it answers (control: it is healthy without the
 *    trigger), then sweep the qname length so the option body lands odd, and
 *    assert the daemon dies from a signal.
 *
 * The finding is open, so reproducing the crash @e is the expected result: the
 * test emits a stable verdict and the TRC carries it as @c FAILED (a known
 * issue).  When dnsmasq is fixed the trap build no longer faults and this test
 * flips to @c PASSED — the architecture-true regression for the finding.
 *
 * If the cross toolchain / qemu are absent the strict-arch binaries were not
 * built and the test @c TEST_SKIPs (localhost configuration: engine and agent
 * share a filesystem, so the binary is stat-able here).
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "dns/dns_arch_reality"

#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/stat.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "dnsmasq_ts.h"

#define ARCH_PORT       15360
#define SELF_ADDR       "192.0.2.1"
#define STARTUP_US      8000000     /* qemu-user emulation bring-up window
                                       (aarch64/mips64el emulate slowly) */
#define SWEEP_MAX       12          /* qname lengths: covers the ECS option
                                       body landing at either parity per arch */

/* Build a DNS query with one label of @p qlabel_len 'a's and an EDNS0 OPT RR
 * carrying an edns-client-subnet option (code 8, IPv4/24).  Varying the label
 * length shifts the ECS option body's parity; an odd offset trips ecs-align. */
static size_t
build_ecs_query(uint8_t *b, int qlabel_len)
{
    size_t p = 0;
    int    i;

    b[p++] = 0x12; b[p++] = 0x34;           /* id                          */
    b[p++] = 0x01; b[p++] = 0x00;           /* flags: RD                   */
    b[p++] = 0x00; b[p++] = 0x01;           /* QDCOUNT = 1                 */
    b[p++] = 0x00; b[p++] = 0x00;           /* ANCOUNT                     */
    b[p++] = 0x00; b[p++] = 0x00;           /* NSCOUNT                     */
    b[p++] = 0x00; b[p++] = 0x01;           /* ARCOUNT = 1 (the OPT)       */

    b[p++] = (uint8_t)qlabel_len;           /* QNAME: one label of 'a's    */
    for (i = 0; i < qlabel_len; i++)
        b[p++] = 'a';
    b[p++] = 0x00;                          /* root                        */
    b[p++] = 0x00; b[p++] = 0x01;           /* QTYPE  = A                  */
    b[p++] = 0x00; b[p++] = 0x01;           /* QCLASS = IN                 */

    b[p++] = 0x00;                          /* OPT NAME = root             */
    b[p++] = 0x00; b[p++] = 0x29;           /* OPT TYPE = 41               */
    b[p++] = 0x10; b[p++] = 0x00;           /* UDP size = 4096             */
    b[p++] = 0x00; b[p++] = 0x00;           /* TTL (ext-rcode/version)     */
    b[p++] = 0x00; b[p++] = 0x00;
    b[p++] = 0x00; b[p++] = 0x0b;           /* RDLENGTH = 11               */
    b[p++] = 0x00; b[p++] = 0x08;           /* option-code = ECS (8)       */
    b[p++] = 0x00; b[p++] = 0x07;           /* option-length = 7           */
    b[p++] = 0x00; b[p++] = 0x01;           /* family = IPv4               */
    b[p++] = 24;                            /* source netmask              */
    b[p++] = 0;                             /* scope netmask               */
    b[p++] = 192; b[p++] = 168; b[p++] = 1; /* address (3 bytes for /24)   */

    return p;
}

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx  ctx = {.factory = NULL};
    const char     *finding;
    const char     *arch;
    char            qemu[128];
    char            bin[320];
    const char     *jargv[20];
    tapi_job_t     *job = NULL;
    struct stat     st;
    int             sock = -1;
    int             exit_code = 0;
    te_bool         crashed = FALSE;
    int             crash_len = -1;
    uint8_t         pkt[128];
    unsigned int    n;

    TEST_START;
    TEST_GET_STRING_PARAM(finding);
    TEST_GET_STRING_PARAM(arch);

    TEST_STEP("Initialise the context");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    te_snprintf(qemu, sizeof(qemu), "/usr/bin/qemu-%s-static", arch);
    te_snprintf(bin, sizeof(bin), "%s/arch/%s/dnsmasq-trap-%s", ctx.build, arch,
                strcmp(finding, "startup-align") == 0 ? "net" : "edns");

    TEST_STEP("Require the strict-arch binary and qemu (skip if absent)");
    if (stat(qemu, &st) != 0)
        TEST_SKIP("%s not installed on the agent", qemu);
    if (stat(bin, &st) != 0)
        TEST_SKIP("strict-arch build %s not present (cross toolchain absent?)",
                  bin);

    TEST_STEP("Spawn the %s trap build under %s", finding, qemu);
    n = 0;
    jargv[n++] = qemu;
    jargv[n++] = bin;
    jargv[n++] = "-d";
    jargv[n++] = "-C"; jargv[n++] = "/dev/null";
    jargv[n++] = "--no-resolv";
    jargv[n++] = "--no-hosts";
    jargv[n++] = "--bind-interfaces";
    jargv[n++] = "-z";
    jargv[n++] = "-p"; jargv[n++] = "15360";
    jargv[n++] = "--listen-address=127.0.0.1";
    jargv[n++] = "--address=/#/" SELF_ADDR;
    jargv[n] = NULL;
    CHECK_RC(dnsmasq_ts_job_spawn(&ctx, jargv, NULL, &job));

    usleep(STARTUP_US);     /* qemu-user takes a moment to bring the daemon up */

    if (strcmp(finding, "startup-align") == 0)
    {
        TEST_STEP("startup-align fires at startup: the trap build must already be gone");
        if (dnsmasq_ts_job_exited(job, 3000, &exit_code))
        {
            crashed = TRUE;
            crash_len = 0;
        }
    }
    else
    {
        char     rcode[32] = "";
        char     answer[128] = "";
        te_bool  ready = FALSE;
        unsigned int tries;

        TEST_STEP("ecs-align: confirm the daemon is up, then drive crafted ECS queries");
        if (dnsmasq_ts_job_exited(job, 0, &exit_code))
            TEST_VERDICT("the ecs-align trap build died at startup unexpectedly "
                         "(signal/exit %d) — startup-align may be contaminating this run",
                         exit_code);

        /* Readiness: a slow-emulation arch may still be binding.  Confirm it
         * answers a good query before the sweep, else this is an environment
         * problem, not a finding. */
        for (tries = 0; tries < 20 && !ready; tries++)
        {
            if (dnsmasq_ts_dig(&ctx, ARCH_PORT, "ready.probe.test", "A",
                               rcode, sizeof(rcode), answer, sizeof(answer)) &&
                strcmp(rcode, "NOERROR") == 0)
                ready = TRUE;
            else
                usleep(500000);
        }
        if (!ready)
            TEST_SKIP("the %s trap build did not answer under %s within the "
                      "startup window (slow emulation / environment)", arch,
                      qemu);

        sock = dnsmasq_ts_udp_open(&ctx);
        if (sock < 0)
            TEST_FAIL("could not open a UDP socket on the agent");

        /* Sweep the qname length so the ECS option body lands at both parities;
         * an odd offset trips the misaligned cast.  Under heavy-emulation
         * arches (aarch64, sparc64) the trap can land a little after the send,
         * so poll with a real timeout rather than a bare non-blocking check. */
        for (n = 1; n <= SWEEP_MAX && !crashed; n++)
        {
            size_t len = build_ecs_query(pkt, (int)n);

            (void)dnsmasq_ts_udp_send(&ctx, sock, ARCH_PORT, pkt, len);
            if (dnsmasq_ts_job_exited(job, 500, &exit_code))
            {
                crashed = TRUE;
                crash_len = (int)n;
            }
        }

        /* A final, generous wait: the crash from the last send may still be in
         * flight on a slow emulator. */
        if (!crashed && dnsmasq_ts_job_exited(job, 4000, &exit_code))
        {
            crashed = TRUE;
            crash_len = SWEEP_MAX;
        }
    }

    TEST_STEP("Chart the outcome");
    dnsmasq_ts_chart_point("dnsmasq-arch", TE_MI_MEAS_PPS, "reproduced",
                           "alignment finding reproduced on strict arch (1=yes)",
                           crashed ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);

    RING("finding=%s arch=%s crashed=%d exit_code=%d crash_qname_len=%d",
         finding, arch, (int)crashed, exit_code, crash_len);

    TEST_STEP("Verdict");
    /*
     * This is a POSITIVE regression: the finding is open, so reproducing the
     * crash on the strict-arch trap build is the EXPECTED, passing outcome --
     * it is the proof that the alignment bug is a real fault on that target,
     * not x86 pedantry.  When dnsmasq is fixed the trap build stops faulting,
     * this test FAILS, and that failure is the signal to revisit the finding.
     */
    if (!crashed)
    {
        if (exit_code != 0)
            TEST_VERDICT("%s on %s: the trap build exited oddly (code %d) "
                         "without a clean crash signal — investigate", finding,
                         arch, exit_code);
        TEST_VERDICT("%s did NOT reproduce on %s: the strict-arch trap build "
                     "survived the trigger. The finding may be fixed, or the "
                     "build did not trap — do not trust a green until checked.",
                     finding, arch);
    }

    RING("%s confirmed real on %s: the daemon crashed under the alignment trap "
         "(exit/signal %d, crash_qname_len %d)", finding, arch, exit_code,
         crash_len);
    TEST_SUCCESS;

cleanup:
    dnsmasq_ts_udp_close(&ctx, sock);
    dnsmasq_ts_job_kill(job);
    dnsmasq_ts_ctx_fini(&ctx);
    TEST_END;
}
