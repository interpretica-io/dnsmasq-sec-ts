/** @file
 * @brief DNS Group — corner-case traffic generation against the real daemon
 *
 * Generates a large, deterministic stream of DNS messages of one corner-case
 * @e family (random bytes, label/name boundaries, compression-pointer loops,
 * lying header counts, EDNS OPT variants, multiple questions, truncated
 * packets) and fires them at the real dnsmasq (ASan+UBSan) over UDP.  The
 * oracle is the sanitiser plus liveness: after each batch the test checks that
 * no ASan/UBSan report was emitted and that the daemon is still alive and
 * still answering a known-good query.  A report or a death is a finding, and
 * because generation is deterministic (seed + family + index) it replays.
 *
 * One iteration per family (a Tester @c <arg>), so the suite sweeps every
 * family on every run.  This exercises the request-parse path; the response
 * path is fuzzed separately with a controlled upstream.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "dns/dns_fuzz"

#include <string.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "dnsmasq_ts.h"
#include "dnsmasq_dnsgen.h"

#define FUZZ_PORT       15354
#define SELF_ADDR       "192.0.2.1"
#define FUZZ_SEED       0xD1A5A5A5C0FFEE11ULL
#define BATCH           256
#define MSG_CAP         65536

/*
 * Known, separately-tracked UBSan class: dnsmasq casts a packet/address byte
 * pointer to an over-aligned struct and reads a member (startup-align iface_check() in
 * network.c, ecs-align check_source() ECS parse in edns0.c, and likely siblings).
 * Benign on x86 but real on OpenWrt's strict-alignment MIPS/ARM targets.  We
 * whitelist the whole misaligned-access class so this depth-hunt keeps looking
 * for the dangerous classes (ASan still guards spatial/temporal safety); the
 * alignment findings are enumerated in the suite FINDINGS.md.
 */
#define KNOWN_ALIGN_UB  "misaligned address"

/* Replace every "0x<hex>" run with "0x..." so a verdict is stable enough for
 * the TRC to match it twice (sanitiser lines carry a volatile address). */
static void
scrub_addrs(char *s)
{
    char *p = s;

    while ((p = strstr(p, "0x")) != NULL)
    {
        char *q = p + 2;

        while ((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f') ||
               (*q >= 'A' && *q <= 'F'))
            q++;
        /* collapse the hex run to "..." */
        p += 2;
        memmove(p, "...", 3);
        memmove(p + 3, q, strlen(q) + 1);
        p += 3;
    }
}

static dnsgen_family
family_by_name(const char *name)
{
    int f;

    for (f = 0; f < DNSGEN_FAMILY_MAX; f++)
        if (strcmp(name, dnsgen_family_name((dnsgen_family)f)) == 0)
            return (dnsgen_family)f;
    return DNSGEN_FAMILY_MAX;
}

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx          ctx = {.factory = NULL};
    dnsmasq_ts_server       srv = {.job = NULL};
    dnsmasq_ts_server_opts  opts = {
        .port = FUZZ_PORT,
        .self_answer = SELF_ADDR,
        .cache_size = 150,
    };
    const char             *family;
    unsigned int            count;
    dnsgen_family           fam;
    int                     sock = -1;
    uint8_t                *buf = NULL;
    unsigned int            i;
    unsigned int            sent = 0;
    unsigned int            send_err = 0;
    char                    sanline[512] = "";
    char                    rcode[32] = "";
    char                    answer[128] = "";
    int                     exit_code = 0;
    te_bool                 crashed = FALSE;
    te_bool                 sanitized = FALSE;
    unsigned int            hit_batch = 0;
    unsigned int            align_ub = 0;

    TEST_START;
    TEST_GET_STRING_PARAM(family);
    TEST_GET_UINT_PARAM(count);

    fam = family_by_name(family);
    if (fam == DNSGEN_FAMILY_MAX)
        TEST_FAIL("unknown generator family '%s'", family);

    TEST_STEP("Initialise the context");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    TEST_STEP("Start the dnsmasq (ASan) daemon");
    CHECK_RC(dnsmasq_ts_server_start(&ctx, &opts, &srv));

    TEST_STEP("Open a UDP socket on the agent");
    sock = dnsmasq_ts_udp_open(&ctx);
    if (sock < 0)
        TEST_FAIL("could not open a UDP socket on the agent");

    buf = TE_ALLOC(MSG_CAP);

    TEST_STEP("Fire %u '%s' datagrams; poll the sanitiser after each batch",
              count, family);
    for (i = 0; i < count && !crashed && !sanitized; i++)
    {
        size_t  len = dnsgen_build(fam, FUZZ_SEED, i, buf, MSG_CAP);

        if (dnsmasq_ts_udp_send(&ctx, sock, FUZZ_PORT, buf, len) < 0)
            send_err++;
        else
            sent++;

        if ((i % BATCH) == (BATCH - 1))
        {
            if (dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline,
                                         sizeof(sanline), &align_ub))
            {
                sanitized = TRUE;
                hit_batch = i;
            }
            else if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
            {
                crashed = TRUE;
                hit_batch = i;
            }
        }
    }

    TEST_STEP("Final drain of the sanitiser filter and a liveness check");
    if (!sanitized && dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline,
                                               sizeof(sanline), &align_ub))
    {
        sanitized = TRUE;
        hit_batch = count;
    }
    if (!crashed && dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        crashed = TRUE;

    TEST_STEP("Chart the run");
    dnsmasq_ts_chart_point("dnsmasq-fuzz", TE_MI_MEAS_PPS, "datagrams_sent",
                           "dnsmasq fuzz datagrams sent per family",
                           (double)sent, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-fuzz", TE_MI_MEAS_PPS, "sanitizer_hit",
                           "dnsmasq new sanitiser reports per family (0=clean)",
                           sanitized ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-fuzz", TE_MI_MEAS_PPS, "align_ub",
                           "dnsmasq known misaligned-access (UBSan) reports per family",
                           (double)align_ub, TE_MI_MEAS_MULTIPLIER_PLAIN);

    RING("family=%s sent=%u send_err=%u align_ub=%u seed=0x%llx", family,
         sent, send_err, align_ub, (unsigned long long)FUZZ_SEED);

    TEST_STEP("Verdict");
    scrub_addrs(sanline);   /* stable verdict text: the TRC must match twice */
    if (sanitized)
        TEST_VERDICT("sanitiser report from dnsmasq on family '%s' near index "
                     "%u (seed 0x%llx): %s", family, hit_batch,
                     (unsigned long long)FUZZ_SEED, sanline);
    if (crashed)
        TEST_VERDICT("dnsmasq died on family '%s' near index %u (seed 0x%llx, "
                     "exit/signal %d)", family, hit_batch,
                     (unsigned long long)FUZZ_SEED, exit_code);

    /* The daemon survived; confirm it still resolves a known-good query --
     * a silent-but-wedged daemon is also a failure. */
    if (!dnsmasq_ts_dig(&ctx, FUZZ_PORT, "liveness.after.fuzz.test", "A",
                        rcode, sizeof(rcode), answer, sizeof(answer)) ||
        strcmp(rcode, "NOERROR") != 0 || strcmp(answer, SELF_ADDR) != 0)
        TEST_VERDICT("after '%s' the daemon no longer answers a good query "
                     "(status=%s answer=%s)", family, rcode, answer);

    TEST_SUCCESS;

cleanup:
    free(buf);
    dnsmasq_ts_udp_close(&ctx, sock);
    dnsmasq_ts_server_stop(&srv);
    dnsmasq_ts_ctx_fini(&ctx);
    TEST_END;
}
