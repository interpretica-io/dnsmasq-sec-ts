/** @file
 * @brief DNS Group — functional smoke of the real daemon
 *
 * Brings up the dnsmasq under test (ASan+UBSan build) on a loopback port,
 * configured to answer every A query itself, and confirms with the reference
 * client @c dig that an ordinary query is resolved correctly and that the
 * daemon stays alive.  This is the end-to-end harness check the fuzz tests
 * build on: a known-good query that must always succeed.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "dns/dns_basic"

#include <string.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "dnsmasq_ts.h"

#define DNS_PORT        15353
#define SELF_ADDR       "192.0.2.1"

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx          ctx = {.factory = NULL};
    dnsmasq_ts_server       srv = {.job = NULL};
    dnsmasq_ts_server_opts  opts = {
        .port = DNS_PORT,
        .self_answer = SELF_ADDR,
        .cache_size = 150,
    };
    char                    rcode[32] = "";
    char                    answer[128] = "";
    int                     exit_code = 0;
    int                     ok;

    TEST_START;

    TEST_STEP("Initialise the context");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    TEST_STEP("Start the dnsmasq (ASan) daemon, self-answering A as %s",
              SELF_ADDR);
    CHECK_RC(dnsmasq_ts_server_start(&ctx, &opts, &srv));

    TEST_STEP("Resolve an A query with dig and check the answer");
    if (!dnsmasq_ts_dig(&ctx, DNS_PORT, "smoke.example.test", "A",
                        rcode, sizeof(rcode), answer, sizeof(answer)))
        TEST_VERDICT("dig produced no DNS header - the daemon did not reply");

    RING("dig: status=%s answer=%s", rcode, answer);
    if (strcmp(rcode, "NOERROR") != 0)
        TEST_VERDICT("A query returned status %s, expected NOERROR", rcode);
    if (strcmp(answer, SELF_ADDR) != 0)
        TEST_VERDICT("A query returned %s, expected %s", answer, SELF_ADDR);

    TEST_STEP("Confirm the daemon is still alive after the exchange");
    if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        TEST_VERDICT("the dnsmasq daemon exited unexpectedly (code %d)",
                     exit_code);

    TEST_STEP("Chart the resolved-correctly result");
    ok = 1;
    dnsmasq_ts_chart_point("dnsmasq-dns", TE_MI_MEAS_PPS, "resolved_ok",
                           "dnsmasq basic A resolution (1=correct)",
                           (double)ok, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_SUCCESS;

cleanup:
    dnsmasq_ts_server_stop(&srv);
    dnsmasq_ts_ctx_fini(&ctx);
    TEST_END;
}
