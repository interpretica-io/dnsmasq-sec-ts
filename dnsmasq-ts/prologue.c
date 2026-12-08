/** @file
 * @brief Test Suite
 *
 * Test Suite prologue: build the dnsmasq-asan binary once for all groups, via
 * tapi_job on the Test Agent.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "prologue"

#include "te_config.h"
#include "tapi_test.h"
#include "dnsmasq_ts.h"

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx ctx = {.factory = NULL};

    TEST_START;

    TEST_STEP("Initialise the context (agent, RPC, job factory)");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    TEST_STEP("Build the dnsmasq binary under test (dnsmasq-asan)");
    CHECK_RC(dnsmasq_ts_build_tools(&ctx));

    TEST_STEP("Cross-build strict-arch reality binaries (best-effort)");
    (void)dnsmasq_ts_build_arch_tools(&ctx);

    TEST_SUCCESS;

cleanup:

    dnsmasq_ts_ctx_fini(&ctx);

    TEST_END;
}
