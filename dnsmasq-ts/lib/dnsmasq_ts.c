/** @file
 * @brief dnsmasq-ts shared helpers (tapi_job based)
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#include "te_config.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "dnsmasq_ts.h"
#include "te_str.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_job.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_rpc_socket.h"
#include "tapi_rpc_unistd.h"

/* Match the WHOLE line (extract=0 returns the full match) so the sanitiser
 * report's detail -- e.g. "union all_addr" -- is preserved for classification. */
#define DNSMASQ_TS_SAN_RE \
    ".*(AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:).*"

#define DNSMASQ_TS_DEFAULT_TIMEOUT_MS 60000

static const char *
build_dir(void)
{
    const char *b = getenv("DNSMASQ_TS_BUILD");
    static char def[256];

    if (b != NULL && b[0] != '\0')
        return b;
    TE_SPRINTF(def, "%s/aob/dnsmasq-ts-build", getenv("HOME") ?: "/root");
    return def;
}

te_errno
dnsmasq_ts_ctx_init(dnsmasq_ts_ctx *ctx)
{
    char     list[256] = "";
    size_t   len = sizeof(list);
    te_errno rc;

    memset(ctx, 0, sizeof(*ctx));

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
    {
        ERROR("rcf_get_ta_list() failed: %r", rc);
        return rc;
    }
    if (list[0] == '\0')
    {
        ERROR("no Test Agent is configured (conf/rcf.conf)");
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    te_strlcpy(ctx->ta, list, sizeof(ctx->ta));

    rc = rcf_rpc_server_get(ctx->ta, "dnsmasq_rpcs", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->rpcs);
    if (rc != 0)
    {
        ERROR("rcf_rpc_server_get(%s) failed: %r", ctx->ta, rc);
        return rc;
    }

    rc = tapi_job_factory_rpc_create(ctx->rpcs, &ctx->factory);
    if (rc != 0)
    {
        ERROR("tapi_job_factory_rpc_create() failed: %r", rc);
        return rc;
    }

    te_strlcpy(ctx->build, build_dir(), sizeof(ctx->build));
    te_strlcpy(ctx->host, getenv("DNSMASQ_TS_HOST") ?: "127.0.0.1",
               sizeof(ctx->host));

    RING("dnsmasq-ts: agent=%s build=%s host=%s", ctx->ta, ctx->build,
         ctx->host);
    return 0;
}

void
dnsmasq_ts_ctx_fini(dnsmasq_ts_ctx *ctx)
{
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

void
dnsmasq_ts_env(const dnsmasq_ts_ctx *ctx, char *buf, size_t size,
               const char *env[2])
{
    te_snprintf(buf, size, "LD_LIBRARY_PATH=%s", ctx->build);
    env[0] = buf;
    env[1] = NULL;
}

static void
drain_filter(tapi_job_channel_t *filter, te_string *output)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    while (true)
    {
        te_errno rc = tapi_job_receive(TAPI_JOB_CHANNEL_SET(filter), 1000,
                                       &buf);

        if (rc != 0)
            break;
        if (buf.data.len > 0)
            te_string_append(output, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
}

te_errno
dnsmasq_ts_run_wait(dnsmasq_ts_ctx *ctx, const char *const argv[],
                    const char *const env[], int timeout_ms, int *exit_code,
                    te_string *output)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *filter = NULL;
    tapi_job_channel_t *out_chan = NULL;
    tapi_job_channel_t *err_chan = NULL;
    tapi_job_status_t   status;
    te_errno            rc;

    if (timeout_ms < 0)
        timeout_ms = DNSMASQ_TS_DEFAULT_TIMEOUT_MS;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = argv[0],
            .argv       = (const char **)argv,
            .env        = (const char **)env,
            .job_loc    = &job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = true,
                 .log_level = TE_LL_RING, .re = ".*", .extract = 0,
                 .filter_var = &filter}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(%s) failed: %r", argv[0], rc);
        return rc;
    }

    rc = tapi_job_start(job);
    if (rc != 0)
    {
        ERROR("tapi_job_start(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    rc = tapi_job_wait(job, timeout_ms, &status);
    if (rc != 0)
    {
        ERROR("tapi_job_wait(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    if (output != NULL)
        drain_filter(filter, output);

    if (exit_code != NULL)
        *exit_code = (status.type == TAPI_JOB_STATUS_EXITED)
                     ? status.value : -1;

    tapi_job_destroy(job, -1);
    return 0;
}

te_errno
dnsmasq_ts_job_spawn(dnsmasq_ts_ctx *ctx, const char *const argv[],
                     const char *const env[], tapi_job_t **job)
{
    tapi_job_channel_t *out_chan = NULL;
    tapi_job_channel_t *err_chan = NULL;
    te_errno rc;

    *job = NULL;
    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = argv[0],
            .argv       = (const char **)argv,
            .env        = (const char **)env,
            .job_loc    = job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = false,
                 .log_level = TE_LL_RING}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(%s) failed: %r", argv[0], rc);
        return rc;
    }

    rc = tapi_job_start(*job);
    if (rc != 0)
    {
        ERROR("tapi_job_start(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(*job, -1);
        *job = NULL;
        return rc;
    }
    return 0;
}

void
dnsmasq_ts_job_kill(tapi_job_t *job)
{
    if (job != NULL)
        tapi_job_destroy(job, 1000);
}

te_bool
dnsmasq_ts_job_exited(tapi_job_t *job, int timeout_ms, int *exit_code)
{
    tapi_job_status_t status;
    te_errno          rc;

    if (job == NULL)
        return FALSE;

    rc = tapi_job_wait(job, timeout_ms, &status);
    if (rc == TE_RC(TE_TAPI, TE_EINPROGRESS) ||
        rc == TE_RC(TE_TAPI, TE_ETIMEDOUT))
        return FALSE;
    if (rc != 0)
        return FALSE;

    if (exit_code != NULL)
        *exit_code = (status.type == TAPI_JOB_STATUS_EXITED)
                     ? status.value : 128 + status.value;
    return TRUE;
}

/*
 * Resolve a name with dig on the agent.  dig is a reference client: it parses
 * the daemon's reply independently, so it doubles as a differential oracle for
 * the functional path and as a liveness probe for the fuzz path.
 */
te_bool
dnsmasq_ts_dig(dnsmasq_ts_ctx *ctx, int port, const char *qname,
               const char *qtype, char *rcode, size_t rcode_sz,
               char *first_answer, size_t ans_sz)
{
    char        sserver[80];
    char        sport[16];
    const char *argv[12];
    te_string   out = TE_STRING_INIT;
    int         code = -1;
    te_bool     got = FALSE;
    char       *p;

    if (rcode != NULL && rcode_sz > 0)
        rcode[0] = '\0';
    if (first_answer != NULL && ans_sz > 0)
        first_answer[0] = '\0';

    TE_SPRINTF(sserver, "@%s", ctx->host);
    TE_SPRINTF(sport, "%d", port);
    argv[0] = "dig";
    argv[1] = sserver;
    argv[2] = "-p";       argv[3] = sport;
    argv[4] = qname;
    argv[5] = qtype;
    argv[6] = "+tries=1";
    argv[7] = "+timeout=2";
    argv[8] = NULL;   /* keep the HEADER comment: it carries "status: <rcode>" */

    if (dnsmasq_ts_run_wait(ctx, argv, NULL, 10000, &code, &out) != 0 ||
        out.ptr == NULL)
    {
        te_string_free(&out);
        return FALSE;
    }

    /* status: NOERROR / SERVFAIL / ... */
    if ((p = strstr(out.ptr, "status: ")) != NULL)
    {
        p += strlen("status: ");
        if (rcode != NULL && rcode_sz > 0)
        {
            size_t i = 0;

            while (p[i] != '\0' && p[i] != ',' && p[i] != ' ' &&
                   i + 1 < rcode_sz)
            {
                rcode[i] = p[i];
                i++;
            }
            rcode[i] = '\0';
        }
        got = TRUE;
    }

    /*
     * First answer rdata: the ANSWER SECTION lists "<name> <ttl> <class>
     * <type> <rdata>".  With +nocomments the section header is gone, so take
     * the first line that matches the queried type and return its last field.
     */
    if (first_answer != NULL && ans_sz > 0 && qtype != NULL)
    {
        char *line = out.ptr;

        while (line != NULL && *line != '\0')
        {
            char *nl = strchr(line, '\n');
            size_t ll = (nl != NULL) ? (size_t)(nl - line) : strlen(line);
            char   tmp[512];

            if (ll < sizeof(tmp))
            {
                char  *tok, *save, *last = NULL;
                te_bool type_seen = FALSE;

                memcpy(tmp, line, ll);
                tmp[ll] = '\0';
                for (tok = strtok_r(tmp, " \t", &save); tok != NULL;
                     tok = strtok_r(NULL, " \t", &save))
                {
                    if (strcmp(tok, qtype) == 0)
                        type_seen = TRUE;
                    last = tok;
                }
                if (type_seen && last != NULL && tmp[0] != ';')
                {
                    te_strlcpy(first_answer, last, ans_sz);
                    break;
                }
            }
            line = (nl != NULL) ? nl + 1 : NULL;
        }
    }

    te_string_free(&out);
    return got;
}

te_errno
dnsmasq_ts_server_start(dnsmasq_ts_ctx *ctx,
                        const dnsmasq_ts_server_opts *opts,
                        dnsmasq_ts_server *srv)
{
    char         bin[320];
    char         ld[320];
    char         e_asan[256];
    const char  *env[3];
    char         sport[16];
    char         listen[96];
    char         saddr[128];
    char         supstream[96];
    char         scache[32];
    const char  *argv[64];
    tapi_job_channel_t *out_chan = NULL;
    tapi_job_channel_t *err_chan = NULL;
    size_t       n = 0;
    size_t       i;
    te_errno     rc;
    char         rcode[32];

    memset(srv, 0, sizeof(*srv));
    srv->port = opts->port;

    TE_SPRINTF(bin, "%s/dnsmasq-asan", ctx->build);
    TE_SPRINTF(sport, "%d", opts->port);
    TE_SPRINTF(listen, "--listen-address=%s", ctx->host);

    /* keep the daemon logging but do not abort the process on an ASan hit,
     * so one memory error does not tear the whole burst down unseen */
    te_snprintf(e_asan, sizeof(e_asan), "ASAN_OPTIONS=%s",
                "abort_on_error=0:detect_leaks=0:halt_on_error=0:"
                "exitcode=86:log_path=stderr");
    te_snprintf(ld, sizeof(ld), "LD_LIBRARY_PATH=%s", ctx->build);
    env[0] = ld;
    env[1] = e_asan;
    env[2] = NULL;

    /* DHCP needs a raw packet socket (CAP_NET_RAW) and TFTP binds port 69;
     * the Test Agent is unprivileged, so such a daemon is launched through
     * sudo, carrying the sanitiser environment across with `env`. */
    if (opts->privileged)
    {
        argv[n++] = "/usr/bin/sudo";
        argv[n++] = "-n";
        argv[n++] = "env";
        argv[n++] = ld;
        argv[n++] = e_asan;
    }
    argv[n++] = bin;
    argv[n++] = "-d";                  /* no fork, log to stderr            */
    argv[n++] = "-C"; argv[n++] = "/dev/null";
    argv[n++] = "--no-resolv";
    argv[n++] = "--no-hosts";
    argv[n++] = "--bind-interfaces";
    argv[n++] = "-z";                  /* bind only the listen interface(s) */
    argv[n++] = "-p"; argv[n++] = sport;
    argv[n++] = listen;

    if (opts->self_answer != NULL)
    {
        TE_SPRINTF(saddr, "--address=/#/%s", opts->self_answer);
        argv[n++] = saddr;
    }
    if (opts->upstream != NULL)
    {
        TE_SPRINTF(supstream, "--server=%s", opts->upstream);
        argv[n++] = supstream;
    }
    if (opts->cache_size > 0)
    {
        TE_SPRINTF(scache, "--cache-size=%d", opts->cache_size);
        argv[n++] = scache;
    }
    for (i = 0; i < TE_ARRAY_LEN(opts->extra) && opts->extra[i] != NULL; i++)
        argv[n++] = opts->extra[i];
    argv[n] = NULL;

    /* Spawn with two stderr filters: one logs everything to the TE log, the
     * other is readable and matches only sanitiser reports -- that is the
     * oracle the fuzz tests poll. */
    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = argv[0],
            .argv       = argv,
            .env        = env,
            .job_loc    = &srv->job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = false,
                 .log_level = TE_LL_RING},
                {.use_stderr = true, .readable = true,
                 .re = DNSMASQ_TS_SAN_RE, .extract = 0,
                 .filter_var = &srv->san}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(dnsmasq) failed: %r", rc);
        return rc;
    }
    rc = tapi_job_start(srv->job);
    if (rc != 0)
    {
        ERROR("tapi_job_start(dnsmasq) failed: %r", rc);
        tapi_job_destroy(srv->job, -1);
        srv->job = NULL;
        return rc;
    }

    /* readiness: the daemon answers a probe */
    for (i = 0; i < 40; i++)
    {
        usleep(100000);
        if (dnsmasq_ts_dig(ctx, opts->port, "readiness.probe.test", "A",
                           rcode, sizeof(rcode), NULL, 0) &&
            rcode[0] != '\0')
            return 0;
    }

    ERROR("dnsmasq did not become ready on %s:%d", ctx->host, opts->port);
    dnsmasq_ts_server_stop(srv);
    return TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

void
dnsmasq_ts_server_stop(dnsmasq_ts_server *srv)
{
    if (srv != NULL && srv->job != NULL)
    {
        tapi_job_destroy(srv->job, 1000);
        srv->job = NULL;
    }
}

te_bool
dnsmasq_ts_sanitizer_hit(dnsmasq_ts_server *srv, const char *ignore_substr,
                         char *line, size_t line_sz, unsigned int *ignored)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    te_bool           hit = FALSE;

    if (line != NULL && line_sz > 0)
        line[0] = '\0';
    if (srv == NULL || srv->san == NULL)
        return FALSE;

    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(srv->san), 50, &buf) == 0)
    {
        if (buf.data.len > 0)
        {
            if (ignore_substr != NULL && buf.data.ptr != NULL &&
                strstr(buf.data.ptr, ignore_substr) != NULL)
            {
                if (ignored != NULL)
                    (*ignored)++;
            }
            else
            {
                if (!hit && line != NULL && line_sz > 0)
                    te_strlcpy(line, buf.data.ptr, line_sz);
                hit = TRUE;
            }
        }
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return hit;
}

int
dnsmasq_ts_udp_open(dnsmasq_ts_ctx *ctx)
{
    int s;

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    s = rpc_socket(ctx->rpcs, RPC_AF_INET, RPC_SOCK_DGRAM, RPC_IPPROTO_UDP);
    if (s < 0)
        ERROR("rpc_socket(UDP) failed");
    return s;
}

void
dnsmasq_ts_udp_close(dnsmasq_ts_ctx *ctx, int sock)
{
    if (sock >= 0)
    {
        RPC_AWAIT_IUT_ERROR(ctx->rpcs);
        rpc_close(ctx->rpcs, sock);
    }
}

ssize_t
dnsmasq_ts_udp_send(dnsmasq_ts_ctx *ctx, int sock, int port,
                    const void *buf, size_t len)
{
    struct sockaddr_in to;
    ssize_t            rc;

    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ctx->host, &to.sin_addr);

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    rc = rpc_sendto(ctx->rpcs, sock, buf, len, 0, (struct sockaddr *)&to);
    return rc;
}

int
dnsmasq_ts_tcp_connect(dnsmasq_ts_ctx *ctx, int port)
{
    struct sockaddr_in to;
    int                s;
    int                rc;

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    s = rpc_socket(ctx->rpcs, RPC_AF_INET, RPC_SOCK_STREAM, RPC_IPPROTO_TCP);
    if (s < 0)
    {
        ERROR("rpc_socket(TCP) failed");
        return -1;
    }

    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ctx->host, &to.sin_addr);

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    rc = rpc_connect(ctx->rpcs, s, (struct sockaddr *)&to);
    if (rc < 0)
    {
        RPC_AWAIT_IUT_ERROR(ctx->rpcs);
        rpc_close(ctx->rpcs, s);
        return -1;
    }
    return s;
}

ssize_t
dnsmasq_ts_tcp_send(dnsmasq_ts_ctx *ctx, int sock, const void *buf, size_t len)
{
    ssize_t rc;

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    rc = rpc_send(ctx->rpcs, sock, buf, len, 0);
    return rc;
}

int
dnsmasq_ts_udp_bind(dnsmasq_ts_ctx *ctx, int port)
{
    struct sockaddr_in me;
    int                s;
    int                rc;

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    s = rpc_socket(ctx->rpcs, RPC_AF_INET, RPC_SOCK_DGRAM, RPC_IPPROTO_UDP);
    if (s < 0)
    {
        ERROR("rpc_socket(UDP bind) failed");
        return -1;
    }

    memset(&me, 0, sizeof(me));
    me.sin_family = AF_INET;
    me.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ctx->host, &me.sin_addr);

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    rc = rpc_bind(ctx->rpcs, s, (struct sockaddr *)&me);
    if (rc < 0)
    {
        RPC_AWAIT_IUT_ERROR(ctx->rpcs);
        rpc_close(ctx->rpcs, s);
        return -1;
    }
    return s;
}

ssize_t
dnsmasq_ts_udp_recvfrom(dnsmasq_ts_ctx *ctx, int sock, void *buf, size_t len,
                        struct sockaddr_in *from)
{
    struct sockaddr_storage ss;
    socklen_t               sl = sizeof(ss);
    ssize_t                 rc;

    memset(&ss, 0, sizeof(ss));
    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    rc = rpc_recvfrom(ctx->rpcs, sock, buf, len, RPC_MSG_DONTWAIT,
                      (struct sockaddr *)&ss, &sl);
    if (rc >= 0 && from != NULL)
        memcpy(from, &ss, sizeof(*from));
    return rc;
}

ssize_t
dnsmasq_ts_udp_sendto(dnsmasq_ts_ctx *ctx, int sock,
                      const struct sockaddr_in *to, const void *buf, size_t len)
{
    ssize_t rc;

    RPC_AWAIT_IUT_ERROR(ctx->rpcs);
    rc = rpc_sendto(ctx->rpcs, sock, buf, len, 0, (const struct sockaddr *)to);
    return rc;
}

te_errno
dnsmasq_ts_netns_up(dnsmasq_ts_ctx *ctx, const char *ns,
                    const char *veth_main, const char *veth_ns,
                    const char *addr_main, const char *addr_ns)
{
    char         script[1536];
    const char  *argv[] = { "/bin/bash", "-c", script, NULL };
    te_string    out = TE_STRING_INIT;
    int          code = -1;
    te_errno     rc;

    te_snprintf(script, sizeof(script),
        "set -e; "
        "sudo -n ip netns del %s 2>/dev/null || true; "
        "sudo -n ip link del %s 2>/dev/null || true; "
        "sudo -n ip link add %s type veth peer name %s; "
        "sudo -n ip netns add %s; "
        "sudo -n ip link set %s netns %s; "
        "sudo -n ip addr add %s/24 dev %s; "
        "sudo -n ip link set %s up; "
        "sudo -n ip netns exec %s ip addr add %s/24 dev %s; "
        "sudo -n ip netns exec %s ip link set %s up; "
        "sudo -n ip netns exec %s ip link set lo up",
        ns, veth_main,
        veth_main, veth_ns,
        ns,
        veth_ns, ns,
        addr_main, veth_main,
        veth_main,
        ns, addr_ns, veth_ns,
        ns, veth_ns,
        ns);

    rc = dnsmasq_ts_run_wait(ctx, argv, NULL, 30000, &code, &out);
    if (rc == 0 && code != 0)
    {
        ERROR("netns bring-up failed (code %d): %s", code,
              out.ptr != NULL ? out.ptr : "");
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    te_string_free(&out);
    return rc;
}

void
dnsmasq_ts_netns_down(dnsmasq_ts_ctx *ctx, const char *ns,
                      const char *veth_main, int kill_port)
{
    char         script[1024];
    char         killcmd[256] = "";
    const char  *argv[] = { "/bin/bash", "-c", script, NULL };
    te_string    out = TE_STRING_INIT;
    int          code = -1;

    /* The daemon is root (launched via sudo), so an unprivileged job kill
     * cannot reap it: kill it here, as root, by its listen port. */
    if (kill_port > 0)
        te_snprintf(killcmd, sizeof(killcmd),
                    "sudo -n pkill -9 -f 'dnsmasq-asan.*-p %d' 2>/dev/null || "
                    "true; ", kill_port);

    te_snprintf(script, sizeof(script),
        "%s"
        "sudo -n ip netns del %s 2>/dev/null || true; "
        "sudo -n ip link del %s 2>/dev/null || true",
        killcmd, ns, veth_main);

    (void)dnsmasq_ts_run_wait(ctx, argv, NULL, 30000, &code, &out);
    te_string_free(&out);
}

te_errno
dnsmasq_ts_netns_exec(dnsmasq_ts_ctx *ctx, const char *ns,
                      const char *const argv_in[], int timeout_ms,
                      int *code, te_string *out)
{
    const char  *argv[64];
    size_t       n = 0;
    size_t       i;

    argv[n++] = "/usr/bin/sudo";
    argv[n++] = "-n";
    argv[n++] = "ip";
    argv[n++] = "netns";
    argv[n++] = "exec";
    argv[n++] = ns;
    for (i = 0; argv_in[i] != NULL && n < TE_ARRAY_LEN(argv) - 1; i++)
        argv[n++] = argv_in[i];
    argv[n] = NULL;

    return dnsmasq_ts_run_wait(ctx, argv, NULL, timeout_ms, code, out);
}

te_errno
dnsmasq_ts_build_tools(dnsmasq_ts_ctx *ctx)
{
    const char *src   = getenv("DNSMASQ_TS_TOOLS");
    const char *tesrc = getenv("TE_TS_SRC");
    char        buildsh[512];
    te_string   out = TE_STRING_INIT;
    int         code = -1;
    te_errno    rc;

    if (src != NULL && src[0] != '\0')
        te_snprintf(buildsh, sizeof(buildsh), "%s/build.sh", src);
    else if (tesrc != NULL && tesrc[0] != '\0')
        te_snprintf(buildsh, sizeof(buildsh), "%s/tools/build.sh", tesrc);
    else
        te_strlcpy(buildsh, "tools/build.sh", sizeof(buildsh));

    {
        const char *argv[] = { "/bin/bash", buildsh, NULL };
        char        e_work[320], e_path[1024], e_home[256], e_src[320];
        const char *env[6];
        size_t      n = 0;

        te_snprintf(e_work, sizeof(e_work), "WORK=%s", ctx->build);
        te_snprintf(e_path, sizeof(e_path), "PATH=%s",
                    getenv("PATH") ?: "/usr/local/bin:/usr/bin:/bin");
        te_snprintf(e_home, sizeof(e_home), "HOME=%s",
                    getenv("HOME") ?: "/root");
        env[n++] = e_work;
        env[n++] = e_path;
        env[n++] = e_home;
        if (getenv("DNSMASQ_SRC") != NULL)
        {
            te_snprintf(e_src, sizeof(e_src), "DNSMASQ_SRC=%s",
                        getenv("DNSMASQ_SRC"));
            env[n++] = e_src;
        }
        env[n] = NULL;

        RING("dnsmasq-ts: building the dnsmasq-asan binary via %s", buildsh);
        rc = dnsmasq_ts_run_wait(ctx, argv, env, 900000, &code, &out);
    }

    if (rc == 0 && code != 0)
    {
        ERROR("tools/build.sh exited with code %d", code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    te_string_free(&out);
    return rc;
}

te_errno
dnsmasq_ts_build_arch_tools(dnsmasq_ts_ctx *ctx)
{
    const char *src   = getenv("DNSMASQ_TS_TOOLS");
    const char *tesrc = getenv("TE_TS_SRC");
    char        buildsh[512];
    te_string   out = TE_STRING_INIT;
    int         code = -1;
    te_errno    rc;

    if (src != NULL && src[0] != '\0')
        te_snprintf(buildsh, sizeof(buildsh), "%s/build-arch.sh", src);
    else if (tesrc != NULL && tesrc[0] != '\0')
        te_snprintf(buildsh, sizeof(buildsh), "%s/tools/build-arch.sh", tesrc);
    else
        te_strlcpy(buildsh, "tools/build-arch.sh", sizeof(buildsh));

    {
        const char *argv[] = { "/bin/bash", buildsh, NULL };
        char        e_work[320], e_path[1024], e_home[256], e_src[320];
        const char *env[6];
        size_t      n = 0;

        te_snprintf(e_work, sizeof(e_work), "WORK=%s", ctx->build);
        te_snprintf(e_path, sizeof(e_path), "PATH=%s",
                    getenv("PATH") ?: "/usr/local/bin:/usr/bin:/bin");
        te_snprintf(e_home, sizeof(e_home), "HOME=%s",
                    getenv("HOME") ?: "/root");
        env[n++] = e_work;
        env[n++] = e_path;
        env[n++] = e_home;
        if (getenv("DNSMASQ_SRC") != NULL)
        {
            te_snprintf(e_src, sizeof(e_src), "DNSMASQ_SRC=%s",
                        getenv("DNSMASQ_SRC"));
            env[n++] = e_src;
        }
        env[n] = NULL;

        RING("dnsmasq-ts: cross-building strict-arch reality binaries via %s",
             buildsh);
        rc = dnsmasq_ts_run_wait(ctx, argv, env, 900000, &code, &out);
    }

    /* Best-effort: build-arch.sh exits 0 even when a toolchain is missing (the
     * arch reality test then skips). A hard run_wait error is not fatal to the
     * suite either -- warn and carry on. */
    if (rc != 0)
        WARN("dnsmasq-ts: build-arch.sh could not be run (%r); the arch "
             "reality test will skip", rc);
    else if (code != 0)
        WARN("dnsmasq-ts: build-arch.sh exited %d; the arch reality test "
             "may skip", code);

    te_string_free(&out);
    return 0;
}

void
dnsmasq_ts_chart_point(const char *tool, te_mi_meas_type type, const char *name,
                       const char *title, double value,
                       te_mi_meas_multiplier multiplier)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;

    te_mi_logger_add_meas(logger, NULL, type, name, TE_MI_MEAS_AGGR_SINGLE,
                          value, multiplier);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, type, name);
    te_mi_logger_destroy(logger);
}
