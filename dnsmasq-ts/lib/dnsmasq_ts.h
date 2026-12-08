/** @file
 * @brief dnsmasq-ts shared helpers
 *
 * Engine-side helpers shared by every dnsmasq-ts group.  A test is a pure TE
 * orchestrator: it drives the real OpenWrt dnsmasq (built with ASan+UBSan) on a
 * Test Agent through @ref tapi_job, and crafts/sends the traffic with TE's own
 * @ref tapi_tad (CSAP templates with iterators and random field generators) so
 * that "all the types, randomised" is produced by the framework, not by a
 * bespoke fuzzer.  The daemon is the device under test; the test only drives,
 * sends, sniffs, asserts and charts.
 *
 * The oracle is the sanitiser: dnsmasq runs with
 * -fsanitize=address,undefined -fsanitize-recover, so a memory error is logged
 * (and, for a hard fault, the job dies).  After every burst a test checks the
 * daemon is still alive and that no sanitiser report appeared.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#ifndef __DNSMASQ_TS_H__
#define __DNSMASQ_TS_H__

#include <netinet/in.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "te_mi_log.h"
#include "rcf_rpc.h"
#include "tapi_job.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Per-test context: the agent, its RPC server and job factory. */
typedef struct dnsmasq_ts_ctx {
    char                 ta[RCF_MAX_NAME];  /**< resolved Test Agent name    */
    rcf_rpc_server      *rpcs;              /**< RPC server on the agent     */
    tapi_job_factory_t  *factory;           /**< job factory over @c rpcs    */
    char                 build[256];        /**< tool build dir on the agent */
    char                 host[64];          /**< loopback address to drive   */
} dnsmasq_ts_ctx;

/**
 * Resolve the (single localhost) Test Agent, create an RPC server and a job
 * factory on it, and record the build directory.  Call once per test.
 */
extern te_errno dnsmasq_ts_ctx_init(dnsmasq_ts_ctx *ctx);

/** Release the RPC server and job factory. */
extern void dnsmasq_ts_ctx_fini(dnsmasq_ts_ctx *ctx);

/**
 * Build the dnsmasq binary under test (tools/build.sh) on the agent: the real
 * OpenWrt dnsmasq 2.93+patches, compiled with ASan+UBSan+DNSSEC, staged as
 * @c <build>/dnsmasq-asan.  Idempotent.  Called from the suite prologue.
 */
extern te_errno dnsmasq_ts_build_tools(dnsmasq_ts_ctx *ctx);

/**
 * Cross-build the strict-alignment "reality" binaries (tools/build-arch.sh):
 * the same dnsmasq source, built for a 64-bit strict-alignment target with the
 * alignment check turned into a hard trap, staged under @c <build>/arch/<arch>.
 * Best-effort and idempotent: returns 0 even if no cross toolchain is present
 * (the arch reality test then skips).  Called from the suite prologue.
 */
extern te_errno dnsmasq_ts_build_arch_tools(dnsmasq_ts_ctx *ctx);

/**
 * Run a program on the agent to completion.
 *
 * @param ctx         context
 * @param argv        NULL-terminated argv (argv[0] is the program path)
 * @param env         NULL-terminated environment, or NULL
 * @param timeout_ms  wait timeout (< 0 => a generous default)
 * @param exit_code   filled with the exit code (-1 if signalled/unknown)
 * @param output      combined stdout+stderr, appended (caller inits/frees)
 */
extern te_errno dnsmasq_ts_run_wait(dnsmasq_ts_ctx *ctx,
                                    const char *const argv[],
                                    const char *const env[], int timeout_ms,
                                    int *exit_code, te_string *output);

/** Start a long-running program on the agent and leave it running. */
extern te_errno dnsmasq_ts_job_spawn(dnsmasq_ts_ctx *ctx,
                                     const char *const argv[],
                                     const char *const env[], tapi_job_t **job);

/** Kill and destroy a spawned job (NULL-safe). */
extern void dnsmasq_ts_job_kill(tapi_job_t *job);

/** Non-blocking check whether a spawned job has terminated (crash/exit).
 * Returns TRUE if it is gone and fills exit_code (128+signo on a signal). */
extern te_bool dnsmasq_ts_job_exited(tapi_job_t *job, int timeout_ms,
                                     int *exit_code);

/** Options for bringing up the dnsmasq under test. */
typedef struct dnsmasq_ts_server_opts {
    int          port;          /**< UDP/TCP DNS port to listen on          */
    const char  *upstream;      /**< upstream "ip#port", or NULL to self-answer */
    const char  *self_answer;   /**< --address=/#/<addr> value, or NULL     */
    int          cache_size;    /**< --cache-size, 0 => dnsmasq default      */
    te_bool      privileged;    /**< run the daemon as root via sudo (DHCP/TFTP
                                 *   need CAP_NET_RAW / port 69)             */
    const char  *extra[12];     /**< extra argv, NULL-terminated, or empty   */
} dnsmasq_ts_server_opts;

/** A running dnsmasq under test, with a readable filter on its sanitiser
 *  output so a test can tell whether a burst provoked a memory error. */
typedef struct dnsmasq_ts_server {
    tapi_job_t         *job;    /**< the daemon job                          */
    tapi_job_channel_t *san;    /**< readable filter: ASan/UBSan report lines*/
    int                 port;   /**< the port it listens on                  */
} dnsmasq_ts_server;

/**
 * Start the dnsmasq-asan daemon on the agent per @p opts, in no-fork mode with
 * its log on stderr, bound to the context loopback address, with a readable
 * filter that catches sanitiser reports.  Waits until it answers a query.
 * Stop it with dnsmasq_ts_server_stop().
 */
extern te_errno dnsmasq_ts_server_start(dnsmasq_ts_ctx *ctx,
                                        const dnsmasq_ts_server_opts *opts,
                                        dnsmasq_ts_server *srv);

/** Stop a daemon started with dnsmasq_ts_server_start() (NULL-safe). */
extern void dnsmasq_ts_server_stop(dnsmasq_ts_server *srv);

/**
 * Drain the daemon's sanitiser filter.  Lines containing @p ignore_substr
 * (a known, separately-tracked finding; NULL to ignore nothing) are counted
 * into @p ignored but do not count as a hit.  Returns TRUE if any OTHER
 * sanitiser report line was emitted since the last call, copying the first
 * such line into @p line (size @p line_sz) as evidence.
 */
extern te_bool dnsmasq_ts_sanitizer_hit(dnsmasq_ts_server *srv,
                                        const char *ignore_substr,
                                        char *line, size_t line_sz,
                                        unsigned int *ignored);

/**
 * Open a UDP socket on the agent for driving datagrams at the daemon.  Returns
 * the agent-side fd (>= 0) or -1.  Close with dnsmasq_ts_udp_close().
 */
extern int dnsmasq_ts_udp_open(dnsmasq_ts_ctx *ctx);

/** Close an agent UDP socket opened with dnsmasq_ts_udp_open(). */
extern void dnsmasq_ts_udp_close(dnsmasq_ts_ctx *ctx, int sock);

/**
 * Send one datagram @p buf (@p len bytes) to the daemon loopback @p port from
 * the agent socket @p sock.  Returns the number of bytes sent, or < 0 on a
 * send error (tolerated, not fatal).
 */
extern ssize_t dnsmasq_ts_udp_send(dnsmasq_ts_ctx *ctx, int sock, int port,
                                   const void *buf, size_t len);

/**
 * Open a TCP socket on the agent and connect it to the daemon on @p port.
 * Returns the connected agent-side fd (>= 0) or -1.  Close with
 * dnsmasq_ts_udp_close() (a plain rpc_close).
 */
extern int dnsmasq_ts_tcp_connect(dnsmasq_ts_ctx *ctx, int port);

/** Send @p len bytes on a connected TCP socket @p sock (raw, no framing).
 *  Returns bytes sent or < 0. */
extern ssize_t dnsmasq_ts_tcp_send(dnsmasq_ts_ctx *ctx, int sock,
                                   const void *buf, size_t len);

/**
 * Open a UDP socket on the agent and bind it to the loopback @p port, for a
 * test to act as a controlled upstream.  Returns the fd (>= 0) or -1.
 */
extern int dnsmasq_ts_udp_bind(dnsmasq_ts_ctx *ctx, int port);

/**
 * Non-blocking recvfrom on @p sock (RPC_MSG_DONTWAIT): returns the datagram
 * length and the sender address in @p from, or -1 if nothing is queued.
 */
extern ssize_t dnsmasq_ts_udp_recvfrom(dnsmasq_ts_ctx *ctx, int sock,
                                       void *buf, size_t len,
                                       struct sockaddr_in *from);

/** Send @p len bytes from @p sock to a specific address @p to. */
extern ssize_t dnsmasq_ts_udp_sendto(dnsmasq_ts_ctx *ctx, int sock,
                                     const struct sockaddr_in *to,
                                     const void *buf, size_t len);

/**
 * Bring up a private network namespace @p ns joined to the main namespace by a
 * veth pair (@p veth_main in the main ns with @p addr_main, @p veth_ns moved
 * into @p ns with @p addr_ns), all via @c sudo.  This is how a DHCP/TFTP test
 * sends a packet that actually arrives on the daemon's interface (a locally
 * addressed datagram would be delivered via @c lo and dropped before the
 * parser).  Idempotent: tears any previous instance down first.
 */
extern te_errno dnsmasq_ts_netns_up(dnsmasq_ts_ctx *ctx, const char *ns,
                                    const char *veth_main, const char *veth_ns,
                                    const char *addr_main, const char *addr_ns);

/** Tear down a namespace and veth created with dnsmasq_ts_netns_up() (best
 *  effort; also kills any dnsmasq left bound to @p kill_port, 0 to skip). */
extern void dnsmasq_ts_netns_down(dnsmasq_ts_ctx *ctx, const char *ns,
                                  const char *veth_main, int kill_port);

/**
 * Run a program inside namespace @p ns (prefix @c sudo @c ip @c netns @c exec):
 * @p argv is the NULL-terminated command.  Combined output is appended to
 * @p out; the exit code goes to @p code.
 */
extern te_errno dnsmasq_ts_netns_exec(dnsmasq_ts_ctx *ctx, const char *ns,
                                      const char *const argv[], int timeout_ms,
                                      int *code, te_string *out);

/**
 * Resolve @p qname / @p qtype against the daemon on @p port with @c dig, run on
 * the agent.  Returns the DNS rcode string (e.g. "NOERROR", "SERVFAIL") into
 * @p rcode (size @p rcode_sz) and, if @p first_answer is not NULL, the first
 * answer rdata (e.g. an A address) into it.  Returns TRUE if dig produced a
 * header with a status, FALSE on transport failure / no reply.
 */
extern te_bool dnsmasq_ts_dig(dnsmasq_ts_ctx *ctx, int port, const char *qname,
                              const char *qtype, char *rcode, size_t rcode_sz,
                              char *first_answer, size_t ans_sz);

/** Build the LD_LIBRARY_PATH=<build> environment vector (env[0..1]). */
extern void dnsmasq_ts_env(const dnsmasq_ts_ctx *ctx, char *buf, size_t size,
                           const char *env[2]);

/**
 * Emit a single-point MI line-graph for one value, using the measurement's
 * sequence number as the X axis (TE_MI_GRAPH_AUTO_SEQNO).
 */
extern void dnsmasq_ts_chart_point(const char *tool, te_mi_meas_type type,
                                   const char *name, const char *title,
                                   double value,
                                   te_mi_meas_multiplier multiplier);

#ifdef __cplusplus
}
#endif

#endif /* __DNSMASQ_TS_H__ */
