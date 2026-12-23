/*
 * Tests for the optional append-only durable state log
 * (consume-before-send, the lifetime count of preparation groups, the
 * lifetime counters of the reject monitor and pairing retirement) and the
 * per-attempt storage meter.
 */

#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dealer.h"
#include "fips204.h"
#include "prg.h"
#include "runner.h"
#include "testing.h"
#include "tpc.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

#define LOG_REC_BYTES 32U

static tpc_pair_req_t g_req;

static int get_file_size(const char *path, size_t *out)
{
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) {
        return -1;
    }
    *out = (size_t)st.st_size;
    return 0;
}

static int flip_file_byte(const char *path, size_t offset, uint8_t mask)
{
    int fd = open(path, O_RDWR);
    uint8_t b = 0U;
    if (fd < 0) {
        return -1;
    }
    if (lseek(fd, (off_t)offset, SEEK_SET) != (off_t)offset ||
        read(fd, &b, 1U) != 1) {
        close(fd);
        return -1;
    }
    b = (uint8_t)(b ^ mask);
    if (lseek(fd, (off_t)offset, SEEK_SET) != (off_t)offset ||
        write(fd, &b, 1U) != 1) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int append_file_bytes(const char *path, const uint8_t *data,
                             size_t len)
{
    int fd = open(path, O_WRONLY | O_APPEND);
    ssize_t n;
    if (fd < 0) {
        return -1;
    }
    n = write(fd, data, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int read_file_rec(const char *path, size_t index,
                         uint8_t rec[LOG_REC_BYTES])
{
    int fd = open(path, O_RDONLY);
    off_t pos = (off_t)(index * LOG_REC_BYTES);
    ssize_t n;
    if (fd < 0) {
        return -1;
    }
    if (lseek(fd, pos, SEEK_SET) != pos) {
        close(fd);
        return -1;
    }
    n = read(fd, rec, LOG_REC_BYTES);
    close(fd);
    return (n == (ssize_t)LOG_REC_BYTES) ? 0 : -1;
}

typedef struct {
    const char *state_path;
    size_t expected_min_bytes;
    int saw_r1;
    int synced_before_r1;
} r1_probe_ctx_t;

static void r1_probe_tamper(void *ctx, unsigned int round, uint8_t *frame,
                            size_t len)
{
    r1_probe_ctx_t *c = (r1_probe_ctx_t *)ctx;
    (void)frame;
    (void)len;
    if (round == 1U) {
        size_t sz = 0U;
        c->saw_r1 = 1;
        if (get_file_size(c->state_path, &sz) == 0 &&
            sz >= c->expected_min_bytes) {
            c->synced_before_r1 = 1;
        }
    }
}

static void r1_corrupt_tamper(void *ctx, unsigned int round,
                              uint8_t *frame, size_t len)
{
    (void)ctx;
    if (round == 1U && len > TPC_FRAME_HDR_BYTES + 4U) {
        frame[TPC_FRAME_HDR_BYTES + 4U] ^= 0x01U;
    }
}

static int setup_dealer_pair(const tpc_params_t *p, uint8_t tag,
                             tpc_party_t **p0, tpc_party_t **p1,
                             tpc_dealer_t **d, tpc_net_t net[2])
{
    uint8_t seed[32];
    uint8_t kseed[32];
    size_t i;
    for (i = 0U; i < 32U; i++) {
        seed[i] = (uint8_t)(tag + i);
        kseed[i] = (uint8_t)(0x5AU ^ (tag + i));
    }
    *p0 = tpc_party_new(p, 0U);
    *p1 = tpc_party_new(p, 1U);
    *d = tpc_dealer_new(p, seed);
    if (*p0 == NULL || *p1 == NULL || *d == NULL) {
        return -1;
    }
    if (tpc_dealer_keygen(*d, *p0, *p1, kseed, NULL) != 0) {
        return -1;
    }
    return tpc_net_loopback_pair(&net[0], &net[1]);
}

/*
 * Test 1: Batched consume-before-send, close, reopen & replay.
 */
static int test_consume_replay(const char *dir)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    char path0[512];
    char path1[512];
    tpc_party_t *P0 = NULL;
    tpc_party_t *P1 = NULL;
    tpc_dealer_t *d = NULL;
    tpc_net_t net[2];
    uint32_t atts[8];
    uint8_t msg[32];
    r1_probe_ctx_t probe;
    uint8_t rec[LOG_REC_BYTES];
    uint64_t n_att = 0U;
    uint64_t n_rej = 0U;
    size_t k;
    size_t sz = 0U;

    snprintf(path0, sizeof(path0), "%s/t1_p0.state", dir);
    snprintf(path1, sizeof(path1), "%s/t1_p1.state", dir);
    memset(msg, 0x33, sizeof(msg));

    CHECK(setup_dealer_pair(p, 1U, &P0, &P1, &d, net) == 0,
          "setup dealer pair");
    CHECK(tpc_party_set_state_file(P0, path0) == 0, "attach state p0");
    CHECK(tpc_party_set_state_file(P1, path1) == 0, "attach state p1");

    for (k = 0U; k < 8U; k++) {
        CHECK(tpc_dealer_prepare(d, P0, P1, &atts[k], NULL) == 0,
              "prepare attempt");
    }

    /* Probe verifies the 4 consumed records and the reject-monitor record
     * written with them hit disk before round 1 sends. */
    memset(&probe, 0, sizeof(probe));
    probe.state_path = path0;
    probe.expected_min_bytes = 5U * LOG_REC_BYTES;
    P0->tamper = r1_probe_tamper;
    P0->tamper_ctx = &probe;

    memset(&g_req, 0, sizeof(g_req));
    g_req.P[0] = P0;
    g_req.P[1] = P1;
    g_req.net[0] = &net[0];
    g_req.net[1] = &net[1];
    g_req.msg = msg;
    g_req.msglen = sizeof(msg);
    g_req.atts[0] = atts;
    g_req.atts[1] = atts;
    g_req.K = 4U;

    tpc_net_reset_stats(&net[0]);
    tpc_net_reset_stats(&net[1]);
    CHECK(tpc_pair_sign(&g_req) == 0, "pair sign batch K=4");
    CHECK(g_req.rc[0] == TPC_SIGNED || g_req.rc[0] == TPC_REJECTED,
          "valid sign outcome p0");
    CHECK(g_req.rc[0] == g_req.rc[1], "matching outcomes");
    CHECK(probe.saw_r1 && probe.synced_before_r1,
          "records written before round 1 send");
    /* Batching: one write+fsync for the whole K=4 group. */
    CHECK(P0->state_sync_ops == 1U && P1->state_sync_ops == 1U,
          "single fsync for K=4 batch");
    /* 4 consumed records, the monitor record written with them (all 4
     * attempts counted as rejected) and the monitor record written at
     * the end with the true counters. */
    CHECK(get_file_size(path0, &sz) == 0 && sz == 6U * LOG_REC_BYTES,
          "log size equals 6 records");
    n_att = P0->passed_r2;
    n_rej = P0->rejected_after_r2;
    CHECK(n_att <= 4U && n_rej <= n_att, "monitor counters out of range");
    CHECK(read_file_rec(path0, 4U, rec) == 0 && rec[4] == 0x04U &&
              rec[8] == 4U && rec[12] == 4U,
          "request not logged as 4 rejected attempts before round 1");
    CHECK(read_file_rec(path0, 5U, rec) == 0 && rec[4] == 0x04U &&
              rec[8] == (uint8_t)n_att && rec[12] == (uint8_t)n_rej,
          "true monitor counters not logged at the end of the request");
    /* Round 1 bytes unchanged. */
    CHECK(net[0].rounds[0].bytes_sent ==
              TPC_FRAME_HDR_BYTES +
                  4U * (TPC_RECORD_HDR_BYTES + tpc_r1_payload_bytes(p)),
          "round 1 byte count unchanged");

    /* Clean close: must NOT retire the pairing on disk. */
    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);

    /* Reopen Order A: restore prepared attempts 0..7, then attach state
     * log. Attempts 0..3 must be marked consumed and refused; 4..7 must
     * still sign. */
    CHECK(setup_dealer_pair(p, 1U, &P0, &P1, &d, net) == 0,
          "reopen pair A");
    for (k = 0U; k < 8U; k++) {
        CHECK(tpc_dealer_prepare(d, P0, P1, &atts[k], NULL) == 0,
              "re-prepare attempts");
    }
    CHECK(tpc_party_set_state_file(P0, path0) == 0, "replay p0");
    CHECK(tpc_party_set_state_file(P1, path1) == 0, "replay p1");
    CHECK(!P0->dead && !P1->dead, "pairing still alive after clean close");
    CHECK(P0->passed_r2 == n_att && P0->rejected_after_r2 == n_rej,
          "monitor counters reset by a restart");

    for (k = 0U; k < 4U; k++) {
        CHECK(tpc_party_attempt_status(P0, atts[k]) == TPC_ATT_CONSUMED,
              "replayed attempt consumed on p0");
        CHECK(tpc_party_attempt(P0, atts[k]) == NULL,
              "replayed attempt data erased on p0");
        CHECK(tpc_party_attempt_status(P1, atts[k]) == TPC_ATT_CONSUMED,
              "replayed attempt consumed on p1");
    }
    for (k = 4U; k < 8U; k++) {
        CHECK(tpc_party_attempt_status(P0, atts[k]) == TPC_ATT_PREPARED,
              "unconsumed attempt still prepared");
    }

    /* Reusing a consumed attempt must be refused before sending any byte.
     */
    tpc_net_reset_stats(&net[0]);
    tpc_net_reset_stats(&net[1]);
    memset(&g_req, 0, sizeof(g_req));
    g_req.P[0] = P0;
    g_req.P[1] = P1;
    g_req.net[0] = &net[0];
    g_req.net[1] = &net[1];
    g_req.msg = msg;
    g_req.msglen = sizeof(msg);
    g_req.atts[0] = &atts[2];
    g_req.atts[1] = &atts[2];
    g_req.K = 1U;
    CHECK(tpc_pair_sign(&g_req) == 0, "pair sign refused call");
    CHECK(g_req.rc[0] == TPC_REFUSED && g_req.rc[1] == TPC_REFUSED,
          "consumed attempt refused on replay");
    CHECK(net[0].total_bytes_sent == 0U && net[1].total_bytes_sent == 0U,
          "zero bytes sent on refusal");

    /* Remaining prepared attempts 4..7 still work and append 4 records. */
    g_req.atts[0] = &atts[4];
    g_req.atts[1] = &atts[4];
    g_req.K = 4U;
    CHECK(tpc_pair_sign(&g_req) == 0, "sign remaining attempts");
    CHECK(g_req.rc[0] == TPC_SIGNED || g_req.rc[0] == TPC_REJECTED,
          "remaining attempts succeed");
    CHECK(get_file_size(path0, &sz) == 0 && sz == 12U * LOG_REC_BYTES,
          "log grew to 12 records");
    CHECK(P0->passed_r2 >= n_att && P0->rejected_after_r2 >= n_rej,
          "monitor counters decreased");
    n_att = P0->passed_r2;
    n_rej = P0->rejected_after_r2;

    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);

    /* Reopen Order B: attach state log first, verify 0..7 are consumed and
     * re-adding 0..7 is rejected while adding 8 succeeds. */
    P0 = tpc_party_new(p, 0U);
    CHECK(P0 != NULL, "alloc p0 for order B");
    CHECK(tpc_party_set_state_file(P0, path0) == 0, "attach order B");
    CHECK(P0->passed_r2 == n_att && P0->rejected_after_r2 == n_rej,
          "order B monitor counters not replayed");
    for (k = 0U; k < 8U; k++) {
        CHECK(
            tpc_party_attempt_status(P0, (uint32_t)k) == TPC_ATT_CONSUMED,
            "order B attempt consumed");
    }
    CHECK(tpc_party_add_attempt(P0, 7U, tpc_attempt_alloc(p)) == -1,
          "re-adding consumed index rejected");
    CHECK(tpc_party_add_attempt(P0, 8U, tpc_attempt_alloc(p)) == 0,
          "adding fresh index 8 accepted");
    tpc_party_free(P0);

    (void)unlink(path0);
    (void)unlink(path1);
    return 0;
}

/*
 * Test 2: Retirement persists across close and reopen (both from a
 * protocol abort and from an explicit tpc_party_retire).
 */
static int test_retirement_persists(const char *dir)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    char path0[512];
    char path1[512];
    tpc_party_t *P0 = NULL;
    tpc_party_t *P1 = NULL;
    tpc_dealer_t *d = NULL;
    tpc_net_t net[2];
    uint32_t att = 0U;
    uint8_t msg[32];

    snprintf(path0, sizeof(path0), "%s/t2_p0.state", dir);
    snprintf(path1, sizeof(path1), "%s/t2_p1.state", dir);
    memset(msg, 0x77, sizeof(msg));

    CHECK(setup_dealer_pair(p, 2U, &P0, &P1, &d, net) == 0,
          "setup retire pair");
    CHECK(tpc_party_set_state_file(P0, path0) == 0, "attach p0");
    CHECK(tpc_party_set_state_file(P1, path1) == 0, "attach p1");
    CHECK(tpc_dealer_prepare(d, P0, P1, &att, NULL) == 0,
          "prepare attempt");

    /* P1 tampers with round 1 so honest P0 aborts and retires. */
    P1->tamper = r1_corrupt_tamper;
    memset(&g_req, 0, sizeof(g_req));
    g_req.P[0] = P0;
    g_req.P[1] = P1;
    g_req.net[0] = &net[0];
    g_req.net[1] = &net[1];
    g_req.msg = msg;
    g_req.msglen = sizeof(msg);
    g_req.atts[0] = &att;
    g_req.atts[1] = &att;
    g_req.K = 1U;
    CHECK(tpc_pair_sign(&g_req) == 0, "tampered pair sign");
    CHECK(g_req.rc[0] == TPC_ABORT && P0->dead, "honest p0 retired");

    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);

    /* Reopen P0 with fresh key and prepared attempt, then attach state
     * file: replay must mark P0 dead and refuse signing. */
    CHECK(setup_dealer_pair(p, 2U, &P0, &P1, &d, net) == 0,
          "reopen retire pair");
    CHECK(tpc_dealer_prepare(d, P0, P1, &att, NULL) == 0,
          "prepare after reopen");
    CHECK(tpc_party_set_state_file(P0, path0) == 0, "attach retired log");
    CHECK(P0->dead == 1 && P0->has_key == 0,
          "retirement persisted across reopen");
    CHECK(tpc_party_add_attempt(P0, 99U, tpc_attempt_alloc(p)) == -1,
          "add attempt refused on retired party");

    tpc_net_reset_stats(&net[0]);
    g_req.P[0] = P0;
    g_req.P[1] = P1;
    g_req.net[0] = &net[0];
    g_req.net[1] = &net[1];
    g_req.atts[0] = &att;
    g_req.atts[1] = &att;
    g_req.K = 1U;
    CHECK(tpc_sign(P0, &net[0], msg, sizeof(msg), NULL, 0U, &att, 1U,
                   g_req.sig[0], &g_req.chosen[0]) == TPC_REFUSED,
          "retired party refuses sign");
    CHECK(net[0].total_bytes_sent == 0U, "no bytes sent by retired party");

    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);

    (void)unlink(path0);
    (void)unlink(path1);
    return 0;
}

/*
 * Helper to create a valid 3-record state file (attempts 10, 11, 12).
 */
static int make_three_record_log(const tpc_params_t *p, const char *path)
{
    tpc_party_t *P = tpc_party_new(p, 0U);
    tpc_attempt_data_t *a;
    uint32_t k;
    if (P == NULL) {
        return -1;
    }
    (void)unlink(path);
    if (tpc_party_set_state_file(P, path) != 0) {
        tpc_party_free(P);
        return -1;
    }
    for (k = 10U; k <= 12U; k++) {
        if (tpc_party_add_attempt(P, k, tpc_attempt_alloc(p)) != 0) {
            tpc_party_free(P);
            return -1;
        }
    }
    {
        tpc_attempt_data_t *tpc_party_consume(tpc_party_t *, uint32_t);
        for (k = 10U; k <= 12U; k++) {
            a = tpc_party_consume(P, k);
            if (a == NULL) {
                tpc_party_free(P);
                return -1;
            }
            tpc_attempt_free(p, a);
        }
    }
    tpc_party_free(P);
    return 0;
}

/*
 * Test 3: Corrupt/truncated tail handling vs mid-log corruption.
 */
static int test_corrupt_handling(const char *dir)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    char path[512];
    tpc_party_t *P = NULL;
    size_t sz = 0U;
    uint8_t junk[13] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};

    snprintf(path, sizeof(path), "%s/t3.state", dir);

    /* 3a. Truncated tail record: safely ignored and trimmed. */
    CHECK(make_three_record_log(p, path) == 0, "make 3-rec log (trunc)");
    CHECK(append_file_bytes(path, junk, sizeof(junk)) == 0,
          "append partial tail");
    P = tpc_party_new(p, 0U);
    CHECK(tpc_party_set_state_file(P, path) == 0,
          "truncated tail accepted safely");
    CHECK(!P->dead, "pairing alive after truncated tail");
    CHECK(tpc_party_attempt_status(P, 10U) == TPC_ATT_CONSUMED &&
              tpc_party_attempt_status(P, 11U) == TPC_ATT_CONSUMED &&
              tpc_party_attempt_status(P, 12U) == TPC_ATT_CONSUMED,
          "all 3 valid records replayed");
    CHECK(get_file_size(path, &sz) == 0 && sz == 3U * LOG_REC_BYTES,
          "truncated tail trimmed to record boundary");
    /* Verify appending after trim stays aligned and replays cleanly. */
    CHECK(tpc_party_add_attempt(P, 13U, tpc_attempt_alloc(p)) == 0,
          "add attempt 13 after trim");
    {
        tpc_attempt_data_t *tpc_party_consume(tpc_party_t *, uint32_t);
        tpc_attempt_data_t *a = tpc_party_consume(P, 13U);
        CHECK(a != NULL, "consume 13 after trim");
        tpc_attempt_free(p, a);
    }
    tpc_party_free(P);
    P = tpc_party_new(p, 0U);
    CHECK(tpc_party_set_state_file(P, path) == 0,
          "re-replay after append");
    CHECK(tpc_party_attempt_status(P, 13U) == TPC_ATT_CONSUMED,
          "attempt 13 replayed cleanly");
    tpc_party_free(P);

    /* 3b. Bad checksum on the final record: treated as unwritten and
     * trimmed. */
    CHECK(make_three_record_log(p, path) == 0,
          "make 3-rec log (bad tail chk)");
    CHECK(flip_file_byte(path, 2U * LOG_REC_BYTES + 20U, 0x80U) == 0,
          "corrupt last record checksum");
    P = tpc_party_new(p, 0U);
    CHECK(tpc_party_set_state_file(P, path) == 0,
          "corrupt last record discarded safely");
    CHECK(!P->dead, "pairing alive after corrupt final record");
    CHECK(tpc_party_attempt_status(P, 10U) == TPC_ATT_CONSUMED &&
              tpc_party_attempt_status(P, 11U) == TPC_ATT_CONSUMED &&
              tpc_party_attempt_status(P, 12U) == TPC_ATT_UNKNOWN,
          "first two replayed, corrupt final record discarded");
    CHECK(get_file_size(path, &sz) == 0 && sz == 2U * LOG_REC_BYTES,
          "corrupt final record trimmed");
    tpc_party_free(P);

    /* 3c. Mid-log corruption (record 0 of 3): must retire the pairing. */
    CHECK(make_three_record_log(p, path) == 0, "make 3-rec log (mid)");
    CHECK(flip_file_byte(path, 10U, 0x01U) == 0, "corrupt first record");
    P = tpc_party_new(p, 0U);
    CHECK(tpc_party_set_state_file(P, path) == -1,
          "mid-log corruption rejected");
    CHECK(P->dead == 1, "mid-log corruption retires pairing");
    tpc_party_free(P);

    /* 3d. Corrupt record followed by a truncated tail: the corrupt record
     * is NOT the last record, so it must retire the pairing. */
    CHECK(make_three_record_log(p, path) == 0,
          "make 3-rec log (mid + trunc)");
    CHECK(flip_file_byte(path, 2U * LOG_REC_BYTES + 18U, 0x04U) == 0,
          "corrupt record 2");
    CHECK(append_file_bytes(path, junk, 5U) == 0, "append 5 tail bytes");
    P = tpc_party_new(p, 0U);
    CHECK(tpc_party_set_state_file(P, path) == -1,
          "corrupt non-tail record before partial tail rejected");
    CHECK(P->dead == 1, "retires pairing");
    tpc_party_free(P);

    /* 3e. Valid log for party 0 attached to party 1: retires party 1. */
    CHECK(make_three_record_log(p, path) == 0,
          "make 3-rec log (wrong id)");
    P = tpc_party_new(p, 1U);
    CHECK(tpc_party_set_state_file(P, path) == -1,
          "wrong party id rejected");
    CHECK(P->dead == 1, "wrong party id retires pairing");
    tpc_party_free(P);

    (void)unlink(path);
    return 0;
}

/*
 * Test 4: Signing at s = 64 refuses without a durable state file (sends
 * nothing, consumes nothing); s = 40 succeeds without a state file; and
 * s = 64 with the test-only escape hatch succeeds with zero sync activity.
 */
static int test_unattached_unchanged(void)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    tpc_party_t *P0 = NULL;
    tpc_party_t *P1 = NULL;
    tpc_dealer_t *d = NULL;
    tpc_net_t net[2];
    uint8_t msg[32];
    uint32_t att_check = 0U;
    int got_sig = 0;
    size_t round_try;

    memset(msg, 0xAB, sizeof(msg));
    CHECK(setup_dealer_pair(p, 4U, &P0, &P1, &d, net) == 0,
          "setup unattached pair");
    CHECK(!P0->state_attached && !P1->state_attached,
          "state unattached by default");
    CHECK(P0->sec == 64U && P1->sec == 64U, "default sec is 64");

    /* At s = 64 without a state file or escape hatch: refused, 0 bytes
     * sent, attempt remains prepared. */
    CHECK(tpc_dealer_prepare(d, P0, P1, &att_check, NULL) == 0,
          "prepare s=64 refusal check");
    tpc_net_reset_stats(&net[0]);
    tpc_net_reset_stats(&net[1]);
    memset(&g_req, 0, sizeof(g_req));
    g_req.P[0] = P0;
    g_req.P[1] = P1;
    g_req.net[0] = &net[0];
    g_req.net[1] = &net[1];
    g_req.msg = msg;
    g_req.msglen = sizeof(msg);
    g_req.atts[0] = &att_check;
    g_req.atts[1] = &att_check;
    g_req.K = 1U;
    CHECK(tpc_pair_sign(&g_req) == 0, "refused s=64 call");
    CHECK(g_req.rc[0] == TPC_REFUSED && g_req.rc[1] == TPC_REFUSED,
          "s=64 without state file must be refused");
    CHECK(net[0].total_bytes_sent == 0U && net[1].total_bytes_sent == 0U,
          "s=64 refusal must send zero bytes");
    CHECK(tpc_party_attempt_status(P0, att_check) == TPC_ATT_PREPARED &&
              tpc_party_attempt_status(P1, att_check) == TPC_ATT_PREPARED,
          "s=64 refusal must not consume attempt");

    /* At s = 40 without a state file: permitted without escape hatch. */
    P0->sec = 40U;
    P1->sec = 40U;
    CHECK(tpc_pair_sign(&g_req) == 0, "s=40 unattached sign");
    CHECK((g_req.rc[0] == TPC_SIGNED || g_req.rc[0] == TPC_REJECTED) &&
              g_req.rc[0] == g_req.rc[1],
          "s=40 without state file must succeed");
    CHECK(P0->state_sync_ops == 0U && P1->state_sync_ops == 0U,
          "zero sync ops at s=40");

    /* Restore s = 64 and enable test-only escape hatch. */
    P0->sec = 64U;
    P1->sec = 64U;
    tpc_test_party_allow_no_state(P0, 1);
    tpc_test_party_allow_no_state(P1, 1);

    for (round_try = 0U; round_try < 8U && !got_sig; round_try++) {
        uint32_t atts[4];
        size_t k;
        for (k = 0U; k < 4U; k++) {
            CHECK(tpc_dealer_prepare(d, P0, P1, &atts[k], NULL) == 0,
                  "prepare unattached");
        }
        tpc_net_reset_stats(&net[0]);
        tpc_net_reset_stats(&net[1]);
        memset(&g_req, 0, sizeof(g_req));
        g_req.P[0] = P0;
        g_req.P[1] = P1;
        g_req.net[0] = &net[0];
        g_req.net[1] = &net[1];
        g_req.msg = msg;
        g_req.msglen = sizeof(msg);
        g_req.atts[0] = atts;
        g_req.atts[1] = atts;
        g_req.K = 4U;
        CHECK(tpc_pair_sign(&g_req) == 0, "unattached sign");
        CHECK(g_req.rc[0] == g_req.rc[1], "matching outcomes");
        CHECK(P0->state_sync_ops == 0U && P1->state_sync_ops == 0U &&
                  P0->state_sync_ns == 0U && P1->state_sync_ns == 0U,
              "zero sync activity when unattached");
        if (g_req.rc[0] == TPC_SIGNED) {
            CHECK(tpc_fips_verify(p, g_req.sig[0], msg, sizeof(msg), NULL,
                                  0U, P0->pk),
                  "signature verifies");
            got_sig = 1;
        }
    }
    CHECK(got_sig, "produced at least one signature");

    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);
    return 0;
}

/*
 * Test 5: Per-party per-attempt storage meter cross-check across all
 * ML-DSA levels.
 */
static int test_storage_bytes(void)
{
    const tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65,
                                   TPC_LEVEL_87};
    size_t i;

    CHECK(tpc_attempt_storage_bytes(NULL) == 0U, "NULL params returns 0");
    for (i = 0U; i < 3U; i++) {
        const tpc_params_t *p = tpc_params_get(levels[i]);
        size_t nw = p->w1_bits * p->k * TPC_N;
        size_t mac_n = TPC_MAC_REPS * p->gates * TPC_GR_DEG;
        size_t expected =
            sizeof(tpc_attempt_data_t) + p->l * TPC_N * sizeof(int32_t) +
            TPC_BITVEC_BYTES(nw) + 2U * nw * sizeof(tpc_block128_t) +
            p->gates * sizeof(uint16_t) + 2U * mac_n * sizeof(uint16_t) +
            p->gates * p->D * sizeof(tpc_block128_t);
        size_t got = tpc_attempt_storage_bytes(p);
        CHECK(got == expected, "storage bytes matches exact buffer sum");
    }
    return 0;
}

/*
 * Write a log holding one record of party 0 with the given kind and the
 * two value fields (valid magic, reserved bytes and checksum).
 */
static int make_rec_log(const char *path, uint8_t kind, uint32_t val,
                        uint32_t val2)
{
    static const uint8_t dom[16] = {'T', 'P', 'C', '-', 'S', 'T',
                                    'A', 'T', 'E', '-', 'R', 'E',
                                    'C', '-', 'v', '1'};
    uint8_t in[32];
    uint8_t rec[LOG_REC_BYTES];
    int fd;
    ssize_t n;
    unsigned int b;
    memset(rec, 0, sizeof(rec));
    memcpy(rec, "TPC1", 4U);
    rec[4] = kind;
    for (b = 0U; b < 4U; b++) {
        rec[8U + b] = (uint8_t)((val >> (8U * b)) & 0xFFU);
        rec[12U + b] = (uint8_t)((val2 >> (8U * b)) & 0xFFU);
    }
    memcpy(in, dom, 16U);
    memcpy(in + 16, rec, 16U);
    tpc_shake256(rec + 16, 16U, in, sizeof(in));
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return -1;
    }
    n = write(fd, rec, sizeof(rec));
    close(fd);
    return (n == (ssize_t)sizeof(rec)) ? 0 : -1;
}

static int make_group_rec_log(const char *path, uint32_t count)
{
    return make_rec_log(path, 0x03U, count, 0U);
}

/*
 * Test 6: Lifetime count of preparation groups: written before a group
 * starts, replayed on reopen, merged with groups started while no log was
 * attached, and enforced at TPC_MAX_PREP_GROUPS by retiring the pairing.
 */
static int test_group_counter(const char *dir)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    tpc_attempt_data_t *tpc_party_consume(tpc_party_t *, uint32_t);
    char path[512];
    tpc_party_t *P = NULL;
    tpc_attempt_data_t *a = NULL;
    uint8_t rec[LOG_REC_BYTES];
    size_t sz = 0U;

    snprintf(path, sizeof(path), "%s/t6.state", dir);

    /* 6a. Every group appends one synced record with the running count;
     * the records interleave with consumed marks. */
    (void)unlink(path);
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "attach empty log");
    CHECK(P->prep_groups == 0U, "fresh pairing has no groups");
    CHECK(tpc_party_begin_group(P) == 0 && tpc_party_begin_group(P) == 0,
          "first two groups accepted");
    CHECK(P->prep_groups == 2U && P->state_sync_ops == 2U,
          "one synced record per group");
    CHECK(tpc_party_add_attempt(P, 5U, tpc_attempt_alloc(p)) == 0,
          "add attempt 5");
    a = tpc_party_consume(P, 5U);
    CHECK(a != NULL, "consume attempt 5");
    tpc_attempt_free(p, a);
    CHECK(tpc_party_begin_group(P) == 0 && P->prep_groups == 3U,
          "third group accepted");
    CHECK(get_file_size(path, &sz) == 0 && sz == 4U * LOG_REC_BYTES,
          "log holds 3 group records and 1 consumed record");
    CHECK(read_file_rec(path, 3U, rec) == 0 &&
              memcmp(rec, "TPC1", 4U) == 0 && rec[4] == 0x03U &&
              rec[5] == 0U && rec[8] == 3U && rec[9] == 0U &&
              rec[10] == 0U && rec[11] == 0U,
          "group record carries kind 3 and the running count");
    CHECK(!P->dead, "pairing alive below the limit");
    tpc_party_free(P);

    /* Reopen: the count and the consumed mark are both replayed, and
     * nothing is appended. */
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay group records");
    CHECK(P->prep_groups == 3U && !P->dead, "group count persisted");
    CHECK(tpc_party_attempt_status(P, 5U) == TPC_ATT_CONSUMED,
          "consumed mark replayed next to group records");
    CHECK(get_file_size(path, &sz) == 0 && sz == 4U * LOG_REC_BYTES,
          "replay appends nothing when the log is current");
    tpc_party_free(P);

    /* A torn final group record was never synced, so its group never
     * sent a byte: it is trimmed and the count is the previous one. */
    CHECK(flip_file_byte(path, 3U * LOG_REC_BYTES + 20U, 0x10U) == 0,
          "corrupt final group record");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "torn final group record discarded");
    CHECK(P->prep_groups == 2U && !P->dead,
          "count falls back to the last synced record");
    CHECK(get_file_size(path, &sz) == 0 && sz == 3U * LOG_REC_BYTES,
          "torn final group record trimmed");
    CHECK(tpc_party_begin_group(P) == 0 && P->prep_groups == 3U,
          "group accepted after trim");
    tpc_party_free(P);
    (void)unlink(path);

    /* 6b. Groups started without a log are written when one is attached.
     */
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL, "alloc unattached party");
    CHECK(tpc_party_begin_group(P) == 0 && tpc_party_begin_group(P) == 0,
          "groups counted without a log");
    CHECK(P->prep_groups == 2U && P->state_sync_ops == 0U,
          "in-memory count without a log");
    CHECK(tpc_party_set_state_file(P, path) == 0, "attach log later");
    CHECK(get_file_size(path, &sz) == 0 && sz == 1U * LOG_REC_BYTES,
          "attach writes the in-memory count");
    tpc_party_free(P);
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay count written at attach");
    CHECK(P->prep_groups == 2U, "count written at attach persisted");
    tpc_party_free(P);
    (void)unlink(path);

    /* 6c. The limit: the last permitted group is accepted and leaves the
     * pairing alive across a reopen; the next request retires it. */
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL, "alloc party near the limit");
    P->prep_groups = TPC_MAX_PREP_GROUPS - 1U;
    CHECK(tpc_party_set_state_file(P, path) == 0, "attach near the limit");
    CHECK(tpc_party_begin_group(P) == 0, "last permitted group accepted");
    CHECK(P->prep_groups == TPC_MAX_PREP_GROUPS && !P->dead,
          "pairing alive with the limit reached");
    tpc_party_free(P);

    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay at the limit");
    CHECK(P->prep_groups == TPC_MAX_PREP_GROUPS && !P->dead,
          "limit count persisted, pairing still alive");
    CHECK(tpc_party_add_attempt(P, 1U, tpc_attempt_alloc(p)) == 0,
          "restore a prepared attempt");
    CHECK(get_file_size(path, &sz) == 0 && sz == 2U * LOG_REC_BYTES,
          "log size before the refused group");
    CHECK(tpc_party_begin_group(P) == -1,
          "group beyond the limit refused");
    CHECK(P->dead == 1 && P->has_key == 0,
          "refusal at the limit retires the pairing");
    CHECK(tpc_party_attempt(P, 1U) == NULL &&
              tpc_party_attempt_status(P, 1U) != TPC_ATT_PREPARED,
          "retirement at the limit erases prepared attempts");
    CHECK(P->prep_groups == TPC_MAX_PREP_GROUPS,
          "refused group is not counted");
    CHECK(get_file_size(path, &sz) == 0 && sz == 3U * LOG_REC_BYTES,
          "retirement at the limit logged");
    CHECK(tpc_party_begin_group(P) == -1,
          "retired pairing refuses groups");
    CHECK(get_file_size(path, &sz) == 0 && sz == 3U * LOG_REC_BYTES,
          "refusal by a retired pairing appends nothing");
    tpc_party_free(P);

    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay retired log");
    CHECK(P->dead == 1, "retirement at the limit persisted");
    tpc_party_free(P);
    (void)unlink(path);

    /* The limit also holds without a log. */
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL, "alloc unattached party at the limit");
    P->prep_groups = TPC_MAX_PREP_GROUPS;
    CHECK(tpc_party_begin_group(P) == -1 && P->dead == 1,
          "limit enforced without a log");
    tpc_party_free(P);

    /* 6d. Group records with a count of 0 or above the limit are
     * corruption; a well-formed count is replayed. */
    CHECK(make_group_rec_log(path, 7U) == 0, "make group record 7");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "well-formed group record accepted");
    CHECK(P->prep_groups == 7U && !P->dead, "group record 7 replayed");
    tpc_party_free(P);

    CHECK(make_group_rec_log(path, 0U) == 0, "make group record 0");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == -1,
          "group record with count 0 rejected");
    CHECK(P->dead == 1, "count 0 retires pairing");
    tpc_party_free(P);

    CHECK(make_group_rec_log(path, TPC_MAX_PREP_GROUPS + 1U) == 0,
          "make group record above the limit");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == -1,
          "group record above the limit rejected");
    CHECK(P->dead == 1, "count above the limit retires pairing");
    tpc_party_free(P);

    (void)unlink(path);
    return 0;
}

/* A corrupted party flips one bit of its round-3 tag of the first record,
 * so the receiver counts that attempt as rejected. */
static void r3_tag_tamper(void *ctx, unsigned int round, uint8_t *frame,
                          size_t len)
{
    size_t off = *(const size_t *)ctx;
    if (round == 3U && len > off) {
        frame[off] ^= 0x80U;
    }
}

/*
 * One-attempt requests against a peer that suppresses every signature,
 * until P0 has counted `want` more attempts or is retired. Returns the
 * result of the last request of P0, or -100 on a harness failure.
 */
static int suppressed_requests(tpc_party_t *P0, tpc_party_t *P1,
                               tpc_dealer_t *d, tpc_net_t net[2],
                               uint64_t want, size_t *used)
{
    uint8_t msg[32];
    uint64_t target = P0->passed_r2 + want;
    size_t tries;
    int last = -100;
    memset(msg, 0x5C, sizeof(msg));
    for (tries = 0U; tries < 64U; tries++) {
        uint32_t att = 0U;
        if (P0->dead || P0->passed_r2 >= target) {
            break;
        }
        if (tpc_dealer_prepare(d, P0, P1, &att, NULL) != 0) {
            return -100;
        }
        memset(&g_req, 0, sizeof(g_req));
        g_req.P[0] = P0;
        g_req.P[1] = P1;
        g_req.net[0] = &net[0];
        g_req.net[1] = &net[1];
        g_req.msg = msg;
        g_req.msglen = sizeof(msg);
        g_req.atts[0] = &att;
        g_req.atts[1] = &att;
        g_req.K = 1U;
        if (tpc_pair_sign(&g_req) != 0) {
            return -100;
        }
        (*used)++;
        last = g_req.rc[0];
    }
    return last;
}

/*
 * Test 7: Lifetime counters of the reject monitor: logged as rejected
 * before a request sends, corrected when it returns, replayed on reopen,
 * and effective across a restart.
 */
static int test_monitor_counters(const char *dir)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    int tpc_party_begin_sign(tpc_party_t *, const uint32_t *, size_t,
                             tpc_attempt_data_t **);
    int tpc_party_end_sign(tpc_party_t *);
    /* Full suppression first retires an ML-DSA-44 pairing at this count.
     */
    const uint64_t n_first = 350U;
    char path[512];
    tpc_party_t *P = NULL;
    tpc_party_t *P1 = NULL;
    tpc_dealer_t *d = NULL;
    tpc_net_t net[2];
    tpc_attempt_data_t *out[2];
    uint32_t two[2] = {1U, 2U};
    uint32_t one = 3U;
    uint8_t rec[LOG_REC_BYTES];
    size_t tag_off = TPC_FRAME_HDR_BYTES + TPC_RECORD_HDR_BYTES +
                     23U * p->l * TPC_N / 8U;
    size_t used = 0U;
    size_t sz = 0U;
    size_t k;
    int last;

    snprintf(path, sizeof(path), "%s/t7.state", dir);
    (void)unlink(path);

    /* 7a. A request that never returns (a crash) is replayed as K
     * monitored and rejected attempts. */
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "attach empty log");
    P->passed_r2 = 10U;
    P->rejected_after_r2 = 7U;
    for (k = 1U; k <= 3U; k++) {
        CHECK(tpc_party_add_attempt(P, (uint32_t)k,
                                    tpc_attempt_alloc(p)) == 0,
              "add attempt");
    }
    CHECK(tpc_party_begin_sign(P, two, 2U, out) == 0, "begin request");
    tpc_attempt_free(p, out[0]);
    tpc_attempt_free(p, out[1]);
    CHECK(P->state_sync_ops == 1U, "one synced write per request start");
    CHECK(P->passed_r2 == 10U && P->rejected_after_r2 == 7U,
          "request start changed the counters in memory");
    CHECK(get_file_size(path, &sz) == 0 && sz == 3U * LOG_REC_BYTES,
          "2 consumed records and 1 monitor record");
    CHECK(read_file_rec(path, 2U, rec) == 0 &&
              memcmp(rec, "TPC1", 4U) == 0 && rec[4] == 0x04U &&
              rec[8] == 12U && rec[9] == 0U && rec[12] == 9U &&
              rec[13] == 0U,
          "monitor record carries kind 4 and both counters");
    tpc_party_free(P);

    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay interrupted request");
    CHECK(P->passed_r2 == 12U && P->rejected_after_r2 == 9U && !P->dead,
          "interrupted request not replayed as rejected attempts");
    CHECK(tpc_party_attempt_status(P, 1U) == TPC_ATT_CONSUMED &&
              tpc_party_attempt_status(P, 2U) == TPC_ATT_CONSUMED,
          "attempts of the interrupted request not consumed");

    /* 7b. A request that returns writes the true counters, without a
     * second sync; they are what a reopen finds. */
    CHECK(tpc_party_add_attempt(P, 3U, tpc_attempt_alloc(p)) == 0,
          "add attempt 3");
    CHECK(tpc_party_begin_sign(P, &one, 1U, out) == 0, "begin request 2");
    tpc_attempt_free(p, out[0]);
    P->passed_r2 = 13U;
    CHECK(tpc_party_end_sign(P) == 0, "end request 2");
    CHECK(P->state_sync_ops == 1U, "request end must not sync");
    CHECK(get_file_size(path, &sz) == 0 && sz == 6U * LOG_REC_BYTES,
          "request 2 appended 3 records");
    CHECK(read_file_rec(path, 4U, rec) == 0 && rec[4] == 0x04U &&
              rec[8] == 13U && rec[12] == 10U,
          "request 2 not logged as rejected at its start");
    CHECK(read_file_rec(path, 5U, rec) == 0 && rec[4] == 0x04U &&
              rec[8] == 13U && rec[12] == 9U,
          "true counters not logged at the end of request 2");
    tpc_party_free(P);

    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay completed request");
    CHECK(P->passed_r2 == 13U && P->rejected_after_r2 == 9U,
          "true counters not replayed");
    tpc_party_free(P);

    /* 7c. If the unsynced final record is lost, the counts written at the
     * start of the request stand. */
    CHECK(flip_file_byte(path, 5U * LOG_REC_BYTES + 20U, 0x10U) == 0,
          "corrupt final monitor record");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "lost final monitor record discarded");
    CHECK(P->passed_r2 == 13U && P->rejected_after_r2 == 10U && !P->dead,
          "lost final record did not fall back to the rejected counts");
    tpc_party_free(P);
    (void)unlink(path);

    /* 7d. Counters accumulated without a log are written at attach. */
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL, "alloc unattached party");
    P->passed_r2 = 5U;
    P->rejected_after_r2 = 3U;
    CHECK(tpc_party_set_state_file(P, path) == 0, "attach log later");
    CHECK(get_file_size(path, &sz) == 0 && sz == 1U * LOG_REC_BYTES,
          "attach writes the in-memory counters");
    tpc_party_free(P);
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay counters written at attach");
    CHECK(P->passed_r2 == 5U && P->rejected_after_r2 == 3U,
          "counters written at attach not persisted");
    CHECK(get_file_size(path, &sz) == 0 && sz == 1U * LOG_REC_BYTES,
          "replay appends nothing when the log is current");
    tpc_party_free(P);

    /* 7e. More rejections than attempts is corruption; counters beyond
     * the record range refuse the request before anything is consumed. */
    CHECK(make_rec_log(path, 0x04U, 9U, 4U) == 0, "make monitor record");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "well-formed monitor record accepted");
    CHECK(P->passed_r2 == 9U && P->rejected_after_r2 == 4U,
          "monitor record not replayed");
    tpc_party_free(P);
    CHECK(make_rec_log(path, 0x04U, 4U, 9U) == 0,
          "make bad monitor record");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == -1,
          "monitor record with more rejections than attempts accepted");
    CHECK(P->dead == 1, "malformed monitor record did not retire");
    tpc_party_free(P);
    CHECK(make_rec_log(path, 0x01U, 4U, 1U) == 0,
          "make bad consumed record");
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == -1,
          "consumed record with a nonzero reserved field accepted");
    tpc_party_free(P);
    (void)unlink(path);
    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "attach for range check");
    P->passed_r2 = 0xFFFFFFFFULL;
    P->rejected_after_r2 = 1U;
    CHECK(tpc_party_add_attempt(P, 1U, tpc_attempt_alloc(p)) == 0,
          "add attempt for range check");
    one = 1U;
    CHECK(tpc_party_begin_sign(P, &one, 1U, out) == -1,
          "request beyond the counter range accepted");
    CHECK(tpc_party_attempt_status(P, 1U) == TPC_ATT_PREPARED,
          "refused request consumed its attempt");
    tpc_party_free(P);
    (void)unlink(path);

    /* 7f. The monitor is cumulative across a restart: one attempt short
     * of the first retirement under full suppression, close, reopen, and
     * the next counted attempt retires the pairing. */
    CHECK(setup_dealer_pair(p, 7U, &P, &P1, &d, net) == 0,
          "setup monitor pair");
    CHECK(tpc_party_set_state_file(P, path) == 0, "attach p0");
    tpc_test_party_allow_no_state(P1, 1);
    P1->tamper = r3_tag_tamper;
    P1->tamper_ctx = &tag_off;
    tpc_test_party_set_reject_counters(P, n_first - 2U, n_first - 2U);
    last = suppressed_requests(P, P1, d, net, 1U, &used);
    CHECK(last == TPC_REJECTED && !P->dead &&
              P->passed_r2 == n_first - 1U &&
              P->rejected_after_r2 == n_first - 1U,
          "pairing not one attempt short of retirement");
    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P);
    tpc_party_free(P1);

    CHECK(setup_dealer_pair(p, 7U, &P, &P1, &d, net) == 0,
          "reopen monitor pair");
    for (k = 0U; k < used; k++) {
        uint32_t att = 0U;
        CHECK(tpc_dealer_prepare(d, P, P1, &att, NULL) == 0,
              "restore used attempt indices");
    }
    CHECK(tpc_party_set_state_file(P, path) == 0, "replay p0");
    tpc_test_party_allow_no_state(P1, 1);
    P1->tamper = r3_tag_tamper;
    P1->tamper_ctx = &tag_off;
    CHECK(!P->dead && P->passed_r2 == n_first - 1U &&
              P->rejected_after_r2 == n_first - 1U,
          "monitor counters reset by a restart");
    last = suppressed_requests(P, P1, d, net, 1U, &used);
    CHECK(last == TPC_ABORT && P->dead == 1 && P->has_key == 0,
          "monitor did not fire across a restart");
    tpc_net_close(&net[0]);
    tpc_net_close(&net[1]);
    tpc_dealer_free(d);
    tpc_party_free(P);
    tpc_party_free(P1);

    P = tpc_party_new(p, 0U);
    CHECK(P != NULL && tpc_party_set_state_file(P, path) == 0,
          "replay retired log");
    CHECK(P->dead == 1, "monitor retirement not persisted");
    tpc_party_free(P);

    (void)unlink(path);
    return 0;
}

int main(void)
{
    char tmpl[] = "/tmp/tpc_durable_XXXXXX";
    char *dir = mkdtemp(tmpl);
    int rc = 0;

    if (dir == NULL) {
        fprintf(stderr, "FAIL: mkdtemp failed\n");
        return 1;
    }

    if (test_consume_replay(dir) != 0) {
        rc = 1;
    } else if (test_retirement_persists(dir) != 0) {
        rc = 1;
    } else if (test_corrupt_handling(dir) != 0) {
        rc = 1;
    } else if (test_unattached_unchanged() != 0) {
        rc = 1;
    } else if (test_storage_bytes() != 0) {
        rc = 1;
    } else if (test_group_counter(dir) != 0) {
        rc = 1;
    } else if (test_monitor_counters(dir) != 0) {
        rc = 1;
    }

    (void)rmdir(dir);
    if (rc == 0) {
        printf("PASS: test_durable_state\n");
    }
    return rc;
}
