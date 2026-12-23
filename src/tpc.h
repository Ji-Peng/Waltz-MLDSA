/*
 * Two-party ML-DSA signing: party state and the three-round online
 * signing protocol.
 *
 * Each party holds additive shares of the signing key and, per signing
 * attempt, preprocessed material: a share of the nonce y modulo q,
 * authenticated Boolean shares of w1 = HighBits(A y), committed mask
 * shares of the comparison gates, and the gates' comparison tables as
 * XOR-shares of (fail bit) x (Delta_0 xor Delta_1). The online phase opens
 * w1 (round 1), opens the masked gate inputs under Galois-ring MACs (round
 * 2), derives a release key from the gate outputs and exchanges the
 * encrypted shares of z (round 3), then completes the signature locally.
 * The output is a FIPS 204 signature that the standard verification
 * algorithm accepts.
 */

#ifndef TPC_TPC_H
#define TPC_TPC_H

#include <stddef.h>
#include <stdint.h>

#include "bshare.h"
#include "net.h"
#include "params.h"
#include "poly.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Frame header: type, version, sender, u16 record count, pid. */
#define TPC_FRAME_HDR_BYTES 37U
#define TPC_FRAME_VERSION 0x02U
#define TPC_RECORD_HDR_BYTES 4U
#define TPC_MAX_REQUEST_ATTEMPTS 64U

/* Results of tpc_sign. */
#define TPC_SIGNED 0
#define TPC_REJECTED 1
#define TPC_ABORT (-1)
#define TPC_REFUSED (-2)

/* Status of an attempt index in a party's durable attempt record. */
#define TPC_ATT_UNKNOWN 0U
#define TPC_ATT_PREPARED 1U
#define TPC_ATT_CONSUMED 2U

/* Preparation groups a pairing may start in its lifetime. The statistical
 * error budget of the preprocessing is computed for this many groups. */
#define TPC_MAX_PREP_GROUPS 65536U

/* Preprocessed material of one attempt, as held by one party P_i. */
typedef struct {
    /* l N: share of the nonce y modulo q (y = y^0 + y^1 mod q). */
    int32_t *y;
    /* k N w1_bits packed share bits x^i of the w1 wires; wire
     * (poly * N + coeff) * w1_bits + b is bit b of that w1 coefficient. */
    uint8_t *w1_bits;
    /* MAC M[x^i] of each own share bit under the peer's global key. */
    tpc_block128_t *w1_mac;
    /* Key K_i[x^{1-i}] on each peer share bit under the own global key. */
    tpc_block128_t *w1_key;
    /* G mask shares r^i_j modulo 2^n. */
    uint16_t *r;
    /* MACs of the own mask shares, [rep][gate][TPC_GR_DEG]. */
    uint16_t *r_mac;
    /* Keys on the peer's mask shares, [rep][gate][TPC_GR_DEG]. */
    uint16_t *r_key;
    /* G x D strings sigma^i_j[x]: XOR-shares of F_j[x] (Delta_0 xor
     * Delta_1). */
    tpc_block128_t *table;
} tpc_attempt_data_t;

typedef struct {
    uint32_t att;
    uint8_t status;
    tpc_attempt_data_t *data;
} tpc_att_rec_t;

#ifdef TPC_TESTING
/*
 * Test hook: called on every outgoing frame just before it is sent
 * (round is 1, 2 or 3). Tests use it to model a party that deviates from
 * the protocol; it is never set in normal operation.
 */
typedef void (*tpc_tamper_fn)(void *ctx, unsigned int round,
                              uint8_t *frame, size_t len);
#endif /* TPC_TESTING */

typedef struct {
    const tpc_params_t *p;
    uint8_t id;
    uint8_t pid[32];
    int dead;
    int has_key;

    /* Global key Delta_i of the authenticated bits. */
    tpc_block128_t delta;
    /* Keys on the peer's commitments modulo 2^n: one element of
     * {0,1}^8 (an element of the key set of GR(2^n, 8)) per repetition. */
    uint8_t lambda[TPC_MAC_REPS];

    /* Public key and derived public values. */
    uint8_t pk[TPC_MAX_PK_BYTES];
    uint8_t tr[TPC_TR_BYTES];
    /* t = A s1 + s2, canonical */
    int32_t t[TPC_MAX_K * TPC_N];
    /* centred */
    int32_t t0[TPC_MAX_K * TPC_N];
    tpc_poly_t a_ntt[TPC_MAX_K * TPC_MAX_L];

    /* Key shares: s1 modulo q; (s1 || s2) modulo 2^n with commitments. */
    int32_t s1q[TPC_MAX_L * TPC_N];
    /* (l + k) N shares modulo 2^n */
    uint16_t *sn;
    /* MACs of own shares, [rep][(l + k) N][8] */
    uint16_t *sn_mac;
    /* keys on the peer's shares, [rep][(l + k) N][8] */
    uint16_t *sn_key;

    /*
     * Attempt record, sorted by att (indices are assigned increasingly).
     */
    tpc_att_rec_t *atts;
    size_t natts;
    size_t cap_atts;

    /* Preparation groups started in the lifetime of the pairing (at most
     * TPC_MAX_PREP_GROUPS); kept in the state log when one is attached. */
    uint32_t prep_groups;

    /* Reject monitoring: attempts that passed round 2, how many of them
     * ended rejected by a round-3 tag mismatch, and diagnostic count of
     * public hint-weight rejections. The first two are lifetime counters
     * of the pairing, kept in the state log when one is attached. */
    uint64_t passed_r2;
    uint64_t rejected_after_r2;
    uint64_t hint_rejected;

#ifdef TPC_TESTING
    tpc_tamper_fn tamper;
    void *tamper_ctx;
    int force_hint_reject;
#endif

    /* Reusable per-party working buffers for tpc_sign (opaque). */
    void *sign_scratch;

    /* Statistical security parameter of the pairing (default 64). */
    unsigned int sec;

#ifdef TPC_TESTING
    /* Internal test-only configuration (opaque; managed via testing.h). */
    void *test_opts;
#endif

    /* Append-only durable state log (required when sec >= 64). */
    int state_fd;
    int state_attached;
    int state_retired_logged;
    uint64_t state_sync_ns;
    uint64_t state_sync_ops;
} tpc_party_t;

/* Allocate a party P_id (id 0 or 1) for the given parameter set. */
tpc_party_t *tpc_party_new(const tpc_params_t *p, uint8_t id);

/* Erase and free a party. */
void tpc_party_free(tpc_party_t *P);

/*
 * Attach (or detach, if path is NULL) an append-only durable state log
 * recording consumed attempts, started preparation groups, the counters
 * of the reject monitor and pairing retirement. Replays any existing
 * records on attach: a truncated or bad-checksum final record is discarded
 * safely, while any other corruption retires P and returns -1. The group
 * count and each monitor counter become the larger of the logged and the
 * in-memory value, and are written to the log if the log is behind. A
 * signing request that was cut short by a crash is replayed as K monitored
 * and rejected attempts. Returns 0 on success, -1 on I/O error or non-tail
 * corruption.
 *
 * The log withstands crashes: a record is on the disk before the bytes it
 * guards are sent. It does not detect being replaced by an older copy of
 * itself, which would bring back consumed attempts, a lower group count,
 * lower monitor counters and a retired pairing. A deployment must keep
 * the file on storage that cannot be rolled back, or bind it to a
 * monotonic counter of the platform.
 */
int tpc_party_set_state_file(tpc_party_t *P, const char *path);

/*
 * End the pairing for good: erase the global keys, the key shares and all
 * prepared material, and set the dead mark. Every later request is
 * refused.
 */
void tpc_party_retire(tpc_party_t *P);

/*
 * Charge one preparation group to the pairing; called before the group
 * sends its first byte. With a state log attached, the new count is
 * written and synced before the call returns. Returns 0, or -1 if the
 * pairing is dead, if TPC_MAX_PREP_GROUPS groups have already been started
 * or if the record cannot be stored; in the last two cases P is retired.
 */
int tpc_party_begin_group(tpc_party_t *P);

/*
 * Bytes of prepared-attempt state held by one party for one prepared
 * attempt (descriptor plus aligned buffer slab kept until consumption).
 * Returns 0 if p is NULL.
 */
size_t tpc_attempt_storage_bytes(const tpc_params_t *p);

/* Allocate zeroed attempt material for parameter set p. */
tpc_attempt_data_t *tpc_attempt_alloc(const tpc_params_t *p);

/* Erase and free attempt material. */
void tpc_attempt_free(const tpc_params_t *p, tpc_attempt_data_t *a);

/*
 * Record attempt `att` as prepared with material `a` (ownership moves to
 * the party). Attempt indices must strictly increase. Returns 0, or -1 if
 * the index is not fresh or the pairing is dead (then `a` is freed).
 */
int tpc_party_add_attempt(tpc_party_t *P, uint32_t att,
                          tpc_attempt_data_t *a);

/* Status of an attempt index: TPC_ATT_UNKNOWN, _PREPARED or _CONSUMED. */
uint8_t tpc_party_attempt_status(const tpc_party_t *P, uint32_t att);

/* Prepared material of an attempt (NULL unless prepared). */
const tpc_attempt_data_t *tpc_party_attempt(const tpc_party_t *P,
                                            uint32_t att);

/*
 * Sign message `msg` with context string `ctx` (pure ML-DSA, FIPS 204
 * Algorithm 2 formatting) using the K prepared attempts atts[0] < .. <
 * atts[K-1], in three rounds over `net`.
 *
 * Returns
 *   TPC_SIGNED    sig (p->sig_bytes) holds the signature of the first
 *                 attempt, in index order, that produced one; *chosen is
 *                 its position in atts;
 *   TPC_REJECTED  no attempt produced a signature;
 *   TPC_ABORT     a check failed or a message was missing or malformed;
 * the pairing is retired; TPC_REFUSED   the request was refused before
 * anything was sent (dead pairing, an attempt not prepared, already
 * consumed, or indices not strictly increasing). All K attempts are
 * recorded as consumed before the first byte is sent, and their material
 * is erased when the call returns. With a state log attached, the reject
 * monitor counters are written with the consumed records (all K attempts
 * counted as rejected) and again, with their true values, when the call
 * returns TPC_SIGNED or TPC_REJECTED.
 */
int tpc_sign(tpc_party_t *P, tpc_net_t *net, const uint8_t *msg,
             size_t msglen, const uint8_t *ctx, size_t ctxlen,
             const uint32_t *atts, size_t K, uint8_t *sig, size_t *chosen);

/* Online payload bytes per attempt in rounds 1, 2, 3 (without framing). */
size_t tpc_r1_payload_bytes(const tpc_params_t *p);
size_t tpc_r2_payload_bytes(const tpc_params_t *p);
size_t tpc_r3_payload_bytes(const tpc_params_t *p);

#ifdef __cplusplus
}
#endif

#endif /* TPC_TPC_H */
