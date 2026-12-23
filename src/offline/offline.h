/*
 * Two-party preprocessing with malicious security: the material of the
 * online phase that is not a direct output of the Boolean preprocessing
 * circuit.
 *
 *   - Table gates. From the authenticated wires alpha_j[0 .. n-2] and K_j
 *     of every comparison gate, the two parties derive the D strings
 *     sigma^i_j[x], XOR-shares of F_j[x] (Delta_0 xor Delta_1) with
 *     F_j[x] = K_j xor [x < alpha_j mod D]. The table is split into a
 *     one-hot vector E of the high part of alpha (16 entries), a suffix
 *     vector T of the low part, and the outer product E (x) T. The outer
 *     product is computed with row triples c = a b (one bit a times a
 *     string b per row) generated from correlated OTs, checked row by row
 *     with a keyed linear check over F_2[x]/(x^68 + x^9 + 1) whose result
 *     is compared through a 256-bit equality test, then randomly permuted
 *     to the gates and combined with a [27, 16, 6] binary code so that the
 *     leakage of a corrupted party on single rows is erased.
 *
 *   - Commitments over Z_{2^n} with keys in the Galois ring GR(2^n, 8),
 *     from an all-but-one vector OLE (one GGM tree with 256 leaves per
 *     repetition, 9 repetitions), for the mask shares of every attempt and
 *     for the key shares modulo 2^n. A consistency check opens 68 random
 *     subset sums of the committed values (each masked by a fresh
 * committed mask) and proves in zero knowledge, on the authenticated bits
 * of the same values, that the opened sums are the sums of the circuit
 *     values; this binds the commitments used online to the bits used by
 *     the circuit.
 *
 * Every failed check is fatal: the context refuses all further work, and
 * the party record passed to the failing call is retired. Batches of the
 * table gates and consistency runs are strictly sequential, and every
 * public coin is drawn only after all material it tests is fixed.
 *
 * A pairing starts at most TPC_MAX_PREP_GROUPS preparation groups. Every
 * group is counted in the party record, and in its state log when one is
 * attached, before the group sends its first byte. The request for one
 * more group sends nothing and retires the pairing like a failed check,
 * erasing the attempts that are still prepared; tpc_party_t.prep_groups
 * tells a caller how many groups are left.
 *
 * Both parties call every function in the same order over a connected
 * transport.
 */

#ifndef TPC_OFFLINE_H
#define TPC_OFFLINE_H

#include <stddef.h>
#include <stdint.h>

#include "bool/tinyot.h"
#include "net.h"
#include "params.h"
#include "tpc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Number of subset-sum checks of a consistency run. */
#define TPC_OFF_LINK_CHECKS 68U
/* Rows per gate in the outer product (length of the code). */
#define TPC_OFF_CODE_LEN 27U
/* Dimension of the code (the 16 entries of the one-hot vector). */
#define TPC_OFF_CODE_DIM 16U

/* Sub-protocols with separate byte counters. */
typedef enum {
    TPC_OFF_SETUP = 0, /* identifiers, Boolean backend, commitment keys */
    TPC_OFF_KEY,       /* key-share inputs, commitments, consistency */
    TPC_OFF_TRIPLES,   /* AND triple generation, whole batches */
    TPC_OFF_GMW,       /* Boolean preprocessing circuit evaluation (GMW) */
    TPC_OFF_FLAGS,     /* group checked opening of range flags */
    TPC_OFF_ONEHOT,    /* one-hot ANDs: openings and their MAC check */
    TPC_OFF_ROW_COT,   /* random authenticated bits of the rows */
    TPC_OFF_ROW_PROD,  /* row products: OT messages and corrections */
    TPC_OFF_ROW_CHECK, /* keyed check messages of the rows */
    TPC_OFF_EQ,        /* equality test of the check values */
    TPC_OFF_ROW_OPEN,  /* checked openings after the permutation */
    TPC_OFF_COIN,      /* public coins */
    TPC_OFF_MASK_INPUT, /* input of the mask-share bits */
    TPC_OFF_COMMIT,     /* commitment corrections of the mask shares */
    TPC_OFF_LINK_MASK,  /* consistency masks: bit inputs, commitments */
    TPC_OFF_LINK_OPEN,  /* opened subset sums and their MAC hash */
    TPC_OFF_LINK_PROOF, /* zero-knowledge proofs of the subset sums */
    TPC_OFF_NCAT
} tpc_off_cat_t;

/* Counters of one sub-protocol, as seen by one party. */
typedef struct {
    /* Bytes sent and received, including correlated-OT extension. */
    uint64_t sent;
    uint64_t recv;
    /* Part of `sent` / `recv` spent inside correlated-OT extension. */
    uint64_t cot_sent;
    uint64_t cot_recv;
    /* Correlated OTs delivered (both directions). */
    uint64_t cots;
    /* AND triples consumed (generated, for TPC_OFF_TRIPLES). */
    uint64_t ands;
    /* Synchronous round trips and transport recv counters. */
    uint64_t sync_rtts;
    uint64_t exchanges;
    uint64_t recv_after_send;
    uint64_t recv_calls;
    uint64_t cot_sync_rtts;
    uint64_t cot_recv_after_send;
    uint64_t cot_recv_calls;
    uint64_t cot_ferret_refills;
    /* Wall time in nanoseconds. */
    uint64_t ns;
} tpc_off_meter_t;

/* Minimum AND-triple batch size required for statistical security >= 64.
 */
#define TPC_OFF_MIN_BATCH_SEC64 ((size_t)1U << 20)

typedef struct {
    /* Statistical security of the AND triple batches (default 64). */
    unsigned sec;
    /* AND triples per bucketing batch (0 = default: 2^20 for s >= 64,
     * exact group size for s < 64). When sec >= 64, values below
     * TPC_OFF_MIN_BATCH_SEC64 (2^20) are raised to 2^20. */
    size_t triple_batch;
    /* Optional path to the circuit netlists directory (NULL = auto). */
    const char *netlist_dir;
} tpc_off_opts_t;

#ifdef TPC_TESTING
/*
 * Deviations from the protocol for tests: the party with the fault set
 * deviates once, at the first occasion, in the way described.
 */
typedef enum {
    TPC_OFF_FAULT_NONE = 0,
    /* flip one bit of the own share of a row product before step 3 */
    TPC_OFF_FAULT_ROW_PRODUCT,
    /* flip one bit of the keyed check message of every row (an error in
     * one row is detected only if the receiver's share of a is 1) */
    TPC_OFF_FAULT_ROW_CHECK,
    /* flip one bit of the own check value before the equality test */
    TPC_OFF_FAULT_EQ_VALUE,
    /* flip one opened share after the permutation */
    TPC_OFF_FAULT_ROW_OPEN,
    /* flip one bit of a commitment correction (one repetition) */
    TPC_OFF_FAULT_COMMIT,
    /* commit to r + 1 instead of the mask share r (all repetitions) */
    TPC_OFF_FAULT_COMMIT_VALUE,
    /* add 1 to one opened subset sum */
    TPC_OFF_FAULT_LINK_OPEN,
    /* flip one committed AND output of a subset-sum proof */
    TPC_OFF_FAULT_LINK_PROOF,
    /* flip one bit of a MAC sent with the opened bits of a one-hot AND */
    TPC_OFF_FAULT_ONEHOT,
    /* P1 inputs an out-of-range nonce share R = q + 5000 */
    TPC_OFF_FAULT_NONCE_RANGE,
    /* P0 inputs an out-of-range w^0 = q + 5000 */
    TPC_OFF_FAULT_W0_RANGE
} tpc_off_fault_t;
#endif /* TPC_TESTING */

typedef struct tpc_off tpc_off_t;

/*
 * Pairing setup of party `id` on a connected transport: exchange of
 * nonces and the pairing identifier, the Boolean backend (global key
 * Delta), and the commitment keys in both directions. Returns NULL on
 * failure.
 */
tpc_off_t *tpc_off_new(const tpc_params_t *p, uint8_t id, tpc_net_t *net,
                       const tpc_off_opts_t *opts);

/* Erase and free the context (the transport is not closed). */
void tpc_off_free(tpc_off_t *o);

/* 1 if a check failed (the pairing is over), else 0. */
int tpc_off_dead(const tpc_off_t *o);

/* The own global key Delta_i. */
void tpc_off_delta(const tpc_off_t *o, tpc_block128_t *delta);

/* Effective AND-triple batch size configured on the context (0 if NULL).
 */
size_t tpc_off_triple_batch(const tpc_off_t *o);

/*
 * Write the pairing values into the party record: pid, Delta_i and the
 * Galois-ring keys Lambda on the peer's commitments. Refuses and returns
 * -1 if o or P is NULL, either is dead, or their parameter sets or party
 * IDs do not match. Returns 0 on success.
 */
int tpc_off_bind_party(const tpc_off_t *o, tpc_party_t *P);

/*
 * Both parties input n bits each: own_bits[k] (one byte per bit) is this
 * party's k-th input. out[i] receives the n wires of P_i's input (the
 * input of P_i is known to P_i). Releases with tpc_abits_release.
 */
int tpc_off_input(tpc_off_t *o, size_t n, const uint8_t *own_bits,
                  tpc_abits_t out[2]);

/*
 * Key shares modulo 2^n: P_i holds sn (G = (l + k) N values, the shares of
 * (s1 || s2)). Both parties input the bits, commit to the values, and run
 * the consistency check. On success P->sn, P->sn_mac and P->sn_key are
 * set. Returns 0, or -1 (then the pairing is over and P is retired).
 */
int tpc_off_commit_key(tpc_off_t *o, tpc_party_t *P, const uint16_t *sn);

/*
 * Two-party distributed key generation using the key-generation Boolean
 * circuit C_kg:
 *   1. rho from a public coin (no oracle expansion); A = ExpandA(rho).
 *   2. Batched rejection sampling through c_kg_keygen with range flags on
 *      P1's Z_q shares, delivering additive shares of (s1 || s2) mod q and
 *      mod 2^n.
 *   3. Commitments and consistency proofs (Pi_Dual) over Z_{2^n} and Z_q
 *      against the exact C_kg wires.
 *   4. Bound opening of t^i = A s1^i + s2^i mod q, reconstruction of
 *      t = t^0 + t^1 mod q, Power2Round(t) -> (t1, t0), pk and tr.
 * On success P holds the full public key and its secret shares. Returns 0,
 * or -1 (then the pairing is over and P is retired).
 */
int tpc_off_keygen(tpc_off_t *o, tpc_party_t *P);

/*
 * Outputs of the Boolean preprocessing circuit for one attempt, as held by
 * one party; the inputs of tpc_off_prepare. y and the w1 wires are passed
 * through to the attempt record unchanged (ownership moves).
 */
typedef struct {
    int32_t *y;
    uint8_t *w1_bits;
    tpc_block128_t *w1_mac;
    tpc_block128_t *w1_key;
    /* G (n - 1) wires; bit b of alpha_j is wire j (n - 1) + b. */
    tpc_abits_t alpha;
    /* G wires K_j = alpha_j[n - 1] xor dir_j. */
    tpc_abits_t kbit;
    /* Own mask shares r^i_j (G values modulo 2^n). */
    uint16_t *r;
    /* Bits of the mask shares of P_0 and P_1 (wire j n + b is bit b of
     * r^i_j), each known to its owner, as used by the circuit. */
    tpc_abits_t mask[2];
} tpc_off_attempt_in_t;

/* Default number of attempts per preparation group (3 / 2 / 2). */
size_t tpc_off_default_group(const tpc_params_t *p);

/*
 * Evaluate the preprocessing Boolean circuits for a group of A attempts:
 * ensures the triple pool covers the whole group (circuits, one-hot ANDs
 * and equality test), evaluates the z and w coefficient circuits with the
 * GMW evaluator, opens and checks all range flags in one checked opening,
 * and fills in[0..A). Starts a preparation group (counted against
 * TPC_MAX_PREP_GROUPS) that the next tpc_off_prepare completes. On failure
 * the pairing is ended and P is retired.
 */
int tpc_off_eval_group(tpc_off_t *o, tpc_party_t *P, size_t A,
                       tpc_off_attempt_in_t *in);

/*
 * Full two-party preprocessing of a group of A attempts: evaluates the
 * preprocessing circuits (tpc_off_eval_group), commits to the mask shares,
 * runs the consistency proof against the circuit input wires, builds the
 * comparison tables, and records all A prepared attempts in P. This is
 * one preparation group (counted against TPC_MAX_PREP_GROUPS). On failure
 * the pairing is ended and P is retired.
 */
int tpc_off_prepare_group(tpc_off_t *o, tpc_party_t *P, size_t A,
                          uint32_t *atts);

/*
 * Prepare A attempts as one group from already-evaluated circuit outputs:
 * commitments to the mask shares, one consistency run per prover, the
 * table gates of all A G gates in one batch. On success each attempt is
 * recorded in P as prepared and its index is written to atts[k]. The
 * call completes a group started by tpc_off_eval_group; without one it is
 * a preparation group of its own (counted against TPC_MAX_PREP_GROUPS).
 * The inputs are consumed (released) in all cases. Returns 0, or -1 (the
 * pairing is over and P is retired).
 */
int tpc_off_prepare(tpc_off_t *o, tpc_party_t *P, size_t A,
                    tpc_off_attempt_in_t *in, uint32_t *atts);

/*
 * Input of the mask-share bits of A attempts: each party inputs the bits
 * of its in[a].r; in[a].mask[0..1] receive the wires. For a circuit
 * evaluator that already holds these input wires this call is not needed.
 */
int tpc_off_input_masks(tpc_off_t *o, size_t A, tpc_off_attempt_in_t *in);

/* Release the buffers of an attempt input that was not consumed. */
void tpc_off_attempt_in_release(const tpc_params_t *p,
                                tpc_off_attempt_in_t *in);

/* Counters per sub-protocol (array of TPC_OFF_NCAT). */
void tpc_off_get_meters(const tpc_off_t *o, tpc_off_meter_t *out);
void tpc_off_reset_meters(tpc_off_t *o);

/* Name of a counter category. */
const char *tpc_off_cat_name(tpc_off_cat_t c);

#ifdef TPC_TESTING
/* Test hook: deviate once (see tpc_off_fault_t). */
void tpc_off_inject_fault(tpc_off_t *o, tpc_off_fault_t f, size_t index);
#endif

#ifdef __cplusplus
}
#endif

#endif /* TPC_OFFLINE_H */
