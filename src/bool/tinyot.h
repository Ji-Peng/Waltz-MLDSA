/*
 * Two-party authenticated Boolean bits and AND triples with malicious
 * security (TinyOT with bucketed sacrifice and combining, IACR ePrint
 * 2015/901), built on Ferret silent correlated OT.
 *
 * Representation (two-party BDOZ layout over GF(2^128)). Each party P_i
 * holds a global key Delta_i with least significant bit 1. A shared bit
 * x = x_0 XOR x_1 is held by P_i as
 *
 *     bit = x_i,
 *     mac = M_i = K_{1-i} XOR x_i * Delta_{1-i}   (MAC on x_i under the
 *                                                  peer's Delta),
 *     key = K_i                                   (key for the peer's
 *                                                  share x_{1-i}).
 *
 * Triple generation per output triple, with bucket size B:
 *   - B^2 candidate triples from 3 random correlated OTs per direction
 *     each. The correlated OT that authenticates the first factor also
 *     serves, after hashing, as the random OT of the cross-term
 *     multiplication, so the only explicit bits are one multiplication
 *     correction and one derandomisation bit per candidate and direction.
 *   - Sacrifice in buckets of size B (two opened bits per sacrificed
 *     candidate), then combining in buckets of size B against leakage on
 *     the first factor (one opened bit per combining step).
 *   - All opened values and all sacrifice equations are verified with a
 *     single random linear combination of their MAC relations, so the
 *     sacrifice equations are checked against zero without being opened.
 *
 * Every function is called by both parties in the same order. A return
 * value of -1 after the parties are connected means that this party
 * detected a deviation (or a transport failure) and aborted; the context
 * then refuses further work. An inconsistency detected inside the Ferret
 * correlated-OT extension terminates the process.
 */

#ifndef TPC_BOOL_TINYOT_H
#define TPC_BOOL_TINYOT_H

#include <stddef.h>
#include <stdint.h>

#include "net.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Domain-separation tags for Boolean backend checks (first input byte). */
#define TPC_TAG_GMW_PRIV 0x45U
#define TPC_TAG_CHK_COM_0 0x46U
#define TPC_TAG_CHK_COM_1 0x47U
#define TPC_TAG_CHK_DIG 0x4AU
#define TPC_TAG_COIN 0x4EU
#define TPC_TAG_COIN_EXP 0x4FU

/* Element of GF(2^128): w[0] holds coefficients 0..63, w[1] 64..127. */
typedef struct {
    uint64_t w[2];
} tpc_gf128_t;

/* n authenticated shared bits, BDOZ layout (see above). */
typedef struct {
    size_t n;
    /* Own shares, one byte (0 or 1) per bit. */
    uint8_t *bit;
    /* MAC on the own share under the peer's Delta. */
    tpc_gf128_t *mac;
    /* Key for the peer's share under the own Delta. */
    tpc_gf128_t *key;
} tpc_abits_t;

/* n authenticated triples with c = a AND b. */
typedef struct {
    size_t n;
    tpc_abits_t a;
    tpc_abits_t b;
    tpc_abits_t c;
} tpc_triples_t;

/*
 * Traffic counters of one party, in bytes this party sent / received.
 * `setup_*` covers the one-time setup in tpc_tinyot_new (coin tossing and
 * the base OTs and bootstrap of both Ferret instances). `cot_*` covers the
 * Ferret extensions run after setup, and `cot_count` the correlated OTs
 * they delivered (both directions). `proto_*` covers everything else.
 */
typedef struct {
    uint64_t setup_sent;
    uint64_t setup_recv;
    uint64_t cot_sent;
    uint64_t cot_recv;
    uint64_t cot_count;
    uint64_t cot_sync_rtts;
    uint64_t cot_recv_after_send;
    uint64_t cot_recv_calls;
    uint64_t cot_ferret_refills;
    uint64_t proto_sent;
    uint64_t proto_recv;
} tpc_tinyot_stats_t;

typedef struct tpc_tinyot tpc_tinyot_t;

/*
 * Smallest bucket size B for which the two-stage bucketing of n output
 * triples (B^2 n + B candidates, B of them opened) fails with probability
 * at most 2^-sec, by the combinatorial bound of the sacrifice stage plus
 * the combining stage. Gives B = 3 for sec = 40 and B = 4 for sec = 64 at
 * n >= 2^20. Returns -1 if n == 0 or no B <= 16 suffices.
 */
int tpc_tinyot_bucket_size(unsigned sec, size_t n);

/*
 * Set up party `party` (0 or 1) on a connected channel: sample Delta (with
 * LSB 1), agree on session identifiers, and run the one-time setup of the
 * two Ferret instances (party 0 is the sender of the first, party 1 of the
 * second). The channel must stay open and is not closed by
 * tpc_tinyot_free. Returns NULL on failure.
 */
tpc_tinyot_t *tpc_tinyot_new(int party, tpc_net_t *net);
/*
 * Same as tpc_tinyot_new, binding all domain-separated hashes in the
 * context to the caller-supplied 32-byte pairing identifier `pid` (if
 * non-NULL; when NULL, a fresh 32-byte identifier is derived from the
 * session coin).
 */
tpc_tinyot_t *tpc_tinyot_new_with_pid(int party, tpc_net_t *net,
                                      const uint8_t pid[32]);
void tpc_tinyot_free(tpc_tinyot_t *ctx);

/* Copy the 32-byte pairing identifier bound to this context. */
void tpc_tinyot_pid(const tpc_tinyot_t *ctx, uint8_t pid[32]);

/* Return and advance the monotonic check counter of this context. */
uint64_t tpc_tinyot_next_chk_ctr(tpc_tinyot_t *ctx);

/* Return and advance the monotonic coin counter of this context. */
uint64_t tpc_tinyot_next_coin_ctr(tpc_tinyot_t *ctx);

/* Own global key Delta. */
void tpc_tinyot_delta(const tpc_tinyot_t *ctx, tpc_gf128_t *delta);

/* Produce n uniformly random authenticated bits. Returns 0 or -1. */
int tpc_tinyot_abits(tpc_tinyot_t *ctx, size_t n, tpc_abits_t *out);

/*
 * Stream n random COTs from each direction in exact rcot order without
 * materialising all n authenticated bits at once. `sink` receives chunks
 * of keys (is_mac == 0) and MACs (is_mac == 1, own share bit = LSB of each
 * MAC) at offsets [off, off + len). Returns 0 or -1.
 */
typedef void (*tpc_cot_half_sink_fn)(void *ctx, int is_mac, size_t off,
                                     const tpc_gf128_t *blocks,
                                     size_t len);
int tpc_tinyot_cots_stream_halves(tpc_tinyot_t *ctx, size_t n,
                                  tpc_cot_half_sink_fn sink,
                                  void *sink_ctx);

/*
 * Run n independent malicious-secure 1-out-of-2 random OTs in each
 * direction using a separate base-OT setup, independent of this context's
 * global key Delta. As sender, this party receives independent random
 * 128-bit keys k0[k] and k1[k]; as receiver, it receives a random choice
 * bit choice[k] in {0, 1} and the chosen key recv_k[k] matching the
 * peer's k0[k] (when choice[k] == 0) or k1[k] (when choice[k] == 1).
 * Returns 0 on success, -1 on failure.
 */
int tpc_tinyot_base_rot(tpc_tinyot_t *ctx, size_t n, uint8_t *choice,
                        tpc_gf128_t *k0, tpc_gf128_t *k1,
                        tpc_gf128_t *recv_k);

/*
 * Produce n authenticated AND triples at statistical security `sec`
 * (40 or 64; any value in 1..128 is accepted) with the bucket size of
 * tpc_tinyot_bucket_size. All checks of the generation run inside this
 * call; on success the triples are verified. Returns 0 or -1.
 */
int tpc_tinyot_triples(tpc_tinyot_t *ctx, size_t n, unsigned sec,
                       tpc_triples_t *out);

/*
 * Open x->n shared bits into out[0..n) (one byte per bit). The MACs are
 * not checked here: their relations are queued for tpc_tinyot_check, and
 * opened values must not be relied on before that check passes.
 */
int tpc_tinyot_open(tpc_tinyot_t *ctx, const tpc_abits_t *x, uint8_t *out);

/*
 * Batched MAC check of every opening queued since the previous check:
 * one random linear combination over GF(2^128) under a jointly tossed
 * coin, verified via a salted commit-then-open equality check. Returns 0
 * if all MACs verify, -1 (and aborts the context) otherwise.
 */
int tpc_tinyot_check(tpc_tinyot_t *ctx);

/* Number of opened bits currently awaiting tpc_tinyot_check. */
size_t tpc_tinyot_pending_count(const tpc_tinyot_t *ctx);

/* Current counters; reset_stats zeroes all but the setup counters. */
void tpc_tinyot_get_stats(const tpc_tinyot_t *ctx,
                          tpc_tinyot_stats_t *out);
void tpc_tinyot_reset_stats(tpc_tinyot_t *ctx);

/* Allocate (zeroed) / release authenticated-bit and triple buffers. */
int tpc_abits_alloc(tpc_abits_t *x, size_t n);
void tpc_abits_release(tpc_abits_t *x);
void tpc_triples_release(tpc_triples_t *t);

/*
 * Wipe and advise the OS that consumed items [start, end) are no longer
 * needed, tracking the last discarded page boundary per backing array so
 * repeated small increments still reclaim boundary pages once wholly
 * consumed without altering unconsumed items.
 */
void tpc_abits_discard_range(tpc_abits_t *x, size_t start, size_t end);
void tpc_triples_discard_range(tpc_triples_t *t, size_t start, size_t end);

#ifdef TPC_TESTING
/*
 * Test hook: make this party deviate from the protocol in the next
 * tpc_tinyot_triples call, on candidate triple `index` (taken modulo the
 * number of candidates).
 *   TPC_TINYOT_FAULT_SHARE: flip the share of the product before
 *     authenticating it, so the candidate is incorrect but carries a
 *     valid MAC.
 *   TPC_TINYOT_FAULT_MAC: flip one bit of the MAC on the first factor.
 */
typedef enum {
    TPC_TINYOT_FAULT_NONE = 0,
    TPC_TINYOT_FAULT_SHARE = 1,
    TPC_TINYOT_FAULT_MAC = 2
} tpc_tinyot_fault_t;

void tpc_tinyot_inject_fault(tpc_tinyot_t *ctx, tpc_tinyot_fault_t kind,
                             size_t index);
#endif /* TPC_TESTING */

#ifdef __cplusplus
}
#endif

#endif /* TPC_BOOL_TINYOT_H */
