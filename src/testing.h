/*
 * Test-only escape hatches and inspection hooks.
 *
 * This header is not part of the production library interface. Calling
 * these functions can weaken security guarantees (such as the statistical
 * security batch floor or the durable state requirement) or expose
 * internal state; they exist solely for unit tests, regression tests, and
 * controlled benchmark comparisons.
 */

#ifndef TPC_TESTING_H
#define TPC_TESTING_H

#ifdef TPC_TESTING

#    include <stddef.h>
#    include <stdint.h>

#    ifndef __cplusplus
#        include "params.h"
#        include "tpc.h"
#    endif

#    ifdef __cplusplus
extern "C" {
#    endif

struct tpc_net;
struct tpc_off;
struct tpc_tinyot;

#    ifndef __cplusplus
/*
 * Permit triple_batch < 2^20 when sec >= 64 on an offline context.
 * Passing batch > 0 enables the override and sets the batch size to
 * `batch`; passing 0 disables the override and restores the 2^20 floor
 * when sec >= 64.
 */
void tpc_test_off_allow_small_batch(struct tpc_off *o, size_t batch);

/*
 * Reduce the next group's pre-allocated triple pool by `shortfall`
 * triples so a multiplexed lane hits a pool refill attempt while lanes
 * are active (which must fail closed).
 */
void tpc_test_off_set_pool_shortfall(struct tpc_off *o, size_t shortfall);

/*
 * Permit tpc_sign without an attached durable state file when sec >= 64.
 */
void tpc_test_party_allow_no_state(tpc_party_t *P, int allow);

/*
 * Set the lifetime attempt and rejection counters on a party for
 * reject-rate monitoring tests.
 */
void tpc_test_party_set_reject_counters(tpc_party_t *P, uint64_t attempts,
                                        uint64_t rejected);

/*
 * Force Round-3 completion on `P` to take the hint-weight rejection
 * branch regardless of the actual hint weight.
 */
void tpc_test_party_force_hint_reject(tpc_party_t *P, int on);

/*
 * Evaluate the normative reject-rate threshold for parameter set `p` and
 * lifetime counters (`attempts`, `rejected`). Returns 1 if the observed
 * rejection count exceeds the one-sided binomial tail bound at 2^-131
 * false-alarm probability (for attempts >= 256), 0 otherwise.
 */
int tpc_test_reject_rate_exceeded(const tpc_params_t *p, uint64_t attempts,
                                  uint64_t rejected);
#    endif /* !__cplusplus */

/*
 * Copy the raw 16-byte check value `t` from the most recent TinyOT MAC
 * check comparison on `ctx`. Returns 1 if a value was recorded, else 0.
 */
int tpc_test_tinyot_last_check_value(const struct tpc_tinyot *ctx,
                                     uint8_t out[16]);

/*
 * Copy the party's own 32-byte share and monotonic counter from the most
 * recent TinyOT coin toss on `ctx`.
 */
void tpc_test_tinyot_last_coin_share(const struct tpc_tinyot *ctx,
                                     uint8_t mine[32], uint64_t *ctr);

/*
 * Expand the n 128-bit GF(2^128) linear-check weights derived from
 * (pid, ctr, xored) under the "tinyot-open" coin label.
 */
void tpc_test_tinyot_open_chi(const uint8_t pid[32], uint64_t ctr,
                              const uint8_t xored[32], size_t n,
                              uint8_t *chi_out);

/*
 * Test-only rushing hook for tpc_net_mux_run(): when installed on `net`,
 * each multiplexed round receives the peer's flight before invoking `fn`
 * (which may inspect `rx` and rewrite queued lane `tx` buffers in place)
 * and then transmits the local flight.
 */
typedef void (*tpc_test_mux_rush_fn)(void *ctx, uint64_t round,
                                     size_t n_lanes, void **tx,
                                     const size_t *tx_len, void **rx,
                                     const size_t *rx_len);
void tpc_test_net_set_mux_rush_hook(struct tpc_net *net,
                                    tpc_test_mux_rush_fn fn, void *ctx);

/*
 * Transcript recording and post-setup checkpointing hooks for comparing
 * the baseline non-streaming triple path against the streaming replay
 * path.
 */
typedef struct {
    uint8_t tx_digest[32];
    uint8_t rx_digest[32];
    uint8_t ordered_digest[32];
    uint8_t fs_digest[16];
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t events;
    uint64_t io_rounds;
    uint64_t ferret_rounds_send;
    uint64_t ferret_rounds_recv;
} tpc_test_tinyot_transcript_t;

typedef struct tpc_test_tinyot_snap tpc_test_tinyot_snap_t;

void tpc_test_tinyot_set_force_non_streaming(struct tpc_tinyot *ctx,
                                             int on);
tpc_test_tinyot_snap_t *tpc_test_tinyot_snapshot(struct tpc_tinyot *ctx);
void tpc_test_tinyot_restore(struct tpc_tinyot *ctx,
                             const tpc_test_tinyot_snap_t *snap);
void tpc_test_tinyot_snapshot_free(tpc_test_tinyot_snap_t *snap);
void tpc_test_tinyot_transcript_begin(struct tpc_tinyot *ctx);
void tpc_test_tinyot_transcript_end(struct tpc_tinyot *ctx,
                                    tpc_test_tinyot_transcript_t *out);

/*
 * Compare the prefetched binary LPN slice kernels (full and sparse
 * stride-3 sender/receiver variants) against emp::Lpn::compute_slice on
 * random inputs across multiple table sizes, slice lengths, PRG offsets,
 * and stride phases. Returns 0 on exact agreement, -1 on mismatch.
 */
int tpc_test_tinyot_lpn_kernels(void);

/*
 * Direct entry points to internal domain-tagged hash functions for the
 * table-driven oracle layout test suite. Each wrapper invokes the exact
 * library implementation used on the protocol path.
 */
void tpc_test_tinyot_coin_commit(uint8_t out[32], const uint8_t pid[32],
                                 uint64_t ctr, const uint8_t share[32]);
void tpc_test_tinyot_coin_expand(uint8_t *out, size_t outlen,
                                 const uint8_t pid[32], uint64_t ctr,
                                 const uint8_t xored[32],
                                 const char *label);
void tpc_test_tinyot_chk_digest(uint8_t out[32], const uint8_t pid[32],
                                uint64_t ctr, const uint8_t t_le[16]);
void tpc_test_tinyot_chk_commit(uint8_t out[32], const uint8_t pid[32],
                                uint64_t ctr, uint8_t party,
                                const uint8_t salt[16],
                                const uint8_t dig[32]);

#    ifndef __cplusplus
void tpc_test_gmw_priv_hash(uint8_t out[32], const uint8_t pid[32],
                            uint64_t ctr, uint8_t party,
                            const uint8_t acc_le[16]);
void tpc_test_gmw_coin_commit(uint8_t out[32], const uint8_t pid[32],
                              uint64_t ctr, const uint8_t share[32]);

void tpc_test_off_coin_commit(uint8_t out[32], const uint8_t pid[32],
                              uint64_t ctr, const uint8_t share[32]);
void tpc_test_off_open_hash(uint8_t out[32], const uint8_t ctx[41],
                            uint8_t sender, const uint8_t *macs_le,
                            size_t n);
void tpc_test_off_row_hash(uint8_t *out, size_t outlen, uint8_t tag,
                           const uint8_t pid[32], uint32_t bat,
                           uint32_t row, uint8_t party,
                           const uint8_t blk_le[16]);
void tpc_test_off_eq_in_hash(uint8_t out[32], const uint8_t pid[32],
                             uint32_t bat, const uint8_t *s_f68, size_t M);

void tpc_test_off_gr_ggm(uint8_t out[32], const uint8_t pid[32],
                         const uint8_t seed[16]);
void tpc_test_off_gr_leaf_seed(uint8_t out[32], const uint8_t pid[32],
                               const uint8_t leaf[16], uint8_t prover,
                               uint8_t rep, uint64_t ctr);
void tpc_test_off_gr_ot_hash(uint8_t out[16], const uint8_t pid[32],
                             uint8_t sender, uint32_t k,
                             const uint8_t x_le[16]);
void tpc_test_off_gr_leaf_hash(uint8_t out[32], const uint8_t pid[32],
                               uint8_t prover, uint8_t rep, uint8_t idx,
                               const uint8_t leaf[16]);

void tpc_test_off_link_zk_hash(uint8_t out[32], const uint8_t pid[32],
                               const uint8_t ctx[41], uint8_t prover,
                               const uint8_t *t_le, size_t cnt);
void tpc_test_off_link_zk_chal(uint8_t out[16], const uint8_t pid[32],
                               const uint8_t seed[32], uint32_t run);

void tpc_test_off_zq_mac(uint8_t out[32], const uint8_t *ctx,
                         size_t ctxlen, uint8_t sender,
                         const uint32_t *elems, size_t nelems);
void tpc_test_off_zq_ggm(uint8_t out[32], const uint8_t pid[32],
                         const uint8_t seed[16]);
void tpc_test_off_zq_leaf_seed(uint8_t out[32], const uint8_t pid[32],
                               const uint8_t leaf[16], uint8_t prover,
                               uint8_t rep, uint64_t ctr);
void tpc_test_off_zq_ot_hash(uint8_t out[16], const uint8_t pid[32],
                             uint8_t sender, uint32_t k,
                             const uint8_t x_le[16]);
void tpc_test_off_zq_leaf_hash(uint8_t out[32], const uint8_t pid[32],
                               uint8_t prover, uint8_t rep, uint8_t idx,
                               const uint8_t leaf[16]);
void tpc_test_off_zq_zk_hash(uint8_t out[32], const uint8_t pid[32],
                             const uint8_t ctx[41], uint8_t prover,
                             const uint8_t *t_le, size_t cnt);
void tpc_test_off_zq_zk_chal(uint8_t out[16], const uint8_t pid[32],
                             const uint8_t seed[32]);

/*
 * Run the key-generation Z_q sVOLE GGM tree setup and, when m > 0, commit
 * to m canonical Z_q values, optionally copying out lambda and both leaf
 * arrays for inspection.
 */
int tpc_test_off_zq_vole_roundtrip(struct tpc_off *o, size_t m,
                                   const uint32_t *x, uint32_t *mac,
                                   uint32_t *key,
                                   uint8_t lambda_out[TPC_MAC_REPS],
                                   uint8_t *leaf_p_out,
                                   uint8_t *leaf_v_out);
#    endif /* !__cplusplus */

#    ifdef __cplusplus
}
#    endif

#endif /* TPC_TESTING */

#endif /* TPC_TESTING_H */
