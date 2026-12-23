/*
 * Malicious-secure two-party GMW evaluator for Boolean circuits over BDOZ
 * authenticated shares (GF(2^128) MACs backed by TinyOT / Ferret COT).
 *
 * Circuits are loaded from Bristol Fashion netlists (XOR, AND, INV) with
 * port metadata specifying input ownership (P0 private, P1 private, or
 * joint-random) and output disposition (open to both, private to P0,
 * private to P1, or kept as authenticated shares).
 *
 * Evaluation batches N parallel instances of one or more circuits in
 * lockstep, opening all Beaver-triple masked values (d, e) of each AND
 * depth layer in a single round. All intermediate openings are checked in
 * one batched GF(2^128) MAC check before any output share is sent, and
 * all opened or privately revealed outputs are verified by a final
 * batched MAC check before any output is released to the caller.
 */

#ifndef TPC_BOOL_GMW_H
#define TPC_BOOL_GMW_H

#include <stddef.h>
#include <stdint.h>

#include "bool/tinyot.h"
#include "net.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TPC_GMW_PORT_NAME_MAX 64U

/* Ownership of an input port. */
typedef enum {
    TPC_GMW_IN_P0 = 0,
    TPC_GMW_IN_P1 = 1,
    TPC_GMW_IN_JOINT_RANDOM = 2
} tpc_gmw_in_owner_t;

/* Receiver / disposition of an output port. */
typedef enum {
    TPC_GMW_OUT_BOTH = 0,
    TPC_GMW_OUT_P0 = 1,
    TPC_GMW_OUT_P1 = 2,
    TPC_GMW_OUT_SECRET = 3
} tpc_gmw_out_recv_t;

typedef enum {
    TPC_GMW_GATE_XOR = 0,
    TPC_GMW_GATE_AND = 1,
    TPC_GMW_GATE_INV = 2
} tpc_gmw_gate_op_t;

typedef struct {
    char name[TPC_GMW_PORT_NAME_MAX];
    uint32_t width;
    /* Offset within input wires [0..total_in_bits) or output wires. */
    uint32_t wire_offset;
    /* tpc_gmw_in_owner_t for inputs; tpc_gmw_out_recv_t for outputs. */
    int role;
} tpc_gmw_port_t;

typedef struct {
    uint8_t op;
    uint32_t in0;
    uint32_t in1;
    uint32_t out;
} tpc_gmw_gate_t;

/*
 * Parsed Bristol Fashion circuit partitioned by multiplicative (AND)
 * depth. Linear gates (XOR, INV) at depth d sit in
 * lin_gates[lin_off[d] .. lin_off[d + 1]) in topological order; AND gates
 * at depth d >= 1 sit in and_gates[and_off[d] .. and_off[d + 1]).
 */
typedef struct {
    uint32_t num_wires;
    uint32_t num_gates;
    uint32_t num_and;
    uint32_t num_xor;
    uint32_t num_inv;
    uint32_t and_depth;
    uint32_t total_in_bits;
    uint32_t total_out_bits;
    uint32_t num_in_ports;
    uint32_t num_out_ports;
    tpc_gmw_port_t *in_ports;
    tpc_gmw_port_t *out_ports;
    tpc_gmw_gate_t *lin_gates;
    uint32_t *lin_off;
    tpc_gmw_gate_t *and_gates;
    uint32_t *and_off;
} tpc_gmw_circuit_t;

/* Online GMW traffic counters for one party (bytes sent / received). */
typedef struct {
    uint64_t input_sent;
    uint64_t input_recv;
    uint64_t and_sent;
    uint64_t and_recv;
    uint64_t output_sent;
    uint64_t output_recv;
    uint64_t check_sent;
    uint64_t check_recv;
    uint64_t and_gates;
    uint64_t and_rounds;
} tpc_gmw_stats_t;

#ifdef TPC_TESTING
/*
 * Test fault injection hook: make this party deviate during the next
 * evaluation.
 *   TPC_GMW_FAULT_AND_D: flip the d share of the index-th AND instance.
 *   TPC_GMW_FAULT_AND_E: flip the e share of the index-th AND instance.
 *   TPC_GMW_FAULT_OUT_BOTH: flip the index-th "both" output share.
 *   TPC_GMW_FAULT_OUT_PRIV: flip the index-th private output share sent
 *     to the peer.
 *   TPC_GMW_FAULT_AND_MAC: flip one bit of the MAC on d of the index-th
 *     AND instance.
 *   TPC_GMW_FAULT_OUT_MAC: flip one bit of the MAC on an opened output.
 */
typedef enum {
    TPC_GMW_FAULT_NONE = 0,
    TPC_GMW_FAULT_AND_D = 1,
    TPC_GMW_FAULT_AND_E = 2,
    TPC_GMW_FAULT_OUT_BOTH = 3,
    TPC_GMW_FAULT_OUT_PRIV = 4,
    TPC_GMW_FAULT_AND_MAC = 5,
    TPC_GMW_FAULT_OUT_MAC = 6
} tpc_gmw_fault_t;
#endif /* TPC_TESTING */

/*
 * Optional pre-generated authenticated triples and random bits supplied
 * to tpc_gmw_eval / tpc_gmw_eval_multi. Either pointer may be NULL, in
 * which case the missing material is generated on demand. Cursors are
 * advanced by the number of items consumed.
 */
typedef struct {
    const tpc_triples_t *triples;
    size_t triple_pos;
    const tpc_abits_t *abits;
    size_t abit_pos;
} tpc_gmw_material_t;

typedef struct {
    int party;
    tpc_net_t *net;
    tpc_tinyot_t *tinyot;
    tpc_gf128_t delta;
    unsigned sec;
    tpc_gmw_stats_t stats;
#ifdef TPC_TESTING
    tpc_gmw_fault_t fault;
    size_t fault_index;
#endif
    int aborted;
} tpc_gmw_t;

/*
 * One parallel batch of `n_inst` copies of `circuit`.
 *
 * Bit layout for all caller-supplied and caller-received arrays is
 * instance-major (one byte per bit, 0 or 1): bit `b` of instance `i` sits
 * at index `i * bits_per_inst + b`, with ports concatenated in netlist
 * order and bits LSB-first within each port.
 */
typedef struct {
    const tpc_gmw_circuit_t *circuit;
    size_t n_inst;
    /* Private inputs owned by this party (n_inst * own_in_bits). */
    const uint8_t *in_priv;
    /* Opened outputs with receiver == both (n_inst * both_out_bits). */
    uint8_t *out_both;
    /* Opened outputs with receiver == this party (n_inst * own_out_bits).
     */
    uint8_t *out_priv;
    /*
     * Optional: authenticated shares of all secret outputs. Allocated via
     * tpc_abits_alloc by the evaluator on success if non-NULL and the
     * circuit has secret outputs; caller releases with tpc_abits_release.
     */
    tpc_abits_t *out_secret;
    /*
     * Optional: authenticated shares of all joint-random inputs. Allocated
     * by the evaluator on success if non-NULL and the circuit has
     * joint-random inputs; caller releases with tpc_abits_release.
     */
    tpc_abits_t *out_jr;
    /*
     * Optional: authenticated shares of private input wires owned by P0
     * and P1 (instance-major, netlist port order). Allocated by the
     * evaluator on success if non-NULL; caller releases with
     * tpc_abits_release.
     */
    tpc_abits_t *out_in_p0;
    tpc_abits_t *out_in_p1;
    /*
     * Optional: authenticated shares of outputs delivered privately to P0
     * (instance-major, netlist port order). Allocated by the evaluator on
     * success if non-NULL; caller releases with tpc_abits_release.
     */
    tpc_abits_t *out_p0_wires;
} tpc_gmw_job_t;

/*
 * Load a Bristol Fashion netlist from `bristol_path`. If `meta_path` is
 * non-NULL, parse port names, input owners, and output receivers from the
 * companion metadata JSON and verify widths against the netlist header.
 * If `meta_path` is NULL, inputs default to TPC_GMW_IN_P0 and outputs
 * default to TPC_GMW_OUT_SECRET. Returns 0 on success, -1 on error.
 */
int tpc_gmw_circuit_load(const char *bristol_path, const char *meta_path,
                         tpc_gmw_circuit_t *out);
void tpc_gmw_circuit_free(tpc_gmw_circuit_t *circ);

int tpc_gmw_circuit_set_input_owner(tpc_gmw_circuit_t *circ,
                                    uint32_t port_idx,
                                    tpc_gmw_in_owner_t owner);
int tpc_gmw_circuit_set_output_receiver(tpc_gmw_circuit_t *circ,
                                        uint32_t port_idx,
                                        tpc_gmw_out_recv_t recv);

uint32_t tpc_gmw_circuit_in_bits(const tpc_gmw_circuit_t *circ,
                                 tpc_gmw_in_owner_t owner);
uint32_t tpc_gmw_circuit_out_bits(const tpc_gmw_circuit_t *circ,
                                  tpc_gmw_out_recv_t recv);

/*
 * Initialise an evaluator for `party` (0 or 1) using an
 * already-initialised `net` and `tinyot` context. `sec` is the statistical
 * security parameter (e.g. 40 or 64) used when generating triples on
 * demand. Returns 0 or -1.
 */
int tpc_gmw_init(tpc_gmw_t *gmw, int party, tpc_net_t *net,
                 tpc_tinyot_t *tinyot, unsigned sec);
void tpc_gmw_reset_stats(tpc_gmw_t *gmw);
#ifdef TPC_TESTING
void tpc_gmw_inject_fault(tpc_gmw_t *gmw, tpc_gmw_fault_t kind,
                          size_t index);
#endif

/*
 * Report the exact number of Beaver triples and random authenticated bits
 * required to evaluate `jobs[0..num_jobs)`.
 */
int tpc_gmw_material_needed(const tpc_gmw_job_t *jobs, size_t num_jobs,
                            size_t *triples_out, size_t *abits_out);

/*
 * Evaluate `num_jobs` circuit jobs in parallel, synchronising each AND
 * depth layer across all jobs in a single network round. Returns 0 on
 * success, or -1 (aborting `gmw` and leaving output buffers zeroed) on
 * MAC-check failure or transport error.
 */
int tpc_gmw_eval_multi(tpc_gmw_t *gmw, tpc_gmw_job_t *jobs,
                       size_t num_jobs, tpc_gmw_material_t *mat);

/* Convenience wrapper for a single job. */
int tpc_gmw_eval(tpc_gmw_t *gmw, tpc_gmw_job_t *job,
                 tpc_gmw_material_t *mat);

#ifdef __cplusplus
}
#endif

#endif /* TPC_BOOL_GMW_H */
