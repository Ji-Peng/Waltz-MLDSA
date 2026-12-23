/*
 * Party state: key material, attempt record, optional durable log,
 * retirement.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__AVX512F__) || defined(__AVX2__)
#    include <immintrin.h>
#endif

#include "prg.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif
#include "tpc.h"

void tpc_sign_scratch_free(tpc_party_t *P);
#ifdef TPC_TESTING
int tpc_party_no_state_allowed(const tpc_party_t *P);

typedef struct {
    int allow_no_state;
} party_test_opts_t;
#endif

#define NT_ZERO_THRESHOLD 65536U

/* Fixed-size append-only durable log record layout (32 bytes, LE):
 *   [0..3]   magic "TPC1"
 *   [4]      record kind (1 = consumed, 2 = retired, 3 = group,
 *            4 = reject monitor)
 *   [5]      party id (0 or 1)
 *   [6..7]   reserved (0)
 *   [8..11]  attempt index (consumed), 0 (retired), the number of
 *            preparation groups started so far, this one included
 *            (group), or the lifetime count of monitored attempts
 *            (reject monitor)
 *   [12..15] the lifetime count of rejections among the monitored
 *            attempts (reject monitor); reserved (0) for the other kinds
 *   [16..31] 16-byte SHAKE256 checksum over domain tag || [0..15]
 *
 * The last reject-monitor record of the log holds the counters. A signing
 * request writes one together with its consumed records, counting all its
 * attempts as monitored and rejected, and a second one with the true
 * counts when it returns; a request cut short by a crash is therefore
 * never counted as better than it was.
 */
#define STATE_REC_BYTES 32U
#define STATE_REC_BODY_BYTES 16U
#define STATE_REC_CHK_BYTES 16U
#define STATE_KIND_CONSUMED 0x01U
#define STATE_KIND_RETIRED 0x02U
#define STATE_KIND_GROUP 0x03U
#define STATE_KIND_MONITOR 0x04U

static const uint8_t STATE_MAGIC[4] = {'T', 'P', 'C', '1'};
static const uint8_t STATE_CHK_DOM[16] = {'T', 'P', 'C', '-', 'S', 'T',
                                          'A', 'T', 'E', '-', 'R', 'E',
                                          'C', '-', 'v', '1'};

static void zeroize_mem(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0U) {
        return;
    }
#if defined(__AVX512F__)
    if (len >= NT_ZERO_THRESHOLD) {
        uint8_t *b = (uint8_t *)ptr;
        size_t head = (64U - ((uintptr_t)b & 63U)) & 63U;
        __m512i z = _mm512_setzero_si512();
        if (head > 0U) {
            memset(b, 0, head);
            b += head;
            len -= head;
        }
        while (len >= 256U) {
            _mm512_stream_si512((__m512i *)(void *)b, z);
            _mm512_stream_si512((__m512i *)(void *)(b + 64U), z);
            _mm512_stream_si512((__m512i *)(void *)(b + 128U), z);
            _mm512_stream_si512((__m512i *)(void *)(b + 192U), z);
            b += 256U;
            len -= 256U;
        }
        while (len >= 64U) {
            _mm512_stream_si512((__m512i *)(void *)b, z);
            b += 64U;
            len -= 64U;
        }
        _mm_sfence();
        if (len > 0U) {
            memset(b, 0, len);
        }
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
        return;
    }
#elif defined(__AVX2__)
    if (len >= NT_ZERO_THRESHOLD) {
        uint8_t *b = (uint8_t *)ptr;
        size_t head = (32U - ((uintptr_t)b & 31U)) & 31U;
        __m256i z = _mm256_setzero_si256();
        if (head > 0U) {
            memset(b, 0, head);
            b += head;
            len -= head;
        }
        while (len >= 128U) {
            _mm256_stream_si256((__m256i *)(void *)b, z);
            _mm256_stream_si256((__m256i *)(void *)(b + 32U), z);
            _mm256_stream_si256((__m256i *)(void *)(b + 64U), z);
            _mm256_stream_si256((__m256i *)(void *)(b + 96U), z);
            b += 128U;
            len -= 128U;
        }
        while (len >= 32U) {
            _mm256_stream_si256((__m256i *)(void *)b, z);
            b += 32U;
            len -= 32U;
        }
        _mm_sfence();
        if (len > 0U) {
            memset(b, 0, len);
        }
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
        return;
    }
#endif
    memset(ptr, 0, len);
    /* keep the erasure from being optimised away */
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

static void zfree(void *ptr, size_t len)
{
    if (ptr != NULL) {
        zeroize_mem(ptr, len);
        free(ptr);
    }
}

static size_t mac_elems(const tpc_params_t *p)
{
    return TPC_MAC_REPS * p->gates * TPC_GR_DEG;
}

static size_t align64(size_t n)
{
    return (n + 63U) & ~(size_t)63U;
}

typedef struct {
    size_t off_y;
    size_t off_w1_bits;
    size_t off_w1_mac;
    size_t off_w1_key;
    size_t off_r;
    size_t off_r_mac;
    size_t off_r_key;
    size_t off_table;
    size_t total;
} attempt_layout_t;

static attempt_layout_t attempt_layout(const tpc_params_t *p)
{
    attempt_layout_t L;
    size_t nw = p->w1_bits * p->k * TPC_N;
    size_t cur = 0U;

    L.off_y = cur;
    cur = align64(cur + p->l * TPC_N * sizeof(int32_t));
    L.off_w1_bits = cur;
    cur = align64(cur + TPC_BITVEC_BYTES(nw));
    L.off_w1_mac = cur;
    cur = align64(cur + nw * sizeof(tpc_block128_t));
    L.off_w1_key = cur;
    cur = align64(cur + nw * sizeof(tpc_block128_t));
    L.off_r = cur;
    cur = align64(cur + p->gates * sizeof(uint16_t));
    L.off_r_mac = cur;
    cur = align64(cur + mac_elems(p) * sizeof(uint16_t));
    L.off_r_key = cur;
    cur = align64(cur + mac_elems(p) * sizeof(uint16_t));
    L.off_table = cur;
    cur = align64(cur + p->gates * p->D * sizeof(tpc_block128_t));
    L.total = cur;
    return L;
}

tpc_party_t *tpc_party_new(const tpc_params_t *p, uint8_t id)
{
    tpc_party_t *P;
    if (p == NULL || id > 1U) {
        return NULL;
    }
    P = (tpc_party_t *)calloc(1U, sizeof(*P));
    if (P == NULL) {
        return NULL;
    }
    P->p = p;
    P->id = id;
    P->sec = 64U;
    P->state_fd = -1;
    P->sn = (uint16_t *)calloc(p->gates, sizeof(uint16_t));
    P->sn_mac = (uint16_t *)calloc(mac_elems(p), sizeof(uint16_t));
    P->sn_key = (uint16_t *)calloc(mac_elems(p), sizeof(uint16_t));
    if (P->sn == NULL || P->sn_mac == NULL || P->sn_key == NULL) {
        tpc_party_free(P);
        return NULL;
    }
    return P;
}

size_t tpc_attempt_storage_bytes(const tpc_params_t *p)
{
    attempt_layout_t L;
    if (p == NULL) {
        return 0U;
    }
    L = attempt_layout(p);
    return sizeof(tpc_attempt_data_t) + L.total;
}

tpc_attempt_data_t *tpc_attempt_alloc(const tpc_params_t *p)
{
    attempt_layout_t L = attempt_layout(p);
    tpc_attempt_data_t *a =
        (tpc_attempt_data_t *)calloc(1U, sizeof(tpc_attempt_data_t));
    uint8_t *slab;
    if (a == NULL) {
        return NULL;
    }
    slab = (uint8_t *)malloc(L.total);
    if (slab == NULL) {
        free(a);
        return NULL;
    }
    memset(slab, 0, L.off_table);
    a->y = (int32_t *)(void *)(slab + L.off_y);
    a->w1_bits = slab + L.off_w1_bits;
    a->w1_mac = (tpc_block128_t *)(void *)(slab + L.off_w1_mac);
    a->w1_key = (tpc_block128_t *)(void *)(slab + L.off_w1_key);
    a->r = (uint16_t *)(void *)(slab + L.off_r);
    a->r_mac = (uint16_t *)(void *)(slab + L.off_r_mac);
    a->r_key = (uint16_t *)(void *)(slab + L.off_r_key);
    a->table = (tpc_block128_t *)(void *)(slab + L.off_table);
    return a;
}

void tpc_attempt_free(const tpc_params_t *p, tpc_attempt_data_t *a)
{
    attempt_layout_t L;
    if (a == NULL) {
        return;
    }
    L = attempt_layout(p);
    zfree(a->y, L.total);
    free(a);
}

static void state_checksum(uint8_t out[STATE_REC_CHK_BYTES],
                           const uint8_t body[STATE_REC_BODY_BYTES])
{
    uint8_t in[sizeof(STATE_CHK_DOM) + STATE_REC_BODY_BYTES];
    memcpy(in, STATE_CHK_DOM, sizeof(STATE_CHK_DOM));
    memcpy(in + sizeof(STATE_CHK_DOM), body, STATE_REC_BODY_BYTES);
    tpc_shake256(out, STATE_REC_CHK_BYTES, in, sizeof(in));
}

static void put_le32(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_le32(const uint8_t *in)
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static void state_encode_rec2(uint8_t out[STATE_REC_BYTES], uint8_t kind,
                              uint8_t party_id, uint32_t val,
                              uint32_t val2)
{
    memset(out, 0, STATE_REC_BODY_BYTES);
    memcpy(out, STATE_MAGIC, 4U);
    out[4] = kind;
    out[5] = party_id;
    put_le32(out + 8, val);
    put_le32(out + 12, val2);
    state_checksum(out + STATE_REC_BODY_BYTES, out);
}

static void state_encode_rec(uint8_t out[STATE_REC_BYTES], uint8_t kind,
                             uint8_t party_id, uint32_t val)
{
    state_encode_rec2(out, kind, party_id, val, 0U);
}

/* Reject-monitor counters that a log record can hold. */
static int monitor_counts_fit(uint64_t attempts, uint64_t rejected)
{
    return attempts <= (uint64_t)UINT32_MAX && rejected <= attempts;
}

static int state_check_checksum(const uint8_t rec[STATE_REC_BYTES])
{
    uint8_t want[STATE_REC_CHK_BYTES];
    uint8_t diff = 0U;
    size_t i;
    state_checksum(want, rec);
    for (i = 0U; i < STATE_REC_CHK_BYTES; i++) {
        diff = (uint8_t)(diff | (want[i] ^ rec[STATE_REC_BODY_BYTES + i]));
    }
    return diff == 0U;
}

static int state_decode_body(const uint8_t rec[STATE_REC_BYTES],
                             uint8_t expected_id, uint8_t *kind,
                             uint32_t *val, uint32_t *val2)
{
    uint32_t v;
    uint32_t v2;
    if (memcmp(rec, STATE_MAGIC, 4U) != 0) {
        return -1;
    }
    if (rec[5] != expected_id || rec[6] != 0U || rec[7] != 0U) {
        return -1;
    }
    v = get_le32(rec + 8);
    v2 = get_le32(rec + 12);
    *val2 = 0U;
    if (rec[4] == STATE_KIND_MONITOR && v2 <= v) {
        *kind = STATE_KIND_MONITOR;
        *val = v;
        *val2 = v2;
        return 0;
    }
    if (v2 != 0U) {
        return -1;
    }
    if (rec[4] == STATE_KIND_CONSUMED) {
        *kind = STATE_KIND_CONSUMED;
        *val = v;
        return 0;
    }
    if (rec[4] == STATE_KIND_RETIRED && v == 0U) {
        *kind = STATE_KIND_RETIRED;
        *val = 0U;
        return 0;
    }
    if (rec[4] == STATE_KIND_GROUP && v >= 1U &&
        v <= TPC_MAX_PREP_GROUPS) {
        *kind = STATE_KIND_GROUP;
        *val = v;
        return 0;
    }
    return -1;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_all_fd(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int sync_fd(int fd)
{
    for (;;) {
#if defined(_POSIX_SYNCHRONIZED_IO) && (_POSIX_SYNCHRONIZED_IO > 0)
        int rc = fdatasync(fd);
#else
        int rc = fsync(fd);
#endif
        if (rc == 0) {
            return 0;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

static int state_append_sync(tpc_party_t *P, const uint8_t *buf,
                             size_t len)
{
    uint64_t t0 = tpc_net_now_ns();
    int rc = 0;
    if (write_all_fd(P->state_fd, buf, len) != 0 ||
        sync_fd(P->state_fd) != 0) {
        rc = -1;
    }
    P->state_sync_ns += tpc_net_now_ns() - t0;
    P->state_sync_ops++;
    return rc;
}

/* Append without forcing the bytes to the disk: for a record whose loss
 * in a system crash leaves the log in a state that is safe to replay. */
static int state_append_nosync(tpc_party_t *P, const uint8_t *buf,
                               size_t len)
{
    uint64_t t0 = tpc_net_now_ns();
    int rc = write_all_fd(P->state_fd, buf, len);
    P->state_sync_ns += tpc_net_now_ns() - t0;
    return rc;
}

static void state_detach(tpc_party_t *P)
{
    if (P->state_attached) {
        if (P->state_fd >= 0) {
            (void)close(P->state_fd);
        }
        P->state_fd = -1;
        P->state_attached = 0;
        P->state_retired_logged = 0;
    }
}

static int party_mark_consumed_replay(tpc_party_t *P, uint32_t att)
{
    size_t lo = 0U;
    size_t hi = P->natts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (P->atts[mid].att == att) {
            if (P->atts[mid].data != NULL) {
                tpc_attempt_free(P->p, P->atts[mid].data);
                P->atts[mid].data = NULL;
            }
            P->atts[mid].status = TPC_ATT_CONSUMED;
            return 0;
        }
        if (P->atts[mid].att < att) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    if (P->natts == P->cap_atts) {
        size_t nc = (P->cap_atts == 0U) ? 64U : 2U * P->cap_atts;
        tpc_att_rec_t *na =
            (tpc_att_rec_t *)realloc(P->atts, nc * sizeof(tpc_att_rec_t));
        if (na == NULL) {
            return -1;
        }
        P->atts = na;
        P->cap_atts = nc;
    }
    if (lo < P->natts) {
        memmove(&P->atts[lo + 1U], &P->atts[lo],
                (P->natts - lo) * sizeof(tpc_att_rec_t));
    }
    P->atts[lo].att = att;
    P->atts[lo].status = TPC_ATT_CONSUMED;
    P->atts[lo].data = NULL;
    P->natts++;
    return 0;
}

static void party_erase_memory(tpc_party_t *P)
{
    size_t i;
    const tpc_params_t *p = P->p;
    P->dead = 1;
    P->has_key = 0;
    memset(&P->delta, 0, sizeof(P->delta));
    memset(P->lambda, 0, sizeof(P->lambda));
    memset(P->s1q, 0, sizeof(P->s1q));
    if (P->sn != NULL) {
        memset(P->sn, 0, p->gates * sizeof(uint16_t));
    }
    if (P->sn_mac != NULL) {
        memset(P->sn_mac, 0, mac_elems(p) * sizeof(uint16_t));
    }
    if (P->sn_key != NULL) {
        memset(P->sn_key, 0, mac_elems(p) * sizeof(uint16_t));
    }
    for (i = 0U; i < P->natts; i++) {
        tpc_attempt_free(p, P->atts[i].data);
        P->atts[i].data = NULL;
        if (P->atts[i].status == TPC_ATT_PREPARED) {
            P->atts[i].status = TPC_ATT_CONSUMED;
        }
    }
    tpc_sign_scratch_free(P);
}

int tpc_party_set_state_file(tpc_party_t *P, const char *path)
{
    struct stat st;
    int fd;
    size_t fsize;
    size_t nfull;
    size_t rem;
    size_t valid_bytes;
    size_t i;
    int need_trim = 0;
    int saw_retired = 0;
    int corrupt = 0;
    uint32_t groups_logged = 0U;
    uint32_t mon_att = 0U;
    uint32_t mon_rej = 0U;

    if (P == NULL) {
        return -1;
    }
    state_detach(P);
    if (path == NULL) {
        return 0;
    }

    fd = open(path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        (void)close(fd);
        return -1;
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        (void)close(fd);
        return -1;
    }

    fsize = (size_t)st.st_size;
    nfull = fsize / STATE_REC_BYTES;
    rem = fsize % STATE_REC_BYTES;
    valid_bytes = nfull * STATE_REC_BYTES;

    for (i = 0U; i < nfull; i++) {
        uint8_t rec[STATE_REC_BYTES];
        uint8_t kind = 0U;
        uint32_t val = 0U;
        uint32_t val2 = 0U;
        int is_last = (rem == 0U && i + 1U == nfull);

        if (read_all_fd(fd, rec, STATE_REC_BYTES) != 0) {
            (void)close(fd);
            party_erase_memory(P);
            return -1;
        }
        if (!state_check_checksum(rec)) {
            if (is_last) {
                /* Corrupt final record: treat as unwritten and trim. */
                valid_bytes = i * STATE_REC_BYTES;
                need_trim = 1;
                break;
            }
            corrupt = 1;
            break;
        }
        if (state_decode_body(rec, P->id, &kind, &val, &val2) != 0) {
            corrupt = 1;
            break;
        }
        if (kind == STATE_KIND_RETIRED) {
            saw_retired = 1;
        } else if (kind == STATE_KIND_GROUP) {
            if (val > groups_logged) {
                groups_logged = val;
            }
        } else if (kind == STATE_KIND_MONITOR) {
            mon_att = val;
            mon_rej = val2;
        } else {
            if (party_mark_consumed_replay(P, val) != 0) {
                (void)close(fd);
                party_erase_memory(P);
                return -1;
            }
        }
    }

    if (corrupt) {
        (void)close(fd);
        party_erase_memory(P);
        return -1;
    }
    if (rem > 0U) {
        /* Truncated tail record: treat as unwritten and trim. */
        need_trim = 1;
    }
    if (need_trim) {
        if (ftruncate(fd, (off_t)valid_bytes) != 0 || sync_fd(fd) != 0) {
            (void)close(fd);
            party_erase_memory(P);
            return -1;
        }
    }
    if (lseek(fd, (off_t)valid_bytes, SEEK_SET) != (off_t)valid_bytes) {
        (void)close(fd);
        party_erase_memory(P);
        return -1;
    }

    P->state_fd = fd;
    P->state_attached = 1;
    P->state_retired_logged = saw_retired;
    if (groups_logged > P->prep_groups) {
        P->prep_groups = groups_logged;
    }
    if ((uint64_t)mon_att > P->passed_r2) {
        P->passed_r2 = mon_att;
    }
    if ((uint64_t)mon_rej > P->rejected_after_r2) {
        P->rejected_after_r2 = mon_rej;
    }

    if (saw_retired) {
        party_erase_memory(P);
    } else if (P->dead) {
        uint8_t rec[STATE_REC_BYTES];
        state_encode_rec(rec, STATE_KIND_RETIRED, P->id, 0U);
        if (state_append_sync(P, rec, STATE_REC_BYTES) != 0) {
            state_detach(P);
            return -1;
        }
        P->state_retired_logged = 1;
    } else {
        /* Groups started and attempts monitored while this log was not
         * attached. */
        uint8_t buf[2U * STATE_REC_BYTES];
        size_t len = 0U;
        if (P->prep_groups > groups_logged) {
            state_encode_rec(buf, STATE_KIND_GROUP, P->id, P->prep_groups);
            len += STATE_REC_BYTES;
        }
        if (P->passed_r2 != (uint64_t)mon_att ||
            P->rejected_after_r2 != (uint64_t)mon_rej) {
            if (!monitor_counts_fit(P->passed_r2, P->rejected_after_r2)) {
                state_detach(P);
                return -1;
            }
            state_encode_rec2(buf + len, STATE_KIND_MONITOR, P->id,
                              (uint32_t)P->passed_r2,
                              (uint32_t)P->rejected_after_r2);
            len += STATE_REC_BYTES;
        }
        if (len > 0U && state_append_sync(P, buf, len) != 0) {
            state_detach(P);
            return -1;
        }
    }
    return 0;
}

void tpc_party_retire(tpc_party_t *P)
{
    if (P == NULL) {
        return;
    }
    party_erase_memory(P);
    if (P->state_attached && !P->state_retired_logged) {
        uint8_t rec[STATE_REC_BYTES];
        state_encode_rec(rec, STATE_KIND_RETIRED, P->id, 0U);
        if (state_append_sync(P, rec, STATE_REC_BYTES) == 0) {
            P->state_retired_logged = 1;
        }
    }
}

int tpc_party_begin_group(tpc_party_t *P)
{
    if (P == NULL || P->dead) {
        return -1;
    }
    if (P->prep_groups >= TPC_MAX_PREP_GROUPS) {
        tpc_party_retire(P);
        return -1;
    }
    if (P->state_attached) {
        /* The count reaches the disk before the group sends anything, so
         * a crash at any later point leaves the group counted. */
        uint8_t rec[STATE_REC_BYTES];
        state_encode_rec(rec, STATE_KIND_GROUP, P->id,
                         P->prep_groups + 1U);
        if (state_append_sync(P, rec, STATE_REC_BYTES) != 0) {
            tpc_party_retire(P);
            return -1;
        }
    }
    P->prep_groups++;
    return 0;
}

void tpc_party_free(tpc_party_t *P)
{
    if (P == NULL) {
        return;
    }
    /* Detach before erasing memory so normal shutdown does not log a
     * permanent retirement record. */
    state_detach(P);
    party_erase_memory(P);
    free(P->sn);
    free(P->sn_mac);
    free(P->sn_key);
    free(P->atts);
#ifdef TPC_TESTING
    zfree(P->test_opts, sizeof(party_test_opts_t));
#endif
    free(P);
}

#ifdef TPC_TESTING
int tpc_party_no_state_allowed(const tpc_party_t *P)
{
    const party_test_opts_t *to;
    if (P == NULL || P->test_opts == NULL) {
        return 0;
    }
    to = (const party_test_opts_t *)P->test_opts;
    return to->allow_no_state != 0;
}

void tpc_test_party_allow_no_state(tpc_party_t *P, int allow)
{
    party_test_opts_t *to;
    if (P == NULL) {
        return;
    }
    if (P->test_opts == NULL) {
        if (!allow) {
            return;
        }
        to = (party_test_opts_t *)calloc(1U, sizeof(*to));
        if (to == NULL) {
            return;
        }
        P->test_opts = to;
    } else {
        to = (party_test_opts_t *)P->test_opts;
    }
    to->allow_no_state = (allow != 0) ? 1 : 0;
}

void tpc_test_party_set_reject_counters(tpc_party_t *P, uint64_t attempts,
                                        uint64_t rejected)
{
    if (P == NULL) {
        return;
    }
    P->passed_r2 = attempts;
    P->rejected_after_r2 = rejected;
}

void tpc_test_party_force_hint_reject(tpc_party_t *P, int on)
{
    if (P == NULL) {
        return;
    }
    P->force_hint_reject = (on != 0) ? 1 : 0;
}
#endif /* TPC_TESTING */

static long find_att(const tpc_party_t *P, uint32_t att)
{
    size_t lo = 0U;
    size_t hi = P->natts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (P->atts[mid].att == att) {
            return (long)mid;
        }
        if (P->atts[mid].att < att) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return -1;
}

int tpc_party_add_attempt(tpc_party_t *P, uint32_t att,
                          tpc_attempt_data_t *a)
{
    if (P->dead || (P->natts > 0U && att <= P->atts[P->natts - 1U].att)) {
        tpc_attempt_free(P->p, a);
        return -1;
    }
    if (P->natts == P->cap_atts) {
        size_t nc = (P->cap_atts == 0U) ? 64U : 2U * P->cap_atts;
        tpc_att_rec_t *na =
            (tpc_att_rec_t *)realloc(P->atts, nc * sizeof(tpc_att_rec_t));
        if (na == NULL) {
            tpc_attempt_free(P->p, a);
            return -1;
        }
        P->atts = na;
        P->cap_atts = nc;
    }
    P->atts[P->natts].att = att;
    P->atts[P->natts].status = TPC_ATT_PREPARED;
    P->atts[P->natts].data = a;
    P->natts++;
    return 0;
}

uint8_t tpc_party_attempt_status(const tpc_party_t *P, uint32_t att)
{
    long i = find_att(P, att);
    return (i < 0) ? TPC_ATT_UNKNOWN : P->atts[i].status;
}

const tpc_attempt_data_t *tpc_party_attempt(const tpc_party_t *P,
                                            uint32_t att)
{
    long i = find_att(P, att);
    if (i < 0 || P->atts[i].status != TPC_ATT_PREPARED) {
        return NULL;
    }
    return P->atts[i].data;
}

/*
 * Mark K attempts consumed and detach their material. When a state file
 * is attached, writes all K records in one contiguous write() followed by
 * a single fsync/fdatasync before returning. With `monitored` set, the
 * same write ends with a reject-monitor record that counts all K attempts
 * as monitored and rejected.
 */
static int party_consume(tpc_party_t *P, const uint32_t *atts, size_t K,
                         tpc_attempt_data_t **out, int monitored)
{
    long idx[TPC_MAX_REQUEST_ATTEMPTS];
    size_t k;
    size_t j;

    if (P == NULL || P->dead || atts == NULL || out == NULL || K == 0U ||
        K > TPC_MAX_REQUEST_ATTEMPTS) {
        return -1;
    }
    if (monitored && P->state_attached &&
        !monitor_counts_fit(P->passed_r2 + K, P->rejected_after_r2 + K)) {
        return -1;
    }
    for (k = 0U; k < K; k++) {
        long pos = find_att(P, atts[k]);
        if (pos < 0 || P->atts[pos].status != TPC_ATT_PREPARED ||
            P->atts[pos].data == NULL) {
            return -1;
        }
        for (j = 0U; j < k; j++) {
            if (idx[j] == pos) {
                return -1;
            }
        }
        idx[k] = pos;
    }
    if (P->state_attached) {
        uint8_t buf[(TPC_MAX_REQUEST_ATTEMPTS + 1U) * STATE_REC_BYTES] = {
            0};
        size_t len = K * STATE_REC_BYTES;
        for (k = 0U; k < K; k++) {
            state_encode_rec(buf + k * STATE_REC_BYTES,
                             STATE_KIND_CONSUMED, P->id, atts[k]);
        }
        if (monitored) {
            state_encode_rec2(buf + len, STATE_KIND_MONITOR, P->id,
                              (uint32_t)(P->passed_r2 + K),
                              (uint32_t)(P->rejected_after_r2 + K));
            len += STATE_REC_BYTES;
        }
        if (state_append_sync(P, buf, len) != 0) {
            return -1;
        }
    }
    for (k = 0U; k < K; k++) {
        out[k] = P->atts[idx[k]].data;
        P->atts[idx[k]].status = TPC_ATT_CONSUMED;
        P->atts[idx[k]].data = NULL;
    }
    return 0;
}

/* Mark K attempts consumed and detach their material (internal use). */
int tpc_party_consume_batch(tpc_party_t *P, const uint32_t *atts, size_t K,
                            tpc_attempt_data_t **out);

int tpc_party_consume_batch(tpc_party_t *P, const uint32_t *atts, size_t K,
                            tpc_attempt_data_t **out)
{
    return party_consume(P, atts, K, out, 0);
}

/*
 * Start of a signing request (internal use): mark its K attempts consumed
 * and, in the same synced write, count them all as monitored and rejected
 * in the state log. The counters in memory are left to the request.
 */
int tpc_party_begin_sign(tpc_party_t *P, const uint32_t *atts, size_t K,
                         tpc_attempt_data_t **out);

int tpc_party_begin_sign(tpc_party_t *P, const uint32_t *atts, size_t K,
                         tpc_attempt_data_t **out)
{
    return party_consume(P, atts, K, out, 1);
}

/*
 * End of a signing request that did not retire the pairing (internal
 * use): replace the counts written at its start by the true counters. The
 * record is not synced: if a system crash loses it, replay finds the
 * counts written at the start, which are never lower. Returns 0, or -1 if
 * the record cannot be written.
 */
int tpc_party_end_sign(tpc_party_t *P);

int tpc_party_end_sign(tpc_party_t *P)
{
    uint8_t rec[STATE_REC_BYTES];
    if (P == NULL || P->dead) {
        return -1;
    }
    if (!P->state_attached) {
        return 0;
    }
    if (!monitor_counts_fit(P->passed_r2, P->rejected_after_r2)) {
        return -1;
    }
    state_encode_rec2(rec, STATE_KIND_MONITOR, P->id,
                      (uint32_t)P->passed_r2,
                      (uint32_t)P->rejected_after_r2);
    return state_append_nosync(P, rec, STATE_REC_BYTES);
}

/* Mark an attempt consumed and detach its material (internal use). */
tpc_attempt_data_t *tpc_party_consume(tpc_party_t *P, uint32_t att);

tpc_attempt_data_t *tpc_party_consume(tpc_party_t *P, uint32_t att)
{
    tpc_attempt_data_t *a = NULL;
    if (tpc_party_consume_batch(P, &att, 1U, &a) != 0) {
        return NULL;
    }
    return a;
}
