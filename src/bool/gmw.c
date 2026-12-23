/*
 * Malicious-secure two-party GMW evaluator for Boolean circuits over BDOZ
 * authenticated shares (see gmw.h).
 */

#include "bool/gmw.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__AVX512F__) && defined(__AVX512BW__) && defined(__x86_64__)
#    include <immintrin.h>
#    define TPC_GMW_HAVE_AVX512 1
#elif defined(__AVX2__) && defined(__x86_64__)
#    include <immintrin.h>
#    define TPC_GMW_HAVE_AVX2 1
#elif defined(__SSE2__) && defined(__x86_64__)
#    include <emmintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#    include <arm_neon.h>
#    define TPC_GMW_HAVE_NEON 1
#endif

#include "offline/gf.h"
#include "prg.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#define GMW_ALIGN 64U
#define GMW_TILE 64U

#if defined(TPC_GMW_HAVE_AVX512) && \
    !(defined(TPC_USE_ASM) && defined(__AVX512VL__))
static const __mmask8 gmw_mask4to8[16] = {
    0x00U, 0x03U, 0x0CU, 0x0FU, 0x30U, 0x33U, 0x3CU, 0x3FU,
    0xC0U, 0xC3U, 0xCCU, 0xCFU, 0xF0U, 0xF3U, 0xFCU, 0xFFU};
#endif

#ifdef TPC_USE_ASM
typedef struct {
    uint8_t *out_bit;
    tpc_gf128_t *out_mac;
    tpc_gf128_t *out_key;
    const uint8_t *d_open;
    const uint8_t *e_open;
    const uint8_t *ta_bit;
    const tpc_gf128_t *ta_mac;
    const tpc_gf128_t *ta_key;
    const uint8_t *tb_bit;
    const tpc_gf128_t *tb_mac;
    const tpc_gf128_t *tb_key;
    const uint8_t *tc_bit;
    const tpc_gf128_t *tc_mac;
    const tpc_gf128_t *tc_key;
    size_t n;
    tpc_gf128_t delta;
} tpc_gmw_and_args_t;

#    if defined(TPC_GMW_HAVE_AVX512) && defined(__AVX512VL__)
extern void tpc_gmw_eval_and_p0_avx512_asm(const tpc_gmw_and_args_t *args);
extern void tpc_gmw_eval_and_p1_avx512_asm(const tpc_gmw_and_args_t *args);
#    elif defined(TPC_GMW_HAVE_AVX2)
extern void tpc_gmw_eval_and_p0_avx2_asm(const tpc_gmw_and_args_t *args);
extern void tpc_gmw_eval_and_p1_avx2_asm(const tpc_gmw_and_args_t *args);
#    elif defined(TPC_GMW_HAVE_NEON)
extern void tpc_gmw_eval_and_p0_neon_asm(const tpc_gmw_and_args_t *args);
extern void tpc_gmw_eval_and_p1_neon_asm(const tpc_gmw_and_args_t *args);
extern void tpc_gmw_xor_bytes_neon_asm(uint8_t *dst, const uint8_t *a,
                                       const uint8_t *b, size_t n);
extern void tpc_gmw_xor_bytes_const_neon_asm(uint8_t *dst,
                                             const uint8_t *a,
                                             const uint8_t *b,
                                             uint8_t cval, size_t n);
extern void tpc_gmw_xor_gf128_neon_asm(tpc_gf128_t *dst,
                                       const tpc_gf128_t *a,
                                       const tpc_gf128_t *b, size_t n);
extern void tpc_gmw_xor_gf128_const_neon_asm(tpc_gf128_t *dst,
                                             const tpc_gf128_t *a,
                                             const tpc_gf128_t *b,
                                             const tpc_gf128_t *cval,
                                             size_t n);
#    endif
#endif

/* -------------------------------------------------------------------------
 * Memory, bit packing, and GF(2^128) helpers
 * -------------------------------------------------------------------------
 */

static void *gmw_alloc_aligned(size_t align, size_t bytes)
{
    size_t rounded;
    if (bytes == 0U) {
        bytes = align;
    }
    if (bytes > SIZE_MAX - align) {
        return NULL;
    }
    rounded = ((bytes + align - 1U) / align) * align;
    return aligned_alloc(align, rounded);
}

static int gmw_mul_overflow(size_t a, size_t b, size_t *out)
{
    if (a != 0U && b > SIZE_MAX / a) {
        return 1;
    }
    *out = a * b;
    return 0;
}

static void pack_bits(uint8_t *dst, const uint8_t *bits, size_t n)
{
    size_t i = 0U;
    const size_t nb = (n + 7U) / 8U;
    if (nb == 0U) {
        return;
    }
#if defined(TPC_GMW_HAVE_AVX512) || defined(TPC_GMW_HAVE_AVX2)
    for (; i + 32U <= n; i += 32U) {
        __m256i v =
            _mm256_loadu_si256((const __m256i *)(const void *)(bits + i));
        uint32_t m =
            (uint32_t)_mm256_movemask_epi8(_mm256_slli_epi16(v, 7));
        memcpy(dst + (i >> 3), &m, 4U);
    }
#elif defined(__SSE2__) && defined(__x86_64__)
    for (; i + 16U <= n; i += 16U) {
        __m128i v =
            _mm_loadu_si128((const __m128i *)(const void *)(bits + i));
        uint16_t m = (uint16_t)_mm_movemask_epi8(_mm_slli_epi16(v, 7));
        memcpy(dst + (i >> 3), &m, 2U);
    }
#elif defined(TPC_GMW_HAVE_NEON) && defined(__AARCH64EL__)
    {
        static const uint8_t bit_w[16] = {1U,  2U,   4U,  8U,  16U, 32U,
                                          64U, 128U, 1U,  2U,  4U,  8U,
                                          16U, 32U,  64U, 128U};
        const uint8x16_t one = vdupq_n_u8(1U);
        const uint8x16_t w = vld1q_u8(bit_w);
        for (; i + 32U <= n; i += 32U) {
            const uint8x16_t m0 =
                vandq_u8(vtstq_u8(vld1q_u8(bits + i), one), w);
            const uint8x16_t m1 =
                vandq_u8(vtstq_u8(vld1q_u8(bits + i + 16U), one), w);
            const uint8x16_t p1 = vpaddq_u8(m0, m1);
            const uint8x16_t p2 = vpaddq_u8(p1, p1);
            const uint8x16_t p3 = vpaddq_u8(p2, p2);
            const uint32_t m = vgetq_lane_u32(vreinterpretq_u32_u8(p3), 0);
            memcpy(dst + (i >> 3), &m, 4U);
        }
        if (i + 16U <= n) {
            const uint8x16_t m0 =
                vandq_u8(vtstq_u8(vld1q_u8(bits + i), one), w);
            const uint8x16_t p1 = vpaddq_u8(m0, m0);
            const uint8x16_t p2 = vpaddq_u8(p1, p1);
            const uint8x16_t p3 = vpaddq_u8(p2, p2);
            const uint16_t m = vgetq_lane_u16(vreinterpretq_u16_u8(p3), 0);
            memcpy(dst + (i >> 3), &m, 2U);
            i += 16U;
        }
    }
#endif
    if (i < n) {
        memset(dst + (i >> 3), 0, nb - (i >> 3));
        for (; i < n; i++) {
            dst[i >> 3] =
                (uint8_t)(dst[i >> 3] | ((bits[i] & 1U) << (i & 7U)));
        }
    }
}

static inline uint8_t get_bit(const uint8_t *packed, size_t i)
{
    return (uint8_t)((packed[i >> 3] >> (i & 7U)) & 1U);
}

static uint64_t load_le64(const uint8_t p[8])
{
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void store_le64(uint8_t p[8], uint64_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
    p[4] = (uint8_t)((v >> 32) & 0xffU);
    p[5] = (uint8_t)((v >> 40) & 0xffU);
    p[6] = (uint8_t)((v >> 48) & 0xffU);
    p[7] = (uint8_t)((v >> 56) & 0xffU);
}

static tpc_gf128_t gf128_from_le(const uint8_t buf[16])
{
    tpc_gf128_t r;
    r.w[0] = load_le64(buf);
    r.w[1] = load_le64(buf + 8);
    return r;
}

static void gf128_to_le(uint8_t buf[16], tpc_gf128_t v)
{
    store_le64(buf, v.w[0]);
    store_le64(buf + 8, v.w[1]);
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;
    uint8_t diff = 0U;
    for (i = 0U; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff != 0U;
}

static int gmw_random_bytes(uint8_t *out, size_t len)
{
    FILE *fp = fopen("/dev/urandom", "rb");
    size_t got;
    if (fp == NULL) {
        return -1;
    }
    got = fread(out, 1U, len, fp);
    fclose(fp);
    return got == len ? 0 : -1;
}

/* -------------------------------------------------------------------------
 * File I/O and metadata JSON parser
 * -------------------------------------------------------------------------
 */

static char *read_file_all(const char *path, size_t *len_out)
{
    FILE *fp;
    long sz;
    char *buf;
    size_t nread;

    if (path == NULL) {
        return NULL;
    }
    fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0L, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if (sz < 0L || fseek(fp, 0L, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    buf = (char *)malloc((size_t)sz + 1U);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    nread = fread(buf, 1U, (size_t)sz, fp);
    fclose(fp);
    if (nread != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[nread] = '\0';
    if (len_out != NULL) {
        *len_out = nread;
    }
    return buf;
}

typedef struct {
    const char *p;
} json_cur_t;

static void json_skip_ws(json_cur_t *c)
{
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' ||
           *c->p == '\n') {
        c->p++;
    }
}

static int json_parse_string(json_cur_t *c, char *out, size_t cap)
{
    size_t len = 0U;
    json_skip_ws(c);
    if (*c->p != '"') {
        return -1;
    }
    c->p++;
    while (*c->p != '\0' && *c->p != '"') {
        char ch = *c->p++;
        if (ch == '\\') {
            char esc = *c->p++;
            if (esc == '\0') {
                return -1;
            }
            if (esc == 'n') {
                ch = '\n';
            } else if (esc == 'r') {
                ch = '\r';
            } else if (esc == 't') {
                ch = '\t';
            } else if (esc == '"' || esc == '\\' || esc == '/') {
                ch = esc;
            } else if (esc == 'u') {
                int k;
                for (k = 0; k < 4; k++) {
                    if (!isxdigit((unsigned char)*c->p)) {
                        return -1;
                    }
                    c->p++;
                }
                ch = '?';
            } else {
                return -1;
            }
        }
        if (out != NULL && cap > 0U && len + 1U < cap) {
            out[len] = ch;
        }
        len++;
    }
    if (*c->p != '"') {
        return -1;
    }
    c->p++;
    if (out != NULL && cap > 0U) {
        out[len < cap ? len : cap - 1U] = '\0';
    }
    return 0;
}

static int json_parse_u32(json_cur_t *c, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;
    json_skip_ws(c);
    if (!isdigit((unsigned char)*c->p)) {
        return -1;
    }
    errno = 0;
    v = strtoul(c->p, &end, 10);
    if (errno != 0 || end == c->p || v > UINT32_MAX) {
        return -1;
    }
    c->p = end;
    *out = (uint32_t)v;
    return 0;
}

static int json_skip_value(json_cur_t *c, int depth);

static int json_skip_value(json_cur_t *c, int depth)
{
    if (depth > 32) {
        return -1;
    }
    json_skip_ws(c);
    if (*c->p == '"') {
        return json_parse_string(c, NULL, 0U);
    }
    if (*c->p == '{') {
        c->p++;
        json_skip_ws(c);
        if (*c->p == '}') {
            c->p++;
            return 0;
        }
        for (;;) {
            if (json_parse_string(c, NULL, 0U) != 0) {
                return -1;
            }
            json_skip_ws(c);
            if (*c->p != ':') {
                return -1;
            }
            c->p++;
            if (json_skip_value(c, depth + 1) != 0) {
                return -1;
            }
            json_skip_ws(c);
            if (*c->p == ',') {
                c->p++;
                continue;
            }
            if (*c->p == '}') {
                c->p++;
                return 0;
            }
            return -1;
        }
    }
    if (*c->p == '[') {
        c->p++;
        json_skip_ws(c);
        if (*c->p == ']') {
            c->p++;
            return 0;
        }
        for (;;) {
            if (json_skip_value(c, depth + 1) != 0) {
                return -1;
            }
            json_skip_ws(c);
            if (*c->p == ',') {
                c->p++;
                continue;
            }
            if (*c->p == ']') {
                c->p++;
                return 0;
            }
            return -1;
        }
    }
    if (*c->p == '-' || isdigit((unsigned char)*c->p)) {
        char *end = NULL;
        (void)strtod(c->p, &end);
        if (end == c->p) {
            return -1;
        }
        c->p = end;
        return 0;
    }
    if (strncmp(c->p, "true", 4U) == 0) {
        c->p += 4U;
        return 0;
    }
    if (strncmp(c->p, "false", 5U) == 0) {
        c->p += 5U;
        return 0;
    }
    if (strncmp(c->p, "null", 4U) == 0) {
        c->p += 4U;
        return 0;
    }
    return -1;
}

static int parse_owner_str(const char *s, int *role_out)
{
    if (strcmp(s, "P0") == 0) {
        *role_out = (int)TPC_GMW_IN_P0;
        return 0;
    }
    if (strcmp(s, "P1") == 0) {
        *role_out = (int)TPC_GMW_IN_P1;
        return 0;
    }
    if (strcmp(s, "joint-random") == 0) {
        *role_out = (int)TPC_GMW_IN_JOINT_RANDOM;
        return 0;
    }
    return -1;
}

static int parse_recv_str(const char *s, int *role_out)
{
    if (strcmp(s, "both") == 0) {
        *role_out = (int)TPC_GMW_OUT_BOTH;
        return 0;
    }
    if (strcmp(s, "P0") == 0) {
        *role_out = (int)TPC_GMW_OUT_P0;
        return 0;
    }
    if (strcmp(s, "P1") == 0) {
        *role_out = (int)TPC_GMW_OUT_P1;
        return 0;
    }
    if (strcmp(s, "secret") == 0) {
        *role_out = (int)TPC_GMW_OUT_SECRET;
        return 0;
    }
    return -1;
}

static int parse_ports_array(json_cur_t *c, tpc_gmw_port_t *ports,
                             uint32_t expected_count, int is_input)
{
    uint32_t idx = 0U;
    json_skip_ws(c);
    if (*c->p != '[') {
        return -1;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        return expected_count == 0U ? 0 : -1;
    }
    for (;;) {
        char name[TPC_GMW_PORT_NAME_MAX] = "";
        char role_str[32] = "";
        uint32_t width = 0U;
        int have_width = 0;
        int have_role = 0;
        int role = 0;

        if (idx >= expected_count) {
            return -1;
        }
        json_skip_ws(c);
        if (*c->p != '{') {
            return -1;
        }
        c->p++;
        json_skip_ws(c);
        if (*c->p != '}') {
            for (;;) {
                char key[64];
                if (json_parse_string(c, key, sizeof(key)) != 0) {
                    return -1;
                }
                json_skip_ws(c);
                if (*c->p != ':') {
                    return -1;
                }
                c->p++;
                if (strcmp(key, "name") == 0) {
                    if (json_parse_string(c, name, sizeof(name)) != 0) {
                        return -1;
                    }
                } else if (strcmp(key, "width") == 0) {
                    if (json_parse_u32(c, &width) != 0) {
                        return -1;
                    }
                    have_width = 1;
                } else if (is_input && strcmp(key, "owner") == 0) {
                    if (json_parse_string(c, role_str, sizeof(role_str)) !=
                        0) {
                        return -1;
                    }
                    have_role = 1;
                } else if (!is_input && strcmp(key, "receiver") == 0) {
                    if (json_parse_string(c, role_str, sizeof(role_str)) !=
                        0) {
                        return -1;
                    }
                    have_role = 1;
                } else {
                    if (json_skip_value(c, 0) != 0) {
                        return -1;
                    }
                }
                json_skip_ws(c);
                if (*c->p == ',') {
                    c->p++;
                    continue;
                }
                if (*c->p == '}') {
                    c->p++;
                    break;
                }
                return -1;
            }
        } else {
            c->p++;
        }

        if (!have_width || !have_role || width != ports[idx].width) {
            return -1;
        }
        if (is_input ? parse_owner_str(role_str, &role)
                     : parse_recv_str(role_str, &role)) {
            return -1;
        }
        memcpy(ports[idx].name, name, sizeof(ports[idx].name));
        ports[idx].role = role;
        idx++;

        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            break;
        }
        return -1;
    }
    return idx == expected_count ? 0 : -1;
}

static int load_meta_json(const char *meta_path, tpc_gmw_circuit_t *circ)
{
    char *text = read_file_all(meta_path, NULL);
    json_cur_t cur;
    int seen_in = 0;
    int seen_out = 0;

    if (text == NULL) {
        return -1;
    }
    cur.p = text;
    json_skip_ws(&cur);
    if (*cur.p != '{') {
        free(text);
        return -1;
    }
    cur.p++;
    json_skip_ws(&cur);
    if (*cur.p != '}') {
        for (;;) {
            char key[64];
            if (json_parse_string(&cur, key, sizeof(key)) != 0) {
                free(text);
                return -1;
            }
            json_skip_ws(&cur);
            if (*cur.p != ':') {
                free(text);
                return -1;
            }
            cur.p++;
            if (strcmp(key, "inputs") == 0) {
                if (parse_ports_array(&cur, circ->in_ports,
                                      circ->num_in_ports, 1) != 0) {
                    free(text);
                    return -1;
                }
                seen_in = 1;
            } else if (strcmp(key, "outputs") == 0) {
                if (parse_ports_array(&cur, circ->out_ports,
                                      circ->num_out_ports, 0) != 0) {
                    free(text);
                    return -1;
                }
                seen_out = 1;
            } else {
                if (json_skip_value(&cur, 0) != 0) {
                    free(text);
                    return -1;
                }
            }
            json_skip_ws(&cur);
            if (*cur.p == ',') {
                cur.p++;
                continue;
            }
            if (*cur.p == '}') {
                cur.p++;
                break;
            }
            free(text);
            return -1;
        }
    }
    free(text);
    return (seen_in && seen_out) ? 0 : -1;
}

/* -------------------------------------------------------------------------
 * Bristol Fashion netlist loader and depth scheduler
 * -------------------------------------------------------------------------
 */

static int next_u32_tok(const char **pp, uint32_t *out)
{
    const char *p = *pp;
    char *end = NULL;
    unsigned long v;

    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return -1;
    }
    errno = 0;
    v = strtoul(p, &end, 10);
    if (errno != 0 || end == p || v > UINT32_MAX) {
        return -1;
    }
    *pp = end;
    *out = (uint32_t)v;
    return 0;
}

static int next_word_tok(const char **pp, char *out, size_t cap)
{
    const char *p = *pp;
    size_t len = 0U;

    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0') {
        return -1;
    }
    while (*p != '\0' && !isspace((unsigned char)*p)) {
        if (len + 1U >= cap) {
            return -1;
        }
        out[len++] = *p++;
    }
    out[len] = '\0';
    *pp = p;
    return 0;
}

void tpc_gmw_circuit_free(tpc_gmw_circuit_t *circ)
{
    if (circ == NULL) {
        return;
    }
    free(circ->in_ports);
    free(circ->out_ports);
    free(circ->lin_gates);
    free(circ->lin_off);
    free(circ->and_gates);
    free(circ->and_off);
    memset(circ, 0, sizeof(*circ));
}

int tpc_gmw_circuit_load(const char *bristol_path, const char *meta_path,
                         tpc_gmw_circuit_t *out)
{
    char *text = NULL;
    const char *p;
    tpc_gmw_gate_t *raw = NULL;
    uint32_t *gate_depth = NULL;
    uint32_t *wire_depth = NULL;
    uint8_t *defined = NULL;
    uint32_t *lin_cnt = NULL;
    uint32_t *and_cnt = NULL;
    uint32_t *lin_pos = NULL;
    uint32_t *and_pos = NULL;
    uint32_t i;
    uint32_t off;
    uint32_t out_base;

    if (bristol_path == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    text = read_file_all(bristol_path, NULL);
    if (text == NULL) {
        return -1;
    }
    p = text;

    if (next_u32_tok(&p, &out->num_gates) != 0 ||
        next_u32_tok(&p, &out->num_wires) != 0 ||
        next_u32_tok(&p, &out->num_in_ports) != 0) {
        goto fail;
    }
    if (out->num_wires == 0U || out->num_in_ports == 0U) {
        goto fail;
    }

    out->in_ports = (tpc_gmw_port_t *)calloc(out->num_in_ports,
                                             sizeof(tpc_gmw_port_t));
    if (out->in_ports == NULL) {
        goto fail;
    }
    off = 0U;
    for (i = 0U; i < out->num_in_ports; i++) {
        uint32_t w = 0U;
        if (next_u32_tok(&p, &w) != 0 || w == 0U ||
            w > out->num_wires - off) {
            goto fail;
        }
        out->in_ports[i].width = w;
        out->in_ports[i].wire_offset = off;
        out->in_ports[i].role = (int)TPC_GMW_IN_P0;
        snprintf(out->in_ports[i].name, sizeof(out->in_ports[i].name),
                 "in%u", i);
        off += w;
    }
    out->total_in_bits = off;

    if (next_u32_tok(&p, &out->num_out_ports) != 0 ||
        out->num_out_ports == 0U) {
        goto fail;
    }
    out->out_ports = (tpc_gmw_port_t *)calloc(out->num_out_ports,
                                              sizeof(tpc_gmw_port_t));
    if (out->out_ports == NULL) {
        goto fail;
    }
    off = 0U;
    for (i = 0U; i < out->num_out_ports; i++) {
        uint32_t w = 0U;
        if (next_u32_tok(&p, &w) != 0 || w == 0U ||
            w > out->num_wires - off) {
            goto fail;
        }
        out->out_ports[i].width = w;
        out->out_ports[i].wire_offset = off;
        out->out_ports[i].role = (int)TPC_GMW_OUT_SECRET;
        snprintf(out->out_ports[i].name, sizeof(out->out_ports[i].name),
                 "out%u", i);
        off += w;
    }
    out->total_out_bits = off;

    raw = (tpc_gmw_gate_t *)calloc(out->num_gates ? out->num_gates : 1U,
                                   sizeof(tpc_gmw_gate_t));
    gate_depth = (uint32_t *)calloc(out->num_gates ? out->num_gates : 1U,
                                    sizeof(uint32_t));
    wire_depth = (uint32_t *)calloc(out->num_wires, sizeof(uint32_t));
    defined = (uint8_t *)calloc(out->num_wires, sizeof(uint8_t));
    if (raw == NULL || gate_depth == NULL || wire_depth == NULL ||
        defined == NULL) {
        goto fail;
    }
    for (i = 0U; i < out->total_in_bits; i++) {
        defined[i] = 1U;
        wire_depth[i] = 0U;
    }

    for (i = 0U; i < out->num_gates; i++) {
        uint32_t nin = 0U;
        uint32_t nout = 0U;
        uint32_t in0 = 0U;
        uint32_t in1 = 0U;
        uint32_t ow = 0U;
        uint32_t d = 0U;
        char op_str[16];

        if (next_u32_tok(&p, &nin) != 0 || next_u32_tok(&p, &nout) != 0 ||
            nout != 1U) {
            goto fail;
        }
        if (nin == 1U) {
            if (next_u32_tok(&p, &in0) != 0 ||
                next_u32_tok(&p, &ow) != 0 ||
                next_word_tok(&p, op_str, sizeof(op_str)) != 0) {
                goto fail;
            }
            if (strcmp(op_str, "INV") != 0 || in0 >= out->num_wires ||
                ow >= out->num_wires || !defined[in0] || ow == in0) {
                goto fail;
            }
            d = wire_depth[in0];
            raw[i].op = (uint8_t)TPC_GMW_GATE_INV;
            raw[i].in0 = in0;
            raw[i].in1 = 0U;
            raw[i].out = ow;
            out->num_inv++;
        } else if (nin == 2U) {
            if (next_u32_tok(&p, &in0) != 0 ||
                next_u32_tok(&p, &in1) != 0 ||
                next_u32_tok(&p, &ow) != 0 ||
                next_word_tok(&p, op_str, sizeof(op_str)) != 0) {
                goto fail;
            }
            if (in0 >= out->num_wires || in1 >= out->num_wires ||
                ow >= out->num_wires || !defined[in0] || !defined[in1] ||
                ow == in0 || ow == in1) {
                goto fail;
            }
            d = wire_depth[in0] > wire_depth[in1] ? wire_depth[in0]
                                                  : wire_depth[in1];
            if (strcmp(op_str, "XOR") == 0) {
                raw[i].op = (uint8_t)TPC_GMW_GATE_XOR;
                out->num_xor++;
            } else if (strcmp(op_str, "AND") == 0) {
                raw[i].op = (uint8_t)TPC_GMW_GATE_AND;
                d += 1U;
                out->num_and++;
            } else {
                goto fail;
            }
            raw[i].in0 = in0;
            raw[i].in1 = in1;
            raw[i].out = ow;
        } else {
            goto fail;
        }

        defined[ow] = 1U;
        wire_depth[ow] = d;
        gate_depth[i] = d;
        if (d > out->and_depth) {
            out->and_depth = d;
        }
    }

    out_base = out->num_wires - out->total_out_bits;
    for (i = 0U; i < out->total_out_bits; i++) {
        if (!defined[out_base + i]) {
            goto fail;
        }
    }

    /* Partition gates by multiplicative depth preserving topological
     * order. */
    {
        const uint32_t nlayers = out->and_depth + 1U;
        const uint32_t nlin = out->num_xor + out->num_inv;

        lin_cnt = (uint32_t *)calloc(nlayers, sizeof(uint32_t));
        and_cnt = (uint32_t *)calloc(nlayers, sizeof(uint32_t));
        lin_pos = (uint32_t *)calloc(nlayers, sizeof(uint32_t));
        and_pos = (uint32_t *)calloc(nlayers, sizeof(uint32_t));
        out->lin_off = (uint32_t *)calloc(nlayers + 1U, sizeof(uint32_t));
        out->and_off = (uint32_t *)calloc(nlayers + 1U, sizeof(uint32_t));
        out->lin_gates = (tpc_gmw_gate_t *)calloc(nlin ? nlin : 1U,
                                                  sizeof(tpc_gmw_gate_t));
        out->and_gates = (tpc_gmw_gate_t *)calloc(
            out->num_and ? out->num_and : 1U, sizeof(tpc_gmw_gate_t));
        if (lin_cnt == NULL || and_cnt == NULL || lin_pos == NULL ||
            and_pos == NULL || out->lin_off == NULL ||
            out->and_off == NULL || out->lin_gates == NULL ||
            out->and_gates == NULL) {
            goto fail;
        }
        for (i = 0U; i < out->num_gates; i++) {
            const uint32_t d = gate_depth[i];
            if (raw[i].op == (uint8_t)TPC_GMW_GATE_AND) {
                and_cnt[d]++;
            } else {
                lin_cnt[d]++;
            }
        }
        out->lin_off[0] = 0U;
        out->and_off[0] = 0U;
        for (i = 0U; i < nlayers; i++) {
            out->lin_off[i + 1U] = out->lin_off[i] + lin_cnt[i];
            out->and_off[i + 1U] = out->and_off[i] + and_cnt[i];
            lin_pos[i] = out->lin_off[i];
            and_pos[i] = out->and_off[i];
        }
        for (i = 0U; i < out->num_gates; i++) {
            const uint32_t d = gate_depth[i];
            if (raw[i].op == (uint8_t)TPC_GMW_GATE_AND) {
                out->and_gates[and_pos[d]++] = raw[i];
            } else {
                out->lin_gates[lin_pos[d]++] = raw[i];
            }
        }
    }

    if (meta_path != NULL && load_meta_json(meta_path, out) != 0) {
        goto fail;
    }

    free(lin_pos);
    free(and_pos);
    free(lin_cnt);
    free(and_cnt);
    free(defined);
    free(wire_depth);
    free(gate_depth);
    free(raw);
    free(text);
    return 0;

fail:
    free(lin_pos);
    free(and_pos);
    free(lin_cnt);
    free(and_cnt);
    free(defined);
    free(wire_depth);
    free(gate_depth);
    free(raw);
    free(text);
    tpc_gmw_circuit_free(out);
    return -1;
}

int tpc_gmw_circuit_set_input_owner(tpc_gmw_circuit_t *circ,
                                    uint32_t port_idx,
                                    tpc_gmw_in_owner_t owner)
{
    if (circ == NULL || port_idx >= circ->num_in_ports) {
        return -1;
    }
    circ->in_ports[port_idx].role = (int)owner;
    return 0;
}

int tpc_gmw_circuit_set_output_receiver(tpc_gmw_circuit_t *circ,
                                        uint32_t port_idx,
                                        tpc_gmw_out_recv_t recv)
{
    if (circ == NULL || port_idx >= circ->num_out_ports) {
        return -1;
    }
    circ->out_ports[port_idx].role = (int)recv;
    return 0;
}

uint32_t tpc_gmw_circuit_in_bits(const tpc_gmw_circuit_t *circ,
                                 tpc_gmw_in_owner_t owner)
{
    uint32_t sum = 0U;
    uint32_t i;
    if (circ == NULL) {
        return 0U;
    }
    for (i = 0U; i < circ->num_in_ports; i++) {
        if (circ->in_ports[i].role == (int)owner) {
            sum += circ->in_ports[i].width;
        }
    }
    return sum;
}

uint32_t tpc_gmw_circuit_out_bits(const tpc_gmw_circuit_t *circ,
                                  tpc_gmw_out_recv_t recv)
{
    uint32_t sum = 0U;
    uint32_t i;
    if (circ == NULL) {
        return 0U;
    }
    for (i = 0U; i < circ->num_out_ports; i++) {
        if (circ->out_ports[i].role == (int)recv) {
            sum += circ->out_ports[i].width;
        }
    }
    return sum;
}

/* -------------------------------------------------------------------------
 * Evaluator context and MAC check for one-way private outputs
 * -------------------------------------------------------------------------
 */

int tpc_gmw_init(tpc_gmw_t *gmw, int party, tpc_net_t *net,
                 tpc_tinyot_t *tinyot, unsigned sec)
{
    if (gmw == NULL || (party != 0 && party != 1) || net == NULL ||
        tinyot == NULL || sec == 0U || sec > 128U) {
        return -1;
    }
    memset(gmw, 0, sizeof(*gmw));
    gmw->party = party;
    gmw->net = net;
    gmw->tinyot = tinyot;
    gmw->sec = sec;
    tpc_tinyot_delta(tinyot, &gmw->delta);
    return 0;
}

void tpc_gmw_reset_stats(tpc_gmw_t *gmw)
{
    if (gmw == NULL) {
        return;
    }
    memset(&gmw->stats, 0, sizeof(gmw->stats));
}

#ifdef TPC_TESTING
void tpc_gmw_inject_fault(tpc_gmw_t *gmw, tpc_gmw_fault_t kind,
                          size_t index)
{
    if (gmw == NULL) {
        return;
    }
    gmw->fault = kind;
    gmw->fault_index = index;
}
#endif

/*
 * Two-party commit-and-open coin toss producing a 32-byte seed.
 * Party 0 commits to a random 32-byte share, party 1 replies with its
 * share, and party 0 opens.
 */
static void gmw_coin_commit(uint8_t out[32], const uint8_t pid[32],
                            uint64_t ctr, const uint8_t share[32])
{
    uint8_t cin[1 + 32 + 8 + 32];
    cin[0] = TPC_TAG_COIN;
    memcpy(cin + 1, pid, 32U);
    store_le64(cin + 33, ctr);
    memcpy(cin + 41, share, 32U);
    tpc_shake256(out, 32U, cin, sizeof(cin));
}

static void gmw_priv_hash(uint8_t out[32], const uint8_t pid[32],
                          uint64_t ctr, uint8_t party,
                          const uint8_t acc_le[16])
{
    uint8_t in[1 + 32 + 8 + 1 + 16];
    in[0] = TPC_TAG_GMW_PRIV;
    memcpy(in + 1, pid, 32U);
    store_le64(in + 33, ctr);
    in[41] = party;
    memcpy(in + 42, acc_le, 16U);
    tpc_shake256(out, 32U, in, sizeof(in));
}

#ifdef TPC_TESTING
void tpc_test_gmw_coin_commit(uint8_t out[32], const uint8_t pid[32],
                              uint64_t ctr, const uint8_t share[32])
{
    gmw_coin_commit(out, pid, ctr, share);
}

void tpc_test_gmw_priv_hash(uint8_t out[32], const uint8_t pid[32],
                            uint64_t ctr, uint8_t party,
                            const uint8_t acc_le[16])
{
    gmw_priv_hash(out, pid, ctr, party, acc_le);
}
#endif

static int gmw_coin(tpc_gmw_t *gmw, const char *label, uint8_t out[32])
{
    uint8_t mine[32];
    uint8_t theirs[32];
    uint8_t commit[32];
    uint8_t check[32];
    uint8_t pid[32];
    uint64_t ctr;
    tpc_shake256_t sh;

    if (gmw_random_bytes(mine, sizeof(mine)) != 0) {
        return -1;
    }
    tpc_tinyot_pid(gmw->tinyot, pid);
    ctr = tpc_tinyot_next_coin_ctr(gmw->tinyot);
    if (gmw->party == 0) {
        gmw_coin_commit(commit, pid, ctr, mine);
        if (tpc_net_send(gmw->net, commit, sizeof(commit)) != 0 ||
            tpc_net_recv(gmw->net, theirs, sizeof(theirs)) != 0 ||
            tpc_net_send(gmw->net, mine, sizeof(mine)) != 0) {
            return -1;
        }
    } else {
        if (tpc_net_recv(gmw->net, commit, sizeof(commit)) != 0 ||
            tpc_net_send(gmw->net, mine, sizeof(mine)) != 0 ||
            tpc_net_recv(gmw->net, theirs, sizeof(theirs)) != 0) {
            return -1;
        }
        gmw_coin_commit(check, pid, ctr, theirs);
        if (ct_memcmp(check, commit, sizeof(check)) != 0) {
            return -1;
        }
    }
    tpc_shake256_init(&sh);
    tpc_shake256_absorb(&sh, gmw->party == 0 ? mine : theirs, 32U);
    tpc_shake256_absorb(&sh, gmw->party == 0 ? theirs : mine, 32U);
    tpc_shake256_absorb(&sh, (const uint8_t *)label, strlen(label));
    tpc_shake256_finalize(&sh);
    tpc_shake256_squeeze(&sh, out, 32U);
    tpc_shake256_release(&sh);
    return 0;
}

/*
 * Batched GF(2^128) MAC check for one-way private output openings.
 *
 * For each bit j sent by this party to the peer, this party holds MAC M_j
 * and proves sum_j chi_j * M_j by sending its SHAKE256 digest.
 * For each bit j received from the peer (share bit b'_j), this party holds
 * key K_j and global key Delta, computes sum_j chi_j * (K_j XOR b'_j
 * Delta), and checks that its digest matches the peer's digest.
 */
static int gmw_check_priv_outputs(tpc_gmw_t *gmw,
                                  const tpc_gf128_t *send_macs,
                                  size_t n_send,
                                  const tpc_gf128_t *recv_keys,
                                  const uint8_t *recv_bits, size_t n_recv)
{
    uint8_t seed[32];
    uint8_t pid[32];
    uint8_t h_send[32];
    uint8_t h_recv[32];
    uint8_t h_expect[32];
    uint64_t ctr;
    /* Domain 0 verifies P1->P0 outputs; domain 1 verifies P0->P1 outputs.
     */
    const uint64_t send_dom = (uint64_t)(gmw->party == 0 ? 1U : 0U);
    const uint64_t recv_dom = (uint64_t)(gmw->party == 0 ? 0U : 1U);
    size_t i;

    if (n_send == 0U && n_recv == 0U) {
        return 0;
    }
    if (gmw_coin(gmw, "gmw-priv-out", seed) != 0) {
        return -1;
    }
    tpc_tinyot_pid(gmw->tinyot, pid);
    ctr = tpc_tinyot_next_chk_ctr(gmw->tinyot);

    if (n_send > 0U) {
        tpc_prg_t prg;
        tpc_f128_acc_t facc;
        tpc_gf_t red;
        tpc_gf128_t acc;
        uint8_t cbuf[256U * 16U];
        uint8_t acc_le[16];
        tpc_f128_acc_zero(&facc);
        tpc_prg_init(&prg, seed, send_dom);
        i = 0U;
        while (i < n_send) {
            const size_t chunk = (n_send - i < 256U) ? (n_send - i) : 256U;
            size_t k;
            tpc_prg_bytes(&prg, cbuf, chunk * 16U);
            for (k = 0U; k < chunk; k++) {
                tpc_gf_t chi;
                tpc_gf_t sm;
                tpc_gf128_t c128 = gf128_from_le(cbuf + k * 16U);
                chi.lo = c128.w[0];
                chi.hi = c128.w[1];
                sm.lo = send_macs[i + k].w[0];
                sm.hi = send_macs[i + k].w[1];
                tpc_f128_mul_acc(&facc, chi, sm);
            }
            i += chunk;
        }
        tpc_prg_release(&prg);
        red = tpc_f128_reduce(&facc);
        acc.w[0] = red.lo;
        acc.w[1] = red.hi;
        gf128_to_le(acc_le, acc);
        gmw_priv_hash(h_send, pid, ctr, (uint8_t)gmw->party, acc_le);
    }

    if (n_recv > 0U) {
        tpc_prg_t prg;
        tpc_f128_acc_t facc;
        tpc_gf_t red;
        tpc_gf128_t acc;
        uint8_t cbuf[256U * 16U];
        uint8_t acc_le[16];
        tpc_f128_acc_zero(&facc);
        tpc_prg_init(&prg, seed, recv_dom);
        i = 0U;
        while (i < n_recv) {
            const size_t chunk = (n_recv - i < 256U) ? (n_recv - i) : 256U;
            size_t k;
            tpc_prg_bytes(&prg, cbuf, chunk * 16U);
            for (k = 0U; k < chunk; k++) {
                tpc_gf_t chi;
                tpc_gf_t expected;
                tpc_gf128_t c128 = gf128_from_le(cbuf + k * 16U);
                const uint64_t bm =
                    (uint64_t)0 - (uint64_t)(recv_bits[i + k] & 1U);
                chi.lo = c128.w[0];
                chi.hi = c128.w[1];
                expected.lo =
                    recv_keys[i + k].w[0] ^ (bm & gmw->delta.w[0]);
                expected.hi =
                    recv_keys[i + k].w[1] ^ (bm & gmw->delta.w[1]);
                tpc_f128_mul_acc(&facc, chi, expected);
            }
            i += chunk;
        }
        tpc_prg_release(&prg);
        red = tpc_f128_reduce(&facc);
        acc.w[0] = red.lo;
        acc.w[1] = red.hi;
        gf128_to_le(acc_le, acc);
        gmw_priv_hash(h_expect, pid, ctr, (uint8_t)(1 - gmw->party),
                      acc_le);
    }

    if (tpc_net_exchange(gmw->net, h_send, n_send > 0U ? 32U : 0U, h_recv,
                         n_recv > 0U ? 32U : 0U) != 0) {
        return -1;
    }
    if (n_recv > 0U && ct_memcmp(h_recv, h_expect, 32U) != 0) {
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Wire table and gate kernels (wire-major over N parallel instances)
 * -------------------------------------------------------------------------
 */

typedef struct {
    size_t n_wires;
    size_t n_inst;
    uint8_t *bit;
    tpc_gf128_t *mac;
    tpc_gf128_t *key;
    uint32_t *alias;
    uint8_t *inv;
} gmw_wires_t;

static int wires_alloc(gmw_wires_t *w, size_t n_wires, size_t n_inst)
{
    size_t total;
    size_t gf_bytes;
    size_t i;

    memset(w, 0, sizeof(*w));
    if (gmw_mul_overflow(n_wires, n_inst, &total) ||
        gmw_mul_overflow(total, sizeof(tpc_gf128_t), &gf_bytes)) {
        return -1;
    }
    w->bit = (uint8_t *)gmw_alloc_aligned(GMW_ALIGN, total);
    w->mac = (tpc_gf128_t *)gmw_alloc_aligned(GMW_ALIGN, gf_bytes);
    w->key = (tpc_gf128_t *)gmw_alloc_aligned(GMW_ALIGN, gf_bytes);
    w->alias = (uint32_t *)malloc(n_wires * sizeof(uint32_t));
    w->inv = (uint8_t *)calloc(n_wires, 1U);
    if (w->bit == NULL || w->mac == NULL || w->key == NULL ||
        w->alias == NULL || w->inv == NULL) {
        free(w->bit);
        free(w->mac);
        free(w->key);
        free(w->alias);
        free(w->inv);
        memset(w, 0, sizeof(*w));
        return -1;
    }
    for (i = 0U; i < n_wires; i++) {
        w->alias[i] = (uint32_t)i;
    }
    w->n_wires = n_wires;
    w->n_inst = n_inst;
    return 0;
}

static void wires_free(gmw_wires_t *w)
{
    if (w == NULL) {
        return;
    }
    free(w->bit);
    free(w->mac);
    free(w->key);
    free(w->alias);
    free(w->inv);
    memset(w, 0, sizeof(*w));
}

static inline void xor_bytes_vec(uint8_t *restrict dst, const uint8_t *a,
                                 const uint8_t *b, size_t n)
{
#if defined(TPC_USE_ASM) && defined(TPC_GMW_HAVE_NEON)
    tpc_gmw_xor_bytes_neon_asm(dst, a, b, n);
    return;
#else
    size_t i = 0U;
#    ifdef TPC_GMW_HAVE_AVX512
    for (; i + 64U <= n; i += 64U) {
        _mm512_storeu_si512(
            (void *)(dst + i),
            _mm512_xor_si512(_mm512_loadu_si512((const void *)(a + i)),
                             _mm512_loadu_si512((const void *)(b + i))));
    }
#    elif defined(TPC_GMW_HAVE_AVX2)
    for (; i + 32U <= n; i += 32U) {
        _mm256_storeu_si256(
            (__m256i *)(void *)(dst + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(const void *)(a + i)),
                _mm256_loadu_si256(
                    (const __m256i *)(const void *)(b + i))));
    }
#    elif defined(TPC_GMW_HAVE_NEON)
    for (; i + 64U <= n; i += 64U) {
        vst1q_u8(dst + i, veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i)));
        vst1q_u8(dst + i + 16U,
                 veorq_u8(vld1q_u8(a + i + 16U), vld1q_u8(b + i + 16U)));
        vst1q_u8(dst + i + 32U,
                 veorq_u8(vld1q_u8(a + i + 32U), vld1q_u8(b + i + 32U)));
        vst1q_u8(dst + i + 48U,
                 veorq_u8(vld1q_u8(a + i + 48U), vld1q_u8(b + i + 48U)));
    }
    for (; i + 16U <= n; i += 16U) {
        vst1q_u8(dst + i, veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i)));
    }
#    endif
    for (; i < n; i++) {
        dst[i] = (uint8_t)(a[i] ^ b[i]);
    }
#endif
}

static inline void xor_gf128_vec(tpc_gf128_t *restrict dst,
                                 const tpc_gf128_t *a,
                                 const tpc_gf128_t *b, size_t n)
{
#if defined(TPC_USE_ASM) && defined(TPC_GMW_HAVE_NEON)
    tpc_gmw_xor_gf128_neon_asm(dst, a, b, n);
    return;
#else
    size_t i = 0U;
#    ifdef TPC_GMW_HAVE_AVX512
    for (; i + 4U <= n; i += 4U) {
        _mm512_storeu_si512(
            (void *)(dst + i),
            _mm512_xor_si512(_mm512_loadu_si512((const void *)(a + i)),
                             _mm512_loadu_si512((const void *)(b + i))));
    }
#    elif defined(TPC_GMW_HAVE_AVX2)
    for (; i + 2U <= n; i += 2U) {
        _mm256_storeu_si256(
            (__m256i *)(void *)(dst + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(const void *)(a + i)),
                _mm256_loadu_si256(
                    (const __m256i *)(const void *)(b + i))));
    }
#    elif defined(TPC_GMW_HAVE_NEON)
    for (; i + 4U <= n; i += 4U) {
        vst1q_u64(dst[i + 0U].w, veorq_u64(vld1q_u64(a[i + 0U].w),
                                           vld1q_u64(b[i + 0U].w)));
        vst1q_u64(dst[i + 1U].w, veorq_u64(vld1q_u64(a[i + 1U].w),
                                           vld1q_u64(b[i + 1U].w)));
        vst1q_u64(dst[i + 2U].w, veorq_u64(vld1q_u64(a[i + 2U].w),
                                           vld1q_u64(b[i + 2U].w)));
        vst1q_u64(dst[i + 3U].w, veorq_u64(vld1q_u64(a[i + 3U].w),
                                           vld1q_u64(b[i + 3U].w)));
    }
    for (; i < n; i++) {
        uint64x2_t va = vld1q_u64(a[i].w);
        uint64x2_t vb = vld1q_u64(b[i].w);
        vst1q_u64(dst[i].w, veorq_u64(va, vb));
    }
    return;
#    endif
    for (; i < n; i++) {
        dst[i].w[0] = a[i].w[0] ^ b[i].w[0];
        dst[i].w[1] = a[i].w[1] ^ b[i].w[1];
    }
#endif
}

static void eval_linear_layer(gmw_wires_t *w, const tpc_gmw_gate_t *gates,
                              uint32_t count, int party, tpc_gf128_t delta)
{
    const size_t n = w->n_inst;
    uint32_t g;
    size_t base;

    (void)party;
    (void)delta;
    if (count == 0U) {
        return;
    }

    /* Propagate INV gates through wire alias and inversion metadata. */
    for (g = 0U; g < count; g++) {
        const uint32_t ow = gates[g].out;
        const uint32_t i0 = gates[g].in0;
        if (gates[g].op == (uint8_t)TPC_GMW_GATE_INV) {
            w->alias[ow] = w->alias[i0];
            w->inv[ow] = (uint8_t)(w->inv[i0] ^ 1U);
        } else {
            const uint32_t i1 = gates[g].in1;
            w->alias[ow] = ow;
            w->inv[ow] = (uint8_t)(w->inv[i0] ^ w->inv[i1]);
        }
    }

    /* Cache-tiled evaluation of XOR gates over GMW_TILE instances at once.
     */
    for (base = 0U; base < n; base += GMW_TILE) {
        const size_t len = (n - base < GMW_TILE) ? (n - base) : GMW_TILE;
        for (g = 0U; g < count; g++) {
            size_t o;
            size_t a;
            size_t b;
            if (gates[g].op != (uint8_t)TPC_GMW_GATE_XOR) {
                continue;
            }
            o = (size_t)gates[g].out * n + base;
            a = (size_t)w->alias[gates[g].in0] * n + base;
            b = (size_t)w->alias[gates[g].in1] * n + base;
            xor_bytes_vec(w->bit + o, w->bit + a, w->bit + b, len);
            xor_gf128_vec(w->mac + o, w->mac + a, w->mac + b, len);
            xor_gf128_vec(w->key + o, w->key + a, w->key + b, len);
        }
    }
}

static void eval_and_finish_p0(
    uint8_t *restrict out_bit, tpc_gf128_t *restrict out_mac,
    tpc_gf128_t *restrict out_key, const uint8_t *d_open,
    const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n)
{
#if defined(TPC_USE_ASM) &&                                     \
    ((defined(TPC_GMW_HAVE_AVX512) && defined(__AVX512VL__)) || \
     defined(TPC_GMW_HAVE_AVX2) || defined(TPC_GMW_HAVE_NEON))
    tpc_gmw_and_args_t args;
    args.out_bit = out_bit;
    args.out_mac = out_mac;
    args.out_key = out_key;
    args.d_open = d_open;
    args.e_open = e_open;
    args.ta_bit = ta_bit;
    args.ta_mac = ta_mac;
    args.ta_key = ta_key;
    args.tb_bit = tb_bit;
    args.tb_mac = tb_mac;
    args.tb_key = tb_key;
    args.tc_bit = tc_bit;
    args.tc_mac = tc_mac;
    args.tc_key = tc_key;
    args.n = n;
#    if defined(TPC_GMW_HAVE_AVX512) && defined(__AVX512VL__)
    tpc_gmw_eval_and_p0_avx512_asm(&args);
#    elif defined(TPC_GMW_HAVE_AVX2)
    tpc_gmw_eval_and_p0_avx2_asm(&args);
#    elif defined(TPC_GMW_HAVE_NEON)
    tpc_gmw_eval_and_p0_neon_asm(&args);
#    endif
    return;
#else
    size_t i = 0U;
#    ifdef TPC_GMW_HAVE_AVX512
    for (; i + 4U <= n; i += 4U) {
        const uint8_t d0 = d_open[i + 0U];
        const uint8_t d1 = d_open[i + 1U];
        const uint8_t d2 = d_open[i + 2U];
        const uint8_t d3 = d_open[i + 3U];
        const uint8_t e0 = e_open[i + 0U];
        const uint8_t e1 = e_open[i + 1U];
        const uint8_t e2 = e_open[i + 2U];
        const uint8_t e3 = e_open[i + 3U];
        const __mmask8 dm =
            gmw_mask4to8[d0 | (d1 << 1) | (d2 << 2) | (d3 << 3)];
        const __mmask8 em =
            gmw_mask4to8[e0 | (e1 << 1) | (e2 << 2) | (e3 << 3)];
        __m512i om = _mm512_loadu_si512((const void *)(tc_mac + i));
        __m512i ok = _mm512_loadu_si512((const void *)(tc_key + i));
        out_bit[i + 0U] =
            (uint8_t)(tc_bit[i + 0U] ^ (d0 & tb_bit[i + 0U]) ^
                      (e0 & ta_bit[i + 0U]) ^ (d0 & e0));
        out_bit[i + 1U] =
            (uint8_t)(tc_bit[i + 1U] ^ (d1 & tb_bit[i + 1U]) ^
                      (e1 & ta_bit[i + 1U]) ^ (d1 & e1));
        out_bit[i + 2U] =
            (uint8_t)(tc_bit[i + 2U] ^ (d2 & tb_bit[i + 2U]) ^
                      (e2 & ta_bit[i + 2U]) ^ (d2 & e2));
        out_bit[i + 3U] =
            (uint8_t)(tc_bit[i + 3U] ^ (d3 & tb_bit[i + 3U]) ^
                      (e3 & ta_bit[i + 3U]) ^ (d3 & e3));
        om = _mm512_mask_xor_epi64(
            om, dm, om, _mm512_loadu_si512((const void *)(tb_mac + i)));
        om = _mm512_mask_xor_epi64(
            om, em, om, _mm512_loadu_si512((const void *)(ta_mac + i)));
        ok = _mm512_mask_xor_epi64(
            ok, dm, ok, _mm512_loadu_si512((const void *)(tb_key + i)));
        ok = _mm512_mask_xor_epi64(
            ok, em, ok, _mm512_loadu_si512((const void *)(ta_key + i)));
        _mm512_storeu_si512((void *)(out_mac + i), om);
        _mm512_storeu_si512((void *)(out_key + i), ok);
    }
#    elif defined(TPC_GMW_HAVE_NEON)
    for (; i + 8U <= n; i += 8U) {
        const uint8x8_t dv = vld1_u8(d_open + i);
        const uint8x8_t ev = vld1_u8(e_open + i);
        const uint8x8_t ob = veor_u8(
            veor_u8(vld1_u8(tc_bit + i), vand_u8(dv, vld1_u8(tb_bit + i))),
            veor_u8(vand_u8(ev, vld1_u8(ta_bit + i)), vand_u8(dv, ev)));
        const int8x8_t dm8 = vneg_s8(vreinterpret_s8_u8(dv));
        const int8x8_t em8 = vneg_s8(vreinterpret_s8_u8(ev));
        vst1_u8(out_bit + i, ob);
#        define GMW_AND_P0_LANE(k)                                    \
            do {                                                      \
                const uint64x2_t dm =                                 \
                    vreinterpretq_u64_s8(vdupq_lane_s8(dm8, (k)));    \
                const uint64x2_t em =                                 \
                    vreinterpretq_u64_s8(vdupq_lane_s8(em8, (k)));    \
                uint64x2_t om = vld1q_u64(tc_mac[i + (k)].w);         \
                uint64x2_t ok = vld1q_u64(tc_key[i + (k)].w);         \
                om = veorq_u64(                                       \
                    om, vandq_u64(dm, vld1q_u64(tb_mac[i + (k)].w))); \
                om = veorq_u64(                                       \
                    om, vandq_u64(em, vld1q_u64(ta_mac[i + (k)].w))); \
                ok = veorq_u64(                                       \
                    ok, vandq_u64(dm, vld1q_u64(tb_key[i + (k)].w))); \
                ok = veorq_u64(                                       \
                    ok, vandq_u64(em, vld1q_u64(ta_key[i + (k)].w))); \
                vst1q_u64(out_mac[i + (k)].w, om);                    \
                vst1q_u64(out_key[i + (k)].w, ok);                    \
            } while (0)
        GMW_AND_P0_LANE(0);
        GMW_AND_P0_LANE(1);
        GMW_AND_P0_LANE(2);
        GMW_AND_P0_LANE(3);
        GMW_AND_P0_LANE(4);
        GMW_AND_P0_LANE(5);
        GMW_AND_P0_LANE(6);
        GMW_AND_P0_LANE(7);
#        undef GMW_AND_P0_LANE
    }
#    endif
    for (; i < n; i++) {
        const uint8_t d = d_open[i];
        const uint8_t e = e_open[i];
        const uint8_t de = (uint8_t)(d & e);
        const uint64_t dm = (uint64_t)0 - (uint64_t)d;
        const uint64_t em = (uint64_t)0 - (uint64_t)e;
        out_bit[i] =
            (uint8_t)(tc_bit[i] ^ (d & tb_bit[i]) ^ (e & ta_bit[i]) ^ de);
        out_mac[i].w[0] =
            tc_mac[i].w[0] ^ (dm & tb_mac[i].w[0]) ^ (em & ta_mac[i].w[0]);
        out_mac[i].w[1] =
            tc_mac[i].w[1] ^ (dm & tb_mac[i].w[1]) ^ (em & ta_mac[i].w[1]);
        out_key[i].w[0] =
            tc_key[i].w[0] ^ (dm & tb_key[i].w[0]) ^ (em & ta_key[i].w[0]);
        out_key[i].w[1] =
            tc_key[i].w[1] ^ (dm & tb_key[i].w[1]) ^ (em & ta_key[i].w[1]);
    }
#endif
}

static void eval_and_finish_p1(
    uint8_t *restrict out_bit, tpc_gf128_t *restrict out_mac,
    tpc_gf128_t *restrict out_key, const uint8_t *d_open,
    const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n,
    tpc_gf128_t delta)
{
#if defined(TPC_USE_ASM) &&                                     \
    ((defined(TPC_GMW_HAVE_AVX512) && defined(__AVX512VL__)) || \
     defined(TPC_GMW_HAVE_AVX2) || defined(TPC_GMW_HAVE_NEON))
    tpc_gmw_and_args_t args;
    args.out_bit = out_bit;
    args.out_mac = out_mac;
    args.out_key = out_key;
    args.d_open = d_open;
    args.e_open = e_open;
    args.ta_bit = ta_bit;
    args.ta_mac = ta_mac;
    args.ta_key = ta_key;
    args.tb_bit = tb_bit;
    args.tb_mac = tb_mac;
    args.tb_key = tb_key;
    args.tc_bit = tc_bit;
    args.tc_mac = tc_mac;
    args.tc_key = tc_key;
    args.n = n;
    args.delta = delta;
#    if defined(TPC_GMW_HAVE_AVX512) && defined(__AVX512VL__)
    tpc_gmw_eval_and_p1_avx512_asm(&args);
#    elif defined(TPC_GMW_HAVE_AVX2)
    tpc_gmw_eval_and_p1_avx2_asm(&args);
#    elif defined(TPC_GMW_HAVE_NEON)
    tpc_gmw_eval_and_p1_neon_asm(&args);
#    endif
    return;
#else
    const uint64_t dl0 = delta.w[0];
    const uint64_t dl1 = delta.w[1];
    size_t i = 0U;
#    ifdef TPC_GMW_HAVE_AVX512
    const __m128i d128 = _mm_set_epi64x((long long)dl1, (long long)dl0);
    const __m512i d4 = _mm512_broadcast_i32x4(d128);
    for (; i + 4U <= n; i += 4U) {
        const uint8_t d0 = d_open[i + 0U];
        const uint8_t d1 = d_open[i + 1U];
        const uint8_t d2 = d_open[i + 2U];
        const uint8_t d3 = d_open[i + 3U];
        const uint8_t e0 = e_open[i + 0U];
        const uint8_t e1 = e_open[i + 1U];
        const uint8_t e2 = e_open[i + 2U];
        const uint8_t e3 = e_open[i + 3U];
        const __mmask8 dm =
            gmw_mask4to8[d0 | (d1 << 1) | (d2 << 2) | (d3 << 3)];
        const __mmask8 em =
            gmw_mask4to8[e0 | (e1 << 1) | (e2 << 2) | (e3 << 3)];
        const __mmask8 dem = (__mmask8)(dm & em);
        __m512i om = _mm512_loadu_si512((const void *)(tc_mac + i));
        __m512i ok = _mm512_loadu_si512((const void *)(tc_key + i));
        out_bit[i + 0U] =
            (uint8_t)(tc_bit[i + 0U] ^ (d0 & tb_bit[i + 0U]) ^
                      (e0 & ta_bit[i + 0U]));
        out_bit[i + 1U] =
            (uint8_t)(tc_bit[i + 1U] ^ (d1 & tb_bit[i + 1U]) ^
                      (e1 & ta_bit[i + 1U]));
        out_bit[i + 2U] =
            (uint8_t)(tc_bit[i + 2U] ^ (d2 & tb_bit[i + 2U]) ^
                      (e2 & ta_bit[i + 2U]));
        out_bit[i + 3U] =
            (uint8_t)(tc_bit[i + 3U] ^ (d3 & tb_bit[i + 3U]) ^
                      (e3 & ta_bit[i + 3U]));
        om = _mm512_mask_xor_epi64(
            om, dm, om, _mm512_loadu_si512((const void *)(tb_mac + i)));
        om = _mm512_mask_xor_epi64(
            om, em, om, _mm512_loadu_si512((const void *)(ta_mac + i)));
        ok = _mm512_mask_xor_epi64(
            ok, dm, ok, _mm512_loadu_si512((const void *)(tb_key + i)));
        ok = _mm512_mask_xor_epi64(
            ok, em, ok, _mm512_loadu_si512((const void *)(ta_key + i)));
        ok = _mm512_mask_xor_epi64(ok, dem, ok, d4);
        _mm512_storeu_si512((void *)(out_mac + i), om);
        _mm512_storeu_si512((void *)(out_key + i), ok);
    }
#    elif defined(TPC_GMW_HAVE_NEON)
    const uint64x2_t dv_delta = vld1q_u64(delta.w);
    for (; i + 8U <= n; i += 8U) {
        const uint8x8_t dv = vld1_u8(d_open + i);
        const uint8x8_t ev = vld1_u8(e_open + i);
        const uint8x8_t ob = veor_u8(
            veor_u8(vld1_u8(tc_bit + i), vand_u8(dv, vld1_u8(tb_bit + i))),
            vand_u8(ev, vld1_u8(ta_bit + i)));
        const int8x8_t dm8 = vneg_s8(vreinterpret_s8_u8(dv));
        const int8x8_t em8 = vneg_s8(vreinterpret_s8_u8(ev));
        const int8x8_t dem8 = vand_s8(dm8, em8);
        vst1_u8(out_bit + i, ob);
#        define GMW_AND_P1_LANE(k)                                    \
            do {                                                      \
                const uint64x2_t dm =                                 \
                    vreinterpretq_u64_s8(vdupq_lane_s8(dm8, (k)));    \
                const uint64x2_t em =                                 \
                    vreinterpretq_u64_s8(vdupq_lane_s8(em8, (k)));    \
                const uint64x2_t dem =                                \
                    vreinterpretq_u64_s8(vdupq_lane_s8(dem8, (k)));   \
                uint64x2_t om = vld1q_u64(tc_mac[i + (k)].w);         \
                uint64x2_t ok = vld1q_u64(tc_key[i + (k)].w);         \
                om = veorq_u64(                                       \
                    om, vandq_u64(dm, vld1q_u64(tb_mac[i + (k)].w))); \
                om = veorq_u64(                                       \
                    om, vandq_u64(em, vld1q_u64(ta_mac[i + (k)].w))); \
                ok = veorq_u64(                                       \
                    ok, vandq_u64(dm, vld1q_u64(tb_key[i + (k)].w))); \
                ok = veorq_u64(                                       \
                    ok, vandq_u64(em, vld1q_u64(ta_key[i + (k)].w))); \
                ok = veorq_u64(ok, vandq_u64(dem, dv_delta));         \
                vst1q_u64(out_mac[i + (k)].w, om);                    \
                vst1q_u64(out_key[i + (k)].w, ok);                    \
            } while (0)
        GMW_AND_P1_LANE(0);
        GMW_AND_P1_LANE(1);
        GMW_AND_P1_LANE(2);
        GMW_AND_P1_LANE(3);
        GMW_AND_P1_LANE(4);
        GMW_AND_P1_LANE(5);
        GMW_AND_P1_LANE(6);
        GMW_AND_P1_LANE(7);
#        undef GMW_AND_P1_LANE
    }
#    endif
    for (; i < n; i++) {
        const uint8_t d = d_open[i];
        const uint8_t e = e_open[i];
        const uint64_t dm = (uint64_t)0 - (uint64_t)d;
        const uint64_t em = (uint64_t)0 - (uint64_t)e;
        const uint64_t dem = dm & em;
        out_bit[i] =
            (uint8_t)(tc_bit[i] ^ (d & tb_bit[i]) ^ (e & ta_bit[i]));
        out_mac[i].w[0] =
            tc_mac[i].w[0] ^ (dm & tb_mac[i].w[0]) ^ (em & ta_mac[i].w[0]);
        out_mac[i].w[1] =
            tc_mac[i].w[1] ^ (dm & tb_mac[i].w[1]) ^ (em & ta_mac[i].w[1]);
        out_key[i].w[0] = tc_key[i].w[0] ^ (dm & tb_key[i].w[0]) ^
                          (em & ta_key[i].w[0]) ^ (dem & dl0);
        out_key[i].w[1] = tc_key[i].w[1] ^ (dm & tb_key[i].w[1]) ^
                          (em & ta_key[i].w[1]) ^ (dem & dl1);
    }
#endif
}

static inline void xor_gf128_const_vec(tpc_gf128_t *restrict dst,
                                       const tpc_gf128_t *a,
                                       const tpc_gf128_t *b,
                                       tpc_gf128_t cval, size_t n)
{
#if defined(TPC_USE_ASM) && defined(TPC_GMW_HAVE_NEON)
    tpc_gmw_xor_gf128_const_neon_asm(dst, a, b, &cval, n);
    return;
#else
    size_t i = 0U;
    const uint64_t c0 = cval.w[0];
    const uint64_t c1 = cval.w[1];
#    ifdef TPC_GMW_HAVE_AVX512
    const __m512i cv = _mm512_broadcast_i32x4(
        _mm_set_epi64x((long long)c1, (long long)c0));
    for (; i + 4U <= n; i += 4U) {
        const __m512i av = _mm512_loadu_si512((const void *)(a + i));
        const __m512i bv = _mm512_loadu_si512((const void *)(b + i));
        _mm512_storeu_si512((void *)(dst + i),
                            _mm512_ternarylogic_epi64(av, bv, cv, 0x96));
    }
#    elif defined(TPC_GMW_HAVE_AVX2)
    const __m128i c128 = _mm_set_epi64x((long long)c1, (long long)c0);
    const __m256i cv =
        _mm256_inserti128_si256(_mm256_castsi128_si256(c128), c128, 1);
    for (; i + 2U <= n; i += 2U) {
        const __m256i av =
            _mm256_loadu_si256((const __m256i *)(const void *)(a + i));
        const __m256i bv =
            _mm256_loadu_si256((const __m256i *)(const void *)(b + i));
        _mm256_storeu_si256(
            (__m256i *)(void *)(dst + i),
            _mm256_xor_si256(_mm256_xor_si256(av, bv), cv));
    }
#    elif defined(TPC_GMW_HAVE_NEON)
    const uint64x2_t cv = vld1q_u64(cval.w);
    for (; i + 4U <= n; i += 4U) {
        vst1q_u64(dst[i + 0U].w,
                  veorq_u64(veorq_u64(vld1q_u64(a[i + 0U].w),
                                      vld1q_u64(b[i + 0U].w)),
                            cv));
        vst1q_u64(dst[i + 1U].w,
                  veorq_u64(veorq_u64(vld1q_u64(a[i + 1U].w),
                                      vld1q_u64(b[i + 1U].w)),
                            cv));
        vst1q_u64(dst[i + 2U].w,
                  veorq_u64(veorq_u64(vld1q_u64(a[i + 2U].w),
                                      vld1q_u64(b[i + 2U].w)),
                            cv));
        vst1q_u64(dst[i + 3U].w,
                  veorq_u64(veorq_u64(vld1q_u64(a[i + 3U].w),
                                      vld1q_u64(b[i + 3U].w)),
                            cv));
    }
    for (; i < n; i++) {
        vst1q_u64(dst[i].w, veorq_u64(veorq_u64(vld1q_u64(a[i].w),
                                                vld1q_u64(b[i].w)),
                                      cv));
    }
    return;
#    endif
    for (; i < n; i++) {
        dst[i].w[0] = a[i].w[0] ^ b[i].w[0] ^ c0;
        dst[i].w[1] = a[i].w[1] ^ b[i].w[1] ^ c1;
    }
#endif
}

static inline void xor_bytes_const_vec(uint8_t *restrict dst,
                                       const uint8_t *a, const uint8_t *b,
                                       uint8_t cval, size_t n)
{
    if (cval == 0U) {
        xor_bytes_vec(dst, a, b, n);
        return;
    }
#if defined(TPC_USE_ASM) && defined(TPC_GMW_HAVE_NEON)
    tpc_gmw_xor_bytes_const_neon_asm(dst, a, b, cval, n);
    return;
#else
    size_t i = 0U;
#    ifdef TPC_GMW_HAVE_AVX512
    const __m512i cv = _mm512_set1_epi8((char)cval);
    for (; i + 64U <= n; i += 64U) {
        const __m512i av = _mm512_loadu_si512((const void *)(a + i));
        const __m512i bv = _mm512_loadu_si512((const void *)(b + i));
        _mm512_storeu_si512((void *)(dst + i),
                            _mm512_ternarylogic_epi64(av, bv, cv, 0x96));
    }
#    elif defined(TPC_GMW_HAVE_NEON)
    const uint8x16_t cv = vdupq_n_u8(cval);
    for (; i + 64U <= n; i += 64U) {
        vst1q_u8(dst + i,
                 veorq_u8(veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i)), cv));
        vst1q_u8(dst + i + 16U, veorq_u8(veorq_u8(vld1q_u8(a + i + 16U),
                                                  vld1q_u8(b + i + 16U)),
                                         cv));
        vst1q_u8(dst + i + 32U, veorq_u8(veorq_u8(vld1q_u8(a + i + 32U),
                                                  vld1q_u8(b + i + 32U)),
                                         cv));
        vst1q_u8(dst + i + 48U, veorq_u8(veorq_u8(vld1q_u8(a + i + 48U),
                                                  vld1q_u8(b + i + 48U)),
                                         cv));
    }
    for (; i + 16U <= n; i += 16U) {
        vst1q_u8(dst + i,
                 veorq_u8(veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i)), cv));
    }
#    endif
    for (; i < n; i++) {
        dst[i] = (uint8_t)(a[i] ^ b[i] ^ cval);
    }
#endif
}

/* -------------------------------------------------------------------------
 * Material sizing and parallel multi-circuit evaluation
 * -------------------------------------------------------------------------
 */

int tpc_gmw_material_needed(const tpc_gmw_job_t *jobs, size_t num_jobs,
                            size_t *triples_out, size_t *abits_out)
{
    size_t n_triples = 0U;
    size_t n_p0 = 0U;
    size_t n_p1 = 0U;
    size_t n_jr = 0U;
    size_t n_priv;
    size_t j;

    if (jobs == NULL || num_jobs == 0U) {
        return -1;
    }
    for (j = 0U; j < num_jobs; j++) {
        size_t prod;
        const tpc_gmw_circuit_t *c = jobs[j].circuit;
        if (c == NULL || jobs[j].n_inst == 0U) {
            return -1;
        }
        if (gmw_mul_overflow(c->num_and, jobs[j].n_inst, &prod) ||
            prod > SIZE_MAX - n_triples) {
            return -1;
        }
        n_triples += prod;

        if (gmw_mul_overflow(tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_P0),
                             jobs[j].n_inst, &prod) ||
            prod > SIZE_MAX - n_p0) {
            return -1;
        }
        n_p0 += prod;

        if (gmw_mul_overflow(tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_P1),
                             jobs[j].n_inst, &prod) ||
            prod > SIZE_MAX - n_p1) {
            return -1;
        }
        n_p1 += prod;

        if (gmw_mul_overflow(
                tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_JOINT_RANDOM),
                jobs[j].n_inst, &prod) ||
            prod > SIZE_MAX - n_jr) {
            return -1;
        }
        n_jr += prod;
    }
    n_priv = n_p0 > n_p1 ? n_p0 : n_p1;
    if (n_jr > SIZE_MAX - n_priv) {
        return -1;
    }
    if (triples_out != NULL) {
        *triples_out = n_triples;
    }
    if (abits_out != NULL) {
        *abits_out = n_priv + n_jr;
    }
    return 0;
}

static void zero_caller_outputs(tpc_gmw_job_t *jobs, size_t num_jobs,
                                int party)
{
    const tpc_gmw_out_recv_t own_recv =
        party == 0 ? TPC_GMW_OUT_P0 : TPC_GMW_OUT_P1;
    size_t j;
    for (j = 0U; j < num_jobs; j++) {
        const tpc_gmw_circuit_t *c = jobs[j].circuit;
        const size_t nb =
            (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_BOTH) *
            jobs[j].n_inst;
        const size_t np =
            (size_t)tpc_gmw_circuit_out_bits(c, own_recv) * jobs[j].n_inst;
        if (jobs[j].out_both != NULL && nb > 0U) {
            memset(jobs[j].out_both, 0, nb);
        }
        if (jobs[j].out_priv != NULL && np > 0U) {
            memset(jobs[j].out_priv, 0, np);
        }
        if (jobs[j].out_secret != NULL) {
            memset(jobs[j].out_secret, 0, sizeof(*jobs[j].out_secret));
        }
        if (jobs[j].out_jr != NULL) {
            memset(jobs[j].out_jr, 0, sizeof(*jobs[j].out_jr));
        }
        if (jobs[j].out_in_p0 != NULL) {
            memset(jobs[j].out_in_p0, 0, sizeof(*jobs[j].out_in_p0));
        }
        if (jobs[j].out_in_p1 != NULL) {
            memset(jobs[j].out_in_p1, 0, sizeof(*jobs[j].out_in_p1));
        }
        if (jobs[j].out_p0_wires != NULL) {
            memset(jobs[j].out_p0_wires, 0, sizeof(*jobs[j].out_p0_wires));
        }
    }
}

int tpc_gmw_eval_multi(tpc_gmw_t *gmw, tpc_gmw_job_t *jobs,
                       size_t num_jobs, tpc_gmw_material_t *mat)
{
    size_t need_triples = 0U;
    size_t need_abits = 0U;
    size_t total_p0 = 0U;
    size_t total_p1 = 0U;
    size_t total_jr = 0U;
    size_t total_both = 0U;
    size_t total_out_p0 = 0U;
    size_t total_out_p1 = 0U;
    uint32_t max_depth = 0U;
    size_t max_layer_ands = 0U;
    size_t j;
    uint32_t d;

    tpc_triples_t gen_triples;
    tpc_abits_t gen_abits;
    int own_triples = 0;
    int own_abits = 0;
    const tpc_triples_t *tr = NULL;
    const tpc_abits_t *ab = NULL;
    size_t tr_base = 0U;
    size_t ab_base = 0U;

    gmw_wires_t *wires = NULL;
    tpc_abits_t open_ab;
    uint8_t *opened = NULL;
    uint8_t *in_send_bits = NULL;
    uint8_t *in_send_pack = NULL;
    uint8_t *in_recv_pack = NULL;
    tpc_abits_t both_ab;
    uint8_t *both_tmp = NULL;
    uint8_t *priv_send_bits = NULL;
    tpc_gf128_t *priv_send_macs = NULL;
    uint8_t *priv_send_pack = NULL;
    uint8_t *priv_recv_pack = NULL;
    uint8_t *priv_recv_own = NULL;
    uint8_t *priv_recv_peer = NULL;
    uint8_t *priv_tmp = NULL;
    tpc_gf128_t *priv_recv_keys = NULL;

    int rc = -1;

    memset(&gen_triples, 0, sizeof(gen_triples));
    memset(&gen_abits, 0, sizeof(gen_abits));
    memset(&open_ab, 0, sizeof(open_ab));
    memset(&both_ab, 0, sizeof(both_ab));

    if (gmw == NULL || gmw->aborted || jobs == NULL || num_jobs == 0U) {
        return -1;
    }
    if (tpc_gmw_material_needed(jobs, num_jobs, &need_triples,
                                &need_abits) != 0) {
        return -1;
    }

    /* Validate per-job buffers and compute aggregate counts. */
    {
        const tpc_gmw_in_owner_t own_in =
            gmw->party == 0 ? TPC_GMW_IN_P0 : TPC_GMW_IN_P1;
        for (j = 0U; j < num_jobs; j++) {
            const tpc_gmw_circuit_t *c = jobs[j].circuit;
            const size_t ni = jobs[j].n_inst;
            const uint32_t own_in_bits =
                tpc_gmw_circuit_in_bits(c, own_in);
            if (own_in_bits > 0U && jobs[j].in_priv == NULL) {
                return -1;
            }
            total_p0 +=
                (size_t)tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_P0) * ni;
            total_p1 +=
                (size_t)tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_P1) * ni;
            total_jr += (size_t)tpc_gmw_circuit_in_bits(
                            c, TPC_GMW_IN_JOINT_RANDOM) *
                        ni;
            total_both +=
                (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_BOTH) * ni;
            total_out_p0 +=
                (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_P0) * ni;
            total_out_p1 +=
                (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_P1) * ni;
            if (c->and_depth > max_depth) {
                max_depth = c->and_depth;
            }
        }
    }

    for (d = 1U; d <= max_depth; d++) {
        size_t layer_n = 0U;
        for (j = 0U; j < num_jobs; j++) {
            const tpc_gmw_circuit_t *c = jobs[j].circuit;
            if (d <= c->and_depth) {
                layer_n += (size_t)(c->and_off[d + 1U] - c->and_off[d]) *
                           jobs[j].n_inst;
            }
        }
        if (layer_n > max_layer_ands) {
            max_layer_ands = layer_n;
        }
    }

    zero_caller_outputs(jobs, num_jobs, gmw->party);

    /* Acquire Beaver triples (pre-generated or generated on demand). */
    if (need_triples > 0U) {
        if (mat != NULL && mat->triples != NULL) {
            if (mat->triple_pos > mat->triples->n ||
                need_triples > mat->triples->n - mat->triple_pos) {
                return -1;
            }
            tr = mat->triples;
            tr_base = mat->triple_pos;
        } else {
            if (tpc_tinyot_triples(gmw->tinyot, need_triples, gmw->sec,
                                   &gen_triples) != 0) {
                gmw->aborted = 1;
                goto cleanup;
            }
            own_triples = 1;
            tr = &gen_triples;
            tr_base = 0U;
        }
    }

    /* Acquire random authenticated bits for inputs. */
    if (need_abits > 0U) {
        if (mat != NULL && mat->abits != NULL) {
            if (mat->abit_pos > mat->abits->n ||
                need_abits > mat->abits->n - mat->abit_pos) {
                goto cleanup;
            }
            ab = mat->abits;
            ab_base = mat->abit_pos;
        } else {
            if (tpc_tinyot_abits(gmw->tinyot, need_abits, &gen_abits) !=
                0) {
                gmw->aborted = 1;
                goto cleanup;
            }
            own_abits = 1;
            ab = &gen_abits;
            ab_base = 0U;
        }
    }

    /* Allocate wire arrays for each job. */
    wires = (gmw_wires_t *)calloc(num_jobs, sizeof(gmw_wires_t));
    if (wires == NULL) {
        goto cleanup;
    }
    for (j = 0U; j < num_jobs; j++) {
        if (wires_alloc(&wires[j], jobs[j].circuit->num_wires,
                        jobs[j].n_inst) != 0) {
            goto cleanup;
        }
    }

    /*
     * Phase 1: Authenticated input sharing.
     * Each private input bit x owned by P_owner consumes that party's half
     * of one random authenticated bit (r_owner, M_owner, K_{1-owner}) and
     * sends one correction bit d = x XOR r_owner. Joint-random inputs take
     * fresh full authenticated random bits directly.
     */
    {
        const size_t n_priv_abits =
            total_p0 > total_p1 ? total_p0 : total_p1;
        const size_t n_send = gmw->party == 0 ? total_p0 : total_p1;
        const size_t n_recv = gmw->party == 0 ? total_p1 : total_p0;
        const size_t sb = (n_send + 7U) / 8U;
        const size_t rb = (n_recv + 7U) / 8U;
        const tpc_gmw_in_owner_t own_owner =
            gmw->party == 0 ? TPC_GMW_IN_P0 : TPC_GMW_IN_P1;
        size_t send_cur = 0U;
        size_t p0_cur = 0U;
        size_t p1_cur = 0U;
        size_t jr_cur = 0U;

        if (n_send > 0U) {
            in_send_bits = (uint8_t *)malloc(n_send);
            in_send_pack = (uint8_t *)malloc(sb);
            if (in_send_bits == NULL || in_send_pack == NULL) {
                goto cleanup;
            }
            for (j = 0U; j < num_jobs; j++) {
                const tpc_gmw_circuit_t *c = jobs[j].circuit;
                const size_t ni = jobs[j].n_inst;
                const size_t own_stride =
                    (size_t)tpc_gmw_circuit_in_bits(c, own_owner);
                size_t local_off = 0U;
                uint32_t p;
                for (p = 0U; p < c->num_in_ports; p++) {
                    uint32_t b;
                    if (c->in_ports[p].role != (int)own_owner) {
                        continue;
                    }
                    for (b = 0U; b < c->in_ports[p].width; b++) {
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            const uint8_t x =
                                (uint8_t)(jobs[j].in_priv[i * own_stride +
                                                          local_off + b] &
                                          1U);
                            const uint8_t r = ab->bit[ab_base + send_cur];
                            in_send_bits[send_cur] = (uint8_t)(x ^ r);
                            send_cur++;
                        }
                    }
                    local_off += c->in_ports[p].width;
                }
            }
            pack_bits(in_send_pack, in_send_bits, n_send);
        }

        if (n_recv > 0U) {
            in_recv_pack = (uint8_t *)malloc(rb);
            if (in_recv_pack == NULL) {
                goto cleanup;
            }
        }

        if (sb > 0U || rb > 0U) {
            const uint64_t s0 = gmw->net->total_bytes_sent;
            const uint64_t r0 = gmw->net->total_bytes_recv;
            if (tpc_net_exchange(gmw->net, in_send_pack, sb, in_recv_pack,
                                 rb) != 0) {
                gmw->aborted = 1;
                goto cleanup;
            }
            gmw->stats.input_sent += gmw->net->total_bytes_sent - s0;
            gmw->stats.input_recv += gmw->net->total_bytes_recv - r0;
        }

        for (j = 0U; j < num_jobs; j++) {
            const tpc_gmw_circuit_t *c = jobs[j].circuit;
            const size_t ni = jobs[j].n_inst;
            const size_t own_stride =
                (size_t)tpc_gmw_circuit_in_bits(c, own_owner);
            size_t local_off = 0U;
            uint32_t p;

            for (p = 0U; p < c->num_in_ports; p++) {
                const int role = c->in_ports[p].role;
                const uint32_t woff = c->in_ports[p].wire_offset;
                uint32_t b;

                for (b = 0U; b < c->in_ports[p].width; b++) {
                    const size_t wbase = (size_t)(woff + b) * ni;
                    size_t i;

                    if (role == (int)TPC_GMW_IN_P0) {
                        if (gmw->party == 0) {
                            for (i = 0U; i < ni; i++) {
                                const size_t aidx = ab_base + p0_cur++;
                                wires[j].bit[wbase + i] =
                                    (uint8_t)(jobs[j]
                                                  .in_priv[i * own_stride +
                                                           local_off + b] &
                                              1U);
                                wires[j].mac[wbase + i] = ab->mac[aidx];
                                wires[j].key[wbase + i].w[0] = 0ULL;
                                wires[j].key[wbase + i].w[1] = 0ULL;
                            }
                        } else {
                            for (i = 0U; i < ni; i++) {
                                const uint8_t dbit =
                                    get_bit(in_recv_pack, p0_cur);
                                const uint64_t dm =
                                    (uint64_t)0 - (uint64_t)dbit;
                                const size_t aidx = ab_base + p0_cur++;
                                wires[j].bit[wbase + i] = 0U;
                                wires[j].mac[wbase + i].w[0] = 0ULL;
                                wires[j].mac[wbase + i].w[1] = 0ULL;
                                wires[j].key[wbase + i].w[0] =
                                    ab->key[aidx].w[0] ^
                                    (dm & gmw->delta.w[0]);
                                wires[j].key[wbase + i].w[1] =
                                    ab->key[aidx].w[1] ^
                                    (dm & gmw->delta.w[1]);
                            }
                        }
                    } else if (role == (int)TPC_GMW_IN_P1) {
                        if (gmw->party == 1) {
                            for (i = 0U; i < ni; i++) {
                                const size_t aidx = ab_base + p1_cur++;
                                wires[j].bit[wbase + i] =
                                    (uint8_t)(jobs[j]
                                                  .in_priv[i * own_stride +
                                                           local_off + b] &
                                              1U);
                                wires[j].mac[wbase + i] = ab->mac[aidx];
                                wires[j].key[wbase + i].w[0] = 0ULL;
                                wires[j].key[wbase + i].w[1] = 0ULL;
                            }
                        } else {
                            for (i = 0U; i < ni; i++) {
                                const uint8_t dbit =
                                    get_bit(in_recv_pack, p1_cur);
                                const uint64_t dm =
                                    (uint64_t)0 - (uint64_t)dbit;
                                const size_t aidx = ab_base + p1_cur++;
                                wires[j].bit[wbase + i] = 0U;
                                wires[j].mac[wbase + i].w[0] = 0ULL;
                                wires[j].mac[wbase + i].w[1] = 0ULL;
                                wires[j].key[wbase + i].w[0] =
                                    ab->key[aidx].w[0] ^
                                    (dm & gmw->delta.w[0]);
                                wires[j].key[wbase + i].w[1] =
                                    ab->key[aidx].w[1] ^
                                    (dm & gmw->delta.w[1]);
                            }
                        }
                    } else {
                        for (i = 0U; i < ni; i++) {
                            const size_t aidx =
                                ab_base + n_priv_abits + jr_cur++;
                            wires[j].bit[wbase + i] = ab->bit[aidx];
                            wires[j].mac[wbase + i] = ab->mac[aidx];
                            wires[j].key[wbase + i] = ab->key[aidx];
                        }
                    }
                }
                if (role == (int)own_owner) {
                    local_off += c->in_ports[p].width;
                }
            }
        }
    }

    /* Phase 2: Depth-0 linear gates (local). */
    for (j = 0U; j < num_jobs; j++) {
        const tpc_gmw_circuit_t *c = jobs[j].circuit;
        eval_linear_layer(&wires[j], c->lin_gates + c->lin_off[0],
                          c->lin_off[1] - c->lin_off[0], gmw->party,
                          gmw->delta);
    }

    /*
     * Phase 3: Layer-by-layer Beaver AND evaluation (one opening round per
     * multiplicative depth layer) followed by each layer's linear gates.
     */
    if (max_layer_ands > 0U) {
        size_t tr_cur = tr_base;
        size_t and_seen = 0U;

        if (tpc_abits_alloc(&open_ab, 2U * max_layer_ands) != 0) {
            goto cleanup;
        }
        opened = (uint8_t *)malloc(2U * max_layer_ands);
        if (opened == NULL) {
            goto cleanup;
        }

        for (d = 1U; d <= max_depth; d++) {
            size_t layer_n = 0U;
            size_t pos = 0U;

            for (j = 0U; j < num_jobs; j++) {
                const tpc_gmw_circuit_t *c = jobs[j].circuit;
                if (d <= c->and_depth) {
                    layer_n +=
                        (size_t)(c->and_off[d + 1U] - c->and_off[d]) *
                        jobs[j].n_inst;
                }
            }

            if (layer_n > 0U) {
                const size_t tr_layer_start = tr_cur;
                open_ab.n = 2U * layer_n;

                /* Compute [d] = [x] XOR [a] and [e] = [y] XOR [b]. */
                for (j = 0U; j < num_jobs; j++) {
                    const tpc_gmw_circuit_t *c = jobs[j].circuit;
                    const size_t ni = jobs[j].n_inst;
                    uint32_t g;
                    if (d > c->and_depth) {
                        continue;
                    }
                    for (g = c->and_off[d]; g < c->and_off[d + 1U]; g++) {
                        const uint32_t in0 = c->and_gates[g].in0;
                        const uint32_t in1 = c->and_gates[g].in1;
                        const size_t x0 = (size_t)wires[j].alias[in0] * ni;
                        const size_t y0 = (size_t)wires[j].alias[in1] * ni;
                        const uint8_t ix = wires[j].inv[in0];
                        const uint8_t iy = wires[j].inv[in1];
                        const size_t tk = tr_cur;
                        const size_t dk = pos;
                        const size_t ek = layer_n + pos;

                        if (gmw->party == 0) {
                            xor_bytes_const_vec(open_ab.bit + dk,
                                                wires[j].bit + x0,
                                                tr->a.bit + tk, ix, ni);
                            xor_gf128_vec(open_ab.mac + dk,
                                          wires[j].mac + x0,
                                          tr->a.mac + tk, ni);
                            xor_gf128_vec(open_ab.key + dk,
                                          wires[j].key + x0,
                                          tr->a.key + tk, ni);
                            xor_bytes_const_vec(open_ab.bit + ek,
                                                wires[j].bit + y0,
                                                tr->b.bit + tk, iy, ni);
                            xor_gf128_vec(open_ab.mac + ek,
                                          wires[j].mac + y0,
                                          tr->b.mac + tk, ni);
                            xor_gf128_vec(open_ab.key + ek,
                                          wires[j].key + y0,
                                          tr->b.key + tk, ni);
                        } else {
                            xor_bytes_vec(open_ab.bit + dk,
                                          wires[j].bit + x0,
                                          tr->a.bit + tk, ni);
                            xor_gf128_vec(open_ab.mac + dk,
                                          wires[j].mac + x0,
                                          tr->a.mac + tk, ni);
                            if (ix != 0U) {
                                xor_gf128_const_vec(
                                    open_ab.key + dk, wires[j].key + x0,
                                    tr->a.key + tk, gmw->delta, ni);
                            } else {
                                xor_gf128_vec(open_ab.key + dk,
                                              wires[j].key + x0,
                                              tr->a.key + tk, ni);
                            }
                            xor_bytes_vec(open_ab.bit + ek,
                                          wires[j].bit + y0,
                                          tr->b.bit + tk, ni);
                            xor_gf128_vec(open_ab.mac + ek,
                                          wires[j].mac + y0,
                                          tr->b.mac + tk, ni);
                            if (iy != 0U) {
                                xor_gf128_const_vec(
                                    open_ab.key + ek, wires[j].key + y0,
                                    tr->b.key + tk, gmw->delta, ni);
                            } else {
                                xor_gf128_vec(open_ab.key + ek,
                                              wires[j].key + y0,
                                              tr->b.key + tk, ni);
                            }
                        }
                        pos += ni;
                        tr_cur += ni;
                    }
                }

#ifdef TPC_TESTING
                /* Optional fault injection on AND d/e shares or MACs. */
                if (gmw->fault == TPC_GMW_FAULT_AND_D ||
                    gmw->fault == TPC_GMW_FAULT_AND_E ||
                    gmw->fault == TPC_GMW_FAULT_AND_MAC) {
                    const size_t target = gmw->fault_index % need_triples;
                    if (target >= and_seen &&
                        target < and_seen + layer_n) {
                        const size_t off = target - and_seen;
                        if (gmw->fault == TPC_GMW_FAULT_AND_D) {
                            open_ab.bit[off] ^= 1U;
                        } else if (gmw->fault == TPC_GMW_FAULT_AND_E) {
                            open_ab.bit[layer_n + off] ^= 1U;
                        } else {
                            open_ab.mac[off].w[0] ^= 2ULL;
                        }
                        gmw->fault = TPC_GMW_FAULT_NONE;
                    }
                }
#endif

                {
                    const uint64_t s0 = gmw->net->total_bytes_sent;
                    const uint64_t r0 = gmw->net->total_bytes_recv;
                    if (tpc_tinyot_open(gmw->tinyot, &open_ab, opened) !=
                        0) {
                        gmw->aborted = 1;
                        goto cleanup;
                    }
                    gmw->stats.and_sent += gmw->net->total_bytes_sent - s0;
                    gmw->stats.and_recv += gmw->net->total_bytes_recv - r0;
                    gmw->stats.and_gates += (uint64_t)layer_n;
                    gmw->stats.and_rounds += 1ULL;
                }

                /* Reconstruct [x AND y] = [c] XOR d[b] XOR e[a] XOR de. */
                pos = 0U;
                tr_cur = tr_layer_start;
                for (j = 0U; j < num_jobs; j++) {
                    const tpc_gmw_circuit_t *c = jobs[j].circuit;
                    const size_t ni = jobs[j].n_inst;
                    uint32_t g;
                    if (d > c->and_depth) {
                        continue;
                    }
                    for (g = c->and_off[d]; g < c->and_off[d + 1U]; g++) {
                        const size_t o0 = (size_t)c->and_gates[g].out * ni;
                        if (gmw->party == 0) {
                            eval_and_finish_p0(
                                wires[j].bit + o0, wires[j].mac + o0,
                                wires[j].key + o0, opened + pos,
                                opened + layer_n + pos, tr->a.bit + tr_cur,
                                tr->a.mac + tr_cur, tr->a.key + tr_cur,
                                tr->b.bit + tr_cur, tr->b.mac + tr_cur,
                                tr->b.key + tr_cur, tr->c.bit + tr_cur,
                                tr->c.mac + tr_cur, tr->c.key + tr_cur,
                                ni);
                        } else {
                            eval_and_finish_p1(
                                wires[j].bit + o0, wires[j].mac + o0,
                                wires[j].key + o0, opened + pos,
                                opened + layer_n + pos, tr->a.bit + tr_cur,
                                tr->a.mac + tr_cur, tr->a.key + tr_cur,
                                tr->b.bit + tr_cur, tr->b.mac + tr_cur,
                                tr->b.key + tr_cur, tr->c.bit + tr_cur,
                                tr->c.mac + tr_cur, tr->c.key + tr_cur, ni,
                                gmw->delta);
                        }
                        pos += ni;
                        tr_cur += ni;
                    }
                }
                and_seen += layer_n;
            }

            /* Local linear gates at depth d. */
            for (j = 0U; j < num_jobs; j++) {
                const tpc_gmw_circuit_t *c = jobs[j].circuit;
                if (d <= c->and_depth) {
                    eval_linear_layer(&wires[j],
                                      c->lin_gates + c->lin_off[d],
                                      c->lin_off[d + 1U] - c->lin_off[d],
                                      gmw->party, gmw->delta);
                }
            }
        }
    }

    /*
     * Phase 4: Pre-output batched MAC check verifying every intermediate
     * (d, e) opening before any output wire share is sent over the
     * network.
     */
    if (need_triples > 0U) {
        const uint64_t s0 = gmw->net->total_bytes_sent;
        const uint64_t r0 = gmw->net->total_bytes_recv;
        if (tpc_tinyot_check(gmw->tinyot) != 0) {
            gmw->aborted = 1;
            goto cleanup;
        }
        gmw->stats.check_sent += gmw->net->total_bytes_sent - s0;
        gmw->stats.check_recv += gmw->net->total_bytes_recv - r0;
    }

    /*
     * Phase 5: Open "both", "P0", and "P1" outputs into temporary buffers,
     * then run the final batched MAC check before releasing any output.
     */
    if (total_both > 0U) {
        size_t pos = 0U;
        if (tpc_abits_alloc(&both_ab, total_both) != 0) {
            goto cleanup;
        }
        both_tmp = (uint8_t *)malloc(total_both);
        if (both_tmp == NULL) {
            goto cleanup;
        }
        for (j = 0U; j < num_jobs; j++) {
            const tpc_gmw_circuit_t *c = jobs[j].circuit;
            const size_t ni = jobs[j].n_inst;
            const uint32_t out_base = c->num_wires - c->total_out_bits;
            uint32_t p;
            for (p = 0U; p < c->num_out_ports; p++) {
                uint32_t b;
                if (c->out_ports[p].role != (int)TPC_GMW_OUT_BOTH) {
                    continue;
                }
                for (b = 0U; b < c->out_ports[p].width; b++) {
                    const uint32_t widx =
                        out_base + c->out_ports[p].wire_offset + b;
                    const size_t wbase = (size_t)wires[j].alias[widx] * ni;
                    const uint8_t fl = wires[j].inv[widx];
                    const uint8_t bflip = (gmw->party == 0) ? fl : 0U;
                    const uint64_t km =
                        (gmw->party == 1 && fl != 0U) ? ~0ULL : 0ULL;
                    size_t i;
                    for (i = 0U; i < ni; i++) {
                        both_ab.bit[pos] =
                            (uint8_t)(wires[j].bit[wbase + i] ^ bflip);
                        both_ab.mac[pos] = wires[j].mac[wbase + i];
                        both_ab.key[pos].w[0] =
                            wires[j].key[wbase + i].w[0] ^
                            (km & gmw->delta.w[0]);
                        both_ab.key[pos].w[1] =
                            wires[j].key[wbase + i].w[1] ^
                            (km & gmw->delta.w[1]);
                        pos++;
                    }
                }
            }
        }

#ifdef TPC_TESTING
        if (gmw->fault == TPC_GMW_FAULT_OUT_BOTH) {
            both_ab.bit[gmw->fault_index % total_both] ^= 1U;
            gmw->fault = TPC_GMW_FAULT_NONE;
        } else if (gmw->fault == TPC_GMW_FAULT_OUT_MAC) {
            both_ab.mac[gmw->fault_index % total_both].w[0] ^= 2ULL;
            gmw->fault = TPC_GMW_FAULT_NONE;
        }
#endif

        {
            const uint64_t s0 = gmw->net->total_bytes_sent;
            const uint64_t r0 = gmw->net->total_bytes_recv;
            if (tpc_tinyot_open(gmw->tinyot, &both_ab, both_tmp) != 0) {
                gmw->aborted = 1;
                goto cleanup;
            }
            gmw->stats.output_sent += gmw->net->total_bytes_sent - s0;
            gmw->stats.output_recv += gmw->net->total_bytes_recv - r0;
        }
    }

    {
        const size_t n_send =
            gmw->party == 0 ? total_out_p1 : total_out_p0;
        const size_t n_recv =
            gmw->party == 0 ? total_out_p0 : total_out_p1;
        const tpc_gmw_out_recv_t peer_recv =
            gmw->party == 0 ? TPC_GMW_OUT_P1 : TPC_GMW_OUT_P0;
        const tpc_gmw_out_recv_t own_recv =
            gmw->party == 0 ? TPC_GMW_OUT_P0 : TPC_GMW_OUT_P1;

        if (n_send > 0U || n_recv > 0U) {
            const size_t sb = (n_send + 7U) / 8U;
            const size_t rb = (n_recv + 7U) / 8U;
            size_t s_cur = 0U;
            size_t r_cur = 0U;

            if (n_send > 0U) {
                priv_send_bits = (uint8_t *)malloc(n_send);
                priv_send_macs =
                    (tpc_gf128_t *)malloc(n_send * sizeof(tpc_gf128_t));
                priv_send_pack = (uint8_t *)malloc(sb);
                if (priv_send_bits == NULL || priv_send_macs == NULL ||
                    priv_send_pack == NULL) {
                    goto cleanup;
                }
            }
            if (n_recv > 0U) {
                priv_recv_pack = (uint8_t *)malloc(rb);
                priv_recv_own = (uint8_t *)malloc(n_recv);
                priv_recv_peer = (uint8_t *)malloc(n_recv);
                priv_tmp = (uint8_t *)malloc(n_recv);
                priv_recv_keys =
                    (tpc_gf128_t *)malloc(n_recv * sizeof(tpc_gf128_t));
                if (priv_recv_pack == NULL || priv_recv_own == NULL ||
                    priv_recv_peer == NULL || priv_tmp == NULL ||
                    priv_recv_keys == NULL) {
                    goto cleanup;
                }
            }

            for (j = 0U; j < num_jobs; j++) {
                const tpc_gmw_circuit_t *c = jobs[j].circuit;
                const size_t ni = jobs[j].n_inst;
                const uint32_t out_base = c->num_wires - c->total_out_bits;
                uint32_t p;
                for (p = 0U; p < c->num_out_ports; p++) {
                    const int role = c->out_ports[p].role;
                    uint32_t b;
                    if (role != (int)peer_recv && role != (int)own_recv) {
                        continue;
                    }
                    for (b = 0U; b < c->out_ports[p].width; b++) {
                        const uint32_t widx =
                            out_base + c->out_ports[p].wire_offset + b;
                        const size_t wbase =
                            (size_t)wires[j].alias[widx] * ni;
                        const uint8_t fl = wires[j].inv[widx];
                        const uint8_t bflip = (gmw->party == 0) ? fl : 0U;
                        const uint64_t km =
                            (gmw->party == 1 && fl != 0U) ? ~0ULL : 0ULL;
                        size_t i;
                        if (role == (int)peer_recv) {
                            for (i = 0U; i < ni; i++) {
                                priv_send_bits[s_cur] =
                                    (uint8_t)(wires[j].bit[wbase + i] ^
                                              bflip);
                                priv_send_macs[s_cur] =
                                    wires[j].mac[wbase + i];
                                s_cur++;
                            }
                        } else {
                            for (i = 0U; i < ni; i++) {
                                priv_recv_own[r_cur] =
                                    (uint8_t)(wires[j].bit[wbase + i] ^
                                              bflip);
                                priv_recv_keys[r_cur].w[0] =
                                    wires[j].key[wbase + i].w[0] ^
                                    (km & gmw->delta.w[0]);
                                priv_recv_keys[r_cur].w[1] =
                                    wires[j].key[wbase + i].w[1] ^
                                    (km & gmw->delta.w[1]);
                                r_cur++;
                            }
                        }
                    }
                }
            }

            if (n_send > 0U) {
#ifdef TPC_TESTING
                if (gmw->fault == TPC_GMW_FAULT_OUT_PRIV) {
                    priv_send_bits[gmw->fault_index % n_send] ^= 1U;
                    gmw->fault = TPC_GMW_FAULT_NONE;
                } else if (gmw->fault == TPC_GMW_FAULT_OUT_MAC) {
                    priv_send_macs[gmw->fault_index % n_send].w[0] ^= 2ULL;
                    gmw->fault = TPC_GMW_FAULT_NONE;
                }
#endif
                pack_bits(priv_send_pack, priv_send_bits, n_send);
            }

            {
                const uint64_t s0 = gmw->net->total_bytes_sent;
                const uint64_t r0 = gmw->net->total_bytes_recv;
                if (tpc_net_exchange(gmw->net, priv_send_pack, sb,
                                     priv_recv_pack, rb) != 0) {
                    gmw->aborted = 1;
                    goto cleanup;
                }
                gmw->stats.output_sent += gmw->net->total_bytes_sent - s0;
                gmw->stats.output_recv += gmw->net->total_bytes_recv - r0;
            }

            if (n_recv > 0U) {
                size_t k;
                for (k = 0U; k < n_recv; k++) {
                    priv_recv_peer[k] = get_bit(priv_recv_pack, k);
                    priv_tmp[k] =
                        (uint8_t)(priv_recv_own[k] ^ priv_recv_peer[k]);
                }
            }
        }

        /* Final batched MAC checks on all opened outputs. */
        if (total_both > 0U) {
            const uint64_t s0 = gmw->net->total_bytes_sent;
            const uint64_t r0 = gmw->net->total_bytes_recv;
            if (tpc_tinyot_check(gmw->tinyot) != 0) {
                gmw->aborted = 1;
                goto cleanup;
            }
            gmw->stats.check_sent += gmw->net->total_bytes_sent - s0;
            gmw->stats.check_recv += gmw->net->total_bytes_recv - r0;
        }
        if (n_send > 0U || n_recv > 0U) {
            const uint64_t s0 = gmw->net->total_bytes_sent;
            const uint64_t r0 = gmw->net->total_bytes_recv;
            if (gmw_check_priv_outputs(gmw, priv_send_macs, n_send,
                                       priv_recv_keys, priv_recv_peer,
                                       n_recv) != 0) {
                gmw->aborted = 1;
                goto cleanup;
            }
            gmw->stats.check_sent += gmw->net->total_bytes_sent - s0;
            gmw->stats.check_recv += gmw->net->total_bytes_recv - r0;
        }
    }

    /*
     * Phase 6: All MAC checks passed. Release opened outputs and kept
     * authenticated shares to the caller in instance-major layout.
     */
    {
        const tpc_gmw_out_recv_t own_recv =
            gmw->party == 0 ? TPC_GMW_OUT_P0 : TPC_GMW_OUT_P1;
        size_t both_cur = 0U;
        size_t priv_cur = 0U;

        for (j = 0U; j < num_jobs; j++) {
            const tpc_gmw_circuit_t *c = jobs[j].circuit;
            const size_t ni = jobs[j].n_inst;
            const uint32_t out_base = c->num_wires - c->total_out_bits;
            const size_t both_stride =
                (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_BOTH);
            const size_t priv_stride =
                (size_t)tpc_gmw_circuit_out_bits(c, own_recv);
            const size_t sec_stride =
                (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_SECRET);
            const size_t jr_stride = (size_t)tpc_gmw_circuit_in_bits(
                c, TPC_GMW_IN_JOINT_RANDOM);
            const size_t in_p0_stride =
                (size_t)tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_P0);
            const size_t in_p1_stride =
                (size_t)tpc_gmw_circuit_in_bits(c, TPC_GMW_IN_P1);
            const size_t out_p0_stride =
                (size_t)tpc_gmw_circuit_out_bits(c, TPC_GMW_OUT_P0);
            size_t both_off = 0U;
            size_t priv_off = 0U;
            size_t sec_off = 0U;
            size_t jr_off = 0U;
            size_t in_p0_off = 0U;
            size_t in_p1_off = 0U;
            size_t out_p0_off = 0U;
            uint32_t p;

            if (jobs[j].out_secret != NULL && sec_stride > 0U) {
                if (tpc_abits_alloc(jobs[j].out_secret, sec_stride * ni) !=
                    0) {
                    goto cleanup;
                }
            }
            if (jobs[j].out_jr != NULL && jr_stride > 0U) {
                if (tpc_abits_alloc(jobs[j].out_jr, jr_stride * ni) != 0) {
                    goto cleanup;
                }
            }
            if (jobs[j].out_in_p0 != NULL && in_p0_stride > 0U) {
                if (tpc_abits_alloc(jobs[j].out_in_p0,
                                    in_p0_stride * ni) != 0) {
                    goto cleanup;
                }
            }
            if (jobs[j].out_in_p1 != NULL && in_p1_stride > 0U) {
                if (tpc_abits_alloc(jobs[j].out_in_p1,
                                    in_p1_stride * ni) != 0) {
                    goto cleanup;
                }
            }
            if (jobs[j].out_p0_wires != NULL && out_p0_stride > 0U) {
                if (tpc_abits_alloc(jobs[j].out_p0_wires,
                                    out_p0_stride * ni) != 0) {
                    goto cleanup;
                }
            }

            for (p = 0U; p < c->num_out_ports; p++) {
                const int role = c->out_ports[p].role;
                const uint32_t w = c->out_ports[p].width;
                uint32_t b;

                if (role == (int)TPC_GMW_OUT_BOTH) {
                    for (b = 0U; b < w; b++) {
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            if (jobs[j].out_both != NULL) {
                                jobs[j].out_both[i * both_stride +
                                                 both_off + b] =
                                    both_tmp[both_cur];
                            }
                            both_cur++;
                        }
                    }
                    both_off += w;
                } else if (role == (int)own_recv) {
                    for (b = 0U; b < w; b++) {
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            if (jobs[j].out_priv != NULL) {
                                jobs[j].out_priv[i * priv_stride +
                                                 priv_off + b] =
                                    priv_tmp[priv_cur];
                            }
                            priv_cur++;
                        }
                    }
                    priv_off += w;
                } else if (role == (int)TPC_GMW_OUT_SECRET) {
                    if (jobs[j].out_secret != NULL) {
                        for (b = 0U; b < w; b++) {
                            const uint32_t widx =
                                out_base + c->out_ports[p].wire_offset + b;
                            const size_t wbase =
                                (size_t)wires[j].alias[widx] * ni;
                            const uint8_t fl = wires[j].inv[widx];
                            const uint8_t bflip =
                                (gmw->party == 0) ? fl : 0U;
                            const uint64_t km =
                                (gmw->party == 1 && fl != 0U) ? ~0ULL
                                                              : 0ULL;
                            size_t i;
                            for (i = 0U; i < ni; i++) {
                                const size_t dst =
                                    i * sec_stride + sec_off + b;
                                jobs[j].out_secret->bit[dst] =
                                    (uint8_t)(wires[j].bit[wbase + i] ^
                                              bflip);
                                jobs[j].out_secret->mac[dst] =
                                    wires[j].mac[wbase + i];
                                jobs[j].out_secret->key[dst].w[0] =
                                    wires[j].key[wbase + i].w[0] ^
                                    (km & gmw->delta.w[0]);
                                jobs[j].out_secret->key[dst].w[1] =
                                    wires[j].key[wbase + i].w[1] ^
                                    (km & gmw->delta.w[1]);
                            }
                        }
                    }
                    sec_off += w;
                }
            }

            if (jobs[j].out_jr != NULL && jr_stride > 0U) {
                for (p = 0U; p < c->num_in_ports; p++) {
                    uint32_t b;
                    if (c->in_ports[p].role !=
                        (int)TPC_GMW_IN_JOINT_RANDOM) {
                        continue;
                    }
                    for (b = 0U; b < c->in_ports[p].width; b++) {
                        const size_t wbase =
                            (size_t)(c->in_ports[p].wire_offset + b) * ni;
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            const size_t dst = i * jr_stride + jr_off + b;
                            jobs[j].out_jr->bit[dst] =
                                wires[j].bit[wbase + i];
                            jobs[j].out_jr->mac[dst] =
                                wires[j].mac[wbase + i];
                            jobs[j].out_jr->key[dst] =
                                wires[j].key[wbase + i];
                        }
                    }
                    jr_off += c->in_ports[p].width;
                }
            }

            if (jobs[j].out_in_p0 != NULL && in_p0_stride > 0U) {
                for (p = 0U; p < c->num_in_ports; p++) {
                    uint32_t b;
                    if (c->in_ports[p].role != (int)TPC_GMW_IN_P0) {
                        continue;
                    }
                    for (b = 0U; b < c->in_ports[p].width; b++) {
                        const size_t wbase =
                            (size_t)(c->in_ports[p].wire_offset + b) * ni;
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            const size_t dst =
                                i * in_p0_stride + in_p0_off + b;
                            jobs[j].out_in_p0->bit[dst] =
                                wires[j].bit[wbase + i];
                            jobs[j].out_in_p0->mac[dst] =
                                wires[j].mac[wbase + i];
                            jobs[j].out_in_p0->key[dst] =
                                wires[j].key[wbase + i];
                        }
                    }
                    in_p0_off += c->in_ports[p].width;
                }
            }

            if (jobs[j].out_in_p1 != NULL && in_p1_stride > 0U) {
                for (p = 0U; p < c->num_in_ports; p++) {
                    uint32_t b;
                    if (c->in_ports[p].role != (int)TPC_GMW_IN_P1) {
                        continue;
                    }
                    for (b = 0U; b < c->in_ports[p].width; b++) {
                        const size_t wbase =
                            (size_t)(c->in_ports[p].wire_offset + b) * ni;
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            const size_t dst =
                                i * in_p1_stride + in_p1_off + b;
                            jobs[j].out_in_p1->bit[dst] =
                                wires[j].bit[wbase + i];
                            jobs[j].out_in_p1->mac[dst] =
                                wires[j].mac[wbase + i];
                            jobs[j].out_in_p1->key[dst] =
                                wires[j].key[wbase + i];
                        }
                    }
                    in_p1_off += c->in_ports[p].width;
                }
            }

            if (jobs[j].out_p0_wires != NULL && out_p0_stride > 0U) {
                for (p = 0U; p < c->num_out_ports; p++) {
                    uint32_t b;
                    if (c->out_ports[p].role != (int)TPC_GMW_OUT_P0) {
                        continue;
                    }
                    for (b = 0U; b < c->out_ports[p].width; b++) {
                        const uint32_t widx =
                            out_base + c->out_ports[p].wire_offset + b;
                        const size_t wbase =
                            (size_t)wires[j].alias[widx] * ni;
                        const uint8_t fl = wires[j].inv[widx];
                        const uint8_t bflip = (gmw->party == 0) ? fl : 0U;
                        const uint64_t km =
                            (gmw->party == 1 && fl != 0U) ? ~0ULL : 0ULL;
                        size_t i;
                        for (i = 0U; i < ni; i++) {
                            const size_t dst =
                                i * out_p0_stride + out_p0_off + b;
                            jobs[j].out_p0_wires->bit[dst] =
                                (uint8_t)(wires[j].bit[wbase + i] ^ bflip);
                            jobs[j].out_p0_wires->mac[dst] =
                                wires[j].mac[wbase + i];
                            jobs[j].out_p0_wires->key[dst].w[0] =
                                wires[j].key[wbase + i].w[0] ^
                                (km & gmw->delta.w[0]);
                            jobs[j].out_p0_wires->key[dst].w[1] =
                                wires[j].key[wbase + i].w[1] ^
                                (km & gmw->delta.w[1]);
                        }
                    }
                    out_p0_off += c->out_ports[p].width;
                }
            }
        }
    }

    if (mat != NULL) {
        if (mat->triples != NULL) {
            mat->triple_pos += need_triples;
        }
        if (mat->abits != NULL) {
            mat->abit_pos += need_abits;
        }
    }
    rc = 0;

cleanup:
    if (rc != 0) {
        for (j = 0U; j < num_jobs; j++) {
            if (jobs[j].out_secret != NULL) {
                tpc_abits_release(jobs[j].out_secret);
            }
            if (jobs[j].out_jr != NULL) {
                tpc_abits_release(jobs[j].out_jr);
            }
            if (jobs[j].out_in_p0 != NULL) {
                tpc_abits_release(jobs[j].out_in_p0);
            }
            if (jobs[j].out_in_p1 != NULL) {
                tpc_abits_release(jobs[j].out_in_p1);
            }
            if (jobs[j].out_p0_wires != NULL) {
                tpc_abits_release(jobs[j].out_p0_wires);
            }
        }
        zero_caller_outputs(jobs, num_jobs, gmw->party);
    }
    free(priv_recv_keys);
    free(priv_tmp);
    free(priv_recv_peer);
    free(priv_recv_own);
    free(priv_recv_pack);
    free(priv_send_pack);
    free(priv_send_macs);
    free(priv_send_bits);
    free(both_tmp);
    tpc_abits_release(&both_ab);
    free(in_recv_pack);
    free(in_send_pack);
    free(in_send_bits);
    free(opened);
    tpc_abits_release(&open_ab);
    if (wires != NULL) {
        for (j = 0U; j < num_jobs; j++) {
            wires_free(&wires[j]);
        }
        free(wires);
    }
    if (own_abits) {
        tpc_abits_release(&gen_abits);
    }
    if (own_triples) {
        tpc_triples_release(&gen_triples);
    }
    return rc;
}

int tpc_gmw_eval(tpc_gmw_t *gmw, tpc_gmw_job_t *job,
                 tpc_gmw_material_t *mat)
{
    if (job == NULL) {
        return -1;
    }
    return tpc_gmw_eval_multi(gmw, job, 1U, mat);
}

#ifdef TPC_SIMD_TEST_HARNESS
void tpc_test_gmw_pack_bits(uint8_t *dst, const uint8_t *bits, size_t n)
{
    pack_bits(dst, bits, n);
}

void tpc_test_gmw_xor_bytes(uint8_t *dst, const uint8_t *a,
                            const uint8_t *b, size_t n)
{
    xor_bytes_vec(dst, a, b, n);
}

void tpc_test_gmw_xor_bytes_const(uint8_t *dst, const uint8_t *a,
                                  const uint8_t *b, uint8_t cval, size_t n)
{
    xor_bytes_const_vec(dst, a, b, cval, n);
}

void tpc_test_gmw_xor_gf128(tpc_gf128_t *dst, const tpc_gf128_t *a,
                            const tpc_gf128_t *b, size_t n)
{
    xor_gf128_vec(dst, a, b, n);
}

void tpc_test_gmw_xor_gf128_const(tpc_gf128_t *dst, const tpc_gf128_t *a,
                                  const tpc_gf128_t *b, tpc_gf128_t cval,
                                  size_t n)
{
    xor_gf128_const_vec(dst, a, b, cval, n);
}

void tpc_test_gmw_eval_and_p0(
    uint8_t *out_bit, tpc_gf128_t *out_mac, tpc_gf128_t *out_key,
    const uint8_t *d_open, const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n)
{
    eval_and_finish_p0(out_bit, out_mac, out_key, d_open, e_open, ta_bit,
                       ta_mac, ta_key, tb_bit, tb_mac, tb_key, tc_bit,
                       tc_mac, tc_key, n);
}

void tpc_test_gmw_eval_and_p1(
    uint8_t *out_bit, tpc_gf128_t *out_mac, tpc_gf128_t *out_key,
    const uint8_t *d_open, const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n,
    tpc_gf128_t delta)
{
    eval_and_finish_p1(out_bit, out_mac, out_key, d_open, e_open, ta_bit,
                       ta_mac, ta_key, tb_bit, tb_mac, tb_key, tc_bit,
                       tc_mac, tc_key, n, delta);
}
#endif
