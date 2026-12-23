/*
 * Authenticated Boolean triples over Ferret correlated OT (see tinyot.h).
 *
 * Notation inside this file, for the local party P_i with peer P_j:
 *   macs[]  correlated OTs where P_i is the receiver: macs[k] =
 *           K_j[k] XOR u[k] * Delta_j with choice bit u[k] = lsb(macs[k]);
 *   keys[]  correlated OTs where P_i is the sender (keys[k] has LSB 0 and
 *           the peer holds keys[k] XOR u'[k] * Delta_i).
 * For a shared bit v with own share v_i, the value
 *   Z_i(v) = mac XOR key XOR v_i * Delta_i
 * satisfies Z_0(v) XOR Z_1(v) = v * (Delta_0 XOR Delta_1), is linear in v,
 * and adding a public bit c to v adds c * Delta_i to Z_i. A batch of values
 * that must all be zero is therefore checked by comparing
 * sum_j chi_j Z_i(v_j) between the parties, for random chi_j in GF(2^128)
 * drawn after the values are fixed.
 */

#include "bool/tinyot.h"

#include <emp-ot/emp-ot.h>
#include <emp-ot/common/lpn.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <unordered_map>
#include <vector>

#include <sys/mman.h>
#include <unistd.h>
#ifdef __GLIBC__
#    include <malloc.h>
#endif

#include "prg.h"

/*
 * Base OT for the Ferret bootstraps and for tpc_tinyot_base_rot: the
 * OT of Badrinarayanan, Masny and Mukherjee (ePrint 2022/415) over the K-PKE of
 * ML-KEM-512, malicious-secure under Module-LWE in the random-oracle model.
 * No step of the offline phase rests on a discrete-logarithm assumption.
 * Both parties must use the same kind: it shapes the transcript.
 */
static constexpr emp::BaseOtKind kBaseOt = emp::BaseOtKind::BMM;
#ifdef TPC_TESTING
#    include "testing.h"
#endif

using emp::block;

namespace {

constexpr size_t kAlign = 64;
constexpr size_t kChunk = 4096;
/* Large buffers backed directly by mmap so free() returns RSS immediately. */
constexpr size_t kMmapMin = static_cast<size_t>(1) << 20;

void secure_zero(void *ptr, size_t len)
{
    if (ptr != nullptr && len > 0U) {
        std::memset(ptr, 0, len);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
        volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
        for (size_t i = 0; i < len; i++) {
            p[i] = 0;
        }
#endif
    }
}

struct ZeroGuard {
    void *ptr;
    size_t len;
    ~ZeroGuard() { secure_zero(ptr, len); }
};

template <typename Vec> void wipe_vec(Vec &v)
{
    if (!v.empty()) {
        secure_zero(v.data(), v.size() * sizeof(typename Vec::value_type));
    }
    Vec().swap(v);
}

struct LpnVecGuard {
    emp::LpnTableBlockVec &vec;
    ~LpnVecGuard() { wipe_vec(vec); }
};

size_t page_size_bytes()
{
    static const size_t ps = []() {
        long r = sysconf(_SC_PAGESIZE);
        return (r > 0) ? static_cast<size_t>(r) : static_cast<size_t>(4096);
    }();
    return ps;
}

struct MmapInfo {
    size_t len = 0;             /* page-aligned mmap length */
    size_t req_bytes = 0;       /* caller-requested byte count */
    size_t prefix_consumed = 0; /* contiguous consumed byte watermark from 0 */
    size_t discarded_end = 0;   /* page-aligned prefix already wiped/discarded */
    bool secret = true; /* whether free must zeroize before release */
};

std::mutex g_mmap_mu;
std::unordered_map<void *, MmapInfo> g_mmap_info;

void *alloc_abits_buf_impl(size_t bytes, bool secret)
{
    const size_t req = (bytes == 0) ? kAlign : bytes;
#if defined(__linux__)
    if (req >= kMmapMin) {
        const size_t ps = page_size_bytes();
        const size_t len = (req + ps - 1) & ~(ps - 1);
        void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return nullptr;
        }
#    ifdef MADV_HUGEPAGE
        if (len >= (static_cast<size_t>(4) << 20)) {
            (void)madvise(p, len, MADV_HUGEPAGE);
        }
#    endif
        std::lock_guard<std::mutex> lk(g_mmap_mu);
        g_mmap_info.emplace(p, MmapInfo{len, req, 0, 0, secret});
        return p;
    }
#endif
    /* Prepend one kAlign-byte header storing `req` so free_abits_buf wipes
     * the full original allocation even when callers temporarily shrink
     * abits.n. */
    const size_t payload = (req + kAlign - 1) / kAlign * kAlign + kAlign;
    void *raw = std::aligned_alloc(kAlign, kAlign + payload);
    if (raw == nullptr) {
        return nullptr;
    }
    std::memcpy(raw, &req, sizeof(req));
    uint8_t *p = static_cast<uint8_t *>(raw) + kAlign;
    std::memset(p, 0, req);
    return p;
}

void *alloc_abits_buf(size_t bytes)
{
    return alloc_abits_buf_impl(bytes, true);
}

void *alloc_public_buf(size_t bytes)
{
    return alloc_abits_buf_impl(bytes, false);
}

void free_abits_buf(void *p)
{
    if (p == nullptr) {
        return;
    }
#if defined(__linux__)
    MmapInfo info{};
    bool is_mmap = false;
    {
        std::lock_guard<std::mutex> lk(g_mmap_mu);
        auto it = g_mmap_info.find(p);
        if (it != g_mmap_info.end()) {
            info = it->second;
            g_mmap_info.erase(it);
            is_mmap = true;
        }
    }
    if (is_mmap) {
        if (info.secret) {
            const size_t wipe_end = std::min(info.len, info.req_bytes);
            if (wipe_end > info.discarded_end) {
                secure_zero(static_cast<uint8_t *>(p) + info.discarded_end,
                            wipe_end - info.discarded_end);
            }
        }
        (void)munmap(p, info.len);
        return;
    }
#endif
    uint8_t *raw = static_cast<uint8_t *>(p) - kAlign;
    size_t req = 0;
    std::memcpy(&req, raw, sizeof(req));
    secure_zero(p, req);
    secure_zero(raw, sizeof(req));
    std::free(raw);
}

void discard_abits_buf_range(void *p, size_t start_bytes, size_t end_bytes)
{
#if defined(__linux__) && defined(MADV_DONTNEED)
    if (p == nullptr || end_bytes <= start_bytes) {
        return;
    }
    const size_t ps = page_size_bytes();
    size_t lo = 0;
    size_t hi = 0;
    {
        std::lock_guard<std::mutex> lk(g_mmap_mu);
        auto it = g_mmap_info.find(p);
        if (it == g_mmap_info.end()) {
            return;
        }
        MmapInfo &info = it->second;
        const size_t clamped_end = std::min(end_bytes, info.len);
        if (start_bytes <= info.prefix_consumed) {
            /* Contiguous prefix consumption (incremental or cumulative):
             * advance the prefix watermark and discard every complete page
             * newly crossing below it, never skipping boundary pages. */
            if (clamped_end > info.prefix_consumed) {
                info.prefix_consumed = clamped_end;
            }
            lo = info.discarded_end;
            hi = info.prefix_consumed & ~(ps - 1);
            if (hi > lo) {
                info.discarded_end = hi;
            }
        } else {
            /* Disjoint interior sub-range: round inward to whole pages. */
            lo = std::max(info.discarded_end, (start_bytes + ps - 1) & ~(ps - 1));
            hi = clamped_end & ~(ps - 1);
        }
    }
    if (hi > lo) {
        uint8_t *base = static_cast<uint8_t *>(p) + lo;
        secure_zero(base, hi - lo);
        (void)madvise(base, hi - lo, MADV_DONTNEED);
    }
#else
    (void)p;
    (void)start_bytes;
    (void)end_bytes;
#endif
}

/*
 * Prefetched binary LPN slice kernels matching emp::Lpn<AuthValueFerret,
 * 10>: identical PRG block consumption and bit-for-bit identical outputs,
 * while prefetching into the 8 MiB base table ahead of the XOR folds. The
 * stride-3 variants serve Pass 1 of triple generation, where the sender
 * reads only component 0 and the receiver reads only the LSB of components
 * 1 and 2.
 */
constexpr int kLpnD = 10;
constexpr int kLpnBatch = 256;
constexpr int kLpnBatchBlocks = (kLpnBatch * kLpnD) / 4;

inline void prefetch_lpn_row(const block *pre, const uint32_t *r,
                             uint32_t mask)
{
    for (int j = 0; j < kLpnD; ++j) {
        __builtin_prefetch(&pre[r[j] & mask], 0, 3);
    }
}

inline void lpn_f2_fold_row(block &acc, const uint32_t *r,
                            const block *pre, uint32_t mask)
{
    const block t0 = pre[r[0] & mask] ^ pre[r[1] & mask];
    const block t1 = pre[r[2] & mask] ^ pre[r[3] & mask];
    const block t2 = pre[r[4] & mask] ^ pre[r[5] & mask];
    const block t3 = pre[r[6] & mask] ^ pre[r[7] & mask];
    const block t4 = pre[r[8] & mask] ^ pre[r[9] & mask];
    acc = (acc ^ t4) ^ ((t0 ^ t1) ^ (t2 ^ t3));
}

void lpn_f2_full_slice(emp::PRG &prg, block *__restrict out,
                       const block *__restrict pre, int64_t length,
                       uint32_t mask)
{
    constexpr int kAhead = 8;
    alignas(64) block tmp[kLpnBatchBlocks];
    int64_t i = 0;
    for (; i + kLpnBatch <= length; i += kLpnBatch) {
        prg.random_block(tmp, kLpnBatchBlocks);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        for (int p = 0; p < kAhead; ++p) {
            prefetch_lpn_row(pre, r + p * kLpnD, mask);
        }
        for (int m = 0; m < kLpnBatch; ++m) {
            if (m + kAhead < kLpnBatch) {
                prefetch_lpn_row(pre, r + (m + kAhead) * kLpnD, mask);
            }
            lpn_f2_fold_row(out[i + m], r + m * kLpnD, pre, mask);
        }
    }
    for (; i + 4 <= length; i += 4) {
        prg.random_block(tmp, (4 * kLpnD) / 4);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        for (int m = 0; m < 4; ++m) {
            lpn_f2_fold_row(out[i + m], r + m * kLpnD, pre, mask);
        }
    }
    for (; i < length; ++i) {
        prg.random_block(tmp, (kLpnD + 3) / 4);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        lpn_f2_fold_row(out[i], r, pre, mask);
    }
}

void lpn_f2_send_stride3_slice(emp::PRG &prg, block *__restrict out,
                               const block *__restrict pre, int64_t length,
                               uint32_t mask, uint32_t phase)
{
    constexpr int kAheadStride3 = 8;
    constexpr int kAheadStep = kAheadStride3 * 3;
    alignas(64) block tmp[kLpnBatchBlocks];
    int64_t i = 0;
    for (; i + kLpnBatch <= length; i += kLpnBatch) {
        prg.random_block(tmp, kLpnBatchBlocks);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        const uint32_t ph = static_cast<uint32_t>((phase + i) % 3);
        const int m0 = static_cast<int>((3U - ph) % 3U);
        for (int p = 0; p < kAheadStride3; ++p) {
            const int mp = m0 + 3 * p;
            if (mp < kLpnBatch) {
                prefetch_lpn_row(pre, r + mp * kLpnD, mask);
            }
        }
        for (int m = m0; m < kLpnBatch; m += 3) {
            if (m + kAheadStep < kLpnBatch) {
                prefetch_lpn_row(pre, r + (m + kAheadStep) * kLpnD, mask);
            }
            lpn_f2_fold_row(out[i + m], r + m * kLpnD, pre, mask);
        }
    }
    for (; i + 4 <= length; i += 4) {
        prg.random_block(tmp, (4 * kLpnD) / 4);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        for (int m = 0; m < 4; ++m) {
            if ((phase + static_cast<uint32_t>(i + m)) % 3U == 0U) {
                lpn_f2_fold_row(out[i + m], r + m * kLpnD, pre, mask);
            }
        }
    }
    for (; i < length; ++i) {
        prg.random_block(tmp, (kLpnD + 3) / 4);
        if ((phase + static_cast<uint32_t>(i)) % 3U == 0U) {
            const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
            lpn_f2_fold_row(out[i], r, pre, mask);
        }
    }
}

inline uint64_t lpn_f2_fold_lsb(const block &init, const uint32_t *r,
                                const uint64_t *pre_lsb, uint32_t mask)
{
    uint64_t p0 = emp::getLSB(init) ? 1ULL : 0ULL;
    uint64_t p1 = 0ULL;
    for (int j = 0; j < kLpnD; j += 2) {
        const uint32_t i0 = r[j] & mask;
        const uint32_t i1 = r[j + 1] & mask;
        p0 ^= (pre_lsb[i0 >> 6] >> (i0 & 63U));
        p1 ^= (pre_lsb[i1 >> 6] >> (i1 & 63U));
    }
    return (p0 ^ p1) & 1ULL;
}

void build_pre_lsb(std::vector<uint64_t> &pre_lsb, const block *pre, size_t k)
{
    const size_t words = (k + 63U) / 64U;
    pre_lsb.assign(words, 0ULL);
    for (size_t w = 0; w < words; ++w) {
        uint64_t bits = 0;
        const size_t base = w * 64U;
        const size_t lim = std::min<size_t>(64U, k - base);
        for (size_t b = 0; b < lim; ++b) {
            /* Branch-free: these bits are secret base-COT values. */
            bits |= static_cast<uint64_t>(emp::getLSB(pre[base + b])) << b;
        }
        pre_lsb[w] = bits;
    }
}

void lpn_f2_recv_stride3_slice(emp::PRG &prg, block *__restrict out,
                               const block *__restrict pre,
                               const uint64_t *__restrict pre_lsb,
                               int64_t length, uint32_t mask,
                               uint32_t phase)
{
    constexpr int kAheadStride3 = 8;
    constexpr int kAheadStep = kAheadStride3 * 3;
    alignas(64) block tmp[kLpnBatchBlocks];
    int64_t i = 0;
    for (; i + kLpnBatch <= length; i += kLpnBatch) {
        prg.random_block(tmp, kLpnBatchBlocks);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        const uint32_t ph = static_cast<uint32_t>((phase + i) % 3);
        const int m0 = static_cast<int>((3U - ph) % 3U);
        for (int p = 0; p < kAheadStride3; ++p) {
            const int mp = m0 + 3 * p;
            if (mp < kLpnBatch) {
                prefetch_lpn_row(pre, r + mp * kLpnD, mask);
            }
        }
        for (int m = m0; m < kLpnBatch; m += 3) {
            if (m + kAheadStep < kLpnBatch) {
                prefetch_lpn_row(pre, r + (m + kAheadStep) * kLpnD, mask);
            }
            lpn_f2_fold_row(out[i + m], r + m * kLpnD, pre, mask);
        }
        int next_full = m0;
        for (int m = 0; m < kLpnBatch; ++m) {
            if (m == next_full) {
                next_full += 3;
                continue;
            }
            out[i + m] = emp::makeBlock(
                0,
                lpn_f2_fold_lsb(out[i + m], r + m * kLpnD, pre_lsb, mask));
        }
    }
    for (; i + 4 <= length; i += 4) {
        prg.random_block(tmp, (4 * kLpnD) / 4);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        for (int m = 0; m < 4; ++m) {
            if ((phase + static_cast<uint32_t>(i + m)) % 3U == 0U) {
                lpn_f2_fold_row(out[i + m], r + m * kLpnD, pre, mask);
            } else {
                out[i + m] = emp::makeBlock(
                    0, lpn_f2_fold_lsb(out[i + m], r + m * kLpnD, pre_lsb,
                                       mask));
            }
        }
    }
    for (; i < length; ++i) {
        prg.random_block(tmp, (kLpnD + 3) / 4);
        const uint32_t *r = reinterpret_cast<const uint32_t *>(tmp);
        if ((phase + static_cast<uint32_t>(i)) % 3U == 0U) {
            lpn_f2_fold_row(out[i], r, pre, mask);
        } else {
            out[i] = emp::makeBlock(
                0, lpn_f2_fold_lsb(out[i], r, pre_lsb, mask));
        }
    }
}

/*
 * Ferret subclass that keeps the exact wire transcript of emp::Ferret
 * while optionally recording the per-round base COT buffer (once) and the
 * receiver's cGGM corrections so a large COT stream can be replayed
 * locally in a second pass without materialising all COT blocks in RAM.
 */
class ReplayFerret final : public emp::Ferret {
public:
    using emp::Ferret::Ferret;

    ~ReplayFerret() override { wipe_secrets(); }

    struct RoundRec {
        uint64_t abs_round = 0;
        int64_t user_trees = 0;
        uint64_t lpn_call_start = 0;
        uint64_t send_seed_pos = 0;
        std::vector<block> recv_c;

        RoundRec() = default;
        RoundRec(const RoundRec &) = delete;
        RoundRec &operator=(const RoundRec &) = delete;
        RoundRec(RoundRec &&o) noexcept
            : abs_round(o.abs_round), user_trees(o.user_trees),
              lpn_call_start(o.lpn_call_start), send_seed_pos(o.send_seed_pos),
              recv_c(std::move(o.recv_c))
        {
            o.abs_round = 0;
            o.user_trees = 0;
            o.lpn_call_start = 0;
            o.send_seed_pos = 0;
        }
        RoundRec &operator=(RoundRec &&o) noexcept
        {
            if (this != &o) {
                wipe();
                abs_round = o.abs_round;
                user_trees = o.user_trees;
                lpn_call_start = o.lpn_call_start;
                send_seed_pos = o.send_seed_pos;
                recv_c = std::move(o.recv_c);
                o.abs_round = 0;
                o.user_trees = 0;
                o.lpn_call_start = 0;
                o.send_seed_pos = 0;
            }
            return *this;
        }
        ~RoundRec() { wipe(); }

        void wipe() noexcept
        {
            wipe_vec(recv_c);
            secure_zero(&abs_round, sizeof(abs_round));
            secure_zero(&user_trees, sizeof(user_trees));
            secure_zero(&lpn_call_start, sizeof(lpn_call_start));
            secure_zero(&send_seed_pos, sizeof(send_seed_pos));
        }
    };

    struct Recording {
        emp::LpnTableBlockVec base0;
        block lpn_key = emp::zero_block;
        uint64_t bpc = 0;
        block send_seed_key = emp::zero_block;
        std::vector<RoundRec> rounds;

        Recording() = default;
        Recording(const Recording &) = delete;
        Recording &operator=(const Recording &) = delete;
        Recording(Recording &&o) noexcept
            : base0(std::move(o.base0)), lpn_key(o.lpn_key), bpc(o.bpc),
              send_seed_key(o.send_seed_key), rounds(std::move(o.rounds))
        {
            secure_zero(&o.lpn_key, sizeof(o.lpn_key));
            secure_zero(&o.bpc, sizeof(o.bpc));
            secure_zero(&o.send_seed_key, sizeof(o.send_seed_key));
        }
        Recording &operator=(Recording &&o) noexcept
        {
            if (this != &o) {
                wipe();
                base0 = std::move(o.base0);
                lpn_key = o.lpn_key;
                bpc = o.bpc;
                send_seed_key = o.send_seed_key;
                rounds = std::move(o.rounds);
                secure_zero(&o.lpn_key, sizeof(o.lpn_key));
                secure_zero(&o.bpc, sizeof(o.bpc));
                secure_zero(&o.send_seed_key, sizeof(o.send_seed_key));
            }
            return *this;
        }
        ~Recording() { wipe(); }

        void wipe() noexcept
        {
            wipe_vec(base0);
            for (RoundRec &rr : rounds) {
                rr.wipe();
            }
            std::vector<RoundRec>().swap(rounds);
            secure_zero(&lpn_key, sizeof(lpn_key));
            secure_zero(&bpc, sizeof(bpc));
            secure_zero(&send_seed_key, sizeof(send_seed_key));
        }
    };

    struct ReplayCursor {
        const ReplayFerret *owner = nullptr;
        Recording rec;
        size_t round_i = 0;
        int64_t tree_i = 0;
        emp::LpnTableBlockVec cur_base;
        emp::PRG lpn_prg;
        emp::PRG seed_prg;
        std::vector<block> buf;
        size_t buf_pos = 0;
        size_t buf_len = 0;

        ReplayCursor() = default;
        ReplayCursor(const ReplayCursor &) = delete;
        ReplayCursor &operator=(const ReplayCursor &) = delete;
        ~ReplayCursor() { wipe(); }

        void wipe() noexcept
        {
            rec.wipe();
            wipe_vec(cur_base);
            wipe_vec(buf);
            secure_zero(&lpn_prg, sizeof(lpn_prg));
            secure_zero(&seed_prg, sizeof(seed_prg));
            owner = nullptr;
            round_i = 0;
            tree_i = 0;
            buf_pos = 0;
            buf_len = 0;
        }

        void init(const ReplayFerret *f, Recording &&r)
        {
            wipe();
            owner = f;
            rec = std::move(r);
            cur_base = std::move(rec.base0);
            round_i = 0;
            tree_i = 0;
            buf.resize(static_cast<size_t>(f->chunk_size()));
            buf_pos = 0;
            buf_len = 0;
            if (!rec.rounds.empty()) {
                lpn_prg.reseed(&rec.lpn_key);
                lpn_prg.seek(rec.rounds[0].lpn_call_start * rec.bpc);
                if (f->is_ot_sender()) {
                    seed_prg.reseed(&rec.send_seed_key);
                    seed_prg.seek(rec.rounds[0].send_seed_pos);
                }
            }
            /* Seed keys live only in lpn_prg / seed_prg from here on. */
            secure_zero(&rec.lpn_key, sizeof(rec.lpn_key));
            secure_zero(&rec.send_seed_key, sizeof(rec.send_seed_key));
        }

        void produce_tree_at(block *dst, const RoundRec &rr, int64_t ti,
                             const block *base_ptr, block *scratch)
        {
            const int64_t chunk = owner->chunk_size();
            const int64_t cggm_off =
                emp::kConsistCheckCotNum + owner->param.k;
            auto *o = reinterpret_cast<emp::AuthValueFerret *>(dst);
            if (owner->is_ot_sender()) {
                block seed;
                ZeroGuard g_seed{&seed, sizeof(seed)};
                seed_prg.random_block(&seed, 1);
                owner->gadget_send_->produce_tree(o, seed, scratch,
                                                  rr.abs_round, ti);
            } else {
                const block *base_j =
                    base_ptr + cggm_off + ti * owner->param.tree_depth;
                const block *c_i =
                    rr.recv_c.data() +
                    static_cast<size_t>(ti * owner->param.tree_depth);
                owner->gadget_recv_->produce_tree(o, base_j, c_i, scratch,
                                                  rr.abs_round, ti);
            }
            const uint32_t lmask =
                static_cast<uint32_t>(owner->param.k - 1);
            lpn_f2_full_slice(lpn_prg, dst,
                              base_ptr + emp::kConsistCheckCotNum, chunk,
                              lmask);
        }

        void advance_round(emp::LpnTableBlockVec &tmp_base)
        {
            const RoundRec &rr = rec.rounds[round_i];
            const int64_t chunk = owner->chunk_size();
            tmp_base.resize(cur_base.size());
            block scratch[32];
            ZeroGuard g_scratch{scratch, sizeof(scratch)};
            for (int64_t i = 0; i < owner->param.refill_trees; ++i) {
                produce_tree_at(tmp_base.data() + i * chunk, rr,
                                rr.user_trees + i, cur_base.data(), scratch);
            }
            std::swap(cur_base, tmp_base);
            if (!tmp_base.empty()) {
                secure_zero(tmp_base.data(), tmp_base.size() * sizeof(block));
            }
            rec.rounds[round_i].wipe();
            round_i++;
            tree_i = 0;
            if (round_i < rec.rounds.size()) {
                lpn_prg.seek(rec.rounds[round_i].lpn_call_start * rec.bpc);
                if (owner->is_ot_sender()) {
                    seed_prg.seek(rec.rounds[round_i].send_seed_pos);
                }
            }
        }

        void next_n(block *dst, size_t n, emp::LpnTableBlockVec &tmp_base)
        {
            const size_t chunk = static_cast<size_t>(owner->chunk_size());
            size_t got = 0;
            block scratch[32];
            ZeroGuard g_scratch{scratch, sizeof(scratch)};
            while (got < n) {
                if (buf_pos < buf_len) {
                    const size_t take = std::min(n - got, buf_len - buf_pos);
                    std::memcpy(dst + got, buf.data() + buf_pos,
                                take * sizeof(block));
                    secure_zero(buf.data() + buf_pos, take * sizeof(block));
                    buf_pos += take;
                    got += take;
                    continue;
                }
                while (tree_i == rec.rounds[round_i].user_trees) {
                    advance_round(tmp_base);
                }
                if (n - got >= chunk) {
                    produce_tree_at(dst + got, rec.rounds[round_i], tree_i,
                                    cur_base.data(), scratch);
                    tree_i++;
                    got += chunk;
                } else {
                    produce_tree_at(buf.data(), rec.rounds[round_i], tree_i,
                                    cur_base.data(), scratch);
                    tree_i++;
                    buf_pos = 0;
                    buf_len = chunk;
                }
            }
        }
    };

    void start_recording(size_t pass1_stride3_cots = 0)
    {
        rec_.wipe();
        recording_ = true;
        in_refill_ = false;
        pass1_limit_ = pass1_stride3_cots;
        pass1_off_ = 0;
    }

    Recording stop_recording()
    {
        recording_ = false;
        in_refill_ = false;
        pass1_limit_ = 0;
        pass1_off_ = 0;
        wipe_vec(pre_lsb_);
        return std::move(rec_);
    }

    void abort_recording() noexcept
    {
        recording_ = false;
        in_refill_ = false;
        pass1_limit_ = 0;
        pass1_off_ = 0;
        wipe_vec(pre_lsb_);
        rec_.wipe();
    }

    void wipe_secrets() noexcept
    {
        abort_recording();
        secure_zero(&lpn_prg_, sizeof(lpn_prg_));
        if (!carry_curr_.empty()) {
            secure_zero(carry_curr_.data(),
                        carry_curr_.size() * sizeof(block));
        }
        if (!carry_next_.empty()) {
            secure_zero(carry_next_.data(),
                        carry_next_.size() * sizeof(block));
        }
        if (gadget_send_ != nullptr) {
            secure_zero(&gadget_send_->prg, sizeof(gadget_send_->prg));
            secure_zero(&gadget_send_->cggm_delta,
                        sizeof(gadget_send_->cggm_delta));
        }
        secure_zero(&this->Delta, sizeof(this->Delta));
        secure_zero(this->delta_bool, sizeof(this->delta_bool));
    }

    uint64_t rounds_begun_count() const
    {
        return is_ot_sender() ? gadget_send_->rounds_begun
                              : gadget_recv_->rounds_begun;
    }

#ifdef TPC_TESTING
    struct TestSnap {
        emp::LpnTableBlockVec carry_curr;
        emp::LpnTableBlockVec carry_next;
        block lpn_key = emp::zero_block;
        uint64_t lpn_calls = 0;
        int64_t tree_idx = 0;
        uint64_t rounds_begun = 0;
        block send_prg_seed = emp::zero_block;
        uint64_t send_prg_pos = 0;
        bool is_sender = false;

        ~TestSnap()
        {
            wipe_vec(carry_curr);
            wipe_vec(carry_next);
            secure_zero(&lpn_key, sizeof(lpn_key));
            secure_zero(&send_prg_seed, sizeof(send_prg_seed));
        }
    };

    void rebind_io(emp::IOChannel *new_io)
    {
        this->io = new_io;
        if (gadget_send_ != nullptr) {
            gadget_send_->io = new_io;
        }
        if (gadget_recv_ != nullptr) {
            gadget_recv_->io = new_io;
        }
    }

    void reset_lpn_to_key()
    {
        const block key = lpn_->prg_key();
        lpn_->reseed(key);
        lpn_prg_.reseed(&key);
        lpn_prg_init_ = true;
        lpn_calls_ = 0;
    }

    void capture_test_snap(TestSnap &s) const
    {
        s.carry_curr.resize(carry_curr_.size());
        std::copy(carry_curr_.begin(), carry_curr_.end(),
                  s.carry_curr.begin());
        s.carry_next.resize(carry_next_.size());
        std::copy(carry_next_.begin(), carry_next_.end(),
                  s.carry_next.begin());
        s.lpn_key = lpn_->prg_key();
        s.lpn_calls = lpn_calls_;
        s.tree_idx = tree_idx_;
        s.is_sender = is_ot_sender();
        if (s.is_sender) {
            s.rounds_begun = gadget_send_->rounds_begun;
            s.send_prg_seed = gadget_send_->prg.seed();
            s.send_prg_pos = gadget_send_->prg.position();
        } else {
            s.rounds_begun = gadget_recv_->rounds_begun;
        }
    }

    void restore_test_snap(const TestSnap &s)
    {
        abort_recording();
        carry_curr_.resize(s.carry_curr.size());
        std::copy(s.carry_curr.begin(), s.carry_curr.end(),
                  carry_curr_.begin());
        carry_next_.resize(s.carry_next.size());
        std::copy(s.carry_next.begin(), s.carry_next.end(),
                  carry_next_.begin());
        lpn_->reseed(s.lpn_key);
        lpn_prg_.reseed(&s.lpn_key);
        lpn_prg_.seek(s.lpn_calls * lpn_->blocks_per_chunk(chunk_size()));
        lpn_prg_init_ = true;
        lpn_calls_ = s.lpn_calls;
        tree_idx_ = s.tree_idx;
        if (s.is_sender) {
            gadget_send_->rounds_begun = s.rounds_begun;
            gadget_send_->prg.reseed(&s.send_prg_seed);
            gadget_send_->prg.seek(s.send_prg_pos);
        } else {
            gadget_recv_->rounds_begun = s.rounds_begun;
        }
    }
#endif

    void begin() override
    {
        emp::Ferret::begin();
        if (!lpn_prg_init_) {
            const block key = lpn_->prg_key();
            lpn_prg_.reseed(&key);
            lpn_prg_.seek(lpn_calls_ *
                          lpn_->blocks_per_chunk(chunk_size()));
            lpn_prg_init_ = true;
        }
        if (recording_) {
            if (pass1_limit_ > 0 && !is_ot_sender()) {
                rebuild_pre_lsb_();
            }
            if (rec_.rounds.empty()) {
                rec_.base0.resize(carry_curr_.size());
                std::copy(carry_curr_.begin(), carry_curr_.end(),
                          rec_.base0.begin());
                rec_.lpn_key = lpn_->prg_key();
                rec_.bpc = lpn_->blocks_per_chunk(chunk_size());
                if (is_ot_sender()) {
                    rec_.send_seed_key = gadget_send_->prg.seed();
                }
            }
            RoundRec rr;
            rr.abs_round = is_ot_sender() ? gadget_send_->current_round()
                                          : gadget_recv_->current_round();
            rr.user_trees = 0;
            rr.lpn_call_start = lpn_calls_;
            if (is_ot_sender()) {
                rr.send_seed_pos = gadget_send_->prg.position();
            } else {
                rr.recv_c.reserve(
                    static_cast<size_t>(param.t * param.tree_depth));
            }
            rec_.rounds.push_back(std::move(rr));
        }
    }

    void end() override
    {
        in_refill_ = true;
        try {
            emp::Ferret::end();
        } catch (...) {
            in_refill_ = false;
            throw;
        }
        in_refill_ = false;
    }

    void run_refill_only()
    {
        expect_in_session_();
        in_refill_ = true;
        try {
            run_refill_();
        } catch (...) {
            in_refill_ = false;
            throw;
        }
        in_refill_ = false;
    }

    void finish_round_end()
    {
        expect_in_session_();
        if (mask_src_) {
            draw_check_masks_(carry_curr_.data());
        }
        inner_run_end_();
        mark_chunks_checked_();
        exit_session_();
    }

protected:
    void process_one_tree_(emp::AuthValueFerret *out) override
    {
        const bool is_refill = in_refill_;
        const int64_t chunk = chunk_size();
        const int64_t cggm_off = emp::kConsistCheckCotNum + param.k;
        const block *base_i =
            carry_curr_.data() + cggm_off + tree_idx_ * param.tree_depth;
        if (is_ot_sender()) {
            gadget_send_->run_next_tree(out, base_i, tree_idx_);
        } else {
            gadget_recv_->run_next_tree(out, base_i, tree_idx_);
        }
        const block *pre = carry_curr_.data() + emp::kConsistCheckCotNum;
        const uint32_t lmask = static_cast<uint32_t>(param.k - 1);
        block *ob = reinterpret_cast<block *>(out);
        const bool use_pass1 =
            recording_ && !is_refill && pass1_limit_ > 0 &&
            pass1_off_ + static_cast<size_t>(chunk) <= pass1_limit_;
        if (use_pass1) {
            const uint32_t phase = static_cast<uint32_t>(pass1_off_ % 3U);
            if (is_ot_sender()) {
                lpn_f2_send_stride3_slice(lpn_prg_, ob, pre, chunk, lmask,
                                          phase);
            } else {
                lpn_f2_recv_stride3_slice(lpn_prg_, ob, pre,
                                          pre_lsb_.data(), chunk, lmask,
                                          phase);
            }
        } else {
            lpn_f2_full_slice(lpn_prg_, ob, pre, chunk, lmask);
        }
        tree_idx_++;
        lpn_calls_++;
        if (recording_ && !rec_.rounds.empty()) {
            RoundRec &rr = rec_.rounds.back();
            if (!is_refill) {
                rr.user_trees++;
                pass1_off_ += static_cast<size_t>(chunk);
            }
            if (!is_ot_sender()) {
                const auto &c = gadget_recv_->c;
                rr.recv_c.insert(rr.recv_c.end(), c.begin(), c.end());
            }
        }
    }

   private:
    void rebuild_pre_lsb_()
    {
        const block *pre = carry_curr_.data() + emp::kConsistCheckCotNum;
        build_pre_lsb(pre_lsb_, pre, static_cast<size_t>(param.k));
    }

    emp::PRG lpn_prg_;
    bool lpn_prg_init_ = false;
    uint64_t lpn_calls_ = 0;
    bool recording_ = false;
    bool in_refill_ = false;
    size_t pass1_limit_ = 0;
    size_t pass1_off_ = 0;
    std::vector<uint64_t> pre_lsb_;
    Recording rec_;
};

struct RecordingGuard {
    ReplayFerret *f;
    bool active = true;
    explicit RecordingGuard(ReplayFerret *rf,
                            size_t pass1_stride3_cots = 0)
        : f(rf)
    {
        f->start_recording(pass1_stride3_cots);
    }
    ReplayFerret::Recording finish()
    {
        active = false;
        return f->stop_recording();
    }
    ~RecordingGuard()
    {
        if (active) {
            f->abort_recording();
        }
    }
};

template <typename T>
T *alloc_array(size_t n)
{
    const size_t bytes = n * sizeof(T);
    void *p = alloc_abits_buf(bytes);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return static_cast<T *>(p);
}

struct FreeDeleter {
    void operator()(void *p) const
    {
        free_abits_buf(p);
    }
};
template <typename T>
using Buf = std::unique_ptr<T[], FreeDeleter>;
template <typename T>
Buf<T> make_buf(size_t n)
{
    return Buf<T>(alloc_array<T>(n));
}

template <typename T>
Buf<T> make_public_buf(size_t n)
{
    const size_t bytes = n * sizeof(T);
    void *p = alloc_public_buf(bytes);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return Buf<T>(static_cast<T *>(p));
}

/* bit ? d : 0 without a branch: the selector bits are random. */
inline block sel(uint8_t bit, block d)
{
    const uint64_t m = 0 - static_cast<uint64_t>(bit & 1);
    return d & emp::makeBlock(m, m);
}

void pack_bits(uint8_t *out, const uint8_t *bits, size_t n)
{
    std::memset(out, 0, (n + 7) / 8);
    for (size_t i = 0; i < n; i++) {
        out[i >> 3] = static_cast<uint8_t>(out[i >> 3] | (bits[i] << (i & 7)));
    }
}

inline uint8_t get_bit(const uint8_t *packed, size_t i)
{
    return static_cast<uint8_t>((packed[i >> 3] >> (i & 7)) & 1);
}

void put_le64(uint8_t out[8], uint64_t v)
{
    for (unsigned i = 0; i < 8; i++) {
        out[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFU);
    }
}

bool ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
    }
    return diff == 0;
}

void tinyot_coin_commit(uint8_t out[32], const uint8_t pid[32], uint64_t ctr,
                        const uint8_t share[32])
{
    uint8_t cin[1 + 32 + 8 + 32];
    ZeroGuard g_cin{cin, sizeof(cin)};
    cin[0] = TPC_TAG_COIN;
    std::memcpy(cin + 1, pid, 32);
    put_le64(cin + 33, ctr);
    std::memcpy(cin + 41, share, 32);
    tpc_shake256(out, 32, cin, sizeof(cin));
}

void tinyot_coin_expand(uint8_t *out, size_t outlen, const uint8_t pid[32],
                        uint64_t ctr, const uint8_t xored[32],
                        const char *label)
{
    const size_t llen = std::strlen(label);
    std::vector<uint8_t> in(1 + 32 + 8 + 32 + llen);
    ZeroGuard g_in{in.data(), in.size()};
    in[0] = TPC_TAG_COIN_EXP;
    std::memcpy(in.data() + 1, pid, 32);
    put_le64(in.data() + 33, ctr);
    std::memcpy(in.data() + 41, xored, 32);
    std::memcpy(in.data() + 73, label, llen);
    tpc_shake256(out, outlen, in.data(), in.size());
}

void tinyot_chk_digest(uint8_t out[32], const uint8_t pid[32], uint64_t ctr,
                       const uint8_t t_le[16])
{
    uint8_t din[1 + 32 + 8 + 16];
    ZeroGuard g_din{din, sizeof(din)};
    din[0] = TPC_TAG_CHK_DIG;
    std::memcpy(din + 1, pid, 32);
    put_le64(din + 33, ctr);
    std::memcpy(din + 41, t_le, 16);
    tpc_shake256(out, 32, din, sizeof(din));
}

void tinyot_chk_commit(uint8_t out[32], const uint8_t pid[32], uint64_t ctr,
                       uint8_t party, const uint8_t salt[16],
                       const uint8_t dig[32])
{
    uint8_t cin[1 + 32 + 8 + 1 + 16 + 32];
    ZeroGuard g_cin{cin, sizeof(cin)};
    cin[0] = (party == 0) ? TPC_TAG_CHK_COM_0 : TPC_TAG_CHK_COM_1;
    std::memcpy(cin + 1, pid, 32);
    put_le64(cin + 33, ctr);
    cin[41] = party;
    std::memcpy(cin + 42, salt, 16);
    std::memcpy(cin + 58, dig, 32);
    tpc_shake256(out, 32, cin, sizeof(cin));
}

/*
 * Ferret LPN parameter set. Both parties must use the same set. ferret_b13
 * halves the correction traffic per COT (13*128/2^13 vs 12*128/2^12 bits)
 * at twice the per-round buffer; TPC_FERRET=b11|b12|b13 selects it.
 */
static emp::PrimalLPNParameter ferret_param()
{
    const char *e = std::getenv("TPC_FERRET");
    if (e != nullptr) {
        if (std::strcmp(e, "b11") == 0) {
            return emp::tuning::ferret_b11;
        }
        if (std::strcmp(e, "b13") == 0) {
            return emp::tuning::ferret_b13;
        }
    }
    return emp::tuning::ferret_b12;
}

#ifdef TPC_TESTING
struct TranscriptRecorder {
    bool active = false;
    tpc_shake256_t tx_hash{};
    tpc_shake256_t rx_hash{};
    tpc_shake256_t ordered_hash{};
    uint64_t tx_bytes = 0;
    uint64_t rx_bytes = 0;
    uint64_t events = 0;
    uint64_t rounds_send_start = 0;
    uint64_t rounds_recv_start = 0;
    uint64_t io_rounds_start = 0;

    void start(uint64_t rs, uint64_t rr, uint64_t io_r)
    {
        if (active) {
            tpc_shake256_release(&tx_hash);
            tpc_shake256_release(&rx_hash);
            tpc_shake256_release(&ordered_hash);
        }
        tpc_shake256_init(&tx_hash);
        tpc_shake256_init(&rx_hash);
        tpc_shake256_init(&ordered_hash);
        tx_bytes = 0;
        rx_bytes = 0;
        events = 0;
        rounds_send_start = rs;
        rounds_recv_start = rr;
        io_rounds_start = io_r;
        active = true;
    }

    void record_event(uint8_t tag, const void *data, size_t len)
    {
        if (!active) {
            return;
        }
        uint8_t hdr[9];
        hdr[0] = tag;
        put_le64(hdr + 1, static_cast<uint64_t>(len));
        tpc_shake256_absorb(&ordered_hash, hdr, sizeof(hdr));
        if (len > 0) {
            const uint8_t *p = static_cast<const uint8_t *>(data);
            tpc_shake256_absorb(&ordered_hash, p, len);
            if (tag == 'S') {
                tpc_shake256_absorb(&tx_hash, p, len);
                tx_bytes += static_cast<uint64_t>(len);
            } else if (tag == 'R') {
                tpc_shake256_absorb(&rx_hash, p, len);
                rx_bytes += static_cast<uint64_t>(len);
            }
        }
        events++;
    }

    void record_exchange(const void *s, const void *r, size_t len)
    {
        if (!active) {
            return;
        }
        uint8_t hdr[9];
        hdr[0] = 'X';
        put_le64(hdr + 1, static_cast<uint64_t>(len));
        tpc_shake256_absorb(&ordered_hash, hdr, sizeof(hdr));
        if (len > 0) {
            const uint8_t *sp = static_cast<const uint8_t *>(s);
            const uint8_t *rp = static_cast<const uint8_t *>(r);
            tpc_shake256_absorb(&ordered_hash, sp, len);
            tpc_shake256_absorb(&ordered_hash, rp, len);
            tpc_shake256_absorb(&tx_hash, sp, len);
            tpc_shake256_absorb(&rx_hash, rp, len);
            tx_bytes += static_cast<uint64_t>(len);
            rx_bytes += static_cast<uint64_t>(len);
        }
        events++;
    }

    void finish(tpc_test_tinyot_transcript_t *out, block fs_dig, uint64_t io_r,
                uint64_t rs, uint64_t rr)
    {
        std::memset(out, 0, sizeof(*out));
        if (!active) {
            return;
        }
        tpc_shake256_finalize(&tx_hash);
        tpc_shake256_squeeze(&tx_hash, out->tx_digest, 32);
        tpc_shake256_release(&tx_hash);
        tpc_shake256_finalize(&rx_hash);
        tpc_shake256_squeeze(&rx_hash, out->rx_digest, 32);
        tpc_shake256_release(&rx_hash);
        tpc_shake256_finalize(&ordered_hash);
        tpc_shake256_squeeze(&ordered_hash, out->ordered_digest, 32);
        tpc_shake256_release(&ordered_hash);
        std::memcpy(out->fs_digest, &fs_dig, 16);
        out->tx_bytes = tx_bytes;
        out->rx_bytes = rx_bytes;
        out->events = events;
        out->io_rounds = io_r - io_rounds_start;
        out->ferret_rounds_send = rs - rounds_send_start;
        out->ferret_rounds_recv = rr - rounds_recv_start;
        active = false;
    }

    ~TranscriptRecorder()
    {
        if (active) {
            tpc_shake256_release(&tx_hash);
            tpc_shake256_release(&rx_hash);
            tpc_shake256_release(&ordered_hash);
            active = false;
        }
    }
};
#endif

/*
 * emp IOChannel over the repository's transport. Sends are buffered and
 * flushed before every receive, on flush(), and when the buffer is full;
 * receives read exactly the requested bytes, so the raw transport can be
 * used directly between Ferret calls once the buffer is flushed. A failed
 * send or receive (for example a peer that aborted and closed the
 * transport) throws; the C entry points turn this into an abort of the
 * context instead of terminating the process.
 */
class NetChannel final : public emp::IOChannel {
public:
    explicit NetChannel(tpc_net_t *net) : net_(net), buf_(kBufBytes) {}

    void flush() override
    {
        if (buffered_ || len_ == 0) {
            return;
        }
        if (tpc_net_send(net_, buf_.data(), len_) != 0) {
            throw std::runtime_error("tinyot: transport send failed");
        }
        len_ = 0;
    }

    void set_root(block root) { set_session_root(root); }

    void set_buffered(bool on)
    {
        if (on) {
            flush();
        }
        buffered_ = on;
    }

    void set_underflow(std::function<void()> cb)
    {
        on_underflow_ = std::move(cb);
    }

    std::vector<uint8_t> &mem_tx() { return mem_tx_; }

    void set_mem_rx(std::vector<uint8_t> &&rx)
    {
        mem_rx_ = std::move(rx);
        mem_rx_pos_ = 0;
    }

    bool mem_rx_empty() const { return mem_rx_pos_ == mem_rx_.size(); }

    void clear_mem()
    {
        mem_tx_.clear();
        mem_rx_.clear();
        mem_rx_pos_ = 0;
    }

#ifdef TPC_TESTING
    void set_recorder(TranscriptRecorder *rec) { rec_ = rec; }
#endif

protected:
    void send_data_internal(const void *data, int64_t nbyte) override
    {
        const size_t n = static_cast<size_t>(nbyte);
        if (buffered_) {
            const uint8_t *p = static_cast<const uint8_t *>(data);
            mem_tx_.insert(mem_tx_.end(), p, p + n);
            return;
        }
#ifdef TPC_TESTING
        if (rec_ != nullptr) {
            rec_->record_event('S', data, n);
        }
#endif
        if (len_ + n > kBufBytes) {
            flush();
            if (n >= kBufBytes) {
                if (tpc_net_send(net_, data, n) != 0) {
                    throw std::runtime_error(
                        "tinyot: transport send failed");
                }
                return;
            }
        }
        std::memcpy(buf_.data() + len_, data, n);
        len_ += n;
    }

    void recv_data_internal(void *data, int64_t nbyte) override
    {
        const size_t n = static_cast<size_t>(nbyte);
        if (buffered_) {
            if (mem_rx_pos_ + n > mem_rx_.size()) {
                if (on_underflow_) {
                    auto cb = std::move(on_underflow_);
                    on_underflow_ = nullptr;
                    cb();
                }
                if (mem_rx_pos_ + n > mem_rx_.size()) {
                    throw std::runtime_error(
                        "tinyot: buffered receive underflow");
                }
            }
            std::memcpy(data, mem_rx_.data() + mem_rx_pos_, n);
            mem_rx_pos_ += n;
            return;
        }
        flush();
        if (tpc_net_recv(net_, data, n) != 0) {
            throw std::runtime_error("tinyot: transport receive failed");
        }
#ifdef TPC_TESTING
        if (rec_ != nullptr) {
            rec_->record_event('R', data, n);
        }
#endif
    }

private:
    static constexpr size_t kBufBytes = 1U << 20;
    tpc_net_t *net_;
    std::vector<uint8_t> buf_;
    size_t len_ = 0;
    bool buffered_ = false;
    std::vector<uint8_t> mem_tx_;
    std::vector<uint8_t> mem_rx_;
    size_t mem_rx_pos_ = 0;
    std::function<void()> on_underflow_;
#ifdef TPC_TESTING
    TranscriptRecorder *rec_ = nullptr;
#endif
};

/* Uniform 64-bit words from an AES-based PRG seeded by a public coin. */
class WordStream {
public:
    explicit WordStream(const uint8_t seed[16]) : prg_(seed) {}

    uint64_t next()
    {
        if (pos_ == kWords) {
            prg_.random_block(reinterpret_cast<block *>(words_), kWords / 2);
            pos_ = 0;
        }
        return words_[pos_++];
    }

    /* Exactly uniform in [0, range), range >= 1 (Lemire's method). */
    uint64_t below(uint64_t range)
    {
        uint64_t x = next();
        __uint128_t m = static_cast<__uint128_t>(x) * range;
        uint64_t low = static_cast<uint64_t>(m);
        if (low < range) {
            const uint64_t thresh = (0 - range) % range;
            while (low < thresh) {
                x = next();
                m = static_cast<__uint128_t>(x) * range;
                low = static_cast<uint64_t>(m);
            }
        }
        return static_cast<uint64_t>(m >> 64);
    }

private:
    static constexpr int kWords = 1024;
    emp::PRG prg_;
    alignas(16) uint64_t words_[kWords];
    int pos_ = kWords;
};

/* Running sum_j chi_j * item_j over GF(2^128), chi_j from a public seed. */
class LinearCheck {
public:
    explicit LinearCheck(const uint8_t seed[16])
        : prg_(seed), items_(make_buf<block>(kChunk)),
          chi_(make_buf<block>(kChunk))
    {
    }

    ~LinearCheck() { secure_zero(&acc_, sizeof(acc_)); }

    void add(block item)
    {
        items_[n_++] = item;
        if (n_ == kChunk) {
            drain();
        }
    }

    block finish()
    {
        drain();
        return acc_;
    }

private:
    void drain()
    {
        if (n_ == 0) {
            return;
        }
        prg_.random_block(chi_.get(), static_cast<int64_t>(n_));
        block r;
        emp::vector_inn_prdt_sum_red(&r, chi_.get(), items_.get(),
                                     static_cast<int64_t>(n_));
        acc_ = acc_ ^ r;
        n_ = 0;
    }

    emp::PRG prg_;
    Buf<block> items_;
    Buf<block> chi_;
    size_t n_ = 0;
    block acc_ = emp::zero_block;
};

/* Accumulator for sum_j chi_j * val_j with explicit per-item chi weights. */
class PairAccum {
public:
    PairAccum() : chi_(make_buf<block>(kChunk)), val_(make_buf<block>(kChunk))
    {
    }

    ~PairAccum() { secure_zero(&acc_, sizeof(acc_)); }

    void add(block chi, block val)
    {
        chi_[n_] = chi;
        val_[n_] = val;
        if (++n_ == kChunk) {
            drain();
        }
    }

    block finish()
    {
        drain();
        return acc_;
    }

private:
    void drain()
    {
        if (n_ == 0) {
            return;
        }
        block r;
        emp::vector_inn_prdt_sum_red(&r, chi_.get(), val_.get(),
                                     static_cast<int64_t>(n_));
        acc_ = acc_ ^ r;
        n_ = 0;
    }

    Buf<block> chi_;
    Buf<block> val_;
    size_t n_ = 0;
    block acc_ = emp::zero_block;
};

double log2_binom(double n, double k)
{
    return (std::lgamma(n + 1.0) - std::lgamma(k + 1.0) -
            std::lgamma(n - k + 1.0)) /
           std::log(2.0);
}

/*
 * log2 of the failure bound of the two-stage bucketing with bucket size B,
 * n outputs and C opened candidates. Sacrifice stage: the adversary wins if
 * k buckets consist only of its kB incorrect candidates and none of these
 * is opened. Combining stage: guessing one bit on each of l candidates
 * succeeds with probability 2^-l, and the guess breaks privacy only if all
 * B members of one combining bucket are among them.
 */
double log2_bucket_failure(double B, double n, double C)
{
    const double total = B * B * n + C;
    const double first = B * n;
    double sac = -INFINITY;
    const double kmax = std::min(first, 4096.0);
    for (double k = 1.0; k <= kmax; k += 1.0) {
        const double v = log2_binom(total - k * B, C) - log2_binom(total, C) +
                         log2_binom(first, k) -
                         log2_binom(B * B * n, k * B);
        sac = std::max(sac, v);
    }
    {
        const double v = log2_binom(C, C) - log2_binom(total, C);
        sac = std::max(sac, v);
    }
    double comb = -INFINITY;
    for (double l = B; l <= std::min(first, B + 512.0); l += 1.0) {
        const double v =
            std::log2(n) + log2_binom(l, B) - log2_binom(first, B) - l;
        comb = std::max(comb, v);
    }
    const double hi = std::max(sac, comb);
    const double lo = std::min(sac, comb);
    return hi + std::log2(1.0 + std::exp2(lo - hi));
}

} // namespace

struct tpc_tinyot {
    int party = 0;
    tpc_net_t *net = nullptr;
    /* Dedicated channels per Ferret direction (io_0: P0->P1, io_1: P1->P0). */
    std::unique_ptr<NetChannel> io_0;
    std::unique_ptr<NetChannel> io_1;
    NetChannel *io_send = nullptr;
    NetChannel *io_recv = nullptr;
    /* Ferret instances under the own and under the peer's Delta. */
    std::unique_ptr<ReplayFerret> cot_send;
    std::unique_ptr<ReplayFerret> cot_recv;
    /* Exact remaining leftover COTs buffered inside each Ferret instance. */
    size_t lo_send = 0;
    size_t lo_recv = 0;
    block delta = emp::zero_block;
    /* Random-OT hashes: of own keys and keys XOR Delta, of own MACs. */
    emp::MITCCRH<> rot_send;
    emp::MITCCRH<> rot_recv;
    emp::PRG prg;
    std::vector<block> pending;
    uint8_t pid[32] = {};
    uint64_t chk_ctr = 0;
    uint64_t coin_ctr = 0;
    bool aborted = false;
#ifdef TPC_TESTING
    tpc_tinyot_fault_t fault = TPC_TINYOT_FAULT_NONE;
    size_t fault_index = 0;
    block last_check_t = emp::zero_block;
    bool has_last_check_t = false;
    uint8_t last_coin_mine[32] = {};
    uint64_t last_coin_ctr = 0;
    bool force_non_streaming = false;
    TranscriptRecorder transcript;
#endif
    tpc_tinyot_stats_t stats{};

    ~tpc_tinyot()
    {
        wipe_vec(pending);
        secure_zero(&delta, sizeof(delta));
        secure_zero(&prg, sizeof(prg));
        secure_zero(&rot_send, sizeof(rot_send));
        secure_zero(&rot_recv, sizeof(rot_recv));
#ifdef TPC_TESTING
        secure_zero(last_coin_mine, sizeof(last_coin_mine));
#endif
    }

    void flush_ios()
    {
        if (io_0 != nullptr) {
            io_0->flush();
        }
        if (io_1 != nullptr) {
            io_1->flush();
        }
    }

    int exchange(const void *send, void *recv, size_t len)
    {
        flush_ios();
        const int rc = tpc_net_exchange(net, send, len, recv, len);
#ifdef TPC_TESTING
        if (rc == 0) {
            transcript.record_exchange(send, recv, len);
        }
#endif
        return rc;
    }

    /*
     * Coin tossing: party 0 commits to its share first, party 1 answers in
     * the clear, party 0 opens. Output: `outlen` bytes derived from both
     * shares and `label`.
     */
    int coin_bytes(const char *label, uint8_t *out, size_t outlen)
    {
        flush_ios();
        const uint64_t ctr = coin_ctr++;
        uint8_t mine[32];
        uint8_t theirs[32];
        uint8_t commit[32];
        uint8_t check[32];
        uint8_t xored[32];
        ZeroGuard g_mine{mine, sizeof(mine)};
        ZeroGuard g_theirs{theirs, sizeof(theirs)};
        ZeroGuard g_xored{xored, sizeof(xored)};
        prg.random_data_unaligned(mine, sizeof(mine));
#ifdef TPC_TESTING
        std::memcpy(last_coin_mine, mine, sizeof(last_coin_mine));
        last_coin_ctr = ctr;
#endif
        if (party == 0) {
            tinyot_coin_commit(commit, pid, ctr, mine);
            if (tpc_net_send(net, commit, 32) != 0) {
                return -1;
            }
#ifdef TPC_TESTING
            transcript.record_event('S', commit, 32);
#endif
            if (tpc_net_recv(net, theirs, 32) != 0) {
                return -1;
            }
#ifdef TPC_TESTING
            transcript.record_event('R', theirs, 32);
#endif
            if (tpc_net_send(net, mine, 32) != 0) {
                return -1;
            }
#ifdef TPC_TESTING
            transcript.record_event('S', mine, 32);
#endif
        } else {
            if (tpc_net_recv(net, commit, 32) != 0) {
                return -1;
            }
#ifdef TPC_TESTING
            transcript.record_event('R', commit, 32);
#endif
            if (tpc_net_send(net, mine, 32) != 0) {
                return -1;
            }
#ifdef TPC_TESTING
            transcript.record_event('S', mine, 32);
#endif
            if (tpc_net_recv(net, theirs, 32) != 0) {
                return -1;
            }
#ifdef TPC_TESTING
            transcript.record_event('R', theirs, 32);
#endif
            tinyot_coin_commit(check, pid, ctr, theirs);
            if (!ct_memeq(check, commit, 32)) {
                return -1;
            }
        }
        for (size_t i = 0; i < 32; i++) {
            xored[i] = static_cast<uint8_t>(mine[i] ^ theirs[i]);
        }
        tinyot_coin_expand(out, outlen, pid, ctr, xored, label);
        return 0;
    }

    int coin(const char *label, uint8_t out[16])
    {
        return coin_bytes(label, out, 16);
    }

    static void update_lo_rcot(size_t &lo, size_t n, size_t chunk)
    {
        if (n <= lo) {
            lo -= n;
        } else {
            const size_t rem = n - lo;
            const size_t tail = rem % chunk;
            lo = (tail == 0) ? 0 : (chunk - tail);
        }
    }

    /*
     * Run both post-bootstrap Ferret directions simultaneously in full duplex.
     * Each Ferret round exchanges all cGGM tree corrections in one symmetric
     * flight, evaluates both receivers, and runs the two consistency checks
     * concurrently over two symmetric flights (x_prime and check digest).
     */
    template <typename SinkSend, typename SinkRecv>
    void cots_dual_stream(size_t n, size_t chunk, bool use_leftover,
                          SinkSend &&sink_send, SinkRecv &&sink_recv)
    {
        const uint64_t s0 = net->total_bytes_sent;
        const uint64_t r0 = net->total_bytes_recv;
        const uint64_t rtt0 = net->sync_rtts;
        const uint64_t ras0 = net->recv_after_send;
        const uint64_t rc0 = net->recv_calls;
        const uint64_t ref0 =
            cot_send->rounds_begun_count() + cot_recv->rounds_begun_count();
        const size_t f_chunk = static_cast<size_t>(cot_send->chunk_size());
        const size_t buf_cap = std::max<size_t>(1, std::min(chunk, n));
        Buf<block> buf = make_buf<block>(buf_cap);

        size_t off = 0;
        if (use_leftover && lo_send > 0) {
            const size_t take_total = std::min(n, lo_send);
            size_t got = 0;
            while (got < take_total) {
                const size_t len = std::min(buf_cap, take_total - got);
                cot_send->rcot(buf.get(), static_cast<int64_t>(len));
                sink_send(got, buf.get(), len);
                cot_recv->rcot(buf.get(), static_cast<int64_t>(len));
                sink_recv(got, buf.get(), len);
                got += len;
            }
            lo_send -= take_total;
            lo_recv -= take_total;
            off = take_total;
        }

        if (off < n) {
            const size_t rem_total = n - off;
            const size_t user_trees = static_cast<size_t>(
                cot_send->param.t - cot_send->param.refill_trees);
            const size_t round_cap = user_trees * f_chunk;

            struct UnderflowGuard {
                NetChannel *ch;
                ~UnderflowGuard() { ch->set_underflow(nullptr); }
            };
            UnderflowGuard g_uf{io_recv};

            while (off < n) {
                const size_t round_n = std::min(n - off, round_cap);
                io_send->clear_mem();
                io_recv->clear_mem();

                cot_send->begin();
                cot_recv->begin();

                for (size_t done = 0; done < round_n;) {
                    const size_t len = std::min(buf_cap, round_n - done);
                    cot_send->next_n(buf.get(), static_cast<int64_t>(len));
                    sink_send(off + done, buf.get(), len);
                    done += len;
                }
                cot_send->run_refill_only();

                /* Flight 1: exchange all user and refill cGGM tree payloads. */
                {
                    auto &tx = io_send->mem_tx();
                    std::vector<uint8_t> rx(tx.size());
                    if (exchange(tx.data(), rx.data(), tx.size()) != 0) {
                        throw std::runtime_error(
                            "tinyot: ferret tree exchange failed");
                    }
                    tx.clear();
                    io_recv->set_mem_rx(std::move(rx));
                }

                for (size_t done = 0; done < round_n;) {
                    const size_t len = std::min(buf_cap, round_n - done);
                    cot_recv->next_n(buf.get(), static_cast<int64_t>(len));
                    sink_recv(off + done, buf.get(), len);
                    done += len;
                }
                cot_recv->run_refill_only();
                if (!io_recv->mem_rx_empty()) {
                    throw std::runtime_error(
                        "tinyot: trailing bytes in ferret tree buffer");
                }

                /*
                 * Flights 2 and 3: receiver queues x_prime into io_recv->mem_tx
                 * and blocks for the sender's check digest; the underflow hook
                 * exchanges x_prime simultaneously, runs sender check finish,
                 * and exchanges check digests simultaneously.
                 */
                io_recv->set_underflow([this]() {
                    auto &tx_xp = io_recv->mem_tx();
                    std::vector<uint8_t> rx_xp(tx_xp.size());
                    if (exchange(tx_xp.data(), rx_xp.data(), tx_xp.size()) !=
                        0) {
                        throw std::runtime_error(
                            "tinyot: ferret check x_prime exchange failed");
                    }
                    tx_xp.clear();
                    io_send->set_mem_rx(std::move(rx_xp));

                    cot_send->finish_round_end();

                    auto &tx_dig = io_send->mem_tx();
                    std::vector<uint8_t> rx_dig(tx_dig.size());
                    if (exchange(tx_dig.data(), rx_dig.data(),
                                 tx_dig.size()) != 0) {
                        throw std::runtime_error(
                            "tinyot: ferret check digest exchange failed");
                    }
                    tx_dig.clear();
                    io_recv->set_mem_rx(std::move(rx_dig));
                });

                cot_recv->finish_round_end();
                io_recv->set_underflow(nullptr);
                io_send->clear_mem();
                io_recv->clear_mem();
                off += round_n;
            }

            const size_t tail = rem_total % f_chunk;
            lo_send = (tail == 0) ? 0 : (f_chunk - tail);
            lo_recv = lo_send;
        }

        stats.cot_sent += net->total_bytes_sent - s0;
        stats.cot_recv += net->total_bytes_recv - r0;
        stats.cot_sync_rtts += net->sync_rtts - rtt0;
        stats.cot_recv_after_send += net->recv_after_send - ras0;
        stats.cot_recv_calls += net->recv_calls - rc0;
        stats.cot_ferret_refills +=
            (cot_send->rounds_begun_count() + cot_recv->rounds_begun_count()) -
            ref0;
        stats.cot_count += 2 * static_cast<uint64_t>(n);
    }

    /* Bootstrap both Ferret instances in direct mode during session setup. */
    void cots_bootstrap(block *key1, block *mac1)
    {
        if (party == 0) {
            cot_send->rcot(key1, 1);
            cot_recv->rcot(mac1, 1);
        } else {
            cot_recv->rcot(mac1, 1);
            cot_send->rcot(key1, 1);
        }
        flush_ios();
        update_lo_rcot(lo_send, 1, static_cast<size_t>(cot_send->chunk_size()));
        update_lo_rcot(lo_recv, 1, static_cast<size_t>(cot_recv->chunk_size()));
    }

    void cots(block *keys, block *macs, size_t n)
    {
        if (n == 0) {
            return;
        }
        const size_t chunk = static_cast<size_t>(cot_send->chunk_size());
        cots_dual_stream(
            n, chunk, /*use_leftover=*/true,
            [keys](size_t off, const block *src, size_t len) {
                std::memcpy(keys + off, src, len * sizeof(block));
            },
            [macs](size_t off, const block *src, size_t len) {
                std::memcpy(macs + off, src, len * sizeof(block));
            });
    }

    void cots_stream_halves(size_t n, tpc_cot_half_sink_fn sink,
                            void *sink_ctx)
    {
        if (n == 0) {
            return;
        }
        const size_t chunk = static_cast<size_t>(cot_send->chunk_size());
        cots_dual_stream(
            n, chunk, /*use_leftover=*/true,
            [sink, sink_ctx](size_t off, const block *src, size_t len) {
                sink(sink_ctx, 0, off,
                     reinterpret_cast<const tpc_gf128_t *>(src), len);
            },
            [sink, sink_ctx](size_t off, const block *src, size_t len) {
                sink(sink_ctx, 1, off,
                     reinterpret_cast<const tpc_gf128_t *>(src), len);
            });
    }

    template <typename SinkSend, typename SinkRecv>
    void cots_stream_decoupled(size_t n, size_t chunk, SinkSend &&sink_send,
                               SinkRecv &&sink_recv)
    {
        if (n == 0) {
            return;
        }
        const bool use_leftover = (n <= chunk);
        cots_dual_stream(n, chunk, use_leftover,
                         std::forward<SinkSend>(sink_send),
                         std::forward<SinkRecv>(sink_recv));
    }

    /*
     * Rushing-safe equality check of a 128-bit check value t. The raw t is
     * never sent: when a check fails, t depends on the sender's global MAC
     * key, so opening it would let a cheating peer solve for that key.
     * Each party hashes d = SHAKE256(TPC_TAG_CHK_DIG || pid || chk_ctr || t),
     * samples a fresh 16-byte salt, commits to (tag, pid, chk_ctr, role,
     * salt, d) under TPC_TAG_CHK_COM_0 (P0) or TPC_TAG_CHK_COM_1 (P1),
     * exchanges commitments, and opens (salt, d) only after receiving the
     * peer's commitment. The peer's commitment and equality of the digests
     * are verified; equal digests imply equal check values except with
     * negligible probability.
     */
    int compare(block t)
    {
        ZeroGuard g_t{&t, sizeof(t)};
#ifdef TPC_TESTING
        last_check_t = t;
        has_last_check_t = true;
#endif
        const uint64_t ctr = chk_ctr++;
        uint8_t t_bytes[16];
        uint8_t d_me[32];
        uint8_t salt_me[16];
        uint8_t com_me[32];
        uint8_t com_peer[32];
        uint8_t open_me[48];
        uint8_t open_peer[48];
        uint8_t com_exp[32];
        ZeroGuard g_t_bytes{t_bytes, sizeof(t_bytes)};
        ZeroGuard g_d_me{d_me, sizeof(d_me)};
        ZeroGuard g_salt_me{salt_me, sizeof(salt_me)};
        ZeroGuard g_open_me{open_me, sizeof(open_me)};
        ZeroGuard g_open_peer{open_peer, sizeof(open_peer)};

        std::memcpy(t_bytes, &t, 16);
        tinyot_chk_digest(d_me, pid, ctr, t_bytes);
        secure_zero(t_bytes, sizeof(t_bytes));
        secure_zero(&t, sizeof(t));
        prg.random_data_unaligned(salt_me, sizeof(salt_me));
        tinyot_chk_commit(com_me, pid, ctr, static_cast<uint8_t>(party),
                          salt_me, d_me);

        if (exchange(com_me, com_peer, 32) != 0) {
            return -1;
        }

        std::memcpy(open_me, salt_me, 16);
        std::memcpy(open_me + 16, d_me, 32);
        if (exchange(open_me, open_peer, 48) != 0) {
            return -1;
        }

        tinyot_chk_commit(com_exp, pid, ctr,
                          static_cast<uint8_t>(1 - party), open_peer,
                          open_peer + 16);

        if (!ct_memeq(com_exp, com_peer, 32) ||
            !ct_memeq(open_peer + 16, d_me, 32)) {
            return -1;
        }
        return 0;
    }

    int fail()
    {
        aborted = true;
        return -1;
    }

    int triples(size_t n, unsigned sec, tpc_triples_t *out);
};

namespace {

struct Track {
    tpc_tinyot *ctx;
    uint64_t s0, r0, cs0, cr0;
    explicit Track(tpc_tinyot *c)
        : ctx(c), s0(c->net->total_bytes_sent), r0(c->net->total_bytes_recv),
          cs0(c->stats.cot_sent), cr0(c->stats.cot_recv)
    {
    }
    ~Track()
    {
        const uint64_t ds = ctx->net->total_bytes_sent - s0;
        const uint64_t dr = ctx->net->total_bytes_recv - r0;
        ctx->stats.proto_sent += ds - (ctx->stats.cot_sent - cs0);
        ctx->stats.proto_recv += dr - (ctx->stats.cot_recv - cr0);
    }
};

/* Phase timer for triples(), printed to stderr when TPC_TINYOT_PROFILE is set. */
struct PhaseTimer {
    bool on;
    int party;
    std::chrono::steady_clock::time_point t;
    explicit PhaseTimer(int p)
        : on(std::getenv("TPC_TINYOT_PROFILE") != nullptr), party(p),
          t(std::chrono::steady_clock::now())
    {
    }
    void lap(const char *name)
    {
        if (!on) {
            return;
        }
        const auto now = std::chrono::steady_clock::now();
        std::fprintf(stderr, "[tinyot p%d] %-10s %8.1f ms\n", party, name,
                     std::chrono::duration<double, std::milli>(now - t).count());
        t = now;
    }
};

/*
 * One leaky candidate triple: own MACs m[c] (under the peer's Delta) and
 * keys k[c] (on the peer's shares, under the own Delta) of its components
 * c = x, y, z, as delivered by the random COTs. The z key is completed by
 * the derandomisation bit kept in the candidate's meta byte.
 */
struct Rec {
    block m[3];
    block k[3];
};

/* Meta byte per candidate: own share bits and the received z correction. */
constexpr uint8_t kMetaX = 1;
constexpr uint8_t kMetaY = 2;
constexpr uint8_t kMetaZ = 4;
constexpr uint8_t kMetaRZ = 8;   /* lsb of the own z MAC (COT choice bit) */
constexpr uint8_t kMetaDZ = 16;  /* peer's derandomisation bit for k[2] */

inline void prefetch_rec(const Rec *r)
{
    __builtin_prefetch(r, 0, 3);
    __builtin_prefetch(reinterpret_cast<const char *>(r) + 64, 0, 3);
}

/* Little-endian bit writer into a zeroed buffer. */
struct BitWriter {
    uint8_t *p;
    size_t i = 0;
    explicit BitWriter(uint8_t *buf) : p(buf) {}
    void put(uint8_t b)
    {
        p[i >> 3] = static_cast<uint8_t>(p[i >> 3] | (b << (i & 7)));
        i++;
    }
};

/* COTs per draw from the Ferret session. */
constexpr size_t kCotChunk = 1U << 16;
/* Stage-1 buckets prefetched ahead in the bucket-order passes. */
constexpr size_t kBucketAhead = 6;

} // namespace

int tpc_tinyot::triples(size_t n, unsigned sec, tpc_triples_t *out)
{
    const int bsz = tpc_tinyot_bucket_size(sec, n);
    if (bsz < 0) {
        return -1;
    }
    const size_t B = static_cast<size_t>(bsz);
    /* C opened candidates, B n survivors of the sacrifice stage. */
    const size_t C = B;
    const size_t first = B * n;
    const size_t mr = B * first + C;
    /* Candidate indices must stay below 2^31: the reciprocal division
     * used when checking buckets is exact only in that range. */
    if (mr >= (static_cast<size_t>(1) << 31)) {
        return -1;
    }
    PhaseTimer pt(party);
    const block d = delta;

    /*
     * Small batches (<= kCotChunk COTs, <= ~2 MiB of raw candidates) use the
     * one-shot rcot path so leftover COTs from setup are drained as before.
     * Larger batches stream Pass 1 through ReplayFerret without storing the
     * 96-byte candidate records in RAM, then replay the exact same COT stream
     * locally in Pass 2 after the bucket permutation and check weights are
     * fixed.
     */
#ifdef TPC_TESTING
    const bool stream_replay = (!force_non_streaming) && (3 * mr > kCotChunk);
#else
    const bool stream_replay = (3 * mr > kCotChunk);
#endif
    Buf<Rec> rec;
    ReplayFerret::Recording rec_send;
    ReplayFerret::Recording rec_recv;
    Buf<uint8_t> meta = make_buf<uint8_t>(mr);
    const size_t pbytes = (mr + 7) / 8;
    Buf<uint8_t> sendp = make_buf<uint8_t>(pbytes);
    Buf<uint8_t> recvp = make_buf<uint8_t>(pbytes);
    std::memset(sendp.get(), 0, pbytes);

    if (!stream_replay) {
        rec = make_buf<Rec>(mr);
        cots_stream_decoupled(
            3 * mr, kCotChunk,
            [&](size_t off, const block *tk, size_t len) {
                block *kk = &rec[0].k[0];
                for (size_t i = 0; i < len; i++) {
                    const size_t g = off + i;
                    const size_t c = g / 3;
                    const size_t comp = g - 3 * c;
                    kk[6 * c + comp] = tk[i];
                }
            },
            [&](size_t off, const block *tm, size_t len) {
                block *mm = &rec[0].m[0];
                for (size_t i = 0; i < len; i++) {
                    const size_t g = off + i;
                    const size_t c = g / 3;
                    const size_t comp = g - 3 * c;
                    mm[6 * c + comp] = tm[i];
                }
            });
        pt.lap("cot");
        alignas(16) block tile[8];
        alignas(16) block h0[8];
        alignas(16) block h1[8];
        alignas(16) block hr[8];
        ZeroGuard g_tile{tile, sizeof(tile)};
        ZeroGuard g_h0{h0, sizeof(h0)};
        ZeroGuard g_h1{h1, sizeof(h1)};
        ZeroGuard g_hr{hr, sizeof(hr)};
        for (size_t i0 = 0; i0 < mr; i0 += 8) {
            const size_t m = std::min<size_t>(8, mr - i0);
            const Rec *r = rec.get() + i0;
            for (size_t j = 0; j < 8; j++) {
                tile[j] = j < m ? r[j].k[0] : emp::zero_block;
                hr[j] = j < m ? r[j].m[0] : emp::zero_block;
            }
            rot_send.hash_pair<8>(h0, h1, tile);
            rot_recv.hash<8, 1>(hr);
            uint8_t dbyte = 0;
            for (size_t j = 0; j < m; j++) {
                const uint8_t x = emp::getLSB(r[j].m[0]) ? 1 : 0;
                const uint8_t y = emp::getLSB(r[j].m[1]) ? 1 : 0;
                const uint8_t rz = emp::getLSB(r[j].m[2]) ? 1 : 0;
                const uint8_t s0 = emp::getLSB(h0[j]) ? 1 : 0;
                const uint8_t s1 = emp::getLSB(h1[j]) ? 1 : 0;
                const uint8_t t = emp::getLSB(hr[j]) ? 1 : 0;
                dbyte = static_cast<uint8_t>(dbyte | ((s0 ^ s1 ^ y) << j));
                const uint8_t z = static_cast<uint8_t>((x & y) ^ s0 ^ t);
                meta[i0 + j] = static_cast<uint8_t>(x | (y << 1) | (z << 2) |
                                                    (rz << 3));
            }
            sendp[i0 >> 3] = dbyte;
        }
        pt.lap("hash");
    } else {
        /*
         * Stream the two Ferret directions one completely after the other
         * (instance 0 then instance 1) while recording each for Pass 2
         * replay. Sender hashing keeps only 2 bits per candidate (s0 in
         * s0_buf and s0^s1 in sendp); receiver hashing keeps (x, y, t, rz)
         * in meta.
         */
        RecordingGuard g_rec_send(cot_send.get(), 3 * mr);
        RecordingGuard g_rec_recv(cot_recv.get(), 3 * mr);

        Buf<uint8_t> s0_buf = make_buf<uint8_t>(pbytes);
        std::memset(s0_buf.get(), 0, pbytes);

        alignas(16) block tile_k0[8];
        alignas(16) block h0[8];
        alignas(16) block h1[8];
        size_t send_rem = 0;
        size_t send_cnt = 0;
        size_t send_base = 0;

        alignas(16) block rem_m0 = emp::zero_block;
        uint8_t rem_y = 0;
        size_t recv_rem = 0;
        alignas(16) block tile_m0[8];
        alignas(16) block hr[8];
        uint8_t tile_x[8];
        uint8_t tile_y[8];
        uint8_t tile_rz[8];
        size_t recv_cnt = 0;
        size_t recv_base = 0;

        ZeroGuard g_tile_k0{tile_k0, sizeof(tile_k0)};
        ZeroGuard g_h0{h0, sizeof(h0)};
        ZeroGuard g_h1{h1, sizeof(h1)};
        ZeroGuard g_rem_m0{&rem_m0, sizeof(rem_m0)};
        ZeroGuard g_rem_y{&rem_y, sizeof(rem_y)};
        ZeroGuard g_tile_m0{tile_m0, sizeof(tile_m0)};
        ZeroGuard g_hr{hr, sizeof(hr)};
        ZeroGuard g_tile_x{tile_x, sizeof(tile_x)};
        ZeroGuard g_tile_y{tile_y, sizeof(tile_y)};
        ZeroGuard g_tile_rz{tile_rz, sizeof(tile_rz)};

        auto flush_send_tile = [&](size_t m) {
            for (size_t j = m; j < 8; j++) {
                tile_k0[j] = emp::zero_block;
            }
            rot_send.hash_pair<8>(h0, h1, tile_k0);
            uint8_t s0b = 0;
            uint8_t s01b = 0;
            for (size_t j = 0; j < m; j++) {
                const uint8_t s0 = emp::getLSB(h0[j]) ? 1 : 0;
                const uint8_t s1 = emp::getLSB(h1[j]) ? 1 : 0;
                s0b = static_cast<uint8_t>(s0b | (s0 << j));
                s01b = static_cast<uint8_t>(s01b | ((s0 ^ s1) << j));
            }
            s0_buf[send_base >> 3] = s0b;
            sendp[send_base >> 3] = s01b;
            send_base += m;
            send_cnt = 0;
        };

        auto flush_recv_tile = [&](size_t m) {
            for (size_t j = m; j < 8; j++) {
                tile_m0[j] = emp::zero_block;
            }
            std::memcpy(hr, tile_m0, sizeof(hr));
            rot_recv.hash<8, 1>(hr);
            for (size_t j = 0; j < m; j++) {
                const uint8_t t = emp::getLSB(hr[j]) ? 1 : 0;
                meta[recv_base + j] = static_cast<uint8_t>(
                    tile_x[j] | (tile_y[j] << 1) | (t << 2) |
                    (tile_rz[j] << 3));
            }
            recv_base += m;
            recv_cnt = 0;
        };

        auto push_recv_cand = [&](block m0, uint8_t y, uint8_t rz) {
            tile_m0[recv_cnt] = m0;
            tile_x[recv_cnt] = emp::getLSB(m0) ? 1 : 0;
            tile_y[recv_cnt] = y;
            tile_rz[recv_cnt] = rz;
            if (++recv_cnt == 8) {
                flush_recv_tile(8);
            }
        };

        cots_stream_decoupled(
            3 * mr, kCotChunk,
            [&](size_t /*off*/, const block *tk, size_t len) {
                size_t i = 0;
                if (send_rem != 0) {
                    const size_t skip = std::min(len, 3 - send_rem);
                    send_rem = (send_rem + skip) % 3;
                    i += skip;
                }
                while (send_cnt != 0 && len - i >= 3) {
                    tile_k0[send_cnt++] = tk[i];
                    if (send_cnt == 8) {
                        flush_send_tile(8);
                    }
                    i += 3;
                }
                while (send_cnt == 0 && len - i >= 24) {
                    for (size_t j = 0; j < 8; j++) {
                        tile_k0[j] = tk[i + 3 * j];
                    }
                    rot_send.hash_pair<8>(h0, h1, tile_k0);
                    uint8_t s0b = 0;
                    uint8_t s01b = 0;
                    for (size_t j = 0; j < 8; j++) {
                        const uint8_t s0 = emp::getLSB(h0[j]) ? 1 : 0;
                        const uint8_t s1 = emp::getLSB(h1[j]) ? 1 : 0;
                        s0b = static_cast<uint8_t>(s0b | (s0 << j));
                        s01b = static_cast<uint8_t>(s01b | ((s0 ^ s1) << j));
                    }
                    s0_buf[send_base >> 3] = s0b;
                    sendp[send_base >> 3] = s01b;
                    send_base += 8;
                    i += 24;
                }
                while (len - i >= 3) {
                    tile_k0[send_cnt++] = tk[i];
                    if (send_cnt == 8) {
                        flush_send_tile(8);
                    }
                    i += 3;
                }
                if (i < len) {
                    /* First element of a split candidate (comp 0). */
                    tile_k0[send_cnt++] = tk[i];
                    if (send_cnt == 8) {
                        flush_send_tile(8);
                    }
                    send_rem = len - i;
                }
            },
            [&](size_t /*off*/, const block *tm, size_t len) {
                size_t i = 0;
                if (recv_rem != 0) {
                    while (i < len && recv_rem != 0) {
                        if (recv_rem == 1) {
                            rem_y = emp::getLSB(tm[i]) ? 1 : 0;
                            recv_rem = 2;
                        } else {
                            const uint8_t rz = emp::getLSB(tm[i]) ? 1 : 0;
                            push_recv_cand(rem_m0, rem_y, rz);
                            recv_rem = 0;
                        }
                        i++;
                    }
                }
                while (recv_cnt != 0 && len - i >= 3) {
                    push_recv_cand(tm[i], emp::getLSB(tm[i + 1]) ? 1 : 0,
                                   emp::getLSB(tm[i + 2]) ? 1 : 0);
                    i += 3;
                }
                while (recv_cnt == 0 && len - i >= 24) {
                    for (size_t j = 0; j < 8; j++) {
                        hr[j] = tm[i + 3 * j];
                    }
                    rot_recv.hash<8, 1>(hr);
                    for (size_t j = 0; j < 8; j++) {
                        const size_t base = i + 3 * j;
                        const uint8_t x = emp::getLSB(tm[base]) ? 1 : 0;
                        const uint8_t y = emp::getLSB(tm[base + 1]) ? 1 : 0;
                        const uint8_t rz = emp::getLSB(tm[base + 2]) ? 1 : 0;
                        const uint8_t t = emp::getLSB(hr[j]) ? 1 : 0;
                        meta[recv_base + j] = static_cast<uint8_t>(
                            x | (y << 1) | (t << 2) | (rz << 3));
                    }
                    recv_base += 8;
                    i += 24;
                }
                while (len - i >= 3) {
                    push_recv_cand(tm[i], emp::getLSB(tm[i + 1]) ? 1 : 0,
                                   emp::getLSB(tm[i + 2]) ? 1 : 0);
                    i += 3;
                }
                while (i < len) {
                    if (recv_rem == 0) {
                        rem_m0 = tm[i];
                        recv_rem = 1;
                    } else {
                        rem_y = emp::getLSB(tm[i]) ? 1 : 0;
                        recv_rem = 2;
                    }
                    i++;
                }
            });
        if (send_cnt > 0) {
            flush_send_tile(send_cnt);
        }
        if (recv_cnt > 0) {
            flush_recv_tile(recv_cnt);
        }
        for (size_t bi = 0; bi < pbytes; bi++) {
            const size_t c0 = bi << 3;
            const size_t m = std::min<size_t>(8, mr - c0);
            const uint8_t s0b = s0_buf[bi];
            uint8_t ybyte = 0;
            for (size_t j = 0; j < m; j++) {
                const uint8_t v = meta[c0 + j];
                const uint8_t x = static_cast<uint8_t>(v & 1);
                const uint8_t y = static_cast<uint8_t>((v >> 1) & 1);
                const uint8_t t = static_cast<uint8_t>((v >> 2) & 1);
                const uint8_t rz = static_cast<uint8_t>((v >> 3) & 1);
                const uint8_t s0 = static_cast<uint8_t>((s0b >> j) & 1);
                const uint8_t z = static_cast<uint8_t>((x & y) ^ s0 ^ t);
                meta[c0 + j] = static_cast<uint8_t>(
                    x | (y << 1) | (z << 2) | (rz << 3));
                ybyte = static_cast<uint8_t>(ybyte | (y << j));
            }
            sendp[bi] = static_cast<uint8_t>(sendp[bi] ^ ybyte);
        }
        s0_buf.reset();
        rec_send = g_rec_send.finish();
        rec_recv = g_rec_recv.finish();
        pt.lap("cot+hash");
    }
    if (exchange(sendp.get(), recvp.get(), pbytes) != 0) {
        return fail();
    }
    for (size_t k = 0; k < mr; k++) {
        const uint8_t v = meta[k];
        meta[k] = static_cast<uint8_t>(
            v ^ (((v & get_bit(recvp.get(), k)) & 1) << 2));
    }
#ifdef TPC_TESTING
    if (fault == TPC_TINYOT_FAULT_SHARE) {
        meta[fault_index % mr] ^= kMetaZ;
    }
#endif
    /* Authenticate z: derandomise the third COT. */
    std::memset(sendp.get(), 0, pbytes);
    for (size_t k = 0; k < mr; k++) {
        const uint8_t v = meta[k];
        const uint8_t db = static_cast<uint8_t>(((v >> 2) ^ (v >> 3)) & 1);
        sendp[k >> 3] = static_cast<uint8_t>(sendp[k >> 3] | (db << (k & 7)));
    }
    if (exchange(sendp.get(), recvp.get(), pbytes) != 0) {
        return fail();
    }
    for (size_t k = 0; k < mr; k++) {
        meta[k] = static_cast<uint8_t>(meta[k] |
                                       (get_bit(recvp.get(), k) << 4));
    }
#ifdef TPC_TESTING
    const bool has_mac_fault = (fault == TPC_TINYOT_FAULT_MAC);
    const size_t mac_fault_cand = fault_index % mr;
    if (!stream_replay && has_mac_fault) {
        Rec &q = rec[mac_fault_cand];
        q.m[0] = q.m[0] ^ emp::makeBlock(0, 2);
    }
    fault = TPC_TINYOT_FAULT_NONE;
#endif
    sendp.reset();
    recvp.reset();
    pt.lap("derand");

    /* Public random permutation of the candidates. */
    uint8_t seed[16];
    if (coin("tinyot-bucket", seed) != 0) {
        return fail();
    }
    Buf<uint32_t> perm = make_public_buf<uint32_t>(mr);
    {
        WordStream ws(seed);
        for (size_t k = 0; k < mr; k++) {
            perm[k] = static_cast<uint32_t>(k);
        }
        for (size_t k = mr - 1; k > 0; k--) {
            const size_t r = static_cast<size_t>(ws.below(k + 1));
            std::swap(perm[k], perm[r]);
        }
    }
    /*
     * Candidate in position p of stage-1 bucket b; position 0 is kept.
     * Combining bucket j consists of the kept candidates of stage-1
     * buckets jB, ..., jB + B - 1.
     */
    const uint32_t *bucket = perm.get() + C;
    auto cand = [&](size_t b, size_t p) -> size_t {
        return bucket[b * B + p];
    };
    pt.lap("perm");

    /*
     * One round of openings, in this order: the C opened candidates
     * (x, y, z), then per stage-1 bucket the sacrifice differences
     * (x ^ f, y ^ g), then per combining bucket the differences y ^ y'.
     * Share bits come from the meta bytes.
     */
    const size_t n_open = 3 * C;
    const size_t n_sac = 2 * first * (B - 1);
    const size_t n_comb = n * (B - 1);
    const size_t n_all = n_open + n_sac + n_comb;
    const size_t ob = (n_all + 7) / 8;
    Buf<uint8_t> opened = make_public_buf<uint8_t>(ob);
    {
        Buf<uint8_t> sp = make_buf<uint8_t>(ob);
        std::memset(sp.get(), 0, ob);
        BitWriter bw(sp.get());
        for (size_t c = 0; c < C; c++) {
            const uint8_t v = meta[perm[c]];
            bw.put(v & 1);
            bw.put((v >> 1) & 1);
            bw.put((v >> 2) & 1);
        }
        for (size_t b = 0; b < first; b++) {
            if (b + 4 * kBucketAhead < first) {
                for (size_t p = 0; p < B; p++) {
                    __builtin_prefetch(
                        &meta[cand(b + 4 * kBucketAhead, p)], 0, 3);
                }
            }
            const uint8_t vt = meta[cand(b, 0)];
            for (size_t p = 1; p < B; p++) {
                const uint8_t dv =
                    static_cast<uint8_t>(vt ^ meta[cand(b, p)]);
                bw.put(dv & 1);
                bw.put((dv >> 1) & 1);
            }
        }
        for (size_t j = 0; j < n; j++) {
            const uint8_t vt = meta[cand(j * B, 0)];
            for (size_t p = 1; p < B; p++) {
                bw.put(((vt ^ meta[cand(j * B + p, 0)]) >> 1) & 1);
            }
        }
        if (exchange(sp.get(), opened.get(), ob) != 0) {
            return fail();
        }
        for (size_t i = 0; i < ob; i++) {
            opened[i] = static_cast<uint8_t>(opened[i] ^ sp[i]);
        }
    }
    for (size_t c = 0; c < C; c++) {
        const uint8_t a = get_bit(opened.get(), 3 * c);
        const uint8_t b = get_bit(opened.get(), 3 * c + 1);
        const uint8_t cc = get_bit(opened.get(), 3 * c + 2);
        if (cc != (a & b)) {
            return fail();
        }
    }
    pt.lap("open");

    /*
     * For the streaming replay path, invert perm before allocating `out`
     * (and immediately free `perm`) so peak RSS never holds perm,
     * inv_perm, and out simultaneously, while avoiding the pointer-chasing
     * latency of in-place cycle inversion.
     */
    Buf<uint32_t> inv_perm_buf;
    if (stream_replay) {
        inv_perm_buf = make_public_buf<uint32_t>(mr);
        const uint32_t *pp = perm.get();
        uint32_t *ip = inv_perm_buf.get();
        for (size_t i = 0; i < mr; i++) {
            if (i + 32 < mr) {
                __builtin_prefetch(ip + pp[i + 32], 1, 0);
            }
            ip[pp[i]] = static_cast<uint32_t>(i);
        }
        perm.reset();
        pt.lap("invperm");
    }

    if (tpc_abits_alloc(&out->a, n) != 0 || tpc_abits_alloc(&out->b, n) != 0 ||
        tpc_abits_alloc(&out->c, n) != 0) {
        tpc_triples_release(out);
        return -1;
    }
    out->n = n;

    if (coin("tinyot-check", seed) != 0) {
        tpc_triples_release(out);
        return fail();
    }
    block check_val = emp::zero_block;
    if (!stream_replay) {
        auto kz = [&](const Rec &q, uint8_t v) {
            return q.k[2] ^ sel(static_cast<uint8_t>((v >> 4) & 1), d);
        };
        auto zx = [&](const Rec &q, uint8_t v) {
            return q.m[0] ^ q.k[0] ^ sel(static_cast<uint8_t>(v & 1), d);
        };
        auto zy = [&](const Rec &q, uint8_t v) {
            return q.m[1] ^ q.k[1] ^
                   sel(static_cast<uint8_t>((v >> 1) & 1), d);
        };
        auto zz = [&](const Rec &q, uint8_t v) {
            return q.m[2] ^ kz(q, v) ^
                   sel(static_cast<uint8_t>((v >> 2) & 1), d);
        };
        block *amac = reinterpret_cast<block *>(out->a.mac);
        block *akey = reinterpret_cast<block *>(out->a.key);
        block *bmac = reinterpret_cast<block *>(out->b.mac);
        block *bkey = reinterpret_cast<block *>(out->b.key);
        block *cmac = reinterpret_cast<block *>(out->c.mac);
        block *ckey = reinterpret_cast<block *>(out->c.key);
        const uint8_t *op = opened.get();
        LinearCheck lc(seed);
        for (size_t c = 0; c < C; c++) {
            const Rec &q = rec[perm[c]];
            const uint8_t v = meta[perm[c]];
            lc.add(zx(q, v) ^ sel(get_bit(op, 3 * c), d));
            lc.add(zy(q, v) ^ sel(get_bit(op, 3 * c + 1), d));
            lc.add(zz(q, v) ^ sel(get_bit(op, 3 * c + 2), d));
        }
        size_t o = n_open;
        size_t oc = n_open + n_sac;
        uint8_t ab = 0, cb = 0;
        block am = emp::zero_block, ak = am, cm = am, ck = am, ty = am;
        for (size_t b = 0; b < first; b++) {
            if (b + kBucketAhead < first) {
                for (size_t p = 0; p < B; p++) {
                    const size_t q = cand(b + kBucketAhead, p);
                    prefetch_rec(&rec[q]);
                    __builtin_prefetch(&meta[q], 0, 3);
                }
            }
            const size_t ti = cand(b, 0);
            const Rec &t = rec[ti];
            const uint8_t tv = meta[ti];
            const block tx = zx(t, tv);
            const block tyb = zy(t, tv);
            const block tz = zz(t, tv);
            for (size_t p = 1; p < B; p++, o += 2) {
                const size_t qi = cand(b, p);
                const Rec &q = rec[qi];
                const uint8_t qv = meta[qi];
                const uint8_t rho = get_bit(op, o);
                const uint8_t sig = get_bit(op, o + 1);
                const block f = zx(q, qv);
                const block g = zy(q, qv);
                lc.add(tx ^ f ^ sel(rho, d));
                lc.add(tyb ^ g ^ sel(sig, d));
                lc.add(tz ^ zz(q, qv) ^ sel(rho, g) ^ sel(sig, f) ^
                       sel(static_cast<uint8_t>(rho & sig), d));
            }
            const size_t j = b / B;
            const size_t pj = b % B;
            const uint8_t xt = static_cast<uint8_t>(tv & 1);
            const uint8_t zt = static_cast<uint8_t>((tv >> 2) & 1);
            const block mx = t.m[0], kx = t.k[0];
            const block mz = t.m[2], kzt = kz(t, tv);
            if (pj == 0) {
                ab = xt;
                am = mx;
                ak = kx;
                cb = zt;
                cm = mz;
                ck = kzt;
                ty = tyb;
                out->b.bit[j] = static_cast<uint8_t>((tv >> 1) & 1);
                bmac[j] = t.m[1];
                bkey[j] = t.k[1];
            } else {
                const uint8_t dj = get_bit(op, oc++);
                ab ^= xt;
                am = am ^ mx;
                ak = ak ^ kx;
                cb = static_cast<uint8_t>(cb ^ zt ^ (dj & xt));
                cm = cm ^ mz ^ sel(dj, mx);
                ck = ck ^ kzt ^ sel(dj, kx);
                lc.add(ty ^ tyb ^ sel(dj, d));
            }
            if (pj == B - 1) {
                out->a.bit[j] = ab;
                amac[j] = am;
                akey[j] = ak;
                out->c.bit[j] = cb;
                cmac[j] = cm;
                ckey[j] = ck;
            }
        }
        check_val = lc.finish();
        rec.reset();
    } else {
        const uint32_t *inv_perm = inv_perm_buf.get();

        /*
         * Exact unsigned division by d in [2, 256] for all x < 2^31
         * without hardware div instructions: mul = ceil(2^(31+s) / d) with
         * 2^(s-1) < d <= 2^s satisfies mul <= 2^32 and x * mul < 2^63.
         */
        struct FastDiv32 {
            uint64_t mul;
            uint32_t shift;
            uint32_t d;
            explicit FastDiv32(size_t divisor)
                : mul(0), shift(0), d(static_cast<uint32_t>(divisor))
            {
                uint32_t s = 1;
                while ((uint32_t{1} << s) < d) {
                    s++;
                }
                shift = 31U + s;
                mul = ((uint64_t{1} << shift) + d - 1U) / d;
            }
            inline uint32_t div(uint32_t x) const
            {
                return static_cast<uint32_t>(
                    (static_cast<uint64_t>(x) * mul) >> shift);
            }
        };

        const FastDiv32 div_B(B);
        const uint32_t B32 = static_cast<uint32_t>(B);
        const uint32_t C32 = static_cast<uint32_t>(C);
        const uint32_t n_sac_chi32 = static_cast<uint32_t>(3U * (B - 1U));
        const uint32_t stride_b_lc = n_sac_chi32;

        auto base_lc = [&](uint32_t b) -> uint64_t {
            const uint32_t j = div_B.div(b);
            const uint32_t pj = b - j * B32;
            return static_cast<uint64_t>(n_open) +
                   static_cast<uint64_t>(b) * stride_b_lc +
                   static_cast<uint64_t>(j) * (B32 - 1U) +
                   (pj > 0U ? static_cast<uint64_t>(pj - 1U) : 0ULL);
        };

        ReplayFerret::ReplayCursor cur_send;
        ReplayFerret::ReplayCursor cur_recv;
        cur_send.init(cot_send.get(), std::move(rec_send));
        cur_recv.init(cot_recv.get(), std::move(rec_recv));
        emp::LpnTableBlockVec tmp_base;
        LpnVecGuard g_tmp_base{tmp_base};

        ReplayFerret::ReplayCursor *cur_a =
            (party == 0) ? &cur_send : &cur_recv;
        ReplayFerret::ReplayCursor *cur_b =
            (party == 0) ? &cur_recv : &cur_send;

        constexpr size_t kReplayChunk = 1U << 20;
        const size_t replay_chunk = std::min<size_t>(kReplayChunk, 3 * mr);
        Buf<block> tk = make_buf<block>(replay_chunk);
        Buf<block> tm = make_buf<block>(replay_chunk);

        block *amac = reinterpret_cast<block *>(out->a.mac);
        block *akey = reinterpret_cast<block *>(out->a.key);
        block *bmac = reinterpret_cast<block *>(out->b.mac);
        block *bkey = reinterpret_cast<block *>(out->b.key);
        block *cmac = reinterpret_cast<block *>(out->c.mac);
        block *ckey = reinterpret_cast<block *>(out->c.key);
        const uint8_t *op = opened.get();
        emp::AES_KEY chi_aes;
        {
            block seed_blk;
            std::memcpy(&seed_blk, seed, sizeof(seed_blk));
            emp::AES_set_encrypt_key(seed_blk, &chi_aes);
        }
        PairAccum pa;
        block delta_chi = emp::zero_block;
        const size_t n_sac_chi = 3U * (B - 1U);

        constexpr size_t kCandBatch = 32;
        struct CandWork {
            /* 0: open, 1: sacrifice (p > 0), 2: kept pj == 0, 3: kept pj > 0 */
            uint8_t kind;
            uint32_t pos_or_b;
            uint32_t p_or_j;
            uint32_t pj;
            uint16_t chi_off;
        };
        CandWork work[kCandBatch];
        std::vector<block> chi_buf(kCandBatch * 4U * B);

        auto process_batch = [&](size_t c0, size_t count,
                                 const block *tk_b, const block *tm_b) {
            size_t n_chi = 0;
            for (size_t t = 0; t < count; ++t) {
                const uint32_t pos = inv_perm[c0 + t];
                CandWork &w = work[t];
                w.chi_off = static_cast<uint16_t>(n_chi);
                if (pos < C32) {
                    w.kind = 0;
                    w.pos_or_b = pos;
                    const uint64_t base_idx = 3ULL * pos;
                    chi_buf[n_chi++] = emp::makeBlock(0, base_idx);
                    chi_buf[n_chi++] = emp::makeBlock(0, base_idx + 1U);
                    chi_buf[n_chi++] = emp::makeBlock(0, base_idx + 2U);
                } else {
                    const uint32_t rel = pos - C32;
                    const uint32_t b = div_B.div(rel);
                    const uint32_t p = rel - b * B32;
                    if (p > 0U) {
                        w.kind = 1;
                        w.pos_or_b = b;
                        w.p_or_j = p;
                        const uint64_t idx0 = base_lc(b) + 3ULL * (p - 1U);
                        chi_buf[n_chi++] = emp::makeBlock(0, idx0);
                        chi_buf[n_chi++] = emp::makeBlock(0, idx0 + 1U);
                        chi_buf[n_chi++] = emp::makeBlock(0, idx0 + 2U);
                        const size_t o =
                            n_open +
                            2U * (static_cast<size_t>(b) * (B - 1U) +
                                  (p - 1U));
                        __builtin_prefetch(op + (o >> 3), 0, 1);
                    } else {
                        const uint32_t j = div_B.div(b);
                        const uint32_t pj = b - j * B32;
                        w.pos_or_b = b;
                        w.p_or_j = j;
                        w.pj = pj;
                        const uint64_t blc = base_lc(b);
                        for (size_t k = 0; k < n_sac_chi; ++k) {
                            chi_buf[n_chi++] = emp::makeBlock(0, blc + k);
                        }
                        __builtin_prefetch(&amac[j], 1, 0);
                        __builtin_prefetch(&akey[j], 1, 0);
                        __builtin_prefetch(&cmac[j], 1, 0);
                        __builtin_prefetch(&ckey[j], 1, 0);
                        if (pj == 0U) {
                            w.kind = 2;
                            for (uint32_t sp = 1U; sp < B32; ++sp) {
                                chi_buf[n_chi++] = emp::makeBlock(
                                    0, base_lc(b + sp) + n_sac_chi);
                            }
                            __builtin_prefetch(&bmac[j], 1, 0);
                            __builtin_prefetch(&bkey[j], 1, 0);
                        } else {
                            w.kind = 3;
                            chi_buf[n_chi++] =
                                emp::makeBlock(0, blc + n_sac_chi);
                            const size_t oc =
                                n_open + n_sac +
                                static_cast<size_t>(j) * (B - 1U) +
                                (pj - 1U);
                            __builtin_prefetch(op + (oc >> 3), 0, 1);
                        }
                    }
                }
            }

            emp::AES_ecb_encrypt_blks(
                chi_buf.data(), static_cast<int64_t>(n_chi), &chi_aes);

            for (size_t t = 0; t < count; ++t) {
                const size_t c = c0 + t;
                const size_t base = 3U * t;
                const block k0 = tk_b[base];
                const block k1 = tk_b[base + 1U];
                const block k2 = tk_b[base + 2U];
                block m0 = tm_b[base];
                const block m1 = tm_b[base + 1U];
                const block m2 = tm_b[base + 2U];
#ifdef TPC_TESTING
                if (has_mac_fault && c == mac_fault_cand) {
                    m0 = m0 ^ emp::makeBlock(0, 2);
                }
#endif
                const uint8_t v = meta[c];
                const uint8_t x = static_cast<uint8_t>(v & 1);
                const uint8_t y = static_cast<uint8_t>((v >> 1) & 1);
                const uint8_t z = static_cast<uint8_t>((v >> 2) & 1);
                const uint8_t dz = static_cast<uint8_t>((v >> 4) & 1);
                const block kz = k2 ^ sel(dz, d);
                const block zx = m0 ^ k0 ^ sel(x, d);
                const block zy = m1 ^ k1 ^ sel(y, d);
                const block zz = m2 ^ kz ^ sel(z, d);

                const CandWork &w = work[t];
                const block *cb = chi_buf.data() + w.chi_off;
                if (w.kind == 1) {
                    const size_t o =
                        n_open +
                        2U * (static_cast<size_t>(w.pos_or_b) * (B - 1U) +
                              (w.p_or_j - 1U));
                    const uint8_t rho = get_bit(op, o);
                    const uint8_t sig = get_bit(op, o + 1U);
                    pa.add(cb[0], zx ^ sel(rho, d));
                    pa.add(cb[1], zy ^ sel(sig, d));
                    pa.add(cb[2],
                           zz ^ sel(rho, zy) ^ sel(sig, zx) ^
                               sel(static_cast<uint8_t>(rho & sig), d));
                } else if (w.kind == 3) {
                    block cx = emp::zero_block;
                    block cy = emp::zero_block;
                    block cz = emp::zero_block;
                    for (size_t sp = 0; sp + 1 < B; sp++) {
                        cx = cx ^ cb[3 * sp + 0];
                        cy = cy ^ cb[3 * sp + 1];
                        cz = cz ^ cb[3 * sp + 2];
                    }
                    const block cc = cb[n_sac_chi];
                    const size_t j = w.p_or_j;
                    const size_t oc =
                        n_open + n_sac + j * (B - 1U) + (w.pj - 1U);
                    const uint8_t dj = get_bit(op, oc);
                    pa.add(cx, zx);
                    pa.add(cy ^ cc, zy);
                    pa.add(cz, zz);
                    delta_chi = delta_chi ^ sel(dj, cc);
                    out->a.bit[j] ^= x;
                    amac[j] = amac[j] ^ m0;
                    akey[j] = akey[j] ^ k0;
                    out->c.bit[j] ^= static_cast<uint8_t>(z ^ (dj & x));
                    cmac[j] = cmac[j] ^ m2 ^ sel(dj, m0);
                    ckey[j] = ckey[j] ^ kz ^ sel(dj, k0);
                } else if (w.kind == 2) {
                    block cx = emp::zero_block;
                    block cy = emp::zero_block;
                    block cz = emp::zero_block;
                    for (size_t sp = 0; sp + 1 < B; sp++) {
                        cx = cx ^ cb[3 * sp + 0];
                        cy = cy ^ cb[3 * sp + 1];
                        cz = cz ^ cb[3 * sp + 2];
                    }
                    for (size_t sp = 0; sp + 1 < B; sp++) {
                        cy = cy ^ cb[n_sac_chi + sp];
                    }
                    const size_t j = w.p_or_j;
                    pa.add(cx, zx);
                    pa.add(cy, zy);
                    pa.add(cz, zz);
                    out->b.bit[j] = y;
                    bmac[j] = m1;
                    bkey[j] = k1;
                    out->a.bit[j] ^= x;
                    amac[j] = amac[j] ^ m0;
                    akey[j] = akey[j] ^ k0;
                    out->c.bit[j] ^= z;
                    cmac[j] = cmac[j] ^ m2;
                    ckey[j] = ckey[j] ^ kz;
                } else {
                    const size_t pos = w.pos_or_b;
                    pa.add(cb[0], zx ^ sel(get_bit(op, 3 * pos), d));
                    pa.add(cb[1], zy ^ sel(get_bit(op, 3 * pos + 1), d));
                    pa.add(cb[2], zz ^ sel(get_bit(op, 3 * pos + 2), d));
                }
            }
        };

        alignas(16) block rem_k[3] = {emp::zero_block, emp::zero_block,
                                      emp::zero_block};
        alignas(16) block rem_m[3] = {emp::zero_block, emp::zero_block,
                                      emp::zero_block};
        ZeroGuard g_rem_k{rem_k, sizeof(rem_k)};
        ZeroGuard g_rem_m{rem_m, sizeof(rem_m)};
        size_t rem_comp = 0;
        size_t cand_idx = 0;

        for (size_t off = 0; off < 3 * mr; off += replay_chunk) {
            const size_t len = std::min(replay_chunk, 3 * mr - off);
            cur_a->next_n(party == 0 ? tk.get() : tm.get(), len, tmp_base);
            cur_b->next_n(party == 0 ? tm.get() : tk.get(), len, tmp_base);

            size_t i = 0;
            if (rem_comp != 0) {
                while (i < len && rem_comp != 0) {
                    rem_k[rem_comp] = tk[i];
                    rem_m[rem_comp] = tm[i];
                    rem_comp++;
                    i++;
                    if (rem_comp == 3U) {
                        process_batch(cand_idx++, 1U, rem_k, rem_m);
                        rem_comp = 0;
                    }
                }
            }
            const size_t nc = (len - i) / 3;
            const block *tk_c = tk.get() + i;
            const block *tm_c = tm.get() + i;
            for (size_t ci = 0; ci < nc; ci += kCandBatch) {
                const size_t batch = std::min(kCandBatch, nc - ci);
                process_batch(cand_idx + ci, batch, tk_c + 3U * ci,
                              tm_c + 3U * ci);
            }
            cand_idx += nc;
            i += 3 * nc;
            while (i < len) {
                rem_k[rem_comp] = tk[i];
                rem_m[rem_comp] = tm[i];
                rem_comp++;
                i++;
            }
        }
        pa.add(delta_chi, d);
        check_val = pa.finish();
    }
    perm.reset();
    inv_perm_buf.reset();
    meta.reset();
    opened.reset();
    pt.lap("check");
    if (compare(check_val) != 0) {
        tpc_triples_release(out);
        return fail();
    }
    return 0;
}

extern "C" {

int tpc_tinyot_bucket_size(unsigned sec, size_t n)
{
    if (n == 0 || sec == 0 || sec > 128) {
        return -1;
    }
    for (int b = 2; b <= 16; b++) {
        const double bd = static_cast<double>(b);
        if (log2_bucket_failure(bd, static_cast<double>(n), bd) <=
            -static_cast<double>(sec)) {
            return b;
        }
    }
    return -1;
}

tpc_tinyot_t *tpc_tinyot_new_with_pid(int party, tpc_net_t *net,
                                      const uint8_t pid[32])
{
    if ((party != 0 && party != 1) || net == nullptr) {
        return nullptr;
    }
    std::unique_ptr<tpc_tinyot> ctx;
    try {
        ctx = std::make_unique<tpc_tinyot>();
        ctx->party = party;
        ctx->net = net;
        if (pid != nullptr) {
            std::memcpy(ctx->pid, pid, 32);
        }
        ctx->io_0 = std::make_unique<NetChannel>(net);
        ctx->io_1 = std::make_unique<NetChannel>(net);
        ctx->io_send = (party == 0) ? ctx->io_0.get() : ctx->io_1.get();
        ctx->io_recv = (party == 0) ? ctx->io_1.get() : ctx->io_0.get();
#ifdef TPC_TESTING
        ctx->io_0->set_recorder(&ctx->transcript);
        ctx->io_1->set_recorder(&ctx->transcript);
#endif
        const uint64_t s0 = net->total_bytes_sent;
        const uint64_t r0 = net->total_bytes_recv;

        uint8_t root[32];
        if (ctx->coin_bytes("tinyot-session", root, sizeof(root)) != 0) {
            return nullptr;
        }
        if (pid == nullptr) {
            std::memcpy(ctx->pid, root, 32);
        }
        block rb;
        std::memcpy(&rb, root, 16);
        ctx->io_0->set_root(rb);
        ctx->io_1->set_root(rb ^ emp::makeBlock(0, 1));

        /* Instance 0: party 0 sends; instance 1: party 1 sends. */
        const int role0 = party == 0 ? emp::ALICE : emp::BOB;
        const int role1 = party == 1 ? emp::ALICE : emp::BOB;
        const emp::PrimalLPNParameter lpn = ferret_param();
        auto f0 = std::make_unique<ReplayFerret>(
            role0, ctx->io_0.get(), true,
            emp::make_base_ot(kBaseOt, ctx->io_0.get()), lpn);
        auto f1 = std::make_unique<ReplayFerret>(
            role1, ctx->io_1.get(), true,
            emp::make_base_ot(kBaseOt, ctx->io_1.get()), lpn);
        f0->set_sid(ctx->io_0->next_session_id());
        f1->set_sid(ctx->io_1->next_session_id());
        if (party == 0) {
            ctx->cot_send = std::move(f0);
            ctx->cot_recv = std::move(f1);
        } else {
            ctx->cot_send = std::move(f1);
            ctx->cot_recv = std::move(f0);
        }
        bool dbits[128];
        ZeroGuard g_dbits{dbits, sizeof(dbits)};
        ctx->prg.random_bool(dbits, 128);
        dbits[0] = true;
        ctx->cot_send->set_delta(dbits);
        ctx->delta = ctx->cot_send->Delta;

        /* Salts of the hash that turns COTs into random OTs. */
        uint8_t salt[16];
        if (ctx->coin("tinyot-rot", salt) != 0) {
            return nullptr;
        }
        block s0b, s1b;
        std::memcpy(&s0b, salt, 16);
        s1b = s0b ^ emp::makeBlock(0, 1);
        ctx->rot_send.setS(party == 0 ? s0b : s1b);
        ctx->rot_send.set_delta(ctx->delta);
        ctx->rot_recv.setS(party == 0 ? s1b : s0b);

        /* Run both bootstraps now; the output stays buffered in Ferret. */
        block k1, m1;
        ZeroGuard g_k1{&k1, sizeof(k1)};
        ZeroGuard g_m1{&m1, sizeof(m1)};
        ctx->cots_bootstrap(&k1, &m1);
        ctx->io_0->set_buffered(true);
        ctx->io_1->set_buffered(true);
        ctx->stats = tpc_tinyot_stats_t{};
        ctx->stats.setup_sent = net->total_bytes_sent - s0;
        ctx->stats.setup_recv = net->total_bytes_recv - r0;
        return ctx.release();
    } catch (...) {
        if (ctx != nullptr) {
            if (ctx->cot_send != nullptr) {
                ctx->cot_send->wipe_secrets();
            }
            if (ctx->cot_recv != nullptr) {
                ctx->cot_recv->wipe_secrets();
            }
            (void)ctx->cot_send.release();
            (void)ctx->cot_recv.release();
        }
        return nullptr;
    }
}

tpc_tinyot_t *tpc_tinyot_new(int party, tpc_net_t *net)
{
    return tpc_tinyot_new_with_pid(party, net, nullptr);
}

void tpc_tinyot_pid(const tpc_tinyot_t *ctx, uint8_t pid[32])
{
    std::memcpy(pid, ctx->pid, 32);
}

uint64_t tpc_tinyot_next_chk_ctr(tpc_tinyot_t *ctx)
{
    return ctx->chk_ctr++;
}

uint64_t tpc_tinyot_next_coin_ctr(tpc_tinyot_t *ctx)
{
    return ctx->coin_ctr++;
}

void tpc_tinyot_free(tpc_tinyot_t *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    try {
        ctx->flush_ios();
    } catch (...) {
    }
    if (ctx->aborted) {
        /*
         * A correlated-OT extension interrupted by a transport failure
         * cannot be destructed cleanly (emp terminates the process when an
         * unfinished extension is destroyed). Wipe secret buffers before
         * releasing the instances without running their destructors.
         */
        if (ctx->cot_send != nullptr) {
            ctx->cot_send->wipe_secrets();
        }
        if (ctx->cot_recv != nullptr) {
            ctx->cot_recv->wipe_secrets();
        }
        (void)ctx->cot_send.release();
        (void)ctx->cot_recv.release();
    }
    delete ctx;
}

void tpc_tinyot_delta(const tpc_tinyot_t *ctx, tpc_gf128_t *delta)
{
    std::memcpy(delta, &ctx->delta, sizeof(*delta));
}

int tpc_tinyot_abits(tpc_tinyot_t *ctx, size_t n, tpc_abits_t *out)
{
    if (ctx == nullptr || ctx->aborted || out == nullptr) {
        return -1;
    }
    try {
        Track tr(ctx);
        if (tpc_abits_alloc(out, n) != 0) {
            return -1;
        }
        block *mac = reinterpret_cast<block *>(out->mac);
        block *key = reinterpret_cast<block *>(out->key);
        ctx->cots(key, mac, n);
        for (size_t i = 0; i < n; i++) {
            out->bit[i] = emp::getLSB(mac[i]) ? 1 : 0;
        }
        return 0;
    } catch (...) {
        return ctx->fail();
    }
}

int tpc_tinyot_cots_stream_halves(tpc_tinyot_t *ctx, size_t n,
                                  tpc_cot_half_sink_fn sink, void *sink_ctx)
{
    if (ctx == nullptr || ctx->aborted || (n > 0 && sink == nullptr)) {
        return -1;
    }
    if (n == 0) {
        return 0;
    }
    try {
        Track tr(ctx);
        ctx->cots_stream_halves(n, sink, sink_ctx);
        return 0;
    } catch (...) {
        return ctx->fail();
    }
}

int tpc_tinyot_base_rot(tpc_tinyot_t *ctx, size_t n, uint8_t *choice,
                        tpc_gf128_t *k0, tpc_gf128_t *k1,
                        tpc_gf128_t *recv_k)
{
    if (ctx == nullptr || ctx->aborted || n == 0 || choice == nullptr ||
        k0 == nullptr || k1 == nullptr || recv_k == nullptr) {
        return -1;
    }
    try {
        Track tr(ctx);
        ctx->flush_ios();
        NetChannel local_io(ctx->net);
        local_io.set_root(ctx->io_0->next_session_id().value());

        const int64_t m = static_cast<int64_t>(n);
        std::vector<block> s0(static_cast<size_t>(m));
        std::vector<block> s1(static_cast<size_t>(m));
        std::vector<block> r(static_cast<size_t>(m));
        std::unique_ptr<bool[]> u(new bool[static_cast<size_t>(m)]);
        ZeroGuard g_s0{s0.data(), s0.size() * sizeof(block)};
        ZeroGuard g_s1{s1.data(), s1.size() * sizeof(block)};
        ZeroGuard g_r{r.data(), r.size() * sizeof(block)};
        ZeroGuard g_u{u.get(), static_cast<size_t>(m) * sizeof(bool)};

        emp::PRG local_prg;
        local_prg.random_block(s0.data(), m);
        local_prg.random_block(s1.data(), m);
        local_prg.random_bool(u.get(), m);

        std::unique_ptr<emp::OT> ot0 = emp::make_base_ot(kBaseOt, &local_io);
        std::unique_ptr<emp::OT> ot1 = emp::make_base_ot(kBaseOt, &local_io);
        ot0->set_sid(local_io.next_session_id());
        ot1->set_sid(local_io.next_session_id());
        if (ctx->party == 0) {
            ot0->send(s0.data(), s1.data(), m);
            ot1->recv(r.data(), u.get(), m);
        } else {
            ot0->recv(r.data(), u.get(), m);
            ot1->send(s0.data(), s1.data(), m);
        }
        local_io.flush();

        for (size_t i = 0; i < n; i++) {
            choice[i] = u[i] ? 1U : 0U;
            std::memcpy(&k0[i], &s0[i], sizeof(tpc_gf128_t));
            std::memcpy(&k1[i], &s1[i], sizeof(tpc_gf128_t));
            std::memcpy(&recv_k[i], &r[i], sizeof(tpc_gf128_t));
        }
        return 0;
    } catch (...) {
        return ctx->fail();
    }
}

int tpc_tinyot_triples(tpc_tinyot_t *ctx, size_t n, unsigned sec,
                       tpc_triples_t *out)
{
    if (ctx == nullptr || ctx->aborted || out == nullptr) {
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    try {
        Track tr(ctx);
        return ctx->triples(n, sec, out);
    } catch (...) {
        return ctx->fail();
    }
}

int tpc_tinyot_open(tpc_tinyot_t *ctx, const tpc_abits_t *x, uint8_t *out)
{
    if (ctx == nullptr || ctx->aborted || x == nullptr || out == nullptr) {
        return -1;
    }
    try {
        Track tr(ctx);
        const size_t n = x->n;
        const size_t nb = (n + 7) / 8;
        std::vector<uint8_t> sp(nb), rp(nb);
        pack_bits(sp.data(), x->bit, n);
        if (ctx->exchange(sp.data(), rp.data(), nb) != 0) {
            return ctx->fail();
        }
        const block *mac = reinterpret_cast<const block *>(x->mac);
        const block *key = reinterpret_cast<const block *>(x->key);
        ctx->pending.reserve(ctx->pending.size() + n);
        for (size_t i = 0; i < n; i++) {
            const uint8_t peer = get_bit(rp.data(), i);
            out[i] = static_cast<uint8_t>(x->bit[i] ^ peer);
            /* Z_i(v) ^ v * Delta_i with v the opened value. */
            ctx->pending.push_back(mac[i] ^ key[i] ^ sel(peer, ctx->delta));
        }
        return 0;
    } catch (...) {
        return ctx->fail();
    }
}

int tpc_tinyot_check(tpc_tinyot_t *ctx)
{
    if (ctx == nullptr || ctx->aborted) {
        return -1;
    }
    try {
        struct VecWipeGuard {
            std::vector<block> &v;
            ~VecWipeGuard() { wipe_vec(v); }
        };
        Track tr(ctx);
        std::vector<block> batch;
        VecWipeGuard g_batch{batch};
        /* Freeze pending openings before the first flight of the coin so
         * openings appended by another lane during the coin flights are
         * deferred to a later check under a fresh coin. */
        batch.swap(ctx->pending);
        uint8_t seed[16];
        if (ctx->coin("tinyot-open", seed) != 0) {
            return ctx->fail();
        }
        LinearCheck lc(seed);
        for (const block &b : batch) {
            lc.add(b);
        }
        wipe_vec(batch);
        if (ctx->compare(lc.finish()) != 0) {
            return ctx->fail();
        }
        return 0;
    } catch (...) {
        return ctx->fail();
    }
}

size_t tpc_tinyot_pending_count(const tpc_tinyot_t *ctx)
{
    return (ctx == nullptr) ? 0U : ctx->pending.size();
}

void tpc_tinyot_get_stats(const tpc_tinyot_t *ctx, tpc_tinyot_stats_t *out)
{
    *out = ctx->stats;
}

void tpc_tinyot_reset_stats(tpc_tinyot_t *ctx)
{
    const uint64_t s = ctx->stats.setup_sent;
    const uint64_t r = ctx->stats.setup_recv;
    ctx->stats = tpc_tinyot_stats_t{};
    ctx->stats.setup_sent = s;
    ctx->stats.setup_recv = r;
}

int tpc_abits_alloc(tpc_abits_t *x, size_t n)
{
    std::memset(x, 0, sizeof(*x));
    x->bit = static_cast<uint8_t *>(alloc_abits_buf(n ? n : 1));
    x->mac = static_cast<tpc_gf128_t *>(alloc_abits_buf(n * 16));
    x->key = static_cast<tpc_gf128_t *>(alloc_abits_buf(n * 16));
    if (x->bit == nullptr || x->mac == nullptr || x->key == nullptr) {
        tpc_abits_release(x);
        return -1;
    }
    x->n = n;
    return 0;
}

void tpc_abits_release(tpc_abits_t *x)
{
    if (x == nullptr) {
        return;
    }
    free_abits_buf(x->bit);
    free_abits_buf(x->mac);
    free_abits_buf(x->key);
    std::memset(x, 0, sizeof(*x));
}

void tpc_triples_release(tpc_triples_t *t)
{
    if (t == nullptr) {
        return;
    }
    tpc_abits_release(&t->a);
    tpc_abits_release(&t->b);
    tpc_abits_release(&t->c);
    t->n = 0;
}

void tpc_abits_discard_range(tpc_abits_t *x, size_t start, size_t end)
{
    if (x == nullptr || end <= start) {
        return;
    }
    if (end > x->n) {
        end = x->n;
    }
    discard_abits_buf_range(x->bit, start, end);
    discard_abits_buf_range(x->mac, start * 16, end * 16);
    discard_abits_buf_range(x->key, start * 16, end * 16);
}

void tpc_triples_discard_range(tpc_triples_t *t, size_t start, size_t end)
{
    if (t == nullptr || end <= start) {
        return;
    }
    if (end > t->n) {
        end = t->n;
    }
    tpc_abits_discard_range(&t->a, start, end);
    tpc_abits_discard_range(&t->b, start, end);
    tpc_abits_discard_range(&t->c, start, end);
}

#ifdef TPC_TESTING
void tpc_tinyot_inject_fault(tpc_tinyot_t *ctx, tpc_tinyot_fault_t kind,
                             size_t index)
{
    ctx->fault = kind;
    ctx->fault_index = index;
}

int tpc_test_tinyot_last_check_value(const tpc_tinyot_t *ctx, uint8_t out[16])
{
    if (ctx == nullptr || out == nullptr || !ctx->has_last_check_t) {
        return 0;
    }
    std::memcpy(out, &ctx->last_check_t, 16);
    return 1;
}

void tpc_test_tinyot_last_coin_share(const tpc_tinyot_t *ctx,
                                     uint8_t mine[32], uint64_t *ctr)
{
    if (ctx == nullptr || mine == nullptr || ctr == nullptr) {
        return;
    }
    std::memcpy(mine, ctx->last_coin_mine, 32);
    *ctr = ctx->last_coin_ctr;
}

void tpc_test_tinyot_open_chi(const uint8_t pid[32], uint64_t ctr,
                              const uint8_t xored[32], size_t n,
                              uint8_t *chi_out)
{
    uint8_t seed[16];
    tinyot_coin_expand(seed, sizeof(seed), pid, ctr, xored, "tinyot-open");
    emp::PRG prg(seed);
    size_t done = 0;
    while (done < n) {
        const size_t len = std::min(kChunk, n - done);
        std::vector<block> tmp(len);
        prg.random_block(tmp.data(), static_cast<int64_t>(len));
        std::memcpy(chi_out + 16 * done, tmp.data(), 16 * len);
        done += len;
    }
}

void tpc_test_tinyot_coin_commit(uint8_t out[32], const uint8_t pid[32],
                                 uint64_t ctr, const uint8_t share[32])
{
    tinyot_coin_commit(out, pid, ctr, share);
}

void tpc_test_tinyot_coin_expand(uint8_t *out, size_t outlen,
                                 const uint8_t pid[32], uint64_t ctr,
                                 const uint8_t xored[32],
                                 const char *label)
{
    tinyot_coin_expand(out, outlen, pid, ctr, xored, label);
}

void tpc_test_tinyot_chk_digest(uint8_t out[32], const uint8_t pid[32],
                                uint64_t ctr, const uint8_t t_le[16])
{
    tinyot_chk_digest(out, pid, ctr, t_le);
}

void tpc_test_tinyot_chk_commit(uint8_t out[32], const uint8_t pid[32],
                                uint64_t ctr, uint8_t party,
                                const uint8_t salt[16],
                                const uint8_t dig[32])
{
    tinyot_chk_commit(out, pid, ctr, party, salt, dig);
}

struct tpc_test_tinyot_snap {
    ReplayFerret::TestSnap send_snap;
    ReplayFerret::TestSnap recv_snap;
    size_t lo_send = 0;
    size_t lo_recv = 0;
    emp::MITCCRH<> rot_send;
    emp::MITCCRH<> rot_recv;
    block prg_seed = emp::zero_block;
    uint64_t prg_pos = 0;
    uint64_t chk_ctr = 0;
    uint64_t coin_ctr = 0;
    block io_root = emp::zero_block;
    tpc_tinyot_stats_t stats{};

    ~tpc_test_tinyot_snap()
    {
        secure_zero(&prg_seed, sizeof(prg_seed));
        secure_zero(&rot_send, sizeof(rot_send));
        secure_zero(&rot_recv, sizeof(rot_recv));
    }
};

void tpc_test_tinyot_set_force_non_streaming(tpc_tinyot_t *ctx, int on)
{
    if (ctx != nullptr) {
        ctx->force_non_streaming = (on != 0);
    }
}

tpc_test_tinyot_snap_t *tpc_test_tinyot_snapshot(tpc_tinyot_t *ctx)
{
    if (ctx == nullptr) {
        return nullptr;
    }
    try {
        ctx->flush_ios();
        auto snap = std::make_unique<tpc_test_tinyot_snap>();
        std::memcpy(&snap->io_root, ctx->pid, 16);
        snap->io_root =
            snap->io_root ^ emp::makeBlock(0x534E4150544F5431ULL, 1ULL);

        /* Rebind to clean IOChannels with deterministic FS roots and reset
         * both LPN PRGs to their own keys so snapshot/restore reproduces the
         * exact post-setup state on both parties. */
        ctx->io_0 = std::make_unique<NetChannel>(ctx->net);
        ctx->io_1 = std::make_unique<NetChannel>(ctx->net);
        ctx->io_0->set_root(snap->io_root);
        ctx->io_1->set_root(snap->io_root ^ emp::makeBlock(0, 1));
        ctx->io_0->enable_fs(ctx->party == 0);
        ctx->io_1->enable_fs(ctx->party == 1);
        ctx->io_0->set_buffered(true);
        ctx->io_1->set_buffered(true);
        ctx->io_0->set_recorder(&ctx->transcript);
        ctx->io_1->set_recorder(&ctx->transcript);
        ctx->io_send = (ctx->party == 0) ? ctx->io_0.get() : ctx->io_1.get();
        ctx->io_recv = (ctx->party == 0) ? ctx->io_1.get() : ctx->io_0.get();
        ctx->cot_send->rebind_io(ctx->io_send);
        ctx->cot_recv->rebind_io(ctx->io_recv);
        ctx->cot_send->reset_lpn_to_key();
        ctx->cot_recv->reset_lpn_to_key();

        ctx->cot_send->capture_test_snap(snap->send_snap);
        ctx->cot_recv->capture_test_snap(snap->recv_snap);
        snap->lo_send = ctx->lo_send;
        snap->lo_recv = ctx->lo_recv;
        snap->rot_send = ctx->rot_send;
        snap->rot_recv = ctx->rot_recv;
        snap->prg_seed = ctx->prg.seed();
        snap->prg_pos = ctx->prg.position();
        snap->chk_ctr = ctx->chk_ctr;
        snap->coin_ctr = ctx->coin_ctr;
        snap->stats = ctx->stats;
        return snap.release();
    } catch (...) {
        return nullptr;
    }
}

void tpc_test_tinyot_restore(tpc_tinyot_t *ctx,
                             const tpc_test_tinyot_snap_t *snap)
{
    if (ctx == nullptr || snap == nullptr) {
        return;
    }
    try {
        ctx->flush_ios();
    } catch (...) {
    }
    ctx->io_0 = std::make_unique<NetChannel>(ctx->net);
    ctx->io_1 = std::make_unique<NetChannel>(ctx->net);
    ctx->io_0->set_root(snap->io_root);
    ctx->io_1->set_root(snap->io_root ^ emp::makeBlock(0, 1));
    ctx->io_0->enable_fs(ctx->party == 0);
    ctx->io_1->enable_fs(ctx->party == 1);
    ctx->io_0->set_buffered(true);
    ctx->io_1->set_buffered(true);
    ctx->io_0->set_recorder(&ctx->transcript);
    ctx->io_1->set_recorder(&ctx->transcript);
    ctx->io_send = (ctx->party == 0) ? ctx->io_0.get() : ctx->io_1.get();
    ctx->io_recv = (ctx->party == 0) ? ctx->io_1.get() : ctx->io_0.get();
    ctx->cot_send->rebind_io(ctx->io_send);
    ctx->cot_recv->rebind_io(ctx->io_recv);
    ctx->cot_send->restore_test_snap(snap->send_snap);
    ctx->cot_recv->restore_test_snap(snap->recv_snap);
    ctx->lo_send = snap->lo_send;
    ctx->lo_recv = snap->lo_recv;
    ctx->rot_send = snap->rot_send;
    ctx->rot_recv = snap->rot_recv;
    ctx->prg.reseed(&snap->prg_seed);
    ctx->prg.seek(snap->prg_pos);
    ctx->chk_ctr = snap->chk_ctr;
    ctx->coin_ctr = snap->coin_ctr;
    ctx->stats = snap->stats;
    ctx->aborted = false;
    wipe_vec(ctx->pending);
}

void tpc_test_tinyot_snapshot_free(tpc_test_tinyot_snap_t *snap)
{
    delete snap;
}

void tpc_test_tinyot_transcript_begin(tpc_tinyot_t *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    ctx->flush_ios();
    ctx->transcript.start(ctx->cot_send->rounds_begun_count(),
                          ctx->cot_recv->rounds_begun_count(),
                          ctx->io_0->rounds + ctx->io_1->rounds);
}

void tpc_test_tinyot_transcript_end(tpc_tinyot_t *ctx,
                                    tpc_test_tinyot_transcript_t *out)
{
    if (ctx == nullptr || out == nullptr) {
        return;
    }
    ctx->flush_ios();
    const block fs0 =
        ctx->io_0->fs_enabled() ? ctx->io_0->get_digest() : emp::zero_block;
    const block fs1 =
        ctx->io_1->fs_enabled() ? ctx->io_1->get_digest() : emp::zero_block;
    ctx->transcript.finish(out, fs0 ^ fs1,
                           ctx->io_0->rounds + ctx->io_1->rounds,
                           ctx->cot_send->rounds_begun_count(),
                           ctx->cot_recv->rounds_begun_count());
}

int tpc_test_tinyot_lpn_kernels(void)
{
    try {
        auto blk_eq = [](const block &a, const block &b) -> bool {
            return std::memcmp(&a, &b, sizeof(block)) == 0;
        };
        auto check_prg_match = [&](emp::PRG &a, emp::PRG &b,
                                   const char *label) -> bool {
            if (a.position() != b.position()) {
                std::fprintf(stderr,
                             "lpn_kernels: %s PRG position mismatch "
                             "(%llu vs %llu)\n",
                             label,
                             static_cast<unsigned long long>(a.position()),
                             static_cast<unsigned long long>(b.position()));
                return false;
            }
            block na, nb;
            a.random_block(&na, 1);
            b.random_block(&nb, 1);
            if (!blk_eq(na, nb)) {
                std::fprintf(stderr,
                             "lpn_kernels: %s next PRG block mismatch\n",
                             label);
                return false;
            }
            return true;
        };

        const block master_seed =
            emp::makeBlock(0x4C504E5445535431ULL, 0x9E3779B97F4A7C15ULL);
        emp::PRG input_prg(&master_seed);

        const size_t table_ks[] = {64U, 1024U, static_cast<size_t>(1) << 19};
        const int64_t small_lens[] = {
            0,   1,   2,   3,   4,   5,   7,   15,  31,  32,  33,  63,  64,
            65,  255, 256, 257, 259, 260, 261, 511, 512, 515, 2048, 4096};
        const int64_t large_lens[] = {1,   3,    7,    33,   255, 256,
                                      257, 261,  2048, 4096, 8192};
        const uint64_t seek_offs[] = {0ULL, 1ULL, 17ULL, 10240ULL * 37ULL};
        const size_t out_offs[] = {0U, 1U, 3U, 7U};
        constexpr size_t kGuardTail = 8U;

        for (size_t ki = 0; ki < sizeof(table_ks) / sizeof(table_ks[0]);
             ++ki) {
            const size_t k = table_ks[ki];
            const uint32_t mask = static_cast<uint32_t>(k - 1U);
            const size_t pre_off =
                static_cast<size_t>(emp::kConsistCheckCotNum) + ki;
            std::vector<block> pre_buf(pre_off + k);
            input_prg.random_block(pre_buf.data(),
                                   static_cast<int64_t>(pre_buf.size()));
            const block *pre = pre_buf.data() + pre_off;
            std::vector<uint64_t> pre_lsb;
            build_pre_lsb(pre_lsb, pre, k);

            emp::Lpn<emp::AuthValueFerret, kLpnD> ref_lpn(
                static_cast<int>(k));
            const int64_t *lens =
                (k <= 1024U) ? small_lens : large_lens;
            const size_t nlens =
                (k <= 1024U)
                    ? (sizeof(small_lens) / sizeof(small_lens[0]))
                    : (sizeof(large_lens) / sizeof(large_lens[0]));

            for (size_t li = 0; li < nlens; ++li) {
                const int64_t len = lens[li];
                const uint64_t seek_off =
                    seek_offs[(ki + li) %
                              (sizeof(seek_offs) / sizeof(seek_offs[0]))];
                const size_t out_off =
                    out_offs[(ki + li) %
                             (sizeof(out_offs) / sizeof(out_offs[0]))];
                const size_t total =
                    out_off + static_cast<size_t>(len) + kGuardTail;

                std::vector<block> init(total);
                input_prg.random_block(init.data(),
                                       static_cast<int64_t>(total));
                block lpn_seed;
                input_prg.random_block(&lpn_seed, 1);

                /* Reference output from emp::Lpn::compute_slice. */
                std::vector<block> ref_out = init;
                emp::PRG prg_ref(&lpn_seed);
                prg_ref.seek(seek_off);
                ref_lpn.compute_slice(
                    prg_ref,
                    reinterpret_cast<emp::AuthValueFerret *>(ref_out.data() +
                                                             out_off),
                    reinterpret_cast<const emp::AuthValueFerret *>(pre), len);

                /* 1. Full slice kernel. */
                {
                    std::vector<block> got = init;
                    emp::PRG prg_got(&lpn_seed);
                    prg_got.seek(seek_off);
                    lpn_f2_full_slice(prg_got, got.data() + out_off, pre, len,
                                      mask);
                    for (size_t idx = 0; idx < total; ++idx) {
                        if (!blk_eq(got[idx], ref_out[idx])) {
                            std::fprintf(
                                stderr,
                                "lpn_kernels: full mismatch (k=%zu len=%lld "
                                "seek=%llu out_off=%zu idx=%zu)\n",
                                k, static_cast<long long>(len),
                                static_cast<unsigned long long>(seek_off),
                                out_off, idx);
                            return -1;
                        }
                    }
                    emp::PRG prg_ref_chk = prg_ref;
                    if (!check_prg_match(prg_got, prg_ref_chk, "full")) {
                        return -1;
                    }
                }

                /* 2. Sparse stride-3 sender and receiver kernels, all 3 phases. */
                for (uint32_t phase = 0U; phase < 3U; ++phase) {
                    {
                        std::vector<block> got = init;
                        emp::PRG prg_got(&lpn_seed);
                        prg_got.seek(seek_off);
                        lpn_f2_send_stride3_slice(prg_got,
                                                  got.data() + out_off, pre,
                                                  len, mask, phase);
                        for (size_t idx = 0; idx < total; ++idx) {
                            const bool in_slice =
                                (idx >= out_off &&
                                 idx < out_off + static_cast<size_t>(len));
                            const size_t rel = in_slice ? (idx - out_off) : 0U;
                            const bool is_comp0 =
                                in_slice &&
                                ((phase + static_cast<uint32_t>(rel)) % 3U ==
                                 0U);
                            const block &exp =
                                is_comp0 ? ref_out[idx] : init[idx];
                            if (!blk_eq(got[idx], exp)) {
                                std::fprintf(
                                    stderr,
                                    "lpn_kernels: send_stride3 mismatch "
                                    "(k=%zu len=%lld phase=%u idx=%zu)\n",
                                    k, static_cast<long long>(len), phase,
                                    idx);
                                return -1;
                            }
                        }
                        emp::PRG prg_ref_chk = prg_ref;
                        if (!check_prg_match(prg_got, prg_ref_chk,
                                             "send_stride3")) {
                            return -1;
                        }
                    }

                    {
                        std::vector<block> got = init;
                        emp::PRG prg_got(&lpn_seed);
                        prg_got.seek(seek_off);
                        lpn_f2_recv_stride3_slice(prg_got,
                                                  got.data() + out_off, pre,
                                                  pre_lsb.data(), len, mask,
                                                  phase);
                        for (size_t idx = 0; idx < total; ++idx) {
                            const bool in_slice =
                                (idx >= out_off &&
                                 idx < out_off + static_cast<size_t>(len));
                            if (!in_slice) {
                                if (!blk_eq(got[idx], init[idx])) {
                                    std::fprintf(
                                        stderr,
                                        "lpn_kernels: recv_stride3 guard "
                                        "corrupted (k=%zu len=%lld phase=%u "
                                        "idx=%zu)\n",
                                        k, static_cast<long long>(len), phase,
                                        idx);
                                    return -1;
                                }
                                continue;
                            }
                            const size_t rel = idx - out_off;
                            if ((phase + static_cast<uint32_t>(rel)) % 3U ==
                                0U) {
                                if (!blk_eq(got[idx], ref_out[idx])) {
                                    std::fprintf(
                                        stderr,
                                        "lpn_kernels: recv_stride3 comp0 "
                                        "mismatch (k=%zu len=%lld phase=%u "
                                        "rel=%zu)\n",
                                        k, static_cast<long long>(len), phase,
                                        rel);
                                    return -1;
                                }
                            } else {
                                const block exp = emp::makeBlock(
                                    0, emp::getLSB(ref_out[idx]) ? 1ULL
                                                                 : 0ULL);
                                if (!blk_eq(got[idx], exp)) {
                                    std::fprintf(
                                        stderr,
                                        "lpn_kernels: recv_stride3 lsb "
                                        "mismatch (k=%zu len=%lld phase=%u "
                                        "rel=%zu)\n",
                                        k, static_cast<long long>(len), phase,
                                        rel);
                                    return -1;
                                }
                            }
                        }
                        emp::PRG prg_ref_chk = prg_ref;
                        if (!check_prg_match(prg_got, prg_ref_chk,
                                             "recv_stride3")) {
                            return -1;
                        }
                    }
                }
            }

            /* 3. Multi-slice sequential continuity on a single advancing PRG. */
            if (k == (static_cast<size_t>(1) << 19)) {
                const int64_t seq_lens[] = {4096, 257, 4096, 5, 8192};
                block seq_seed;
                input_prg.random_block(&seq_seed, 1);
                emp::PRG prg_ref(&seq_seed);
                emp::PRG prg_full(&seq_seed);
                emp::PRG prg_send(&seq_seed);
                emp::PRG prg_recv(&seq_seed);
                uint32_t phase = 1U;
                for (int64_t slen : seq_lens) {
                    std::vector<block> init(static_cast<size_t>(slen));
                    input_prg.random_block(init.data(), slen);
                    std::vector<block> ref_s = init;
                    std::vector<block> full_s = init;
                    std::vector<block> send_s = init;
                    std::vector<block> recv_s = init;

                    ref_lpn.compute_slice(
                        prg_ref,
                        reinterpret_cast<emp::AuthValueFerret *>(ref_s.data()),
                        reinterpret_cast<const emp::AuthValueFerret *>(pre),
                        slen);
                    lpn_f2_full_slice(prg_full, full_s.data(), pre, slen, mask);
                    lpn_f2_send_stride3_slice(prg_send, send_s.data(), pre,
                                              slen, mask, phase);
                    lpn_f2_recv_stride3_slice(prg_recv, recv_s.data(), pre,
                                              pre_lsb.data(), slen, mask,
                                              phase);
                    for (int64_t i = 0; i < slen; ++i) {
                        const size_t u = static_cast<size_t>(i);
                        if (!blk_eq(full_s[u], ref_s[u])) {
                            std::fprintf(
                                stderr,
                                "lpn_kernels: sequential full mismatch "
                                "(len=%lld i=%lld)\n",
                                static_cast<long long>(slen),
                                static_cast<long long>(i));
                            return -1;
                        }
                        if ((phase + static_cast<uint32_t>(i)) % 3U == 0U) {
                            if (!blk_eq(send_s[u], ref_s[u]) ||
                                !blk_eq(recv_s[u], ref_s[u])) {
                                std::fprintf(
                                    stderr,
                                    "lpn_kernels: sequential stride3 comp0 "
                                    "mismatch (len=%lld i=%lld)\n",
                                    static_cast<long long>(slen),
                                    static_cast<long long>(i));
                                return -1;
                            }
                        } else {
                            const block exp_lsb = emp::makeBlock(
                                0, emp::getLSB(ref_s[u]) ? 1ULL : 0ULL);
                            if (!blk_eq(send_s[u], init[u]) ||
                                !blk_eq(recv_s[u], exp_lsb)) {
                                std::fprintf(
                                    stderr,
                                    "lpn_kernels: sequential stride3 comp1/2 "
                                    "mismatch (len=%lld i=%lld)\n",
                                    static_cast<long long>(slen),
                                    static_cast<long long>(i));
                                return -1;
                            }
                        }
                    }
                    phase = static_cast<uint32_t>(
                        (phase + static_cast<uint32_t>(slen)) % 3U);
                }
                emp::PRG r1 = prg_ref;
                emp::PRG r2 = prg_ref;
                emp::PRG r3 = prg_ref;
                if (!check_prg_match(prg_full, r1, "seq_full") ||
                    !check_prg_match(prg_send, r2, "seq_send") ||
                    !check_prg_match(prg_recv, r3, "seq_recv")) {
                    return -1;
                }
            }
        }
        return 0;
    } catch (...) {
        return -1;
    }
}
#endif /* TPC_TESTING */

} /* extern "C" */
