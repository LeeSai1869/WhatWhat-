// SHA-256 block compression shared with a host-side correctness check.
#ifdef __METAL_VERSION__
#include <metal_stdlib>
using namespace metal;
#define SHA_CONSTANT constant
#define SHA_THREAD thread
#define SHA_DEVICE device
#define SHA_INPUT constant
#else
#include <cstdint>
using uint = std::uint32_t;
#define SHA_CONSTANT static constexpr
#define SHA_THREAD
#define SHA_DEVICE
#define SHA_INPUT
#endif

SHA_CONSTANT uint round_constant[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint rotate_right(uint value, unsigned bits)
{
    return (value >> bits) | (value << (32 - bits));
}

static uint swap_bytes(uint value);
static bool meets_target(const SHA_THREAD uint digest[8], const SHA_THREAD uint target[8]);

struct ShaWorking {
    uint a, b, c, d, e, f, g, h;
};

static uint round_t1(const SHA_THREAD ShaWorking &work, uint word, uint constant_word)
{
    uint s1 = rotate_right(work.e, 6) ^ rotate_right(work.e, 11) ^ rotate_right(work.e, 25);
    uint choice = (work.e & work.f) ^ (~work.e & work.g);
    return work.h + s1 + choice + constant_word + word;
}

static void finish_round(SHA_THREAD ShaWorking &work, uint t1)
{
    uint s0 = rotate_right(work.a, 2) ^ rotate_right(work.a, 13) ^ rotate_right(work.a, 22);
    uint majority = (work.a & work.b) ^ (work.a & work.c) ^ (work.b & work.c);
    work = ShaWorking{t1 + s0 + majority, work.a, work.b, work.c,
                      work.d + t1, work.e, work.f, work.g};
}

template <bool Early, uint Start = 0>
static bool compress(SHA_THREAD uint state[8], const SHA_THREAD uint words[64],
                     const SHA_THREAD uint *target, const SHA_THREAD uint *prepared = nullptr)
{
    const SHA_THREAD uint *start = Start == 0 ? state : prepared;
    ShaWorking work{start[0], start[1], start[2], start[3],
                    start[4], start[5], start[6], start[7]};
    for (uint i = Start; i < (Early ? 60u : 64u); ++i)
        finish_round(work, round_t1(work, words[i], round_constant[i]));

    if (Early) {
        // The new e becomes final word 8 after round 61, and word 7 after round 62.
        uint t1 = round_t1(work, words[60], round_constant[60]);
        uint leading = swap_bytes(state[7] + work.d + t1);
        if (leading != target[7])
            return leading < target[7];
        finish_round(work, t1);

        t1 = round_t1(work, words[61], round_constant[61]);
        uint next = swap_bytes(state[6] + work.d + t1);
        if (next != target[6])
            return next < target[6];
        finish_round(work, t1);
        for (uint i = 62; i < 64; ++i)
            finish_round(work, round_t1(work, words[i], round_constant[i]));
    }

    state[0] += work.a; state[1] += work.b; state[2] += work.c; state[3] += work.d;
    state[4] += work.e; state[5] += work.f; state[6] += work.g; state[7] += work.h;
    return !Early || meets_target(state, target);
}

static void expand(SHA_THREAD uint words[64])
{
    for (uint i = 16; i < 64; ++i) {
        uint x = words[i - 15], y = words[i - 2];
        uint s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
        uint s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
}

static uint swap_bytes(uint value)
{
    return (value >> 24) | ((value >> 8) & 0xff00)
         | ((value << 8) & 0xff0000) | (value << 24);
}

static bool digest_nonce(const SHA_THREAD uint job[11], uint nonce, SHA_THREAD uint digest[8],
                         const SHA_THREAD uint *target = nullptr, const SHA_THREAD uint *prepared = nullptr)
{
    uint words[64];
    uint state[8];
    for (uint i = 0; i < 8; ++i)
        state[i] = job[i];

    for (uint i = 0; i < 16; ++i)
        words[i] = 0;
    for (uint i = 0; i < 3; ++i)
        words[i] = job[8 + i];
    words[3] = swap_bytes(nonce);
    words[4] = 0x80000000;
    words[15] = 640;
    expand(words);
    if (prepared)
        compress<false, 3>(state, words, nullptr, prepared);
    else
        compress<false>(state, words, nullptr);

    for (uint i = 0; i < 16; ++i)
        words[i] = 0;
    for (uint i = 0; i < 8; ++i)
        words[i] = state[i];
    words[8] = 0x80000000;
    words[15] = 256;
    expand(words);
    digest[0] = 0x6a09e667; digest[1] = 0xbb67ae85;
    digest[2] = 0x3c6ef372; digest[3] = 0xa54ff53a;
    digest[4] = 0x510e527f; digest[5] = 0x9b05688c;
    digest[6] = 0x1f83d9ab; digest[7] = 0x5be0cd19;
    return target ? compress<true>(digest, words, target) : compress<false>(digest, words, nullptr);
}

static void digest_stitched(const SHA_INPUT uint *midstate, const SHA_DEVICE uint *header,
                            SHA_THREAD uint digest[8])
{
    uint job[11];
    for (uint i = 0; i < 8; ++i)
        job[i] = midstate[i];
    for (uint i = 0; i < 3; ++i)
        job[8 + i] = swap_bytes(header[16 + i]);
    digest_nonce(job, header[19], digest);
}

static bool meets_target(const SHA_THREAD uint digest[8], const SHA_THREAD uint target[8])
{
    for (int i = 7; i >= 0; --i) {
        uint word = swap_bytes(digest[i]);
        if (word != target[i])
            return word < target[i];
    }
    return true;
}

#ifdef __METAL_VERSION__
kernel void hash_nonces(device uchar *output [[buffer(0)]],
                        constant uint *params [[buffer(1)]],
                        uint index [[thread_position_in_grid]])
{
    if (index >= params[12])
        return;
    uint job[11], digest[8];
    for (uint i = 0; i < 11; ++i)
        job[i] = params[i];
    digest_nonce(job, params[11] + index, digest);
    for (uint word = 0; word < 8; ++word)
        for (uint byte = 0; byte < 4; ++byte)
            output[index * 32 + word * 4 + byte] = uchar(digest[word] >> (24 - byte * 8));
}

kernel void scan_nonces(device atomic_uint *first_hit [[buffer(0)]],
                        constant uint *params [[buffer(1)]],
                        uint index [[thread_position_in_grid]])
{
    if (index >= params[12])
        return;
    uint job[11], digest[8], target[8];
    for (uint i = 0; i < 11; ++i)
        job[i] = params[i];
    for (uint i = 0; i < 8; ++i)
        target[i] = params[13 + i];
    digest_nonce(job, params[11] + index, digest);
    if (meets_target(digest, target))
        atomic_fetch_min_explicit(first_hit, index, memory_order_relaxed);
}
kernel void scan_nonces_round61(device atomic_uint *first_hit [[buffer(0)]],
                                constant uint *params [[buffer(1)]],
                                uint index [[thread_position_in_grid]])
{
    if (index >= params[12])
        return;
    uint job[11], digest[8], target[8];
    for (uint i = 0; i < 11; ++i)
        job[i] = params[i];
    for (uint i = 0; i < 8; ++i)
        target[i] = params[13 + i];
    if (digest_nonce(job, params[11] + index, digest, target))
        atomic_fetch_min_explicit(first_hit, index, memory_order_relaxed);
}
kernel void scan_nonces_reuse(device atomic_uint *first_hit [[buffer(0)]],
                              constant uint *params [[buffer(1)]],
                              uint index [[thread_position_in_grid]])
{
    if (index >= params[12])
        return;
    uint job[11], digest[8], target[8], prepared[8];
    for (uint i = 0; i < 11; ++i)
        job[i] = params[i];
    for (uint i = 0; i < 8; ++i) {
        target[i] = params[13 + i];
        prepared[i] = params[21 + i];
    }
    digest_nonce(job, params[11] + index, digest, nullptr, prepared);
    if (meets_target(digest, target))
        atomic_fetch_min_explicit(first_hit, index, memory_order_relaxed);
}
// Each record is a complete 80-byte header. The first 64 bytes share the
// same midstate throughout this batch, just as in scan_nonces.
kernel void scan_stitched_headers(device atomic_uint *first_hit [[buffer(0)]],
                                  constant uint *params [[buffer(1)]],
                                  device const uint *headers [[buffer(2)]],
                                  uint index [[thread_position_in_grid]])
{
    if (index >= params[12])
        return;
    uint digest[8], target[8];
    for (uint i = 0; i < 8; ++i)
        target[i] = params[13 + i];
    digest_stitched(params, headers + index * 20, digest);
    if (meets_target(digest, target))
        atomic_fetch_min_explicit(first_hit, index, memory_order_relaxed);
}
#endif

#ifdef __METAL_VERSION__
struct NonceStats {
    uint hash[8];
    uint nonce_index;
    uint hits;
};

static NonceStats empty_stats() {
    NonceStats result;
    for (uint i = 0; i < 8; ++i) result.hash[i] = 0xffffffff;
    result.nonce_index = 0xffffffff;
    result.hits = 0;
    return result;
}

static NonceStats merge_stats(NonceStats left, NonceStats right) {
    uint hits = left.hits + right.hits;
    bool lower = right.nonce_index < left.nonce_index;
    for (int i = 7; i >= 0; --i) {
        if (right.hash[i] != left.hash[i]) {
            lower = right.hash[i] < left.hash[i];
            break;
        }
    }
    NonceStats result = lower ? right : left;
    result.hits = hits;
    return result;
}

static void reduce_stats(threadgroup NonceStats *values, uint lane) {
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint stride = 64; stride; stride >>= 1) {
        if (lane < stride)
            values[lane] = merge_stats(values[lane], values[lane + stride]);
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
}

template <bool Reuse>
static void measure_groups(device NonceStats *output, constant uint *params,
                           uint group, uint lane, threadgroup NonceStats *values) {
    uint groups_per_batch = (params[12] + 127) / 128;
    uint index = (group % groups_per_batch) * 128 + lane;
    NonceStats result = empty_stats();
    if (index < params[12]) {
        uint job[11], digest[8];
        for (uint i = 0; i < 11; ++i) job[i] = params[i];
        result.nonce_index = (group / groups_per_batch) * params[12] + index;
        if (Reuse) {
            uint prepared[8];
            for (uint i = 0; i < 8; ++i) prepared[i] = params[21 + i];
            digest_nonce(job, params[11] + result.nonce_index, digest, nullptr, prepared);
        } else {
            digest_nonce(job, params[11] + result.nonce_index, digest);
        }
        for (uint i = 0; i < 8; ++i) result.hash[i] = swap_bytes(digest[i]);
        result.hits = (result.hash[7] >> 12) == 0 ? 1 : 0;
    }
    values[lane] = result;
    reduce_stats(values, lane);
    if (lane == 0) output[group] = values[0];
}

kernel void measure_nonce_groups(device NonceStats *output [[buffer(0)]],
                                 constant uint *params [[buffer(1)]],
                                 uint group [[threadgroup_position_in_grid]],
                                 uint lane [[thread_index_in_threadgroup]]) {
    threadgroup NonceStats values[128];
    measure_groups<false>(output, params, group, lane, values);
}

kernel void measure_nonce_groups_reuse(device NonceStats *output [[buffer(0)]],
                                 constant uint *params [[buffer(1)]],
                                 uint group [[threadgroup_position_in_grid]],
                                 uint lane [[thread_index_in_threadgroup]]) {
    threadgroup NonceStats values[128];
    measure_groups<true>(output, params, group, lane, values);
}

kernel void measure_nonce_batches(device NonceStats *output [[buffer(0)]],
                                  device const NonceStats *groups [[buffer(1)]],
                                  constant uint &groups_per_batch [[buffer(2)]],
                                  uint group [[threadgroup_position_in_grid]],
                                  uint lane [[thread_index_in_threadgroup]]) {
    threadgroup NonceStats values[128];
    NonceStats result = empty_stats();
    for (uint index = lane; index < groups_per_batch; index += 128)
        result = merge_stats(result, groups[group * groups_per_batch + index]);
    values[lane] = result;
    reduce_stats(values, lane);
    if (lane == 0) output[group] = values[0];
}
#endif
