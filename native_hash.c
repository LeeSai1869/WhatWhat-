#include <stdint.h>
#include <string.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
typedef CC_SHA256_CTX sha_context;
#define sha_init CC_SHA256_Init
#define sha_update CC_SHA256_Update
#define sha_final CC_SHA256_Final
#else
#include <openssl/sha.h>
typedef SHA256_CTX sha_context;
#define sha_init SHA256_Init
#define sha_update SHA256_Update
#define sha_final SHA256_Final
#endif

static inline uint64_t hash_nonces(const uint8_t *prefix, uint64_t start,
                                  const uint8_t *packed, uint64_t count, uint8_t *output,
                                  const uint8_t *target)
{
    sha_context midstate;
    uint8_t tail[16];
    sha_init(&midstate);
    sha_update(&midstate, prefix, 64);
    memcpy(tail, prefix + 64, 12);

    for (uint64_t index = 0; index < count; ++index) {
        if (packed != NULL) {
            memcpy(tail + 12, packed + 4 * index, 4);
        } else {
            uint32_t nonce = (uint32_t)(start + index);
            for (unsigned byte = 0; byte < 4; ++byte)
                tail[12 + byte] = (uint8_t)(nonce >> (8 * byte));
        }

        uint8_t first[32];
        sha_context context = midstate;
        sha_update(&context, tail, sizeof(tail));
        sha_final(first, &context);
        sha_init(&context);
        sha_update(&context, first, sizeof(first));
        sha_final(target == NULL ? output + 32 * index : output, &context);
        if (target != NULL) {
            // Bitcoin compares a digest as a little-endian integer.
            int byte = 31;
            while (byte >= 0 && output[byte] == target[byte])
                --byte;
            if (byte < 0 || output[byte] < target[byte])
                return index + 1;
        }
    }
    return 0;
}

/* The caller provides a 76-byte header prefix and count * 32 output bytes. */
void hash_range(const uint8_t *prefix, uint64_t start, uint64_t count, uint8_t *output)
{
    hash_nonces(prefix, start, NULL, count, output, NULL);
}

/* packed points to count consecutive four-byte little-endian nonces. */
void hash_packed(const uint8_t *prefix, const uint8_t *packed, uint64_t count, uint8_t *output)
{
    hash_nonces(prefix, 0, packed, count, output, NULL);
}

/* Return the one-based offset of the first qualifying digest, or zero. */
uint64_t scan_range(const uint8_t *prefix, uint64_t start, uint64_t count,
                    const uint8_t *target, uint8_t *digest)
{
    return hash_nonces(prefix, start, NULL, count, digest, target);
}

static const uint32_t round_constant[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t rotate_right(uint32_t value, unsigned bits)
{
    return (value >> bits) | (value << (32 - bits));
}

static void schedule(const uint8_t block[64], uint32_t words[64])
{
    for (unsigned i = 0; i < 16; ++i) {
        const uint8_t *bytes = block + 4 * i;
        words[i] = (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16
                 | (uint32_t)bytes[2] << 8 | bytes[3];
    }
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t x = words[i - 15], y = words[i - 2];
        uint32_t s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
        uint32_t s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
}

static void compress(uint32_t state[8], const uint32_t words[64])
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choice = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + choice + round_constant[i] + words[i];
        uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + s0 + majority;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/* Export the state after exactly one SHA-256 block for GPU jobs. */
void header_midstate(const uint8_t *prefix, uint32_t *state)
{
    const uint32_t initial[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    uint32_t words[64];
    memcpy(state, initial, sizeof(initial));
    schedule(prefix, words);
    compress(state, words);
}

/* Four distinct 64-byte prefixes share one 12-byte tail and the nonce bytes.
 * Output order is nonce, then prefix. Both modes run the same compression code. */
void hash_suffix_group(const uint8_t *prefixes, const uint8_t *tail,
                       uint32_t start, uint32_t count, int reuse, uint8_t *output)
{
    uint32_t states[4][8], words[64];
    uint8_t block[64] = {0};
    memcpy(block, tail, 12);
    block[16] = 0x80;
    block[62] = 2;
    block[63] = 128; /* 80 bytes * 8 = 640 bits. */
    for (unsigned job = 0; job < 4; ++job)
        header_midstate(prefixes + job * 64, states[job]);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t nonce = start + i;
        for (unsigned byte = 0; byte < 4; ++byte)
            block[12 + byte] = (uint8_t)(nonce >> (byte * 8));
        for (unsigned job = 0; job < 4; ++job) {
            uint32_t state[8];
            uint8_t first[32];
            if (!reuse || job == 0)
                schedule(block, words);
            memcpy(state, states[job], sizeof(state));
            compress(state, words);
            for (unsigned word = 0; word < 8; ++word)
                for (unsigned byte = 0; byte < 4; ++byte)
                    first[word * 4 + byte] = (uint8_t)(state[word] >> (24 - byte * 8));
            sha_context context;
            sha_init(&context);
            sha_update(&context, first, sizeof(first));
            sha_final(output, &context);
            output += 32;
        }
    }
}
