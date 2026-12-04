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

/* The caller provides a 76-byte header prefix and count * 32 output bytes. */
void hash_range(const uint8_t *prefix, uint64_t start, uint64_t count, uint8_t *output)
{
    sha_context midstate;
    uint8_t tail[16];
    sha_init(&midstate);
    sha_update(&midstate, prefix, 64);
    memcpy(tail, prefix + 64, 12);

    for (uint64_t index = 0; index < count; ++index) {
        uint32_t nonce = (uint32_t)(start + index);
        for (unsigned byte = 0; byte < 4; ++byte) {
            tail[12 + byte] = (uint8_t)(nonce >> (8 * byte));
        }

        uint8_t first[32];
        sha_context context = midstate;
        sha_update(&context, tail, sizeof(tail));
        sha_final(first, &context);
        sha_init(&context);
        sha_update(&context, first, sizeof(first));
        sha_final(output + 32 * index, &context);
    }
}
