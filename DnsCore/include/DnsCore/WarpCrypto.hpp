#pragma once

#include <cstddef>
#include <cstdint>

namespace veildns::warp {

// RFC 7748 Curve25519 (X25519)
void x25519Clamp(uint8_t k[32]);
void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void x25519Base(uint8_t out[32], const uint8_t scalar[32]);

// RFC 7693 BLAKE2s (keyed & unkeyed)
void blake2s(uint8_t* out, size_t outLen,
             const uint8_t* key, size_t keyLen,
             const uint8_t* in, size_t inLen);

void hmacBlake2s(uint8_t out[32],
                 const uint8_t* key, size_t keyLen,
                 const uint8_t* in, size_t inLen);

void wgKdf2(uint8_t out1[32], uint8_t out2[32],
            const uint8_t chainingKey[32],
            const uint8_t* input, size_t inputLen);

void wgKdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32],
            const uint8_t chainingKey[32],
            const uint8_t* input, size_t inputLen);

// RFC 8439 ChaCha20-Poly1305 AEAD (WireGuard uses 32-bit zero prefix + 64-bit LE counter nonce)
void aeadEncrypt(uint8_t* out,
                 const uint8_t* plaintext, size_t plaintextLen,
                 const uint8_t* ad, size_t adLen,
                 uint64_t nonceCounter,
                 const uint8_t key[32]);

bool aeadDecrypt(uint8_t* out,
                 const uint8_t* ciphertext, size_t ciphertextLen,
                 const uint8_t* ad, size_t adLen,
                 uint64_t nonceCounter,
                 const uint8_t key[32]);

// Constant-time equality & zeroing helpers
bool ctEqual(const uint8_t* a, const uint8_t* b, size_t len);
void secureZero(void* ptr, size_t len);

// TAI64N timestamp (12 bytes) for WireGuard handshake replay protection
void buildTai64n(uint8_t out[12], uint64_t unixSec, uint32_t unixNsec);

} // namespace veildns::warp
