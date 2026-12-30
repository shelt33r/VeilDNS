#include "DnsCore/WarpCrypto.hpp"

#include <cstring>

namespace veildns::warp {

void secureZero(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
}

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void buildTai64n(uint8_t out[12], uint64_t unixSec, uint32_t unixNsec) {
    const uint64_t tai64 = 0x400000000000000aULL + unixSec;
    for (int i = 7; i >= 0; --i) {
        out[i] = static_cast<uint8_t>(tai64 >> ((7 - i) * 8));
    }
    out[8]  = static_cast<uint8_t>((unixNsec >> 24) & 0xFF);
    out[9]  = static_cast<uint8_t>((unixNsec >> 16) & 0xFF);
    out[10] = static_cast<uint8_t>((unixNsec >> 8) & 0xFF);
    out[11] = static_cast<uint8_t>(unixNsec & 0xFF);
}

// ============================================================================
// X25519 (Curve25519, RFC 7748) using 16-limb 64-bit arithmetic (TweetNaCl)
// ============================================================================
namespace {

using gf = int64_t[16];

constexpr gf k121665 = {0xdb41, 1};
constexpr uint8_t kBasePoint[32] = {9};

inline void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; ++i) r[i] = a[i];
}

inline void car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

inline void sel25519(gf p, gf q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

inline void pack25519(uint8_t o[32], const gf n) {
    gf m, t;
    set25519(t, n);
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xff);
    }
}

inline void unpack25519(gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

inline void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

inline void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

inline void M(gf o, const gf a, const gf b) {
    int64_t t[31] = {};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

inline void S(gf o, const gf a) {
    M(o, a, a);
}

inline void inv25519(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; --a) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    set25519(o, c);
}

// ============================================================================
// BLAKE2s (RFC 7693)
// ============================================================================
inline uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

inline uint32_t load32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

constexpr uint32_t kB2sIv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

constexpr uint8_t kB2sSigma[10][16] = {
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
    {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
    {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
    {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
    {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
    {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
    {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
    {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
    {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
    {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}
};

struct Blake2sCtx {
    uint8_t  b[64] = {};
    uint32_t h[8] = {};
    uint32_t t[2] = {};
    size_t   c = 0;
    size_t   outLen = 32;
};

inline void b2sG(uint32_t v[16], int a, int b, int c, int d, uint32_t x, uint32_t y) {
    v[a] = v[a] + v[b] + x;
    v[d] = rotr32(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y;
    v[d] = rotr32(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 7);
}

void b2sCompress(Blake2sCtx& ctx, bool last) {
    uint32_t v[16], m[16];
    for (int i = 0; i < 8; ++i) {
        v[i] = ctx.h[i];
        v[i + 8] = kB2sIv[i];
    }
    v[12] ^= ctx.t[0];
    v[13] ^= ctx.t[1];
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; ++i) {
        m[i] = load32le(ctx.b + 4 * i);
    }
    for (int i = 0; i < 10; ++i) {
        b2sG(v, 0, 4,  8, 12, m[kB2sSigma[i][ 0]], m[kB2sSigma[i][ 1]]);
        b2sG(v, 1, 5,  9, 13, m[kB2sSigma[i][ 2]], m[kB2sSigma[i][ 3]]);
        b2sG(v, 2, 6, 10, 14, m[kB2sSigma[i][ 4]], m[kB2sSigma[i][ 5]]);
        b2sG(v, 3, 7, 11, 15, m[kB2sSigma[i][ 6]], m[kB2sSigma[i][ 7]]);
        b2sG(v, 0, 5, 10, 15, m[kB2sSigma[i][ 8]], m[kB2sSigma[i][ 9]]);
        b2sG(v, 1, 6, 11, 12, m[kB2sSigma[i][10]], m[kB2sSigma[i][11]]);
        b2sG(v, 2, 7,  8, 13, m[kB2sSigma[i][12]], m[kB2sSigma[i][13]]);
        b2sG(v, 3, 4,  9, 14, m[kB2sSigma[i][14]], m[kB2sSigma[i][15]]);
    }
    for (int i = 0; i < 8; ++i) {
        ctx.h[i] ^= v[i] ^ v[i + 8];
    }
}

void b2sUpdate(Blake2sCtx& ctx, const uint8_t* in, size_t inLen) {
    size_t off = 0;
    while (off < inLen) {
        if (ctx.c == 64) {
            ctx.t[0] += 64;
            if (ctx.t[0] < 64) ctx.t[1]++;
            b2sCompress(ctx, false);
            ctx.c = 0;
        }
        const size_t space = 64 - ctx.c;
        const size_t take = (inLen - off) < space ? (inLen - off) : space;
        std::memcpy(ctx.b + ctx.c, in + off, take);
        ctx.c += take;
        off += take;
    }
}

// ============================================================================
// ChaCha20 (RFC 8439)
// ============================================================================
inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

inline void chachaQr(uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

void chacha20Block(uint8_t out[64], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12]) {
    uint32_t s[16];
    s[0] = 0x61707865u;
    s[1] = 0x3320646eu;
    s[2] = 0x79622d32u;
    s[3] = 0x6b206574u;
    for (int i = 0; i < 8; ++i) s[4 + i] = load32le(key + 4 * i);
    s[12] = counter;
    s[13] = load32le(nonce);
    s[14] = load32le(nonce + 4);
    s[15] = load32le(nonce + 8);

    uint32_t w[16];
    std::memcpy(w, s, sizeof(w));
    for (int i = 0; i < 10; ++i) {
        chachaQr(w, 0, 4,  8, 12);
        chachaQr(w, 1, 5,  9, 13);
        chachaQr(w, 2, 6, 10, 14);
        chachaQr(w, 3, 7, 11, 15);
        chachaQr(w, 0, 5, 10, 15);
        chachaQr(w, 1, 6, 11, 12);
        chachaQr(w, 2, 7,  8, 13);
        chachaQr(w, 3, 4,  9, 14);
    }
    for (int i = 0; i < 16; ++i) store32le(out + 4 * i, w[i] + s[i]);
    secureZero(s, sizeof(s));
    secureZero(w, sizeof(w));
}

void chacha20Xor(uint8_t* out, const uint8_t* in, size_t len,
                 const uint8_t key[32], uint32_t counter, const uint8_t nonce[12]) {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20Block(block, key, counter++, nonce);
        const size_t n = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < n; ++i) {
            out[off + i] = static_cast<uint8_t>(in[off + i] ^ block[i]);
        }
        off += n;
    }
    secureZero(block, sizeof(block));
}

// ============================================================================
// Poly1305 (RFC 8439, Donna 32-bit style)
// ============================================================================
struct Poly1305Ctx {
    uint32_t r[5] = {};
    uint32_t h[5] = {};
    uint32_t pad[4] = {};
    uint8_t  buf[16] = {};
    size_t   leftover = 0;
    bool     finalBlock = false;
};

void poly1305Init(Poly1305Ctx& st, const uint8_t key[32]) {
    st.r[0] = (load32le(key + 0)) & 0x3ffffffu;
    st.r[1] = (load32le(key + 3) >> 2) & 0x3ffff03u;
    st.r[2] = (load32le(key + 6) >> 4) & 0x3ffc0ffu;
    st.r[3] = (load32le(key + 9) >> 6) & 0x3f03fffu;
    st.r[4] = (load32le(key + 12) >> 8) & 0x00fffffu;
    st.pad[0] = load32le(key + 16);
    st.pad[1] = load32le(key + 20);
    st.pad[2] = load32le(key + 24);
    st.pad[3] = load32le(key + 28);
}

void poly1305Blocks(Poly1305Ctx& st, const uint8_t* m, size_t bytes) {
    const uint32_t hibit = st.finalBlock ? 0u : (1u << 24);
    const uint32_t r0 = st.r[0], r1 = st.r[1], r2 = st.r[2], r3 = st.r[3], r4 = st.r[4];
    const uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t h0 = st.h[0], h1 = st.h[1], h2 = st.h[2], h3 = st.h[3], h4 = st.h[4];

    while (bytes >= 16) {
        h0 += (load32le(m + 0)) & 0x3ffffffu;
        h1 += (load32le(m + 3) >> 2) & 0x3ffffffu;
        h2 += (load32le(m + 6) >> 4) & 0x3ffffffu;
        h3 += (load32le(m + 9) >> 6) & 0x3ffffffu;
        h4 += (load32le(m + 12) >> 8) | hibit;

        uint64_t d0 = static_cast<uint64_t>(h0)*r0 + static_cast<uint64_t>(h1)*s4 +
                      static_cast<uint64_t>(h2)*s3 + static_cast<uint64_t>(h3)*s2 + static_cast<uint64_t>(h4)*s1;
        uint64_t d1 = static_cast<uint64_t>(h0)*r1 + static_cast<uint64_t>(h1)*r0 +
                      static_cast<uint64_t>(h2)*s4 + static_cast<uint64_t>(h3)*s3 + static_cast<uint64_t>(h4)*s2;
        uint64_t d2 = static_cast<uint64_t>(h0)*r2 + static_cast<uint64_t>(h1)*r1 +
                      static_cast<uint64_t>(h2)*r0 + static_cast<uint64_t>(h3)*s4 + static_cast<uint64_t>(h4)*s3;
        uint64_t d3 = static_cast<uint64_t>(h0)*r3 + static_cast<uint64_t>(h1)*r2 +
                      static_cast<uint64_t>(h2)*r1 + static_cast<uint64_t>(h3)*r0 + static_cast<uint64_t>(h4)*s4;
        uint64_t d4 = static_cast<uint64_t>(h0)*r4 + static_cast<uint64_t>(h1)*r3 +
                      static_cast<uint64_t>(h2)*r2 + static_cast<uint64_t>(h3)*r1 + static_cast<uint64_t>(h4)*r0;

        uint32_t c;
        c = static_cast<uint32_t>(d0 >> 26); h0 = static_cast<uint32_t>(d0) & 0x3ffffffu; d1 += c;
        c = static_cast<uint32_t>(d1 >> 26); h1 = static_cast<uint32_t>(d1) & 0x3ffffffu; d2 += c;
        c = static_cast<uint32_t>(d2 >> 26); h2 = static_cast<uint32_t>(d2) & 0x3ffffffu; d3 += c;
        c = static_cast<uint32_t>(d3 >> 26); h3 = static_cast<uint32_t>(d3) & 0x3ffffffu; d4 += c;
        c = static_cast<uint32_t>(d4 >> 26); h4 = static_cast<uint32_t>(d4) & 0x3ffffffu; h0 += c * 5u;
        c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

        m += 16;
        bytes -= 16;
    }

    st.h[0] = h0; st.h[1] = h1; st.h[2] = h2; st.h[3] = h3; st.h[4] = h4;
}

void poly1305Update(Poly1305Ctx& st, const uint8_t* m, size_t bytes) {
    if (st.leftover) {
        size_t want = 16 - st.leftover;
        if (want > bytes) want = bytes;
        std::memcpy(st.buf + st.leftover, m, want);
        bytes -= want;
        m += want;
        st.leftover += want;
        if (st.leftover < 16) return;
        poly1305Blocks(st, st.buf, 16);
        st.leftover = 0;
    }
    if (bytes >= 16) {
        const size_t want = bytes & ~size_t(15);
        poly1305Blocks(st, m, want);
        m += want;
        bytes -= want;
    }
    if (bytes) {
        std::memcpy(st.buf, m, bytes);
        st.leftover = bytes;
    }
}

void poly1305Finish(Poly1305Ctx& st, uint8_t mac[16]) {
    if (st.leftover) {
        size_t i = st.leftover;
        st.buf[i++] = 1;
        while (i < 16) st.buf[i++] = 0;
        st.finalBlock = true;
        poly1305Blocks(st, st.buf, 16);
    }

    uint32_t h0 = st.h[0], h1 = st.h[1], h2 = st.h[2], h3 = st.h[3], h4 = st.h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6) | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    uint64_t f;
    f = static_cast<uint64_t>(h0) + st.pad[0]; h0 = static_cast<uint32_t>(f);
    f = static_cast<uint64_t>(h1) + st.pad[1] + (f >> 32); h1 = static_cast<uint32_t>(f);
    f = static_cast<uint64_t>(h2) + st.pad[2] + (f >> 32); h2 = static_cast<uint32_t>(f);
    f = static_cast<uint64_t>(h3) + st.pad[3] + (f >> 32); h3 = static_cast<uint32_t>(f);

    store32le(mac + 0, h0);
    store32le(mac + 4, h1);
    store32le(mac + 8, h2);
    store32le(mac + 12, h3);
    secureZero(&st, sizeof(st));
}

void computeAeadTag(uint8_t tag[16],
                    const uint8_t polyKey[32],
                    const uint8_t* ad, size_t adLen,
                    const uint8_t* ct, size_t ctLen) {
    static const uint8_t kZeroPad[16] = {};
    Poly1305Ctx p;
    poly1305Init(p, polyKey);
    if (ad && adLen > 0) {
        poly1305Update(p, ad, adLen);
        const size_t pad = (16 - (adLen & 15)) & 15;
        if (pad) poly1305Update(p, kZeroPad, pad);
    }
    if (ct && ctLen > 0) {
        poly1305Update(p, ct, ctLen);
        const size_t pad = (16 - (ctLen & 15)) & 15;
        if (pad) poly1305Update(p, kZeroPad, pad);
    }
    uint8_t lens[16];
    for (int i = 0; i < 8; ++i) {
        lens[i] = static_cast<uint8_t>((static_cast<uint64_t>(adLen) >> (i * 8)) & 0xFF);
        lens[8 + i] = static_cast<uint8_t>((static_cast<uint64_t>(ctLen) >> (i * 8)) & 0xFF);
    }
    poly1305Update(p, lens, 16);
    poly1305Finish(p, tag);
}

inline void wgNonce(uint8_t nonce[12], uint64_t counter) {
    nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
    for (int i = 0; i < 8; ++i) {
        nonce[4 + i] = static_cast<uint8_t>((counter >> (i * 8)) & 0xFF);
    }
}

} // namespace

void x25519Clamp(uint8_t k[32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    std::memcpy(z, scalar, 32);
    x25519Clamp(z);

    gf x, a, b, c, d, e, f;
    unpack25519(x, point);
    for (int i = 0; i < 16; ++i) {
        a[i] = 0; b[i] = x[i]; c[i] = 0; d[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        const int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, k121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(out, a);
    secureZero(z, sizeof(z));
}

void x25519Base(uint8_t out[32], const uint8_t scalar[32]) {
    x25519(out, scalar, kBasePoint);
}

void blake2s(uint8_t* out, size_t outLen,
             const uint8_t* key, size_t keyLen,
             const uint8_t* in, size_t inLen) {
    if (!out || outLen == 0 || outLen > 32) {
        return;
    }
    if (keyLen > 64) {
        keyLen = 64;
    }
    Blake2sCtx ctx;
    ctx.outLen = outLen;
    for (int i = 0; i < 8; ++i) ctx.h[i] = kB2sIv[i];
    ctx.h[0] ^= 0x01010000u ^ (static_cast<uint32_t>(keyLen) << 8) ^ static_cast<uint32_t>(outLen);
    if (key && keyLen > 0) {
        b2sUpdate(ctx, key, keyLen);
        ctx.c = 64;
    }
    if (in && inLen > 0) {
        b2sUpdate(ctx, in, inLen);
    }
    ctx.t[0] += static_cast<uint32_t>(ctx.c);
    if (ctx.t[0] < ctx.c) ctx.t[1]++;
    while (ctx.c < 64) ctx.b[ctx.c++] = 0;
    b2sCompress(ctx, true);
    for (size_t i = 0; i < outLen; ++i) {
        out[i] = static_cast<uint8_t>((ctx.h[i >> 2] >> (8 * (i & 3))) & 0xFF);
    }
    secureZero(&ctx, sizeof(ctx));
}

void hmacBlake2s(uint8_t out[32],
                 const uint8_t* key, size_t keyLen,
                 const uint8_t* in, size_t inLen) {
    uint8_t ipad[64];
    uint8_t opad[64];
    std::memset(ipad, 0x36, 64);
    std::memset(opad, 0x5c, 64);
    if (keyLen > 64) {
        uint8_t hk[32];
        blake2s(hk, 32, nullptr, 0, key, keyLen);
        for (size_t i = 0; i < 32; ++i) { ipad[i] ^= hk[i]; opad[i] ^= hk[i]; }
        secureZero(hk, sizeof(hk));
    } else {
        for (size_t i = 0; i < keyLen; ++i) { ipad[i] ^= key[i]; opad[i] ^= key[i]; }
    }
    uint8_t inner[32];
    Blake2sCtx ctx;
    ctx.outLen = 32;
    for (int i = 0; i < 8; ++i) ctx.h[i] = kB2sIv[i];
    ctx.h[0] ^= 0x01010020u;
    b2sUpdate(ctx, ipad, 64);
    if (in && inLen > 0) b2sUpdate(ctx, in, inLen);
    ctx.t[0] += static_cast<uint32_t>(ctx.c);
    if (ctx.t[0] < ctx.c) ctx.t[1]++;
    while (ctx.c < 64) ctx.b[ctx.c++] = 0;
    b2sCompress(ctx, true);
    for (size_t i = 0; i < 32; ++i) inner[i] = static_cast<uint8_t>((ctx.h[i >> 2] >> (8 * (i & 3))) & 0xFF);
    secureZero(&ctx, sizeof(ctx));

    uint8_t outerIn[96];
    std::memcpy(outerIn, opad, 64);
    std::memcpy(outerIn + 64, inner, 32);
    blake2s(out, 32, nullptr, 0, outerIn, 96);
    secureZero(ipad, sizeof(ipad));
    secureZero(opad, sizeof(opad));
    secureZero(inner, sizeof(inner));
    secureZero(outerIn, sizeof(outerIn));
}

void wgKdf2(uint8_t out1[32], uint8_t out2[32],
            const uint8_t chainingKey[32],
            const uint8_t* input, size_t inputLen) {
    uint8_t temp[32];
    hmacBlake2s(temp, chainingKey, 32, input, inputLen);
    uint8_t c1 = 1;
    hmacBlake2s(out1, temp, 32, &c1, 1);
    uint8_t b2[33];
    std::memcpy(b2, out1, 32);
    b2[32] = 2;
    hmacBlake2s(out2, temp, 32, b2, 33);
    secureZero(temp, sizeof(temp));
    secureZero(b2, sizeof(b2));
}

void wgKdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32],
            const uint8_t chainingKey[32],
            const uint8_t* input, size_t inputLen) {
    uint8_t temp[32];
    hmacBlake2s(temp, chainingKey, 32, input, inputLen);
    uint8_t c1 = 1;
    hmacBlake2s(out1, temp, 32, &c1, 1);
    uint8_t buf[33];
    std::memcpy(buf, out1, 32);
    buf[32] = 2;
    hmacBlake2s(out2, temp, 32, buf, 33);
    std::memcpy(buf, out2, 32);
    buf[32] = 3;
    hmacBlake2s(out3, temp, 32, buf, 33);
    secureZero(temp, sizeof(temp));
    secureZero(buf, sizeof(buf));
}

void aeadEncrypt(uint8_t* out,
                 const uint8_t* plaintext, size_t plaintextLen,
                 const uint8_t* ad, size_t adLen,
                 uint64_t nonceCounter,
                 const uint8_t key[32]) {
    uint8_t nonce[12];
    wgNonce(nonce, nonceCounter);
    uint8_t polyBlock[64];
    chacha20Block(polyBlock, key, 0, nonce);
    if (plaintextLen > 0) {
        chacha20Xor(out, plaintext, plaintextLen, key, 1, nonce);
    }
    computeAeadTag(out + plaintextLen, polyBlock, ad, adLen, out, plaintextLen);
    secureZero(polyBlock, sizeof(polyBlock));
}

bool aeadDecrypt(uint8_t* out,
                 const uint8_t* ciphertext, size_t ciphertextLen,
                 const uint8_t* ad, size_t adLen,
                 uint64_t nonceCounter,
                 const uint8_t key[32]) {
    if (ciphertextLen < 16) return false;
    const size_t ptLen = ciphertextLen - 16;
    uint8_t nonce[12];
    wgNonce(nonce, nonceCounter);
    uint8_t polyBlock[64];
    chacha20Block(polyBlock, key, 0, nonce);
    uint8_t expectedTag[16];
    computeAeadTag(expectedTag, polyBlock, ad, adLen, ciphertext, ptLen);
    if (!ctEqual(expectedTag, ciphertext + ptLen, 16)) {
        secureZero(polyBlock, sizeof(polyBlock));
        return false;
    }
    if (ptLen > 0) {
        chacha20Xor(out, ciphertext, ptLen, key, 1, nonce);
    }
    secureZero(polyBlock, sizeof(polyBlock));
    return true;
}

} // namespace veildns::warp
