// UnityRecomp-SteamBridge: portable cryptography shared by the Windows host and the Android ARM64 client.
// ChaCha20-Poly1305 AEAD (RFC 8439), SHA-256 (FIPS 180-4), HMAC-SHA-256 (RFC 2104), HKDF-SHA-256 (RFC 5869).
// No external library: both sides compile the same code, and sb_selftest checks it against the RFC vectors.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace sb {

// ---------------------------------------------------------------- SHA-256
struct Sha256 {
    uint32_t h[8];
    uint64_t len = 0;
    uint8_t buf[64];
    size_t n = 0;
    static uint32_t ror(uint32_t x, int r) { return (x >> r) | (x << (32 - r)); }
    Sha256() {
        static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::memcpy(h, iv, sizeof h);
    }
    void block(const uint8_t* p) {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
            0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
            0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
            0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 | uint32_t(p[4 * i + 2]) << 8 | p[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t t1 = hh + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            const uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void update(const void* data, size_t len_) {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        len += len_;
        while (len_) {
            const size_t take = (64 - n) < len_ ? (64 - n) : len_;
            std::memcpy(buf + n, p, take);
            n += take; p += take; len_ -= take;
            if (n == 64) { block(buf); n = 0; }
        }
    }
    void final(uint8_t out[32]) {
        const uint64_t bits = len * 8;
        const uint8_t one = 0x80, zero = 0;
        update(&one, 1);
        while (n != 56) update(&zero, 1);
        uint8_t l[8];
        for (int i = 0; i < 8; ++i) l[i] = uint8_t(bits >> (56 - 8 * i));
        update(l, 8);
        for (int i = 0; i < 8; ++i) { out[4 * i] = uint8_t(h[i] >> 24); out[4 * i + 1] = uint8_t(h[i] >> 16); out[4 * i + 2] = uint8_t(h[i] >> 8); out[4 * i + 3] = uint8_t(h[i]); }
    }
};

inline void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64] = {0};
    if (klen > 64) { Sha256 s; s.update(key, klen); s.final(k); } else std::memcpy(k, key, klen);
    uint8_t ip[64], op[64];
    for (int i = 0; i < 64; ++i) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    uint8_t inner[32];
    Sha256 a; a.update(ip, 64); a.update(msg, mlen); a.final(inner);
    Sha256 b; b.update(op, 64); b.update(inner, 32); b.final(out);
}

// HKDF-SHA-256: extract with salt, expand to out_len (<= 255*32) bytes.
inline void hkdf_sha256(const uint8_t* salt, size_t slen, const uint8_t* ikm, size_t ilen, const uint8_t* info, size_t nlen,
                        uint8_t* out, size_t out_len) {
    uint8_t prk[32];
    hmac_sha256(salt, slen, ikm, ilen, prk);
    uint8_t t[32];
    size_t tlen = 0, done = 0;
    for (uint8_t i = 1; done < out_len; ++i) {
        uint8_t m[32 + 256 + 1];
        std::memcpy(m, t, tlen);
        std::memcpy(m + tlen, info, nlen);
        m[tlen + nlen] = i;
        hmac_sha256(prk, 32, m, tlen + nlen + 1, t);
        tlen = 32;
        const size_t take = (out_len - done) < 32 ? (out_len - done) : 32;
        std::memcpy(out + done, t, take);
        done += take;
    }
}

inline bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; ++i) d |= a[i] ^ b[i];
    return d == 0;
}

// ---------------------------------------------------------------- ChaCha20 (RFC 8439 2.3/2.4)
inline uint32_t ld32le(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
inline void st32le(uint8_t* p, uint32_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24); }

inline void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; ++i) s[4 + i] = ld32le(key + 4 * i);
    s[12] = counter;
    for (int i = 0; i < 3; ++i) s[13 + i] = ld32le(nonce + 4 * i);
    uint32_t x[16];
    std::memcpy(x, s, sizeof s);
#define SB_QR(a, b, c, d) \
    x[a] += x[b]; x[d] ^= x[a]; x[d] = (x[d] << 16) | (x[d] >> 16); \
    x[c] += x[d]; x[b] ^= x[c]; x[b] = (x[b] << 12) | (x[b] >> 20); \
    x[a] += x[b]; x[d] ^= x[a]; x[d] = (x[d] << 8) | (x[d] >> 24);  \
    x[c] += x[d]; x[b] ^= x[c]; x[b] = (x[b] << 7) | (x[b] >> 25);
    for (int i = 0; i < 10; ++i) {
        SB_QR(0, 4, 8, 12) SB_QR(1, 5, 9, 13) SB_QR(2, 6, 10, 14) SB_QR(3, 7, 11, 15)
        SB_QR(0, 5, 10, 15) SB_QR(1, 6, 11, 12) SB_QR(2, 7, 8, 13) SB_QR(3, 4, 9, 14)
    }
#undef SB_QR
    for (int i = 0; i < 16; ++i) st32le(out + 4 * i, x[i] + s[i]);
}

inline void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t ks[64];
    for (size_t off = 0; off < len; off += 64, ++counter) {
        chacha20_block(key, counter, nonce, ks);
        const size_t take = (len - off) < 64 ? (len - off) : 64;
        for (size_t i = 0; i < take; ++i) out[off + i] = in[off + i] ^ ks[i];
    }
}

// ---------------------------------------------------------------- Poly1305 (RFC 8439 2.5), 26-bit limbs
struct Poly1305 {
    uint32_t r[5], h[5] = {0, 0, 0, 0, 0}, pad[4];
    explicit Poly1305(const uint8_t key[32]) {
        r[0] = (ld32le(key)) & 0x3ffffff;
        r[1] = (ld32le(key + 3) >> 2) & 0x3ffff03;
        r[2] = (ld32le(key + 6) >> 4) & 0x3ffc0ff;
        r[3] = (ld32le(key + 9) >> 6) & 0x3f03fff;
        r[4] = (ld32le(key + 12) >> 8) & 0x00fffff;
        for (int i = 0; i < 4; ++i) pad[i] = ld32le(key + 16 + 4 * i);
    }
    void block(const uint8_t* m, uint32_t hibit) {
        const uint32_t s1 = r[1] * 5, s2 = r[2] * 5, s3 = r[3] * 5, s4 = r[4] * 5;
        h[0] += (ld32le(m)) & 0x3ffffff;
        h[1] += (ld32le(m + 3) >> 2) & 0x3ffffff;
        h[2] += (ld32le(m + 6) >> 4) & 0x3ffffff;
        h[3] += (ld32le(m + 9) >> 6) & 0x3ffffff;
        h[4] += (ld32le(m + 12) >> 8) | hibit;
        uint64_t d0 = uint64_t(h[0]) * r[0] + uint64_t(h[1]) * s4 + uint64_t(h[2]) * s3 + uint64_t(h[3]) * s2 + uint64_t(h[4]) * s1;
        uint64_t d1 = uint64_t(h[0]) * r[1] + uint64_t(h[1]) * r[0] + uint64_t(h[2]) * s4 + uint64_t(h[3]) * s3 + uint64_t(h[4]) * s2;
        uint64_t d2 = uint64_t(h[0]) * r[2] + uint64_t(h[1]) * r[1] + uint64_t(h[2]) * r[0] + uint64_t(h[3]) * s4 + uint64_t(h[4]) * s3;
        uint64_t d3 = uint64_t(h[0]) * r[3] + uint64_t(h[1]) * r[2] + uint64_t(h[2]) * r[1] + uint64_t(h[3]) * r[0] + uint64_t(h[4]) * s4;
        uint64_t d4 = uint64_t(h[0]) * r[4] + uint64_t(h[1]) * r[3] + uint64_t(h[2]) * r[2] + uint64_t(h[3]) * r[1] + uint64_t(h[4]) * r[0];
        uint32_t c;
        c = uint32_t(d0 >> 26); h[0] = uint32_t(d0) & 0x3ffffff; d1 += c;
        c = uint32_t(d1 >> 26); h[1] = uint32_t(d1) & 0x3ffffff; d2 += c;
        c = uint32_t(d2 >> 26); h[2] = uint32_t(d2) & 0x3ffffff; d3 += c;
        c = uint32_t(d3 >> 26); h[3] = uint32_t(d3) & 0x3ffffff; d4 += c;
        c = uint32_t(d4 >> 26); h[4] = uint32_t(d4) & 0x3ffffff; h[0] += c * 5;
        c = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += c;
    }
    // Feeds data padded with zeros to a 16-byte boundary (the AEAD construction pads AAD and ciphertext).
    void update_padded(const uint8_t* m, size_t len) {
        while (len >= 16) { block(m, 1u << 24); m += 16; len -= 16; }
        if (len) { uint8_t b[16] = {0}; std::memcpy(b, m, len); block(b, 1u << 24); }
    }
    void update_raw(const uint8_t* m, size_t len) {  // for the RFC 2.5.2 vector (no AEAD padding)
        while (len >= 16) { block(m, 1u << 24); m += 16; len -= 16; }
        if (len) { uint8_t b[16] = {0}; std::memcpy(b, m, len); b[len] = 1; block(b, 0); }
    }
    void final(uint8_t tag[16]) {
        uint32_t c = h[1] >> 26; h[1] &= 0x3ffffff;
        h[2] += c; c = h[2] >> 26; h[2] &= 0x3ffffff;
        h[3] += c; c = h[3] >> 26; h[3] &= 0x3ffffff;
        h[4] += c; c = h[4] >> 26; h[4] &= 0x3ffffff;
        h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3ffffff;
        h[1] += c;
        uint32_t g0 = h[0] + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        uint32_t g1 = h[1] + c; c = g1 >> 26; g1 &= 0x3ffffff;
        uint32_t g2 = h[2] + c; c = g2 >> 26; g2 &= 0x3ffffff;
        uint32_t g3 = h[3] + c; c = g3 >> 26; g3 &= 0x3ffffff;
        uint32_t g4 = h[4] + c - (1u << 26);
        uint32_t mask = (g4 >> 31) - 1;  // all ones if h >= p
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h[0] = (h[0] & mask) | g0; h[1] = (h[1] & mask) | g1; h[2] = (h[2] & mask) | g2; h[3] = (h[3] & mask) | g3; h[4] = (h[4] & mask) | g4;
        uint32_t w0 = h[0] | (h[1] << 26), w1 = (h[1] >> 6) | (h[2] << 20), w2 = (h[2] >> 12) | (h[3] << 14), w3 = (h[3] >> 18) | (h[4] << 8);
        uint64_t f = uint64_t(w0) + pad[0]; w0 = uint32_t(f);
        f = uint64_t(w1) + pad[1] + (f >> 32); w1 = uint32_t(f);
        f = uint64_t(w2) + pad[2] + (f >> 32); w2 = uint32_t(f);
        f = uint64_t(w3) + pad[3] + (f >> 32); w3 = uint32_t(f);
        st32le(tag, w0); st32le(tag + 4, w1); st32le(tag + 8, w2); st32le(tag + 12, w3);
    }
};

// ---------------------------------------------------------------- AEAD (RFC 8439 2.8)
inline void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t alen, const uint8_t* ct, size_t clen, uint8_t tag[16]) {
    uint8_t otk[64];
    chacha20_block(key, 0, nonce, otk);
    Poly1305 p(otk);
    p.update_padded(aad, alen);
    p.update_padded(ct, clen);
    uint8_t lens[16];
    for (int i = 0; i < 8; ++i) { lens[i] = uint8_t(uint64_t(alen) >> (8 * i)); lens[8 + i] = uint8_t(uint64_t(clen) >> (8 * i)); }
    p.update_padded(lens, 16);
    p.final(tag);
}
inline void aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t alen, const uint8_t* pt, size_t len, uint8_t* ct, uint8_t tag[16]) {
    chacha20_xor(key, 1, nonce, pt, ct, len);
    aead_tag(key, nonce, aad, alen, ct, len, tag);
}
inline bool aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t alen, const uint8_t* ct, size_t len, const uint8_t tag[16], uint8_t* pt) {
    uint8_t want[16];
    aead_tag(key, nonce, aad, alen, ct, len, want);
    if (!ct_equal(want, tag, 16)) return false;
    chacha20_xor(key, 1, nonce, ct, pt, len);
    return true;
}

}  // namespace sb
