#ifndef ZVAN_CRYPTO_HPP
#define ZVAN_CRYPTO_HPP

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <array>
#include <sstream>
#include <iomanip>
#include <random>
#include <stdexcept>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fstream>
#endif

namespace zvan {

// ============================================================================
// Zvan Built-in Security & Cryptography Library (Zero External Dependencies)
//   - FIPS 180-4 SHA-256
//   - RFC 2104 HMAC-SHA256
//   - Authenticated Stream Encryption (SHA-256 CTR + HMAC-SHA256 integrity tag)
//   - RFC 4648 Base64 Encode/Decode
//   - CSPRNG Hex Token Generator & HTML/Injection Sanitizer
// ============================================================================

namespace crypto {

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

inline std::array<uint8_t, 32> sha256Bytes(const uint8_t* data, size_t len) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    uint32_t H[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    std::vector<uint8_t> msg(data, data + len);
    uint64_t bitLen = static_cast<uint64_t>(len) * 8ULL;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0x00);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFF));

    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            size_t o = chunk + i * 4;
            w[i] = (static_cast<uint32_t>(msg[o]) << 24) |
                   (static_cast<uint32_t>(msg[o + 1]) << 16) |
                   (static_cast<uint32_t>(msg[o + 2]) << 8) |
                   static_cast<uint32_t>(msg[o + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((H[i] >> 24) & 0xFF);
        out[i * 4 + 1] = static_cast<uint8_t>((H[i] >> 16) & 0xFF);
        out[i * 4 + 2] = static_cast<uint8_t>((H[i] >> 8) & 0xFF);
        out[i * 4 + 3] = static_cast<uint8_t>(H[i] & 0xFF);
    }
    return out;
}

inline std::string toHex(const uint8_t* data, size_t len) {
    static const char* lut = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(lut[(data[i] >> 4) & 0x0F]);
        out.push_back(lut[data[i] & 0x0F]);
    }
    return out;
}

inline std::vector<uint8_t> fromHex(const std::string& hex) {
    if (hex.size() % 2 != 0) throw std::runtime_error("Invalid hex length");
    std::vector<uint8_t> out(hex.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        throw std::runtime_error("Invalid hex character");
    };
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<uint8_t>((nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]));
    return out;
}

inline std::string sha256Hex(const std::string& s) {
    auto d = sha256Bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return toHex(d.data(), d.size());
}

inline std::array<uint8_t, 32> hmacSha256Bytes(const std::string& key, const uint8_t* msg, size_t msgLen) {
    uint8_t kBlock[64] = {0};
    if (key.size() > 64) {
        auto kh = sha256Bytes(reinterpret_cast<const uint8_t*>(key.data()), key.size());
        std::memcpy(kBlock, kh.data(), 32);
    } else {
        std::memcpy(kBlock, key.data(), key.size());
    }
    std::vector<uint8_t> inner(64 + msgLen);
    std::vector<uint8_t> outer(64 + 32);
    for (int i = 0; i < 64; ++i) {
        inner[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36);
        outer[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5C);
    }
    if (msgLen > 0) std::memcpy(inner.data() + 64, msg, msgLen);
    auto ih = sha256Bytes(inner.data(), inner.size());
    std::memcpy(outer.data() + 64, ih.data(), 32);
    return sha256Bytes(outer.data(), outer.size());
}

inline std::string hmacSha256Hex(const std::string& key, const std::string& msg) {
    auto mac = hmacSha256Bytes(key, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    return toHex(mac.data(), mac.size());
}

// Cryptographically Secure OS Random Bytes (Windows RtlGenRandom CSPRNG / Linux /dev/urandom)
inline void csprngBytes(uint8_t* out, size_t len) {
    if (len == 0) return;
#ifdef _WIN32
    using RtlGenRandomFn = BOOLEAN (WINAPI*)(PVOID, ULONG);
    static RtlGenRandomFn rtlGen = []() -> RtlGenRandomFn {
        HMODULE h = LoadLibraryA("advapi32.dll");
        return h ? reinterpret_cast<RtlGenRandomFn>(GetProcAddress(h, "SystemFunction036")) : nullptr;
    }();
    if (rtlGen && rtlGen(out, static_cast<ULONG>(len))) return;
#else
    std::ifstream ur("/dev/urandom", std::ios::binary);
    if (ur && ur.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len))) return;
#endif
    // Fallback mixing random_device per byte (never single 32-bit mt19937 seed)
    std::random_device rd;
    for (size_t i = 0; i < len; ++i) out[i] = static_cast<uint8_t>(rd() & 0xFFu);
}

inline std::string randomTokenHex(size_t byteLen) {
    std::vector<uint8_t> buf(byteLen);
    csprngBytes(buf.data(), buf.size());
    return toHex(buf.data(), buf.size());
}

// Authenticated Encryption: [16B CSPRNG nonce][ciphertext][32B HMAC-SHA256(key, nonce || ciphertext)] -> hex
inline std::string encryptAuthHex(const std::string& plaintext, const std::string& key) {
    std::vector<uint8_t> out(16 + plaintext.size() + 32);
    csprngBytes(out.data(), 16);

    uint32_t ctr = 0;
    for (size_t off = 0; off < plaintext.size(); off += 32, ++ctr) {
        std::vector<uint8_t> blk;
        blk.insert(blk.end(), key.begin(), key.end());
        blk.insert(blk.end(), out.begin(), out.begin() + 16);
        for (int b = 0; b < 4; ++b) blk.push_back(static_cast<uint8_t>((ctr >> (b * 8)) & 0xFF));
        auto ks = sha256Bytes(blk.data(), blk.size());
        for (size_t j = 0; j < 32 && off + j < plaintext.size(); ++j)
            out[16 + off + j] = static_cast<uint8_t>(plaintext[off + j]) ^ ks[j];
    }
    auto tag = hmacSha256Bytes(key, out.data(), 16 + plaintext.size());
    std::memcpy(out.data() + 16 + plaintext.size(), tag.data(), 32);
    return toHex(out.data(), out.size());
}

inline std::string decryptAuthHex(const std::string& cipherHex, const std::string& key) {
    auto raw = fromHex(cipherHex);
    if (raw.size() < 48) throw std::runtime_error("Security Error: Ciphertext too short or corrupted");
    size_t ctLen = raw.size() - 48;
    auto expected = hmacSha256Bytes(key, raw.data(), 16 + ctLen);
    // Constant-time MAC verification (prevents timing attacks!)
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(expected[i] ^ raw[16 + ctLen + i]);
    if (diff != 0) throw std::runtime_error("Security Error: Authentication tag mismatch (wrong key or tampered data!)");

    std::string plain(ctLen, '\0');
    uint32_t ctr = 0;
    for (size_t off = 0; off < ctLen; off += 32, ++ctr) {
        std::vector<uint8_t> blk;
        blk.insert(blk.end(), key.begin(), key.end());
        blk.insert(blk.end(), raw.begin(), raw.begin() + 16);
        for (int b = 0; b < 4; ++b) blk.push_back(static_cast<uint8_t>((ctr >> (b * 8)) & 0xFF));
        auto ks = sha256Bytes(blk.data(), blk.size());
        for (size_t j = 0; j < 32 && off + j < ctLen; ++j)
            plain[off + j] = static_cast<char>(raw[16 + off + j] ^ ks[j]);
    }
    return plain;
}

inline std::string base64Encode(const std::string& in) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int val = 0, valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(T[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(T[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

inline std::string base64Decode(const std::string& in) {
    std::vector<int> T(256, -1);
    const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 64; ++i) T[static_cast<unsigned char>(A[i])] = i;
    std::string out;
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (T[c] == -1) break;
        val = (val << 6) + T[c];
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

inline std::string sanitizeHtml(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '&') out += "&amp;";
        else if (c == '"') out += "&quot;";
        else if (c == '\'') out += "&#39;";
        else out.push_back(c);
    }
    return out;
}

} // namespace crypto
} // namespace zvan

#endif // ZVAN_CRYPTO_HPP
