#include "aes_gcm.hpp"
#include "hex.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdexcept>

namespace {
constexpr int IVLEN = 12;   // GCM recommended
constexpr int TAGLEN = 16;  // 128-bit tag
}

AesGcm::AesGcm(const std::vector<unsigned char>& key) : key_(key) {
    if (key_.size() != 32) throw std::runtime_error("ENC key must be 32 bytes (256-bit).");
}

std::string AesGcm::encrypt(const std::string& plaintext) const {
    std::vector<unsigned char> iv(IVLEN);
    if (RAND_bytes(iv.data(), IVLEN) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    std::vector<unsigned char> ct(plaintext.size() + 16);
    int len = 0, total = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptInit failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IVLEN, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("set ivlen failed");
    }
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key_.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptInit key/iv failed");
    }
    if (EVP_EncryptUpdate(ctx, ct.data(), &len,
        reinterpret_cast<const unsigned char*>(plaintext.data()), (int)plaintext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptUpdate failed");
    }
    total += len;

    if (EVP_EncryptFinal_ex(ctx, ct.data() + total, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptFinal failed");
    }
    total += len;
    ct.resize(total);

    std::vector<unsigned char> tag(TAGLEN);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAGLEN, tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("get tag failed");
    }
    EVP_CIPHER_CTX_free(ctx);

    // Combine iv || ct || tag
    std::vector<unsigned char> out;
    out.reserve(iv.size() + ct.size() + tag.size());
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return to_hex(out);
}

std::string AesGcm::decrypt(const std::string& hex_blob) const {
    auto buf = from_hex(hex_blob);
    if (buf.size() < (size_t)(IVLEN + TAGLEN)) throw std::runtime_error("cipher too short");
    unsigned char* iv = buf.data();
    unsigned char* tag = buf.data() + buf.size() - TAGLEN;
    unsigned char* ct = buf.data() + IVLEN;
    int ctLen = (int)buf.size() - IVLEN - TAGLEN;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    std::vector<unsigned char> pt(ctLen + 16);
    int len = 0, total = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptInit failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IVLEN, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("set ivlen failed");
    }
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key_.data(), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptInit key/iv failed");
    }
    if (EVP_DecryptUpdate(ctx, pt.data(), &len, ct, ctLen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptUpdate failed");
    }
    total += len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAGLEN, tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("set tag failed");
    }
    int ok = EVP_DecryptFinal_ex(ctx, pt.data() + total, &len);
    EVP_CIPHER_CTX_free(ctx);
    if (ok != 1) throw std::runtime_error("auth failed (tag mismatch)");

    total += len;
    pt.resize(total);
    return std::string(reinterpret_cast<char*>(pt.data()), pt.size());
}
