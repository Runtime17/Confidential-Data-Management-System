#pragma once
#include <string>
#include <vector>

class AesGcm {
public:
    explicit AesGcm(const std::vector<unsigned char>& key);
    std::string encrypt(const std::string& plaintext) const; // returns hex IV||CT||TAG
    std::string decrypt(const std::string& hex_blob) const;   // expects hex IV||CT||TAG
private:
    std::vector<unsigned char> key_;
};
