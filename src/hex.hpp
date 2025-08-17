#pragma once
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>

inline std::string to_hex(const std::vector<unsigned char>& v) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (auto b : v) oss << std::setw(2) << (int)b;
    return oss.str();
}

inline std::vector<unsigned char> from_hex(const std::string& s) {
    std::vector<unsigned char> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        unsigned int byte;
        std::stringstream ss;
        ss << std::hex << s.substr(i, 2);
        ss >> byte;
        out.push_back(static_cast<unsigned char>(byte));
    }
    return out;
}
