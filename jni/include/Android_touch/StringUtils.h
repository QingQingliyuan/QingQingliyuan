#pragma once

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

inline bool isStartWith(const std::string &str, const char *prefix) {
    return prefix && str.rfind(prefix, 0) == 0;
}

inline bool isEqual(const char *lhs, const char *rhs) {
    return lhs && rhs && std::strcmp(lhs, rhs) == 0;
}

inline bool isEqual(const std::string &lhs, const char *rhs) {
    return rhs && lhs == rhs;
}

inline bool isEqual(const std::string &lhs, const std::string &rhs) {
    return lhs == rhs;
}

inline bool isContain(const std::string &str, const std::string &part) {
    return str.find(part) != std::string::npos;
}

inline bool isAlphaNumericString(const char *str) {
    if (!str)
        return false;
    while (*str) {
        if (!std::isalnum(static_cast<unsigned char>(*str++)))
            return false;
    }
    return true;
}

inline std::vector<std::string> split(const std::string &str, char delim = ' ') {
    std::vector<std::string> tokens;
    auto begin = str.find_first_not_of(delim);
    while (begin != std::string::npos) {
        const auto end = str.find(delim, begin);
        tokens.emplace_back(str, begin, end - begin);
        if (end == std::string::npos)
            break;
        begin = str.find_first_not_of(delim, end);
    }
    return tokens;
}

inline std::string fileNameFromPath(const std::string &path) {
    const auto slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

inline std::string fileDirectory(const std::string &path) {
    const auto slash = path.find_last_of("/\\");
    return slash == std::string::npos ? std::string{} : path.substr(0, slash);
}

inline std::string fileExtension(const std::string &path) {
    const auto dot = path.rfind('.');
    const auto slash = path.find_last_of("/\\");
    const auto start = slash == std::string::npos ? 0 : slash + 1;
    if (dot == std::string::npos || dot <= start)
        return {};
    return path.substr(dot + 1);
}

// Both legacy helpers remove internal characters as well as leading/trailing ones.
inline void trimStr(std::string &str) {
    str.erase(std::remove(str.begin(), str.end(), ' '), str.end());
}

inline void Trim(std::string &str) {
    str.erase(std::remove_if(str.begin(), str.end(), [](unsigned char c) {
        return std::isspace(c);
    }), str.end());
}

inline bool ValidateHex(std::string &hex) {
    Trim(hex);
    if (isStartWith(hex, "0x") || isStartWith(hex, "0X"))
        hex.erase(0, 2);
    return !hex.empty() && hex.size() % 2 == 0 &&
           std::all_of(hex.begin(), hex.end(), [](unsigned char c) { return std::isxdigit(c); });
}
