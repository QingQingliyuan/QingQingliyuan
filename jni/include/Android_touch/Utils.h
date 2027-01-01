#ifndef GAMEHELPER_UTILS_H
#define GAMEHELPER_UTILS_H

#include "FileUtils.h"
#include "StringUtils.h"

#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <iterator>
#include <jni.h>
#include <random>
#include <sys/system_properties.h>

inline std::string getSystemProperty(const char *name) {
    char tmp[PROP_VALUE_MAX]{0};
    __system_property_get(name, tmp);
    return tmp;
}

inline bool getLocalLanguageIsCN() {
    std::string strs[] = {
            getSystemProperty("persist.sys.locale"),
            getSystemProperty("ro.product.locale"),
            getSystemProperty("persist.sys.country"),
            getSystemProperty("persist.sys.language"),
    };
    return std::any_of(std::begin(strs), std::end(strs), [](const std::string &str) {
        return isContain(str, "zh") || isContain(str, "CN");
    });
}

inline int getAndroidSDKLevel() {
    static int var = 0;
    if (var > 0)
        return var;

    var = std::stoi(getSystemProperty("ro.build.version.sdk"));
    return var;
}

inline int getAndroidVersion() {
    static int var = 0;
    if (var > 0)
        return var;

    var = std::stoi(getSystemProperty("ro.build.version.release"));
    return var;
}

inline void genRandomString(char *string, int length) {
    int flag, i;
    srand((unsigned) time(NULL) + length);
    for (i = 0; i < length - 1; i++) {
        flag = rand() % 3;
        switch (flag) {
            case 0:
                string[i] = 'A' + rand() % 26;
                break;
            case 1:
                string[i] = 'a' + rand() % 26;
                break;
            case 2:
                string[i] = '0' + rand() % 10;
                break;
            default:
                string[i] = 'x';
                break;
        }
    }
    string[length - 1] = '\0';
}

inline std::string getRandomString(int length) {
    std::string str;
    srand((unsigned) time(NULL) + length);
    for (int i = 0; i < length - 1; i++) {
        switch (rand() % 3) {
            case 0:
                str += 'A' + rand() % 26;
                break;
            case 1:
                str += 'a' + rand() % 26;
                break;
            case 2:
                str += '0' + rand() % 10;
                break;
            default:
                str += 'x';
                break;
        }
    }
    return str;
}

inline void genRandomStringLetter(char *string, int length) {
    int flag, i;
    srand((unsigned) time(NULL) + length);
    for (i = 0; i < length - 1; i++) {
        flag = rand() % 3;
        switch (flag) {
            case 0:
                string[i] = 'A' + rand() % 26;
                break;
            case 1:
                string[i] = 'a' + rand() % 26;
                break;
            default:
                string[i] = 'x';
                break;
        }
    }
    string[length - 1] = '\0';
}

inline std::string getRandomStringLetter(int length) {
    std::string str;
    int flag, i;
    srand((unsigned) time(NULL) + length);
    for (i = 0; i < length - 1; i++) {
        flag = rand() % 3;
        switch (flag) {
            case 0:
                str += 'A' + rand() % 26;
                break;
            case 1:
                str += 'a' + rand() % 26;
                break;
            default:
                str += 'x';
                break;
        }
    }
    return str;
}


inline uint8_t *FindBytes(const uint8_t *dest, size_t dest_n, const uint8_t *src, size_t src_n) {
    for (int i = 0; i < dest_n - src_n; ++i) {
        size_t j = 0;
        while (j < src_n && dest[i + j] == src[j]) {
            j++;
        }
        if (j == src_n) {
            return (uint8_t *) (dest + i);
        }
    }
    return nullptr;
}

inline std::string getJString(JNIEnv *env, jstring jstr) {
    if (jstr == nullptr || env == nullptr) {
        return {};
    }
    const char *cstr = env->GetStringUTFChars(jstr, nullptr);
    if (!cstr)
        return {};
    std::string str(cstr);
    env->ReleaseStringUTFChars(jstr, cstr);
    return str;
}

inline int getRandomNumber(int minNumber, int maxNumber) {
    std::random_device rd;  // 随机设备，用于生成种子
    std::mt19937 gen(rd());  // Mersenne Twister 随机数引擎，可以替换为其他引擎
    std::uniform_int_distribution<int> distribution(minNumber, maxNumber);
    return distribution(gen);
}

#endif
