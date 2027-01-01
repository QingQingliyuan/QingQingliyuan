#ifndef GAMEHELPER_VECTORSTRUCT_H
#define GAMEHELPER_VECTORSTRUCT_H

#include <cassert>
#include <cmath>

struct My_Vector2 {
    float x;
    float y;

    My_Vector2() : x(0), y(0) {}

    My_Vector2(float x, float y) : x(x), y(y) {}

    My_Vector2 operator+(const My_Vector2 &other) const {
        return My_Vector2(x + other.x, y + other.y);
    }

    My_Vector2 operator+(float other) const {
        return My_Vector2(x + other, y + other);
    }

    My_Vector2 operator-(const My_Vector2 &other) const {
        return My_Vector2(x - other.x, y - other.y);
    }

    My_Vector2 operator-(float other) const {
        return My_Vector2(x - other, y - other);
    }

    My_Vector2 operator*(const My_Vector2 &other) const {
        return My_Vector2(x * other.x, y * other.y);
    }

    My_Vector2 operator*(float value) const {
        return My_Vector2(x * value, y * value);
    }

    My_Vector2 operator/(const My_Vector2 &other) const {
        if (other.x != 0 && other.y != 0) {
            return My_Vector2(x / other.x, y / other.y);
        }
        return My_Vector2();
    }

    My_Vector2 operator/(float value) const {
        if (value != 0) {
            return My_Vector2(x / value, y / value);
        }
        return My_Vector2();
    }

    My_Vector2 operator-() const {
        return My_Vector2(-x, -y);
    }

    My_Vector2 &operator+=(const My_Vector2 &other) {
        return *this = *this + other;
    }

    My_Vector2 &operator-=(const My_Vector2 &other) {
        return *this = *this - other;
    }

    My_Vector2 &operator+=(float value) {
        return *this = *this + value;
    }

    My_Vector2 &operator-=(float value) {
        return *this = *this - value;
    }

    My_Vector2 &operator*=(float value) {
        return *this = *this * value;
    }

    My_Vector2 &operator*=(const My_Vector2 &other) {
        return *this = *this * other;
    }

    My_Vector2 &operator/=(float value) {
        return *this = *this / value;
    }

    bool operator==(const My_Vector2 &other) const {
        return x == other.x && y == other.y;
    }

    bool operator!=(const My_Vector2 &other) const {
        return !(*this == other);
    }

    float operator[](int index) const {
        assert(index >= 0 && index < 2);
        return index == 0 ? x : y;
    }

    float &operator[](int index) {
        assert(index >= 0 && index < 2);
        return index == 0 ? x : y;
    }

    bool NotHaveZero() const {
        return x != 0 && y != 0;
    }

    void zero() {
        x = y = 0;
    }

    float length() const {
        return std::sqrt(x * x + y * y);
    }
};

struct My_Vector3 {
    float x;
    float y;
    float z;

    My_Vector3() : x(0), y(0), z(0) {}

    My_Vector3(float x, float y, float z) : x(x), y(y), z(z) {}

    explicit My_Vector3(float value) : x(value), y(value), z(value) {}

    My_Vector3 operator+(const My_Vector3 &other) const {
        return My_Vector3(x + other.x, y + other.y, z + other.z);
    }

    My_Vector3 operator+(float other) const {
        return My_Vector3(x + other, y + other, z + other);
    }

    My_Vector3 operator-(const My_Vector3 &other) const {
        return My_Vector3(x - other.x, y - other.y, z - other.z);
    }

    My_Vector3 operator-(float other) const {
        return My_Vector3(x - other, y - other, z - other);
    }

    My_Vector3 operator*(const My_Vector3 &other) const {
        return My_Vector3(x * other.x, y * other.y, z * other.z);
    }

    My_Vector3 operator*(float value) const {
        return My_Vector3(x * value, y * value, z * value);
    }

    My_Vector3 operator/(float value) const {
        if (value != 0) {
            return My_Vector3(x / value, y / value, z / value);
        }
        return My_Vector3();
    }

    My_Vector3 operator-() const {
        return My_Vector3(-x, -y, -z);
    }

    My_Vector3 &operator+=(const My_Vector3 &other) {
        return *this = *this + other;
    }

    My_Vector3 &operator-=(const My_Vector3 &other) {
        return *this = *this - other;
    }

    My_Vector3 &operator+=(float value) {
        return *this = *this + value;
    }

    My_Vector3 &operator-=(float value) {
        return *this = *this - value;
    }

    My_Vector3 &operator*=(float value) {
        return *this = *this * value;
    }

    My_Vector3 &operator*=(const My_Vector3 &other) {
        return *this = *this * other;
    }

    My_Vector3 &operator/=(float value) {
        return *this = *this / value;
    }

    bool operator==(const My_Vector3 &other) const {
        return x == other.x && y == other.y && z == other.z;
    }

    bool operator!=(const My_Vector3 &other) const {
        return !(*this == other);
    }

    float operator[](int index) const {
        assert(index >= 0 && index < 3);
        return index == 0 ? x : (index == 1 ? y : z);
    }

    float &operator[](int index) {
        assert(index >= 0 && index < 3);
        return index == 0 ? x : (index == 1 ? y : z);
    }

    void Zero() {
        x = y = z = 0;
    }

    float length() const {
        return std::sqrt(x * x + y * y + z * z);
    }

    bool isValid() const {
        return x != 0 && y != 0 && z != 0 && !std::isnan(x) && !std::isnan(y) && !std::isnan(z);
    }

    static float dot(const My_Vector3 &a, const My_Vector3 &b) {
        return a.x * b.x + a.y * b.y + a.z * b.z;
    }

    static bool inRange(const My_Vector3 &target, const My_Vector3 &min, const My_Vector3 &max) {
        return target.x > min.x && target.x < max.x && target.y > min.y && target.y < max.y &&
               target.z > min.z && target.z < max.z;
    }
};

struct My_Vector4 {
    float x;
    float y;
    float z;
    float w;

    My_Vector4() : x(0), y(0), z(0), w(0) {}

    My_Vector4(float x, float y, float z, float w) : x(x), y(y), z(z), w(w) {}

    explicit My_Vector4(float value) : x(value), y(value), z(value), w(value) {}

    My_Vector4 operator+(const My_Vector4 &other) const {
        return My_Vector4(x + other.x, y + other.y, z + other.z, w + other.w);
    }

    My_Vector4 operator+(float other) const {
        return My_Vector4(x + other, y + other, z + other, w + other);
    }

    My_Vector4 operator-(const My_Vector4 &other) const {
        return My_Vector4(x - other.x, y - other.y, z - other.z, w - other.w);
    }

    My_Vector4 operator-(float other) const {
        return My_Vector4(x - other, y - other, z - other, w - other);
    }

    My_Vector4 operator*(float value) const {
        return My_Vector4(x * value, y * value, z * value, w * value);
    }

    My_Vector4 operator*(const My_Vector4 &other) const {
        return My_Vector4(x * other.x, y * other.y, z * other.z, w * other.w);
    }

    My_Vector4 operator/(float value) const {
        if (value != 0) {
            return My_Vector4(x / value, y / value, z / value, w / value);
        }
        return My_Vector4();
    }

    My_Vector4 operator-() const {
        return My_Vector4(-x, -y, -z, -w);
    }

    My_Vector4 &operator+=(const My_Vector4 &other) {
        return *this = *this + other;
    }

    My_Vector4 &operator-=(const My_Vector4 &other) {
        return *this = *this - other;
    }

    My_Vector4 &operator+=(float value) {
        return *this = *this + value;
    }

    My_Vector4 &operator-=(float value) {
        return *this = *this - value;
    }

    My_Vector4 &operator*=(float value) {
        return *this = *this * value;
    }

    My_Vector4 &operator*=(const My_Vector4 &other) {
        return *this = *this * other;
    }

    My_Vector4 &operator/=(float value) {
        return *this = *this / value;
    }

    bool operator==(const My_Vector4 &other) const {
        return x == other.x && y == other.y && z == other.z && w == other.w;
    }

    bool operator!=(const My_Vector4 &other) const {
        return !(*this == other);
    }

    float operator[](int index) const {
        assert(index >= 0 && index < 4);
        return index < 2 ? (index == 0 ? x : y) : (index == 2 ? z : w);
    }

    float &operator[](int index) {
        assert(index >= 0 && index < 4);
        return index < 2 ? (index == 0 ? x : y) : (index == 2 ? z : w);
    }

    void Zero() {
        x = y = z = w = 0;
    }

    bool NotHaveZero() const {
        return x != 0 && y != 0 && z != 0 && w != 0;
    }

    float length() const {
        return std::sqrt(x * x + y * y + z * z + w * w);
    }
};

inline My_Vector4 vec4_mult(const My_Vector4 &vec, const My_Vector4 &vec2) {
    return vec * vec2;
}

inline My_Vector4 vec4_piu(const My_Vector4 &vec, const My_Vector4 &vec2) {
    return vec + vec2;
}

inline My_Vector4 vec4_meno(const My_Vector4 &vec, const My_Vector4 &vec2) {
    return vec - vec2;
}

inline float q2djl(const My_Vector2 &vec, const My_Vector2 &vec2) {
    return (vec - vec2).length();
}

inline float q3djl(const My_Vector3 &vec, const My_Vector3 &vec2) {
    return (vec - vec2).length();
}

inline bool isInRange(const My_Vector2 &target, const My_Vector2 &min, const My_Vector2 &max) {
    return target.x > min.x && target.x < max.x && target.y > min.y && target.y < max.y;
}

inline bool isInRange(const My_Vector3 &target, const My_Vector3 &min, const My_Vector3 &max) {
    return My_Vector3::inRange(target, min, max);
}

struct _Int2 {
    int x;
    int y;
};

struct _Int3 {
    int x;
    int y;
    int z;
};

#endif
