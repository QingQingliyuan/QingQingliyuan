#include "Android_touch/FileUtils.h"
#include "Android_touch/StringUtils.h"
#include "Android_touch/VectorStruct.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <type_traits>

namespace {

void checkFiles() {
    char path[] = "common-test-XXXXXX";
    const int fd = ::mkstemp(path);
    assert(fd >= 0);
    ::close(fd);

    std::string data(9000, 'a');
    data[4095] = '\0';
    data.back() = 'z';
    assert(WriteFile(path, data) == data.size());
    assert(ReadFile(path) == data);
    assert(WriteFile(path, "xy", 2) == 2);
    data.replace(0, 2, "xy");
    assert(ReadFile(path) == data);

    // File descriptor 0 is valid and must be closed by the helper.
    const int saved = ::dup(STDIN_FILENO);
    ::close(STDIN_FILENO);
    char prefix[3]{};
    assert(ReadFile(path, prefix, sizeof(prefix)) == sizeof(prefix));
    assert(std::memcmp(prefix, "xya", sizeof(prefix)) == 0);
    assert(::fcntl(STDIN_FILENO, F_GETFD) == -1 && errno == EBADF);
    if (saved >= 0) {
        assert(::dup2(saved, STDIN_FILENO) == STDIN_FILENO);
        ::close(saved);
    }
    assert(ReadFile(".", prefix, sizeof(prefix)) == 0);
    assert(ReadFile(path, nullptr, 1) == 0);
    assert(WriteFile(path, nullptr, 1) == 0);
    assert(isFileExist(path));
    assert(::unlink(path) == 0);
    assert(!isFileExist(path));
    assert(ReadFile(path).empty());
}

void checkStrings() {
    assert(isStartWith("abc", "ab") && !isStartWith("abc", nullptr));
    assert(isEqual("abc", "abc") && !isEqual("abc", nullptr));
    assert(isAlphaNumericString("Abc123") && !isAlphaNumericString("\xff"));
    assert(split("  ").empty());
    assert((split(",,one,two,,,three", ',') == std::vector<std::string>{"one", "two", "three"}));
    assert(fileNameFromPath("test.txt") == "test.txt");
    assert(fileNameFromPath("subdir/").empty());
    assert(fileDirectory("one\\two\\file") == "one\\two");
    assert(fileExtension("dir.ext/name").empty());
    assert(fileExtension(".hidden").empty());
    assert(fileExtension("one\\two.tar.gz") == "gz");
    std::string text = " \t0Xab cd\r\n";
    assert(ValidateHex(text) && text == "abcd");
    for (std::string bad : {"", "0x", "ABC", "fg", "\xff\xff"})
        assert(!ValidateHex(bad));
}

template <class Vector, int N>
void checkVector(Vector value) {
    static_assert(std::is_trivially_copyable_v<Vector>);
    static_assert(sizeof(Vector) == N * sizeof(float));
    const Vector original = value;
    for (int i = 0; i < N; ++i) {
        value[i] = original[i] + 1;
        assert(value[i] == i + 2);
    }
    value -= 1;
    assert(value == original);
    value += original;
    value *= 2;
    value /= 4;
    assert(value == original);
    value *= 2;
    value /= value.x;
    assert(value == original / original.x);
    value /= 0;
    assert(value == Vector{} && value == original / 0);
}

} // namespace

int main() {
    checkFiles();
    checkStrings();
    checkVector<My_Vector2, 2>({1, 2});
    checkVector<My_Vector3, 3>({1, 2, 3});
    checkVector<My_Vector4, 4>({1, 2, 3, 4});
    const My_Vector2 pair{3, 4};
    assert(pair.length() == 5 && pair.NotHaveZero());
    assert(My_Vector3::dot({1, 2, 3}, {3, 2, 1}) == 10);
    assert(!isInRange(My_Vector3(1), My_Vector3(1), My_Vector3(3)));
    std::puts("Utility tests passed");
}
