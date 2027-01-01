#pragma once

#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <string>
#include <unistd.h>

namespace file_detail {

class Descriptor {
public:
    Descriptor(const char *path, int flags)
        : fd_(path ? ::open(path, flags | O_CLOEXEC, 0666) : -1) {}

    ~Descriptor() {
        if (fd_ >= 0)
            ::close(fd_);
    }

    Descriptor(const Descriptor &) = delete;
    Descriptor &operator=(const Descriptor &) = delete;

    int get() const { return fd_; }
    explicit operator bool() const { return fd_ >= 0; }

private:
    int fd_;
};

inline ssize_t readSome(int fd, void *buffer, std::size_t size) {
    ssize_t count;
    do {
        count = ::read(fd, buffer, size);
    } while (count < 0 && errno == EINTR);
    return count;
}

} // namespace file_detail

inline std::size_t ReadFile(const char *path, void *buffer, std::size_t size) {
    if (!buffer || size == 0)
        return 0;

    file_detail::Descriptor file(path, O_RDONLY);
    if (!file)
        return 0;

    const auto count = file_detail::readSome(file.get(), buffer, size);
    return count > 0 ? static_cast<std::size_t>(count) : 0;
}

inline std::string ReadFile(const std::string &path) {
    file_detail::Descriptor file(path.c_str(), O_RDONLY);
    if (!file)
        return {};

    std::string contents;
    char buffer[4096];
    for (;;) {
        const auto count = file_detail::readSome(file.get(), buffer, sizeof(buffer));
        if (count < 0)
            return {};
        if (count == 0)
            return contents;
        contents.append(buffer, static_cast<std::size_t>(count));
    }
}

// Preserve the existing prefix-write semantics: bytes beyond size are left intact.
inline std::size_t WriteFile(const char *path, const void *buffer, std::size_t size) {
    if (!buffer && size != 0)
        return 0;

    file_detail::Descriptor file(path, O_WRONLY | O_CREAT);
    if (!file)
        return 0;

    const auto *bytes = static_cast<const char *>(buffer);
    std::size_t written = 0;
    while (written < size) {
        const auto count = ::write(file.get(), bytes + written, size - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            break;
        written += static_cast<std::size_t>(count);
    }
    return written;
}

inline std::size_t WriteFile(const std::string &path, const std::string &str) {
    return WriteFile(path.c_str(), str.data(), str.size());
}

inline bool isFileExist(const char *path) {
    return path && ::access(path, F_OK) == 0;
}
