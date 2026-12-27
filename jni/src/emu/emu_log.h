#pragma once

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace emu
{
struct LogEntry
{
    uint32_t seq = 0;
    char level = 'I';
    std::string line;
};

// Redirects stdout/stderr to a log file (append) and keeps logcat output.
// Paths tried in order: /sdcard/QingQingliyuan_emu.log, /data/local/tmp/QingQingliyuan_emu.log,
// /data/adb/QingQingliyuan_emu.log.
void InitLog(const char *path = nullptr);
const char *LogPath();

void LogV(const char *level, const char *format, va_list args);
void Log(const char *level, const char *format, ...);

// filter: 0=all, 1=warn+error, 2=coordinate, 3=decrypt/bp/udp/emu
void SnapshotLogLines(std::vector<LogEntry> &out,
                      int filter = 0,
                      std::size_t maxCount = 80);
void ClearLogBuffer();
}

#define EMU_LOGI(...) ::emu::Log("I", __VA_ARGS__)
#define EMU_LOGW(...) ::emu::Log("W", __VA_ARGS__)
#define EMU_LOGE(...) ::emu::Log("E", __VA_ARGS__)
