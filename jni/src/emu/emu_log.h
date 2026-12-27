#pragma once

#include <cstdarg>

namespace emu
{
// Redirects stdout/stderr to a log file (append) and keeps logcat output.
// Paths tried in order: /sdcard/QingQingliyuan_emu.log, /data/local/tmp/QingQingliyuan_emu.log,
// /data/adb/QingQingliyuan_emu.log.
void InitLog(const char *path = nullptr);
const char *LogPath();

void LogV(const char *level, const char *format, va_list args);
void Log(const char *level, const char *format, ...);
}

#define EMU_LOGI(...) ::emu::Log("I", __VA_ARGS__)
#define EMU_LOGW(...) ::emu::Log("W", __VA_ARGS__)
#define EMU_LOGE(...) ::emu::Log("E", __VA_ARGS__)

