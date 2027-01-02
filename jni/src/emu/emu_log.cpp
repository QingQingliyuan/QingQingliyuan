#include "emu_log.h"

#include <algorithm>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <deque>
#include <mutex>
#include <string>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace
{
constexpr std::size_t kMaxLogRingEntries = 180;
std::mutex g_mutex;
int g_fd = -1;
char g_path[160] = "(none)";
bool g_ready = false;
std::deque<emu::LogEntry> g_ring;
uint32_t g_ringSeq = 0;

bool TryOpen(const char *path)
{
	const int fd = ::open(path, O_CREAT | O_APPEND | O_WRONLY, 0644);
	if (fd < 0)
		return false;
	::dup2(fd, STDOUT_FILENO);
	::dup2(fd, STDERR_FILENO);
	g_fd = fd;
	std::snprintf(g_path, sizeof(g_path), "%s", path);
	std::setvbuf(stdout, nullptr, _IOLBF, 0);
	std::setvbuf(stderr, nullptr, _IOLBF, 0);
	g_ready = true;
	return true;
}

void FormatTime(char *buffer, size_t size)
{
	struct timeval tv{};
	::gettimeofday(&tv, nullptr);
	struct tm local{};
	::localtime_r(&tv.tv_sec, &local);
	std::snprintf(
		buffer,
		size,
		"%02d:%02d:%02d.%03d",
		local.tm_hour,
		local.tm_min,
		local.tm_sec,
		static_cast<int>(tv.tv_usec / 1000));
}
}

namespace emu
{
void InitLog(const char *path)
{
	bool opened = false;
	std::string failures;
	{
		std::lock_guard<std::mutex> lock(g_mutex);
		if (g_ready)
			return;

		if (path != nullptr)
		{
			errno = 0;
			if (TryOpen(path))
				opened = true;
			else
				failures += std::string(path) + " errno=" + std::to_string(errno) + "; ";
		}

		if (!opened)
		{
			static const char *kCandidates[] = {
				"/data/local/tmp/QingQingliyuan_emu.log",
				"/data/adb/QingQingliyuan_emu.log",
			};
			for (const char *candidate : kCandidates)
			{
				errno = 0;
				if (TryOpen(candidate))
				{
					opened = true;
					break;
				}
				failures += std::string(candidate) + " errno=" + std::to_string(errno) + "; ";
			}
		}
	}

	if (opened)
	{
		Log("I", "log sink OK: %s", g_path);
		if (!failures.empty())
			Log("W", "earlier log sink attempts failed: %s", failures.c_str());
	}
	else
	{
		const char *fallback = "[QingQingliyuan][W] no log file writable (/sdcard, /data/local/tmp, /data/adb), stderr only\n";
		(void)::write(STDERR_FILENO, fallback, std::strlen(fallback));
	}
}

const char *LogPath()
{
	return g_path;
}

void LogV(const char *level, const char *format, va_list args)
{
	char timeBuffer[32]{};
	FormatTime(timeBuffer, sizeof(timeBuffer));

	char message[1024]{};
	std::vsnprintf(message, sizeof(message), format, args);

	std::lock_guard<std::mutex> lock(g_mutex);
	char line[1200]{};
	const int length = std::snprintf(
		line,
		sizeof(line),
		"[%s][%s][QingQingliyuan] %s\n",
		timeBuffer,
		level,
		message);
	if (length > 0)
	{
		const size_t written = static_cast<size_t>(length) < sizeof(line)
								   ? static_cast<size_t>(length)
								   : sizeof(line) - 1;
		if (g_fd >= 0)
			(void)::write(g_fd, line, written);
		else
			(void)::write(STDERR_FILENO, line, written);

		emu::LogEntry entry;
		entry.seq = ++g_ringSeq;
		entry.level = (level != nullptr && level[0] != '\0') ? level[0] : 'I';
		entry.line.assign(line, written > 0 && line[written - 1] == '\n' ? written - 1 : written);
		if (g_ring.size() >= kMaxLogRingEntries)
			g_ring.pop_front();
		g_ring.push_back(std::move(entry));
	}
#ifdef __ANDROID__
	__android_log_print(
		std::strcmp(level, "E") == 0 ? ANDROID_LOG_ERROR
		: std::strcmp(level, "W") == 0 ? ANDROID_LOG_WARN
									   : ANDROID_LOG_INFO,
		"QingQingliyuan",
		"%s",
		message);
#endif
}

void Log(const char *level, const char *format, ...)
{
	va_list args;
	va_start(args, format);
	LogV(level, format, args);
	va_end(args);
}

void SnapshotLogLines(std::vector<LogEntry> &out, int filter, std::size_t maxCount)
{
	out.clear();
	std::lock_guard<std::mutex> lock(g_mutex);
	if (g_ring.empty() || maxCount == 0)
		return;
	out.reserve(std::min(maxCount, g_ring.size()));
	for (auto it = g_ring.rbegin(); it != g_ring.rend() && out.size() < maxCount; ++it)
	{
		bool match = true;
		if (filter == 1)
		{
			match = (it->level == 'W' || it->level == 'E');
		}
		else if (filter == 2)
		{
			match = it->line.find("dfm-coordinate") != std::string::npos ||
					it->line.find("camera") != std::string::npos;
		}
		else if (filter == 3)
		{
			// v108: 「解密与断点」= 断点解密3(bpdecrypt) / 外部模拟解密(dynkey、emu、bridge) / UDP / 驱动桥
			match = it->line.find("bpdecrypt") != std::string::npos ||
					it->line.find("dynkey") != std::string::npos ||
					it->line.find("udp") != std::string::npos ||
					it->line.find("emu") != std::string::npos ||
					it->line.find("bridge") != std::string::npos ||
					it->line.find("decrypt") != std::string::npos;
		}
		if (match)
			out.push_back(*it);
	}
	std::reverse(out.begin(), out.end());
}

void ClearLogBuffer()
{
	std::lock_guard<std::mutex> lock(g_mutex);
	g_ring.clear();
}
}
