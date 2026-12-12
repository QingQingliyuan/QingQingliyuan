#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace CoordDecrypt
{
struct Coordinate
{
	float x = 0.0f;
	float y = 0.0f;
	float z = 0.0f;
};

struct ShellcodeDumpResult
{
	bool saved = false;
	bool complete = false;
	uint64_t base = 0;
	uint64_t entry = 0;
	size_t size = 0;
	size_t pagesRead = 0;
	size_t pagesFailed = 0;
	std::string directory;
	std::string textPath;
	std::string binaryPath;
	std::string message;
};

struct DebugInfo
{
	uint64_t libUE4 = 0;
	uint64_t bridgeSlot = 0;
	uint64_t bridgeObject = 0;
	uint64_t ctx = 0;
	uint64_t entry = 0;
	uint64_t v87 = 0;
	uint64_t keyOffset = 0;
	uint64_t ringOffset = 0;
	int64_t indexOffset = 0;
	int32_t poolPtrOffset = 0;
	bool v87Supported = false;
	bool unicornReady = false;
	bool paramsReady = false;
	// v20: 0=未就绪 / 1=明文直读（ComponentToWorld）/ 2=桥仿真
	int mode = 0;
};

void Tick(bool enabled, uint64_t libUE4);
bool TryRead(uint64_t component, Coordinate &out);
bool GetActor(uint64_t libUE4, uint64_t component, Coordinate &out);
ShellcodeDumpResult DumpShellcode(uint64_t libUE4);
bool Probe(uint64_t libUE4, uint64_t component);
bool GetDebugInfo(DebugInfo &info);
void Reset();
}
