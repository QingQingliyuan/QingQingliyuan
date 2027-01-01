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

// v24: FEncHandler（CoreUObject，Size 0x4）
//   +0x0 uint16 Index      == 0xFFFF 表示明文；否则是密钥表 key
//   +0x2 int8   bEncrypted
//   +0x3 uint8  flags      bit0 bDynamic / bit1 bShareKey
// 它跟着 FEncVector(+0xC) 与 FEncTransform(+0x28) 一起出现。
// 以前 ReadPlainPosition 完全不看这个字段，把密文当明文喂给 W2S，
// 结果就是「框画出来了但全挤在地图中间」。
struct EncInfo
{
	bool readOk = false;
	uint16_t index = 0xFFFF;
	int8_t bEncrypted = 0;
	uint8_t flags = 0;
	// 该 component 上找到的字段来源：0x210=FEncTransform / 0x148=FEncVector
	uint64_t sourceOffset = 0;
	bool IsPlain() const { return readOk && index == 0xFFFF; }
	bool IsEncrypted() const { return readOk && index != 0xFFFF; }
};

// 运行时解密管线的全局状态（libUE4 模块内 VA）。
//   +0x200beb68 : uint8  MODE（只有 ==2 才走解密分支）
//   +0x200beb60 : void*  解密函数指针（DecVector 内部 blr 调用）
//   +0x200bebb8 : void*  另一个已注册的原语（0xa7000c0）
struct PipelineInfo
{
	bool readOk = false;
	uint8_t mode = 0;
	uint64_t decryptFn = 0;
	uint64_t auxFn = 0;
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
bool IsComponentOutOfRange(uint64_t component);
// v24: 只读探针，不依赖解密链路是否就绪。
bool ReadEncInfo(uint64_t component, EncInfo &info);
bool ReadPipelineInfo(uint64_t libUE4, PipelineInfo &info);
bool GetActor(uint64_t libUE4, uint64_t component, Coordinate &out);
ShellcodeDumpResult DumpShellcode(uint64_t libUE4);
bool Probe(uint64_t libUE4, uint64_t component);
bool GetDebugInfo(DebugInfo &info);
void Reset();
}
