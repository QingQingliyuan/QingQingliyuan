#pragma once

// ============================================================================
//  coordinate_decrypt_lab.h —— 四路坐标解密统一测试实验室
//
//  汇总并暴露四路坐标解密/解码能力，并提供完全离线的合成测试向量自检：
//    1. UDP 解密（KeyProvider 4 跳链 + Decoder RC4/33进制/Deflate + CoordinateTable）
//    2. 断点解密（FEnc 门禁 + 栈切片 + SampleContext 隔离哈希表 + 合成 ReadMemFn + Hold）
//    3. 外部模拟（SimulationCoordinateRuntime 状态机 + MappingEngine 四档仲裁与隔离）
//    4. 纯算法解码（PureCoordinateDecoder：字节切片/RingPool RPN/Algorithm2/边界声明）
//
//  约束：所有自检均基于离线合成测试向量（is_synthetic = true），不接触驱动、不运行游戏，
//        绝不污染全局运行态或伪造真机解密成功结论。
// ============================================================================

#include "decrypt/breakpoint_decrypt.h"
#include "decrypt/dfm_coordinate_mapping.h"
#include "decrypt/pure_coordinate_decoder.h"
#include "decrypt/udp_coordinate_table.h"
#include "decrypt/udp_key_provider.h"
#include "decrypt/udp_packet_decoder.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace qingqingliyuan::decrypt::lab
{

enum class TrackId : std::uint8_t
{
    Udp = 0,
    Breakpoint = 1,
    ExternalSim = 2,
    PureAlgorithm = 3,
};

constexpr std::size_t kTrackCount = 4;

struct CaseResult
{
    std::string name;
    bool passed = false;
    std::string detail;
};

struct TrackReport
{
    TrackId id = TrackId::Udp;
    std::string name;
    bool passed = false;
    bool is_synthetic = true;
    int cases_total = 0;
    int cases_passed = 0;
    int cases_failed = 0;
    double elapsed_ms = 0.0;
    std::string summary;
    std::string failure_reason;
    std::vector<CaseResult> cases;
};

struct LabReport
{
    bool has_run = false;
    bool all_passed = false;
    int total_cases = 0;
    int passed_cases = 0;
    int failed_cases = 0;
    double total_elapsed_ms = 0.0;
    std::string disclaimer =
        "离线合成测试向量（未连接驱动/未运行真实游戏目标），仅验证算法与状态机链路";
    std::array<TrackReport, kTrackCount> tracks{};
};

class CoordinateDecryptLab
{
public:
    static LabReport RunSelfTests();
    static LabReport LastReport();
    static bool HasRun();

    // 按单路独立运行，便于 CLI 精准过滤或单独复现
    static TrackReport RunUdpTrack();
    static TrackReport RunBreakpointTrack();
    static TrackReport RunExternalSimTrack();
    static TrackReport RunPureAlgorithmTrack();
};

const char *TrackName(TrackId id) noexcept;

} // namespace qingqingliyuan::decrypt::lab
