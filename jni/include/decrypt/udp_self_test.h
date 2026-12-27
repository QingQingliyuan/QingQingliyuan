// ============================================================================
//  udp_self_test.h —— UDP 解码链路自检（不依赖抓包、不依赖真密钥）
//
//  为什么需要它：
//    真机上「抓包 / 魔数 / 解出」三个计数任一为 0，都可能是驱动没装上、
//    包还没来、或者密钥没取到。这三件事都在抓包链路里，一旦某个环节坏掉，
//    只看 UI 无法区分「链路坏」还是「游戏没发包」。
//
//  本模块反过来做：自己造一条完全合法的加密包（0x00000B00 头 + RC4 + 33 进制
//  校验 + 可选 raw deflate），用真实的 Decoder 解，再用真实的 CoordinateTable
//  解析，最后按 id 查回来比对坐标。全程走生产代码，只有密钥是本次随机生成的。
//
//  结论只有两种：
//    PASS —— 解密算法 / 子记录走表 / 坐标表 / 按 id 查询 四段全通；
//    FAIL —— 明确指出断在哪一段（stage 字段）。
//
//  注意：自检用局部 Decoder / 局部 CoordinateTable，不写全局状态，
//        不会污染正在跑的抓包统计，也不会在屏幕上留下假点。
// ============================================================================
#pragma once

#include <cstdint>

namespace qingqingliyuan::udp
{

struct SelfTestReport
{
    bool ok = false;
    char stage[64]{};   // 通过的最后一站 / 失败所在环节
    char detail[256]{}; // 具体数值或失败原因
    // 造包时写入的坐标（PASS 时与查回值一致）
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float back_x = 0.0f;
    float back_y = 0.0f;
    float back_z = 0.0f;
    std::uint32_t id = 0;
    bool compressed = false;
};

// 跑一次自检并写入内部「最近一次结果」缓冲（同时打 logcat: QingQingliyuanUdp）。
SelfTestReport RunDecoderSelfTest();

// 最近一次自检的可读结论（多行文本，供 UI 直接 TextUnformatted）。
// 还没跑过时返回提示语。
const char *LastSelfTestReport();

} // namespace qingqingliyuan::udp

