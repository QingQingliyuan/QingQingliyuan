#include "draw.h"
#include "Offsets.h"
#include "UEhelper.h"

#include "Android_my_imgui/my_imgui.h"
#include "Android_touch/TouchHelperA.h"
#include "dfm_player_esp.h"
#include "physx_los.h"
#include "Android_draw/coordinate_diagnostics.h"
#include "decrypt/udp_coordinate_table.h"
#include "decrypt/udp_self_test.h"
#include "decrypt/udp_pipeline.h"
#include "emu/emu_runtime.h"

#include <algorithm>
#include <android/log.h>
#include <cfloat>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <cmath>
#include <string>
#include <vector>

bool running_flag = true;
std::unique_ptr<AndroidImgui> graphics;
ANativeWindow *window = nullptr;
android::ANativeWindowCreator::DisplayInfo displayInfo;
ImGuiWindow *g_window = nullptr;
int abs_ScreenX = 0;
int abs_ScreenY = 0;
int native_window_screen_x = 0;
int native_window_screen_y = 0;

namespace
{

bool ReadWmDisplaySize(int &width, int &height)
{
    FILE *pipe = popen("wm size 2>/dev/null", "r");
    if (pipe == nullptr)
        return false;

    int physicalWidth = 0;
    int physicalHeight = 0;
    int overrideWidth = 0;
    int overrideHeight = 0;
    char line[256]{};
    while (fgets(line, sizeof(line), pipe) != nullptr)
    {
        int parsedWidth = 0;
        int parsedHeight = 0;
        if (sscanf(
                line,
                "Override size: %dx%d",
                &parsedWidth,
                &parsedHeight) == 2)
        {
            overrideWidth = parsedWidth;
            overrideHeight = parsedHeight;
        }
        else if (sscanf(
                     line,
                     "Physical size: %dx%d",
                     &parsedWidth,
                     &parsedHeight) == 2)
        {
            physicalWidth = parsedWidth;
            physicalHeight = parsedHeight;
        }
    }
    pclose(pipe);

    if (overrideWidth > 0 && overrideHeight > 0)
    {
        width = overrideWidth;
        height = overrideHeight;
        return true;
    }
    if (physicalWidth > 0 && physicalHeight > 0)
    {
        width = physicalWidth;
        height = physicalHeight;
        return true;
    }
    return false;
}

} // namespace

void init_My_drawdata()
{
    ImGuiStyle &style = ImGui::GetStyle();
    style.WindowRounding = 8.0f;
    style.FrameRounding = 5.0f;
    style.ScaleAllSizes(2.0f);
    (void)ImGui::My_Android_LoadSystemFont(26.0f);
}

void screen_config()
{
    displayInfo = android::ANativeWindowCreator::GetDisplayInfo();
    if (displayInfo.width <= 0 || displayInfo.height <= 0)
    {
        static int fallbackWidth = 0;
        static int fallbackHeight = 0;
        static auto lastProbe = std::chrono::steady_clock::time_point{};
        const auto now = std::chrono::steady_clock::now();
        if (lastProbe.time_since_epoch().count() == 0 ||
            now - lastProbe >= std::chrono::seconds(5))
        {
            lastProbe = now;
            if (ReadWmDisplaySize(fallbackWidth, fallbackHeight))
            {
                __android_log_print(
                    ANDROID_LOG_WARN,
                    "JoJo",
                    "SurfaceComposer display probe failed; wm size fallback=%dx%d",
                    fallbackWidth,
                    fallbackHeight);
            }
        }
        if (fallbackWidth > 0 && fallbackHeight > 0)
        {
            displayInfo.width = fallbackWidth;
            displayInfo.height = fallbackHeight;
        }
    }
    abs_ScreenX = static_cast<int>(
        std::max(displayInfo.width, displayInfo.height));
    abs_ScreenY = static_cast<int>(
        std::min(displayInfo.width, displayInfo.height));
}

bool drawBegin()
{
    static std::uint32_t orientation = UINT32_MAX;
    screen_config();
    if (orientation != displayInfo.orientation)
    {
        orientation = displayInfo.orientation;
        Touch::setOrientation(static_cast<int>(displayInfo.orientation));
        if (g_window != nullptr)
        {
            g_window->Pos.x = 100.0f;
            g_window->Pos.y = 125.0f;
        }
    }
    return true;
}

void Layout_tick_UI()
{
    config.coordinate_mode = std::clamp(config.coordinate_mode, 0, 4);
    ImGui::Begin(
        "JoJo内核",
        nullptr,
        ImGuiWindowFlags_NoScrollbar |
            ImGuiWindowFlags_NoScrollWithMouse |
            ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_AlwaysAutoResize);

    ImGui::Text(
        "帧延迟 %.1f ms | %.1f FPS",
        1000.0f / ImGui::GetIO().Framerate,
        ImGui::GetIO().Framerate);
    ImGui::Separator();

    if (ImGui::BeginTabBar("Tab"))
    {
        if (ImGui::BeginTabItem("总览"))
        {
            ImGui::SliderInt(
                "目标帧率",
                &config.renderTargetFps,
                15,
                200,
                "%d",
                ImGuiSliderFlags_AlwaysClamp);
            if (ImGui::Button("保存设置", ImVec2(-FLT_MIN, 0.0f)))
                saveConfig();
            if (ImGui::Button("刷新进程", ImVec2(-FLT_MIN, 0.0f)))
                init_game();
            ImGui::Text("PID: %d", static_cast<int>(game_pid));
            ImGui::Text("状态: %s", game_runtime_status());
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("坐标扫描"))
        {
            static const char *const coordinateModes[] = {
                "自动：A / B / 原路径回退",
                "原路径：Mesh / Root",
                "候选 A",
                "候选 B",
                "Mesh"};
            ImGui::Combo(
                "坐标来源",
                &config.coordinate_mode,
                coordinateModes,
                5);
            if (ImGui::Button(config.coordinate_scan ? "停止扫描" : "开始扫描"))
                config.coordinate_scan = !config.coordinate_scan;
            ImGui::SameLine();
            if (ImGui::Button("清空统计"))
                JoJoCoordinates::ResetDiagnostics();
            ImGui::SameLine();
            if (ImGui::Button("保存设置##coordinate"))
                saveConfig();

            ImGui::TextDisabled("扫描仅校验已知候选，不搜索未知内存。");
            ImGui::TextDisabled("校验通过不等于当前赛季适配。");
            const JoJoCoordinates::Diagnostics diagnostics =
                JoJoCoordinates::GetDiagnostics();
            ImGui::Separator();
            ImGui::Text(
                "上一帧 #%llu | %s",
                static_cast<unsigned long long>(diagnostics.frame),
                config.coordinate_scan ? "检测中" : "已停止额外检测");
            ImGui::Text(
                "采样 %u | 成功 %u | 失败 %u",
                static_cast<unsigned int>(diagnostics.sampled),
                static_cast<unsigned int>(diagnostics.succeeded),
                static_cast<unsigned int>(diagnostics.failed));

            if (ImGui::BeginTable(
                    "##coordinate_diagnostics",
                    5,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                        ImGuiTableFlags_SizingStretchProp))
            {
                ImGui::TableSetupColumn("路径");
                ImGui::TableSetupColumn("尝试");
                ImGui::TableSetupColumn("读成功");
                ImGui::TableSetupColumn("有效");
                ImGui::TableSetupColumn("选中");
                ImGui::TableHeadersRow();
                const auto drawCandidateRow = [](
                    const char *name,
                    const JoJoCoordinates::CandidateStats &stats)
                {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextUnformatted(name);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::Text("%u", static_cast<unsigned int>(stats.attempted));
                    ImGui::TableSetColumnIndex(2);
                    ImGui::Text("%u", static_cast<unsigned int>(stats.readOk));
                    ImGui::TableSetColumnIndex(3);
                    ImGui::Text("%u", static_cast<unsigned int>(stats.valid));
                    ImGui::TableSetColumnIndex(4);
                    ImGui::Text("%u", static_cast<unsigned int>(stats.selected));
                };
                drawCandidateRow("A", diagnostics.candidateA);
                drawCandidateRow("B", diagnostics.candidateB);
                drawCandidateRow("Mesh", diagnostics.mesh);
                drawCandidateRow("Root", diagnostics.root);
                ImGui::EndTable();
            }

            if (diagnostics.sampled == 0)
            {
                ImGui::TextDisabled("尚无玩家采样；暂无坐标检测结果。");
            }
            else if (diagnostics.lastSource == JoJoCoordinates::Source::None)
            {
                ImGui::TextDisabled("本帧没有通过校验的坐标来源。");
            }
            else
            {
                ImGui::Text(
                    "最后来源: %s",
                    JoJoCoordinates::SourceName(diagnostics.lastSource));
                ImGui::Text(
                    "XYZ: %.2f / %.2f / %.2f",
                    diagnostics.lastX,
                    diagnostics.lastY,
                    diagnostics.lastZ);
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("解密"))
        {
            // 0 = 解密关 / 1 = 坐标解密（内存直读+候选校验） / 2 = UDP 解密
            // 3 = 外部模拟解密（Unicorn 仿真，实验）
            {
                const char *const kMethods[] = {
                    "解密关", "坐标解密", "UDP解密", "外部模拟解密"};
                if (ImGui::Combo("解密方式##method",
                                 &config.decrypt_method,
                                 kMethods, 4))
                {
                    config.coordinate_decrypt =
                        config.decrypt_method == 1;
                    config.udp_decrypt = config.decrypt_method == 2;
                    config.emu_decrypt = config.decrypt_method == 3;
                }
            }
            ImGui::Checkbox("UDP 优先", &config.udp_priority);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("开：先用 UDP 解出的坐标，查不到再回落内存直读\n"
                                  "关：只用内存坐标，同时把 UDP 样本按位置就近绑定到 actor");
            if (config.decrypt_method == 0)
                ImGui::TextDisabled("解密已关闭：坐标与 UDP 都不走");
            else if (config.decrypt_method == 1)
                ImGui::TextDisabled("坐标解密：内存直读 + 候选校验");
            else if (config.decrypt_method == 2)
                ImGui::TextDisabled("UDP解密：TwT 抓包 + RC4 + 33 进制校验");
            else
            {
                ImGui::TextDisabled("外部模拟解密：Unicorn 仿真，失败看状态行");
                ImGui::Checkbox("首次定位后 Dump Shellcode", &config.emu_dump_shellcode);

                const emu::Status es = emu::GetStatus();
                ImGui::Text("外部模拟：%s | 桥 %s | 候选 %d | Probe %s",
                            es.wanted ? "开" : "关",
                            es.bridgeReady ? "就绪" : "未就绪",
                            es.candidates,
                            es.probeOk ? "成功" : "失败");
                ImGui::Text("Unicorn %s | 参数 %s | key=0x%llX ring=0x%llX",
                            es.unicornReady ? "OK" : "FAIL",
                            es.paramsReady ? "OK" : "FAIL",
                            static_cast<unsigned long long>(es.keyOffset),
                            static_cast<unsigned long long>(es.ringOffset));
                ImGui::Text("坐标成功 %llu | 失败 %llu | PACGA %llu/%llu",
                            static_cast<unsigned long long>(es.coordOk),
                            static_cast<unsigned long long>(es.coordFail),
                            static_cast<unsigned long long>(es.pacgaOk),
                            static_cast<unsigned long long>(es.pacgaFail));
                if (es.lastError[0] != '\0' && std::strcmp(es.lastError, "-") != 0)
                    ImGui::TextColored(ImVec4(1.0f, 0.55f, 0.35f, 1.0f),
                                       "最近错误：%s", es.lastError);
            }

            ImGui::SliderInt("坐标补偿", &config.coordinate_compensation, -200, 200);
            ImGui::SliderInt("页偏移", &config.page_offset, -64, 64);
            ImGui::SliderInt("鼠标补偿", &config.mouse_compensation, -50, 50);
            ImGui::Checkbox("手动回退", &config.manual_fallback);
            ImGui::SameLine();
            ImGui::Checkbox("脱框时打开", &config.frame_unlock);
            ImGui::Checkbox("软件防闪", &config.software_flash_guard);
            ImGui::SameLine();
            if (ImGui::Button(config.decrypt_debug ? "解密调试：开"
                                                   : "解密调试：关"))
                config.decrypt_debug = !config.decrypt_debug;
            ImGui::Separator();

            unsigned long long packets = 0, coordinates = 0;
            DFMPlayerEsp::GetUnpackCounters(packets, coordinates);
            if (config.room_id > 0)
                ImGui::Text("解包 %llu 包 | 坐标 %llu | 房间号：%04d",
                            packets, coordinates, config.room_id);
            else
                ImGui::Text("解包 %llu 包 | 坐标 %llu | 房间号：----",
                            packets, coordinates);
            ImGui::SameLine();
            if (ImGui::Button("清空计数##unpack"))
                DFMPlayerEsp::ResetUnpackCounters();

            {
                const jojo::udp::PipelineStats udp =
                    jojo::udp::SharedPipeline().GetStats();
                ImGui::Text("UDP 状态：%s | 后端 %s | %s",
                            jojo::udp::StateName(udp.state),
                            udp.capture_twt ? "TwT" : "DFM",
                            udp.capture_bound ? "已绑定 socket" : "未绑定 socket");
                ImGui::Text(
                    "抓包 %llu | 魔数 %llu | 解出 %llu (A %llu / B %llu)",
                    static_cast<unsigned long long>(udp.packets_seen),
                    static_cast<unsigned long long>(udp.packets_magic),
                    static_cast<unsigned long long>(udp.decoded),
                    static_cast<unsigned long long>(udp.decoded_a),
                    static_cast<unsigned long long>(udp.decoded_b));
                ImGui::Text(
                    "内核 captured %llu | overflow %llu | truncated %llu",
                    static_cast<unsigned long long>(udp.capture.captured),
                    static_cast<unsigned long long>(udp.capture.overflow),
                    static_cast<unsigned long long>(udp.capture.truncated));
                ImGui::Text(
                    "密钥：%s | 尝试 %llu | 解压 %llu",
                    jojo::udp::KeySourceName(udp.key_source),
                    static_cast<unsigned long long>(udp.key_attempts),
                    static_cast<unsigned long long>(udp.inflate_hits));
                ImGui::Text(
                    "密钥链 候选 %llu | 节点 %llu | container 0x%llx | first 0x%llx | count %llu | 严格 %llu / 宽松 %llu",
                    static_cast<unsigned long long>(udp.key_candidates),
                    static_cast<unsigned long long>(udp.key_nodes),
                    static_cast<unsigned long long>(udp.chain_container),
                    static_cast<unsigned long long>(udp.chain_first),
                    static_cast<unsigned long long>(udp.chain_count),
                    static_cast<unsigned long long>(udp.chain_strict),
                    static_cast<unsigned long long>(udp.chain_relaxed));
                ImGui::Text("DFM 绑定句柄 0x%llx | 游戏 socket fd %d",
                            static_cast<unsigned long long>(
                                driver ? driver->udp_capture_handle() : 0),
                            static_cast<int>(udp.capture_fd));
                if (udp.last_type != 0)
                    ImGui::Text(
                        "末包 type=0x%X stream=0x%08X records=%u len=%llu",
                        static_cast<unsigned int>(udp.last_type),
                        static_cast<unsigned int>(udp.last_stream),
                        static_cast<unsigned int>(udp.last_records),
                        static_cast<unsigned long long>(udp.last_packet_len));

                unsigned long long hits = 0, tableSize = 0;
                unsigned long long walked = 0, scanned = 0;
                DFMPlayerEsp::GetUdpCoordCounters(
                    hits, tableSize, walked, scanned);
                ImGui::Text(
                    "坐标表 %llu 条 | 命中 %llu | 走表 %llu | 扫描 %llu",
                    tableSize, hits, walked, scanned);
                {
                    const jojo::udp::CoordinateStats coord =
                        jojo::udp::SharedCoordinates().GetStats();
                    ImGui::Text(
                        "绑定 %llu | 过期 %llu | 未命中 %llu | 丢弃 %llu",
                        static_cast<unsigned long long>(coord.associated),
                        static_cast<unsigned long long>(coord.expired),
                        static_cast<unsigned long long>(coord.misses),
                        static_cast<unsigned long long>(coord.rejected));
                }
                // 密钥未取到时允许手动填 32 位 hex（调试 / 复现）
                if (udp.state == jojo::udp::PipelineState::NeedKey ||
                    udp.key_source == jojo::udp::KeySource::None)
                {
                    static char keyHex[64] = {};
                    ImGui::InputText("手动密钥##udpkey", keyHex, sizeof(keyHex));
                    ImGui::SameLine();
                    if (ImGui::Button("应用密钥##udpkey"))
                    {
                        if (jojo::udp::SharedPipeline().SetKeyHex(keyHex))
                            std::snprintf(keyHex, sizeof(keyHex), "%s", "");
                    }
                    ImGui::TextDisabled(
                        "密钥静态不可得：先试 DFM_SGAME_PAYLOAD_KEY，"
                        "再走 libapollo 对象链；仍失败时在此填 32 位 hex。");
                }
                // 解码链路自检：与抓包/密钥无关，单独验证 RC4+校验+走表+查表
                if (ImGui::Button("解码自检##udpselftest"))
                    jojo::udp::RunDecoderSelfTest();
                ImGui::TextWrapped("%s",
                                   jojo::udp::LastSelfTestReport());
                if (tableSize == 0 && udp.decoded > 0)
                    ImGui::TextDisabled(
                        "已解出包但未解析出坐标：记录体布局与预期不符。");
                // 解密出来的坐标明细：id + xyz，直接确认「人到底在哪」
                const std::vector<jojo::udp::CoordSample> udpSamples =
                    jojo::udp::SharedCoordinates().Snapshot(8);
                if (!udpSamples.empty())
                {
                    ImGui::Separator();
                    ImGui::Text("解出坐标 %u 条（最近 8 条）",
                                static_cast<unsigned int>(udpSamples.size()));
                    for (const jojo::udp::CoordSample &sample : udpSamples)
                    {
                        ImGui::Text("id=%08X sub=%u  x=%.1f y=%.1f z=%.1f",
                                    static_cast<unsigned int>(sample.id),
                                    static_cast<unsigned int>(sample.subtype),
                                    sample.x, sample.y, sample.z);
                    }
                }
            }

            if (config.decrypt_debug)
            {
                const JoJoCoordinates::Diagnostics debug =
                    JoJoCoordinates::GetDiagnostics();
                ImGui::Separator();
                ImGui::Text(
                    "调试帧 #%llu | 采样 %u | 成功 %u | 失败 %u",
                    static_cast<unsigned long long>(debug.frame),
                    static_cast<unsigned int>(debug.sampled),
                    static_cast<unsigned int>(debug.succeeded),
                    static_cast<unsigned int>(debug.failed));
                ImGui::Text(
                    "A 尝试 %u 读 %u 有效 %u 选中 %u",
                    static_cast<unsigned int>(debug.candidateA.attempted),
                    static_cast<unsigned int>(debug.candidateA.readOk),
                    static_cast<unsigned int>(debug.candidateA.valid),
                    static_cast<unsigned int>(debug.candidateA.selected));
                ImGui::Text(
                    "B 尝试 %u 读 %u 有效 %u 选中 %u",
                    static_cast<unsigned int>(debug.candidateB.attempted),
                    static_cast<unsigned int>(debug.candidateB.readOk),
                    static_cast<unsigned int>(debug.candidateB.valid),
                    static_cast<unsigned int>(debug.candidateB.selected));
                ImGui::Text(
                    "Mesh 尝试 %u 读 %u 有效 %u 选中 %u",
                    static_cast<unsigned int>(debug.mesh.attempted),
                    static_cast<unsigned int>(debug.mesh.readOk),
                    static_cast<unsigned int>(debug.mesh.valid),
                    static_cast<unsigned int>(debug.mesh.selected));
                ImGui::Text(
                    "Root 尝试 %u 读 %u 有效 %u 选中 %u",
                    static_cast<unsigned int>(debug.root.attempted),
                    static_cast<unsigned int>(debug.root.readOk),
                    static_cast<unsigned int>(debug.root.valid),
                    static_cast<unsigned int>(debug.root.selected));
                ImGui::Text(
                    "最后来源 %s | XYZ %.2f / %.2f / %.2f",
                    JoJoCoordinates::SourceName(debug.lastSource),
                    debug.lastX, debug.lastY, debug.lastZ);
                ImGui::TextDisabled(
                    "读命令：%s",
                    config.frame_unlock
                        ? "0xC0204405 缓存维护读（脱框时打开）"
                        : "0xC0204403 普通读");
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("人物"))
        {
            ImGui::Checkbox("射线", &config.line);
            ImGui::SameLine();
            ImGui::Checkbox("方框", &config.box);
            ImGui::SameLine();
            ImGui::Checkbox("骨骼", &config.bone);
            ImGui::Checkbox("名字", &config.name);
            ImGui::SameLine();
            ImGui::Checkbox("距离", &config.distance);
            ImGui::SameLine();
            ImGui::Checkbox("血量", &config.health);
            ImGui::Checkbox("武器", &config.weapon);
            ImGui::SameLine();
            ImGui::Checkbox("装备", &config.equipment);
            ImGui::SameLine();
            ImGui::Checkbox("屏外箭头", &config.outofscreen);
            ImGui::Checkbox("重量", &config.weight);
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("自瞄"))
        {
            ImGui::Checkbox("陀螺仪自瞄", &config.aimbot);
            ImGui::Checkbox("自瞄曲线", &config.aim_humanized);
            ImGui::SameLine();
            ImGui::Checkbox("X轴反转", &config.aim_invert_x);
            ImGui::SameLine();
            ImGui::Checkbox("Y轴反转", &config.aim_invert_y);
            ImGui::RadioButton("头", &config.aim_bone_priority, 0);
            ImGui::SameLine();
            ImGui::RadioButton("胸", &config.aim_bone_priority, 1);
            ImGui::RadioButton("准星最近", &config.aim_target_priority, 0);
            ImGui::SameLine();
            ImGui::RadioButton("距离最近", &config.aim_target_priority, 1);
            ImGui::Checkbox("开镜", &config.aim_scope_trigger);
            ImGui::SameLine();
            ImGui::Checkbox("开火", &config.aim_fire_trigger);
            ImGui::Checkbox("开火持锁", &config.aim_continuous);
            ImGui::SameLine();
            ImGui::Checkbox("倒地不瞄", &config.aim_ignore_down);
            ImGui::SliderInt("范围", &config.aim_range, 20, 500);
            ImGui::SliderInt("速度", &config.aim_strength, 1, 100);
            ImGui::SliderFloat(
                "子弹速度",
                &config.aim_bullet_speed,
                1000.0f,
                120000.0f);
            ImGui::SliderFloat("预判", &config.aim_prediction_factor, 0.1f, 5.0f);
            ImGui::SliderFloat("压枪", &config.aim_recoil_strength, 0.0f, 8.0f);
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("物资"))
        {
            ImGui::Checkbox("物资", &config.material);
            ImGui::SameLine();
            ImGui::Checkbox("容器", &config.container);
            ImGui::SameLine();
            ImGui::Checkbox("电脑", &config.computer);
            ImGui::Checkbox("显示未知容器", &config.show_unknown_container);
            ImGui::SliderInt("物品价格", &config.item_price, 0, 10);
            ImGui::SliderInt(
                "密码门/电脑距离",
                &config.password_computer_distance,
                0,
                500);
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("过滤"))
        {
            ImGui::Checkbox("队友", &config.teammate);
            ImGui::SameLine();
            ImGui::Checkbox("忽略人机", &config.ignore_bot);
            ImGui::Checkbox("靶场模式", &config.shooting_range_mode);
            ImGui::SameLine();
            ImGui::Checkbox("大战场模式", &config.large_battlefield_mode);
            ImGui::Checkbox("玩家盒子", &config.player_box);
            ImGui::SameLine();
            ImGui::Checkbox("人机盒子", &config.bot_box);
            ImGui::Checkbox("隐藏已开容器", &config.hide_opened_container);
            ImGui::SameLine();
            ImGui::Checkbox("隐藏已开盒子", &config.hide_opened_box);
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("雷达"))
        {
            ImGui::Checkbox("雷达", &config.radar);
            ImGui::Checkbox("雷达移动", &config.radar_move);
            ImGui::Checkbox("大地图", &config.big_map);
            static const char *const kMapPositions[] = {
                "小地图", "大地图居中", "右下大图", "右上大图", "左大图"};
            ImGui::Combo("地图位置", &config.map_position, kMapPositions, 5);
            ImGui::SliderInt("地图缩放", &config.map_zoom, 25, 400, "%d%%");
            ImGui::Checkbox("图标跟随头像", &config.icon_follow_avatar);
            ImGui::SliderInt("雷达节点", &config.radar_nodes, 0, 4);
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }

    ImGui::Separator();
    if (ImGui::Button("关闭", ImVec2(-FLT_MIN, 0.0f)))
        running_flag = false;

    g_window = ImGui::GetCurrentWindow();
    ImGui::End();
}

void DrawWatermark(ImDrawList *draw)
{
    if (draw == nullptr)
        return;

    static char text[128]{};
    static std::time_t lastSecond = 0;
    const std::time_t now = std::time(nullptr);
    if (now != lastSecond)
    {
        lastSecond = now;
        std::tm local{};
        localtime_r(&now, &local);
        std::snprintf(
            text,
            sizeof(text),
            "JoJo内核  %04d-%02d-%02d %02d:%02d:%02d",
            local.tm_year + 1900,
            local.tm_mon + 1,
            local.tm_mday,
            local.tm_hour,
            local.tm_min,
            local.tm_sec);
    }
    draw->AddText(
        ImVec2(168.0f, static_cast<float>(abs_ScreenY - 70)),
        IM_COL32(255, 255, 255, 190),
        text);
}
