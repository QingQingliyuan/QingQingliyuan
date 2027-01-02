#include "draw.h"
#include "Offsets.h"
#include "UEhelper.h"
#include "ui_theme.h"

#include "Android_my_imgui/my_imgui.h"
#include "Android_touch/TouchHelperA.h"
#include "dfm_player_esp.h"
#include "dfm_esp_runtime.h"
#include "dfm_aimbot.h"
#include "dfm_loot_esp.h"
#include "dfm_web_radar.h"
#include "physx_los.h"
#include "Android_draw/coordinate_diagnostics.h"
#include "decrypt/coordinate_decrypt_lab.h"
#include "decrypt/dfm_coordinate_mapping.h"
#include "decrypt/udp_coordinate_table.h"
#include "decrypt/udp_self_test.h"
#include "decrypt/udp_pipeline.h"
#include "decrypt/breakpoint_decrypt.h"
#include "emu/emu_log.h"
#include "emu/emu_runtime.h"
#include "emu/dynkey_decrypt.h"

#include <algorithm>
#include <android/log.h>
#include <cctype>
#include <cerrno>
#include <cfloat>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cmath>
#include <string>
#include <vector>

bool running_flag = true;
bool g_menu_collapsed = false;
ImVec2 g_fab_pos(0.0f, 0.0f);
bool g_fab_pos_init = false;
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

bool g_reset_window_pos_next = false;
int g_active_tab = 0;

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

void DrawTopBar(float fps)
{
    ImGui::PushStyleColor(ImGuiCol_ChildBg, qqly::ui::CardBg());
    ImGui::PushStyleColor(ImGuiCol_Border, qqly::ui::BorderColor());
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f, 8.0f));
    const bool open = ImGui::BeginChild(
        "##topbar",
        ImVec2(0.0f, 56.0f),
        ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding,
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);

    if (open)
    {
        const ImVec2 innerPos = ImGui::GetCursorScreenPos();
        const float availW = ImGui::GetContentRegionAvail().x;
        const float availH = ImGui::GetContentRegionAvail().y;
        const float lineH = ImGui::GetTextLineHeight();
        ImDrawList *dl = ImGui::GetWindowDrawList();

        // 左侧品牌色条 + QingQingliyuan / 三角洲行动 标题样式
        const float titleY = innerPos.y + (availH - lineH) * 0.5f;
        dl->AddRectFilled(
            ImVec2(innerPos.x, titleY + 2.0f),
            ImVec2(innerPos.x + 4.0f, titleY + lineH - 2.0f),
            ImGui::GetColorU32(qqly::ui::Accent()),
            2.0f);
        dl->AddText(
            ImVec2(innerPos.x + 12.0f, titleY),
            ImGui::GetColorU32(qqly::ui::Accent()),
            "QingQingliyuan  /  三角洲行动");

        // 右侧 状态徽标(区服·驱动·解密) + FPS 徽标 + PID 徽标 + 最小化/关闭按钮
        const char *drvTag =
            (driver && driver->is_twt_connected())
                ? "TwT"
                : ((driver && driver->is_dfm_connected()) ? "DFM" : "PROC");
        const char *decTag = "OFF";
        switch (config.decrypt_method)
        {
        case 1: decTag = "COORD"; break;
        case 2: decTag = "UDP";   break;
        case 3: decTag = "EMU";   break;
        case 4: decTag = "BP";  break;
        case 5: decTag = "BP2"; break;
        case 6: decTag = "TWT"; break;
        case 7: decTag = "TWT"; break;
        default: break;
        }
        char stateBadge[48]{};
        std::snprintf(stateBadge, sizeof(stateBadge), "%s·%s·%s",
                      active_region_slug(), drvTag, decTag);
        const ImVec4 stateColor =
            (game_pid > 0 && driver && driver->is_kernel_driver_connected())
                ? qqly::ui::Ok()
                : (game_pid > 0 ? qqly::ui::Warn() : qqly::ui::TextDim());

        char fpsBadge[32]{};
        std::snprintf(fpsBadge, sizeof(fpsBadge), "%.0f FPS", fps);
        const ImVec4 fpsColor = fps > 50.0f
                                    ? qqly::ui::Ok()
                                    : (fps > 30.0f ? qqly::ui::Warn()
                                                   : qqly::ui::Danger());

        char pidBadge[32]{};
        std::snprintf(pidBadge, sizeof(pidBadge), "PID %d", static_cast<int>(game_pid));
        const ImVec4 pidColor = game_pid > 0 ? qqly::ui::Accent() : qqly::ui::TextDim();

        ImFont *font = ImGui::GetFont();
        const float badgeFontSize = ImGui::GetFontSize() * 0.88f;
        const auto calcBadgeW = [&](const char *txt, float pad) {
            return font->CalcTextSizeA(badgeFontSize, FLT_MAX, 0.0f, txt).x + pad;
        };
        const float stateBadgeW = calcBadgeW(stateBadge, 16.0f);
        const float fpsBadgeW = calcBadgeW(fpsBadge, 16.0f);
        const float pidBadgeW = calcBadgeW(pidBadge, 16.0f);
        const float badgeH = font->CalcTextSizeA(badgeFontSize, FLT_MAX, 0.0f, fpsBadge).y + 8.0f;
        const float closeW = 34.0f;
        const float closeH = 34.0f;
        const float gap = 6.0f;

        const float rightTotalW =
            stateBadgeW + gap + fpsBadgeW + gap + pidBadgeW + gap + closeW + gap + closeW;
        const float rightStartX = std::max(innerPos.x + 250.0f, innerPos.x + availW - rightTotalW);
        const float badgeY = innerPos.y + (availH - badgeH) * 0.5f;
        const float closeY = innerPos.y + (availH - closeH) * 0.5f;

        float curX = rightStartX;
        ImGui::SetCursorScreenPos(ImVec2(curX, badgeY));
        qqly::ui::Badge(stateBadge, stateColor);
        curX += stateBadgeW + gap;

        ImGui::SetCursorScreenPos(ImVec2(curX, badgeY));
        qqly::ui::Badge(fpsBadge, fpsColor);
        curX += fpsBadgeW + gap;

        ImGui::SetCursorScreenPos(ImVec2(curX, badgeY));
        qqly::ui::Badge(pidBadge, pidColor);
        curX += pidBadgeW + gap;

        ImGui::SetCursorScreenPos(ImVec2(curX, closeY));
        if (qqly::ui::GhostButton("—##topbar_min", ImVec2(closeW, closeH)))
            g_menu_collapsed = true;
        curX += closeW + gap;

        ImGui::SetCursorScreenPos(ImVec2(curX, closeY));
        if (qqly::ui::GhostButton("x##topbar_close", ImVec2(closeW, closeH)))
            running_flag = false;
    }

    ImGui::EndChild();
    ImGui::Dummy(ImVec2(0.0f, 4.0f));
}

void DrawTabOverview(float fps)
{
    if (qqly::ui::BeginCard("##card_overview_status", "运行状态"))
    {
        const float availW = ImGui::GetContentRegionAvail().x;
        const float gap = 10.0f;
        const float colW = std::max((availW - gap) * 0.5f, 96.0f);

        char fpsBuf[32]{};
        std::snprintf(fpsBuf, sizeof(fpsBuf), "%.1f", fps);
        const ImVec4 fpsColor = fps > 50.0f
                                    ? qqly::ui::Ok()
                                    : (fps > 30.0f ? qqly::ui::Warn()
                                                   : qqly::ui::Danger());

        char msBuf[32]{};
        const float frameMs = fps > 0.001f ? (1000.0f / fps) : 0.0f;
        std::snprintf(msBuf, sizeof(msBuf), "%.1f ms", frameMs);

        char pidBuf[32]{};
        std::snprintf(pidBuf, sizeof(pidBuf), "%d", static_cast<int>(game_pid));

        char targetBuf[32]{};
        std::snprintf(targetBuf, sizeof(targetBuf), "%d FPS", config.renderTargetFps);

        qqly::ui::StatCard("FPS", fpsBuf, fpsColor, colW);
        ImGui::SameLine(0.0f, gap);
        qqly::ui::StatCard("帧延迟", msBuf, qqly::ui::TextPrimary(), colW);

        ImGui::Dummy(ImVec2(0.0f, 4.0f));

        qqly::ui::StatCard("PID",
                           pidBuf,
                           game_pid > 0 ? qqly::ui::Accent() : qqly::ui::TextDim(),
                           colW);
        ImGui::SameLine(0.0f, gap);
        qqly::ui::StatCard("目标帧率", targetBuf, qqly::ui::Accent(), colW);

        ImGui::Dummy(ImVec2(0.0f, 4.0f));
        qqly::ui::KpiRow("状态", game_runtime_status());
        qqly::ui::KpiRow("DFM 区服", active_region_label());

        const dfm::coord::MappingDiagnostics mapDiag =
            dfm::coord::SharedMapping().GetDiagnostics();
        const ImVec4 okCol = qqly::ui::Ok();
        const ImVec4 warnCol = qqly::ui::Warn();
        qqly::ui::KpiRow(
            "当前坐标来源",
            dfm::coord::SourceName(mapDiag.currentSource),
            mapDiag.currentSource != dfm::coord::CoordinateSource::None ? &okCol : &warnCol);

        const char *modeStr = config.dfm_run_mode == 0
            ? "单透线程[安全]"
            : (config.dfm_run_mode == 1 ? "内核触摸[安全]" : "普通触摸[高危]");
        char summaryBuf[256]{};
        std::snprintf(summaryBuf, sizeof(summaryBuf),
                      "读取:%s | 渲染:%s | 防录屏:%s | 功能:%s | 音量键:%s",
                      driver ? driver->backend_name() : "none",
                      active_render_name(),
                      config.dfm_anti_screen_record ? "开" : "关",
                      modeStr,
                      config.dfm_volume_key_toggle ? "开" : "关");
        qqly::ui::KpiRow("[DFM]运行汇总", summaryBuf);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_overview_perf", "性能与悬浮层"))
    {
        qqly::ui::SliderRowInt("目标帧率", &config.renderTargetFps, 15, 200, "%d");
        qqly::ui::ToggleRow("DFMOverlay 悬浮状态水印", &config.dfm_overlay_hud);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_overview_notice", "公告、频道与更新提示"))
    {
        qqly::ui::ToggleRow("显示公告面板", &config.dfm_show_announcement);
        qqly::ui::ToggleRow("显示正版发布频道", &config.dfm_show_channels);
        qqly::ui::ToggleRow("显示配置与更新提示", &config.dfm_update_prompt);

        if (config.dfm_show_announcement)
        {
            qqly::ui::SectionHeader("DFM 公告");
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped("[DFM]本地化版本运行中；当前未接入远程公告拉取服务（未找到远端公告信息，使用本地内置提示）。");
            ImGui::PopStyleColor();
        }
        if (config.dfm_show_channels)
        {
            qqly::ui::SectionHeader("正版发布频道");
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped(
                "[DFM]参考频道清单：@QingQingliyuanPD；"
                "谨防非官方网盘（百度/夸克）盗版修改包与异常驱动引导。");
            ImGui::PopStyleColor();
        }
        if (config.dfm_update_prompt)
        {
            qqly::ui::SectionHeader("启动配置与更新提示");
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped(
                "[DFM]已加载本地配置 (/data/adb/AXIOM/config/dfm.ini)，"
                "若存在旧版配置格式将在保存设置时自动升级并持久化新增字段。");
            ImGui::PopStyleColor();
        }
    }
    qqly::ui::EndCard();

    const DFMPlayerEsp::Stats espStats = DFMPlayerEsp::GetStats();
    if (qqly::ui::BeginCard("##card_overview_esp", "ESP 统计"))
    {
        char buf[192]{};
        std::snprintf(buf, sizeof(buf),
                      "绘制 %d | 屏内 %d | 缓存 %d | 骨骼 %d",
                      espStats.drawnPlayers,
                      espStats.screenPlayers,
                      espStats.actorRecords,
                      espStats.boneSuccess);
        qqly::ui::KpiRow("人物", buf);

        std::snprintf(buf, sizeof(buf),
                      "ok %d / fail %d | 网格 %d 根 %d UDP %d 外部 %d 断点 %d",
                      espStats.coordOk,
                      espStats.coordFail,
                      espStats.coordMesh,
                      espStats.coordRoot,
                      espStats.coordUdp,
                      espStats.coordEmu,
                      espStats.coordBp);
        qqly::ui::KpiRow("坐标", buf);

        std::snprintf(buf, sizeof(buf),
                      "根 %d / 网格 %d",
                      espStats.coordRootValid,
                      espStats.coordMeshValid);
        qqly::ui::KpiRow("世界坐标候选", buf);
        qqly::ui::KpiRow("投影", DFMEspRuntime::ProjectionDiag());

        if (espStats.coordSuspect > 0)
        {
            ImGui::Dummy(ImVec2(0.0f, 4.0f));
            qqly::ui::Badge("疑似加密", qqly::ui::Danger());
            ImGui::SameLine(0.0f, 8.0f);
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::Danger());
            ImGui::TextWrapped(
                "坐标疑似加密：%d 个候选被拒；到「解密」页开启坐标/UDP/外部模拟",
                espStats.coordSuspect);
            ImGui::PopStyleColor();
        }
        if (espStats.actorRecords == 0)
        {
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped("缓存 0：迷雾/服务器只同步视野内实体，属正常现象");
            ImGui::PopStyleColor();
        }
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_overview_frame", "Frame"))
    {
        ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
        ImGui::TextWrapped("%s", DFMEspRuntime::Status());
        ImGui::PopStyleColor();
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_overview_log", "运行日志区"))
    {
        qqly::ui::KpiRow("日志文件", emu::LogPath());
        static const char *const kLogFilters[] = {
            "全部日志", "警告与错误", "坐标与相机", "解密与断点"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.58f, 160.0f));
        ImGui::Combo("日志过滤##dfm_log_filter", &config.dfm_log_filter, kLogFilters, 4);
        qqly::ui::ToggleRow("自动滚动到底部##dfm_log_auto", &config.dfm_log_autoscroll);
        if (qqly::ui::GhostButton("清空日志缓冲##log_clear", ImVec2(-FLT_MIN, 0.0f)))
            emu::ClearLogBuffer();

        ImGui::Dummy(ImVec2(0.0f, 4.0f));
        ImGui::PushStyleColor(ImGuiCol_ChildBg, qqly::ui::SurfaceBg());
        const bool logBoxOpen = ImGui::BeginChild(
            "##overview_log_scroll",
            ImVec2(0.0f, 190.0f),
            ImGuiChildFlags_Borders,
            ImGuiWindowFlags_HorizontalScrollbar);
        ImGui::PopStyleColor();
        if (logBoxOpen)
        {
            static std::vector<emu::LogEntry> s_logEntries;
            emu::SnapshotLogLines(s_logEntries, config.dfm_log_filter, 64);
            if (s_logEntries.empty())
            {
                ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
                ImGui::TextUnformatted("暂无匹配日志");
                ImGui::PopStyleColor();
            }
            else
            {
                for (const emu::LogEntry &entry : s_logEntries)
                {
                    const ImVec4 col =
                        entry.level == 'E'
                            ? qqly::ui::Danger()
                            : (entry.level == 'W' ? qqly::ui::Warn() : qqly::ui::TextDim());
                    ImGui::PushStyleColor(ImGuiCol_Text, col);
                    ImGui::TextUnformatted(entry.line.c_str());
                    ImGui::PopStyleColor();
                }
                if (config.dfm_log_autoscroll &&
                    ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 24.0f)
                {
                    ImGui::SetScrollHereY(1.0f);
                }
            }
        }
        ImGui::EndChild();
    }
    qqly::ui::EndCard();
}

void DrawTabSystem()
{
    if (qqly::ui::BeginCard("##card_sys_mode", "功能模式与交互"))
    {
        static const char *const kRunModes[] = {
            "0.单透线程[安全]", "1.内核触摸[安全]", "2.普通触摸[UNSUPPORTED]"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.68f, 180.0f));
        ImGui::Combo("功能选择##dfm_run_mode", &config.dfm_run_mode, kRunModes, 3);

        const bool kernelReady = driver && driver->is_kernel_driver_connected();
        if (config.dfm_run_mode == 1 && !kernelReady)
        {
            const ImVec4 dangerCol = qqly::ui::Danger();
            qqly::ui::KpiRow(
                "内核触摸状态",
                "[DFM]syscall 不支持内核触摸，请选择单透或连接内核驱动。",
                &dangerCol);
        }
        else if (config.dfm_run_mode == 2)
        {
            const ImVec4 warnCol = qqly::ui::Warn();
            qqly::ui::KpiRow(
                "普通触摸状态",
                "UNSUPPORTED: 需独占 /dev/uinput，与只读浮窗冲突，请改用 1.内核触摸。",
                &warnCol);
        }
        else if (config.dfm_run_mode == 0)
        {
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped("单透线程：仅运行 ESP/雷达渲染，自瞄与触摸注入已静默关闭。");
            ImGui::PopStyleColor();
        }

        qqly::ui::ToggleRow("防录屏 (skipScreenshot)##dfm_sec", &config.dfm_anti_screen_record);
        ImGui::SetItemTooltip("1.不启用 - 2.启用防录；在窗口初始化时传入 SurfaceComposer skipScreenshot，保存设置后重启生效。");

        qqly::ui::ToggleRow("音量键开关菜单##dfm_vol", &config.dfm_volume_key_toggle);
        qqly::ui::KpiRow("音量键输入", volume_key_status());
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_sys_region", "DFM 区服"))
    {
        static const char *const kRegions[] = {
            "自动识别",
            "国服 (dfm-cn)",
            "国际服 (dfm-global)",
            "台服 (dfm-tw)",
            "越南服 (dfm-vn)"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.68f, 180.0f));
        if (ImGui::Combo("区服入口##dfm_region", &config.dfm_region, kRegions, 5))
            init_game();
        qqly::ui::KpiRow("当前识别区服", active_region_label());
        if (game_pid <= 0)
        {
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::Warn());
            ImGui::TextWrapped("无法识别当前 DFM 区服：请从国服、国际服或台服入口启动 DFM。");
            ImGui::PopStyleColor();
        }
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_sys_render", "图形与显示"))
    {
        static const char *const kRenderApis[] = {
            "自动 (Vulkan 优先)", "Vulkan", "OpenGL ES"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.68f, 180.0f));
        ImGui::Combo("渲染配置##dfm_render", &config.dfm_render_api, kRenderApis, 3);
        ImGui::SetItemTooltip("保存设置后下次启动生效。");
        qqly::ui::KpiRow("当前渲染后端", active_render_name());

        qqly::ui::ToggleRow("镜像显示探测##dfm_mirror", &config.dfm_mirror_display);
        qqly::ui::ToggleRow("锁定启动屏幕方向##dfm_lock_ori", &config.dfm_lock_orientation);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_sys_driver", "驱动与通道诊断"))
    {
        qqly::ui::KpiRow("读写后端", driver ? driver->backend_name() : "null");
        qqly::ui::KpiRow("TwT 通道", driver ? driver->twt_status_summary() : "-");
        qqly::ui::KpiRow("DFM 通道", driver ? driver->dfm_status_summary() : "-");
        qqly::ui::KpiRow("探测详情", driver ? driver->probe_diagnostic() : "-");
        if (qqly::ui::GhostButton("重新激活内核驱动##sys_probe_drv", ImVec2(-FLT_MIN, 0.0f)))
        {
            if (driver)
                driver->activate_kernel_driver("ui-manual");
            refresh_game_backend_status();
        }
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_sys_cfg", "配置生命周期"))
    {
        static char cfgNotice[96] = "[DFM]使用 /data/adb/AXIOM/config/dfm.ini";
        const float btnW = std::max((ImGui::GetContentRegionAvail().x - 16.0f) / 3.0f, 90.0f);
        if (qqly::ui::PrimaryButton("保存配置##sys_save", ImVec2(btnW, 0.0f)))
        {
            saveConfig();
            std::snprintf(cfgNotice, sizeof(cfgNotice), "[DFM]配置已保存 (dfm.ini)");
        }
        ImGui::SameLine(0.0f, 8.0f);
        if (qqly::ui::GhostButton("重载配置##sys_load", ImVec2(btnW, 0.0f)))
        {
            loadConfig();
            DFMEspRuntime::SetFovScale(config.dfm_fov_scale);
            std::snprintf(cfgNotice, sizeof(cfgNotice), "[DFM]已加载上次配置");
        }
        ImGui::SameLine(0.0f, 8.0f);
        if (qqly::ui::DangerButton("恢复默认##sys_reset", ImVec2(btnW, 0.0f)))
        {
            config = Config{};
            config.config_revision = 1;
            DFMEspRuntime::SetFovScale(config.dfm_fov_scale);
            saveConfig();
            std::snprintf(cfgNotice, sizeof(cfgNotice), "[DFM]已恢复默认配置并保存");
        }
        qqly::ui::KpiRow("配置状态", cfgNotice);
    }
    qqly::ui::EndCard();
}

void DrawTabDecrypt()
{
    const ImVec4 dangerCol = qqly::ui::Danger();

    // 0 = 解密关 / 1 = 坐标解密（内存直读+候选校验） / 2 = UDP 解密
    // 3 = 外部模拟解密（Unicorn 仿真，实验） / 4 = 断点解密（TwT 硬件断点）
    // 5 = 断点解密2（全量复刻：libUE4+0x200beb60 decryptFn 入口/RET + 热探针）
    // 6 = 断点解密3（明文向量：libUE4+0x10451E40 B decryptFn 返回点，x20/Q0）
    if (qqly::ui::BeginCard("##card_dec_method", "解密方式"))
    {
        // v98: 删除没用的断点解密（method 4）与断点解密2（method 5）。
        // v103: 断点解密4（method 7）与断点解密3 共用同一条 TwT vecbp 管线，按要求移除；
        // 下拉只剩断点解密3（method 6）。老 ini 的 decrypt_method=7 加载时自动迁到 6。
        // v106: 新增「外部模拟解密·动态取钥（无断点）」（method 8）。
        static const char *const kMethods[] = {
            "解密关", "坐标解密", "UDP解密", "外部模拟解密", "断点解密3（TwT 硬件断点 · 明文向量）",
            "外部模拟·动态取钥（无断点）"};
        static const int kMethodValues[] = {0, 1, 2, 3, 6, 8};
        int methodIdx = 0;
        for (int mi = 0; mi < 6; ++mi)
        {
            if (kMethodValues[mi] == config.decrypt_method)
            {
                methodIdx = mi;
                break;
            }
        }
        if (config.decrypt_method == 7)
            methodIdx = 4; // 旧 ini 的 7 等价于断点解密3
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.62f, 160.0f));
        if (ImGui::Combo("解密方式##method", &methodIdx, kMethods, 6))
        {
            config.decrypt_method = kMethodValues[methodIdx];
            config.coordinate_decrypt = (config.decrypt_method == 1);
            config.udp_decrypt = (config.decrypt_method == 2);
            config.emu_decrypt = (config.decrypt_method == 3);
            config.breakpoint_decrypt = false;
            config.breakpoint_decrypt_v2 = false;
            config.breakpoint_vec = (config.decrypt_method == 6);
            config.emu_dynkey = (config.decrypt_method == 8);
        }

        qqly::ui::ToggleRow("UDP 优先", &config.udp_priority);
        ImGui::SetItemTooltip(
            "开：先用 UDP 解出的坐标，查不到再回落内存直读\n"
            "关：只用内存坐标，同时把 UDP 样本按位置就近绑定到 actor");

        ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
        if (config.decrypt_method == 0)
            ImGui::TextWrapped("解密已关闭：坐标与 UDP 都不走");
        else if (config.decrypt_method == 1)
            ImGui::TextWrapped("坐标解密：A/B 候选矩阵 + 状态位放宽 + 帧间连续");
        else if (config.decrypt_method == 2)
            ImGui::TextWrapped("UDP解密：TwT 抓包 + RC4 + 33 进制校验");
        else if (config.decrypt_method == 3)
            ImGui::TextWrapped("外部模拟解密：Unicorn 仿真，失败看状态行");
        else if (config.decrypt_method == 8)
            ImGui::TextWrapped("外部模拟·动态取钥（无断点）：不装任何硬件断点。读 libUE4+0x200beb60 的 decryptFn，用 Unicorn 按真实调用约定（X0=组件+0x238，Q0=密文）离线解密，结果写入断点解密3 同一张坐标表；只读游戏内存");
        else if (config.decrypt_method == 6)
            ImGui::TextWrapped("断点解密3（明文向量）：TwT 硬件执行断点挂 libUE4+0x10451E40（B decryptFn 返回点），命中时取 x20=目标组件、Q0 解密向量，写入 root/mesh 组件坐标表供绘制查询");
        else
            ImGui::TextWrapped("解密方式未识别");
        ImGui::PopStyleColor();
    }
    qqly::ui::EndCard();

    {
        using namespace qingqingliyuan::decrypt::lab;
        const LabReport lab = CoordinateDecryptLab::LastReport();
        const char *labBadge = !lab.has_run
                                   ? "未运行"
                                   : (lab.all_passed ? "PASS" : "FAIL");
        if (qqly::ui::BeginCard("##card_dec_lab", "测试解密", labBadge))
        {
            if (qqly::ui::PrimaryButton("运行测试解密##decrypt_lab_run", ImVec2(-FLT_MIN, 0.0f)))
                CoordinateDecryptLab::RunSelfTests();

            const LabReport cur = CoordinateDecryptLab::LastReport();
            const ImVec4 okCol = qqly::ui::Ok();
            const ImVec4 warnCol = qqly::ui::Warn();

            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped("%s", cur.disclaimer.c_str());
            ImGui::PopStyleColor();

            if (!cur.has_run)
            {
                qqly::ui::KpiRow("自检状态", "尚未运行（点击上方按钮执行四路离线自检）", &warnCol);
            }
            else
            {
                char totalBuf[160]{};
                std::snprintf(totalBuf, sizeof(totalBuf),
                              "%s | %d/%d 通过 | 总耗时 %.2f ms (合成向量)",
                              cur.all_passed ? "ALL PASS" : "HAS FAIL",
                              cur.passed_cases, cur.total_cases, cur.total_elapsed_ms);
                qqly::ui::KpiRow("四路总览", totalBuf, cur.all_passed ? &okCol : &dangerCol);

                for (const TrackReport &tr : cur.tracks)
                {
                    char rowBuf[256]{};
                    if (tr.passed)
                    {
                        std::snprintf(rowBuf, sizeof(rowBuf),
                                      "PASS %d/%d (%.2f ms)",
                                      tr.cases_passed, tr.cases_total, tr.elapsed_ms);
                    }
                    else
                    {
                        std::snprintf(rowBuf, sizeof(rowBuf),
                                      "FAIL %d/%d (%.2f ms) | %s",
                                      tr.cases_passed, tr.cases_total, tr.elapsed_ms,
                                      tr.failure_reason.c_str());
                    }
                    qqly::ui::KpiRow(tr.name.c_str(), rowBuf, tr.passed ? &okCol : &dangerCol);
                }

                if (ImGui::CollapsingHeader("四路用例明细##decrypt_lab_cases"))
                {
                    int rowIdx = 0;
                    for (const TrackReport &tr : cur.tracks)
                    {
                        for (const CaseResult &cr : tr.cases)
                        {
                            char lineBuf[256]{};
                            std::snprintf(lineBuf, sizeof(lineBuf),
                                          "[%s][%s] %s: %s",
                                          cr.passed ? "PASS" : "FAIL",
                                          tr.name.c_str(),
                                          cr.name.c_str(),
                                          cr.detail.c_str());
                            qqly::ui::ZebraRow(rowIdx++, lineBuf);
                        }
                    }
                }
            }
        }
        qqly::ui::EndCard();
    }

    if (qqly::ui::BeginCard("##card_dec_dfm_mapping", "DFM 坐标映射 & 解释器"))
    {
        qqly::ui::ToggleRow("启用 DFM 坐标映射管线", &config.dfm_coord_mapping);
        static const char *const kCoordPriorities[] = {
            "QingQingliyuan 默认 (UDP -> 坐标解释 -> RepMov -> Root -> Mesh)",
            "引擎世界优先 (Mesh/Root -> RepMov -> 解释器)",
            "仅 ReplicatedMovement.Location",
            "仅解释器 (DFM UDP / coordinate)"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.72f, 180.0f));
        ImGui::Combo("坐标来源优先级##dfm_cp", &config.dfm_coord_priority, kCoordPriorities, 4);

        qqly::ui::ToggleRow("coordinate DFM interpreter", &config.dfm_coord_interpreter);
        qqly::ui::ToggleRow("100cm 跳变抑制", &config.dfm_jump_suppress);
        if (config.dfm_jump_suppress)
            qqly::ui::SliderRowInt("跳变阈值 (cm)", &config.dfm_jump_threshold_cm, 10, 2000, "%d cm");
        qqly::ui::ToggleRow("Last-Good Hold (断帧保持)", &config.dfm_last_good_hold);
        if (config.dfm_last_good_hold)
            qqly::ui::SliderRowInt("保持最大帧数", &config.dfm_hold_max_frames, 1, 120, "%d 帧");
        qqly::ui::ToggleRow("输出 dfm-coordinate 日志", &config.dfm_coord_log);

        const dfm::coord::MappingDiagnostics md =
            dfm::coord::SharedMapping().GetDiagnostics();
        const ImVec4 okCol = qqly::ui::Ok();
        const ImVec4 warnCol = qqly::ui::Warn();
        const ImVec4 errCol = qqly::ui::Danger();

        ImGui::Dummy(ImVec2(0.0f, 4.0f));
        qqly::ui::KpiRow(
            "当前坐标来源",
            dfm::coord::SourceName(md.currentSource),
            md.currentSource != dfm::coord::CoordinateSource::None ? &okCol : &warnCol);
        qqly::ui::KpiRow(
            "dfm-coordinate 状态",
            dfm::coord::StatusName(md.lastStatus),
            md.lastStatus == dfm::coord::CoordinateStatus::Ok ? &okCol : &warnCol);

        char udpStateBuf[160]{};
        std::snprintf(udpStateBuf, sizeof(udpStateBuf),
                      "%s (%s)",
                      dfm::coord::InterpreterCategoryName(md.udpInterpreterState),
                      dfm::coord::InterpreterStateName(md.udpInterpreterState));
        qqly::ui::KpiRow(
            "UDP 解释器",
            udpStateBuf,
            md.udpInterpreterState == dfm::coord::InterpreterState::Ready
                ? &okCol
                : (std::strcmp(dfm::coord::InterpreterCategoryName(md.udpInterpreterState), "error") == 0
                       ? &errCol
                       : &warnCol));

        char coordStateBuf[160]{};
        std::snprintf(coordStateBuf, sizeof(coordStateBuf),
                      "%s (%s)",
                      dfm::coord::InterpreterCategoryName(md.coordInterpreterState),
                      dfm::coord::InterpreterStateName(md.coordInterpreterState));
        qqly::ui::KpiRow(
            "坐标解释器",
            coordStateBuf,
            md.coordInterpreterState == dfm::coord::InterpreterState::Ready
                ? &okCol
                : (std::strcmp(dfm::coord::InterpreterCategoryName(md.coordInterpreterState), "error") == 0
                       ? &errCol
                       : &warnCol));

        char buf[256]{};
        std::snprintf(buf, sizeof(buf),
                      "%.1f cm / %u 帧 (API %d | reject=%s)",
                      md.lastReferenceError,
                      static_cast<unsigned int>(md.lastReferenceAge),
                      md.androidApiLevel,
                      dfm::coord::RejectReasonName(md.lastRejectReason));
        qqly::ui::KpiRow("ref_err / ref_age", buf);

        std::snprintf(buf, sizeof(buf),
                      "有效 %u(累计 %llu) | 非法拒绝 %u(累计 %llu: 范围 %u / NaN %u) | 跳变抑制 %u(累计 %llu) | Hold %u(累计 %llu)",
                      static_cast<unsigned int>(md.resolvedCount),
                      static_cast<unsigned long long>(md.totalValidCount),
                      static_cast<unsigned int>(md.invalidRejectedCount),
                      static_cast<unsigned long long>(md.totalInvalidRejectedCount),
                      static_cast<unsigned int>(md.rangeRejectedCount),
                      static_cast<unsigned int>(md.nanRejectedCount),
                      static_cast<unsigned int>(md.countJumpSuppressed),
                      static_cast<unsigned long long>(md.totalJumpSuppressed),
                      static_cast<unsigned int>(md.countLastGoodHold),
                      static_cast<unsigned long long>(md.totalLastGoodHold));
        qqly::ui::KpiRow("坐标质量计数", buf);

        std::snprintf(buf, sizeof(buf),
                      "Breakpoint %u | UDP %u | 解释 %u | RepMovement %u | Root %u | Mesh %u | Hold %u",
                      static_cast<unsigned int>(md.countBreakpoint),
                      static_cast<unsigned int>(md.countUdp),
                      static_cast<unsigned int>(md.countCoordInterp),
                      static_cast<unsigned int>(md.countRepMovement),
                      static_cast<unsigned int>(md.countRoot),
                      static_cast<unsigned int>(md.countMesh),
                      static_cast<unsigned int>(md.countLastGoodHold));
        qqly::ui::KpiRow("源命中分布", buf);

        if (md.sessionField[0] != '\0')
        {
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped("dfm-coordinate: %s | %s | %s | %s | %s",
                               md.sessionField,
                               md.entryField,
                               md.executionField,
                               md.outputField,
                               md.contextField);
            ImGui::PopStyleColor();
        }
    }
    qqly::ui::EndCard();

    if (config.decrypt_method == 2)
    {
        if (qqly::ui::BeginCard("##card_dec_udp", "UDP 抓包"))
        {
            static const char *const kUdpBackends[] = {
                "自动 (优先 DFM)", "仅 TwT", "仅 DFM"};
            ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.62f, 160.0f));
            ImGui::Combo("抓包后端##udpbackend", &config.udp_backend, kUdpBackends, 3);
            ImGui::SetItemTooltip(
                "自动 = 有 DFM 主 fd 就只用 DFM，不再隐式走 TwT；\n"
                "驱动不兼容时再显式选「仅 TwT」；\n"
                "连续 3 次初始化失败会自动停用，\n"
                "切一次解密方式即可重试。");

            qqly::ui::ToggleRow("允许内核抓包（可能重启游戏）", &config.udp_kernel_allow);
            ImGui::SetItemTooltip(
                "默认关：一个内核 ioctl / reboot syscall 都不发。\n"
                "勾选后才初始化抓包；部分环境会被游戏自保护\n"
                "或错误的 reboot 通道直接重启进程，风险自担。");
        }
        qqly::ui::EndCard();
    }
    else if (config.decrypt_method == 3)
    {
        if (qqly::ui::BeginCard("##card_dec_emu", "外部模拟"))
        {
            qqly::ui::ToggleRow("首次定位后 Dump Shellcode", &config.emu_dump_shellcode);
            if (qqly::ui::GhostButton("重新探测##emuret", ImVec2(-FLT_MIN, 0.0f)))
                emu::RetryNow();

            ImGui::Dummy(ImVec2(0.0f, 4.0f));
            const emu::Status es = emu::GetStatus();
            char buf[224]{};

            std::snprintf(buf, sizeof(buf),
                          "%s | 桥 %s | 候选 %d | Probe %s",
                          es.wanted ? "开" : "关",
                          es.bridgeReady ? "就绪" : "未就绪",
                          es.candidates,
                          es.probeOk ? "成功" : "失败");
            qqly::ui::KpiRow("外部模拟", buf);

            qqly::ui::KpiRow(
                "模式",
                es.mode == 1 ? "明文直读 (ComponentToWorld)"
                             : (es.mode == 2 ? "桥仿真 (Unicorn)" : "未就绪"));

            std::snprintf(buf, sizeof(buf),
                          "%s | 参数 %s | key=0x%llX ring=0x%llX",
                          es.unicornReady ? "OK" : "FAIL",
                          es.paramsReady ? "OK" : "FAIL",
                          static_cast<unsigned long long>(es.keyOffset),
                          static_cast<unsigned long long>(es.ringOffset));
            qqly::ui::KpiRow("Unicorn", buf);

            std::snprintf(buf, sizeof(buf),
                          "0x%llX (%s) | 扫描 %d 次",
                          static_cast<unsigned long long>(es.componentHint),
                          es.autoHint ? "自动抓取" : "文件/未就绪",
                          es.probeAttempts);
            qqly::ui::KpiRow("组件入口", buf);

            std::snprintf(buf, sizeof(buf),
                          "%llu | 失败 %llu | PACGA %llu/%llu",
                          static_cast<unsigned long long>(es.coordOk),
                          static_cast<unsigned long long>(es.coordFail),
                          static_cast<unsigned long long>(es.pacgaOk),
                          static_cast<unsigned long long>(es.pacgaFail));
            qqly::ui::KpiRow("坐标成功", buf);

            if (es.lastError[0] != '\0' && std::strcmp(es.lastError, "-") != 0)
                qqly::ui::KpiRow("最近错误", es.lastError, &dangerCol);

            static char emuHint[32]{};
            static bool emuHintInvalid = false;
            ImGui::Dummy(ImVec2(0.0f, 4.0f));
            ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.68f, 160.0f));
            if (ImGui::InputText("组件地址##emuhint", emuHint, sizeof(emuHint)))
                emuHintInvalid = false;
            if (qqly::ui::GhostButton("应用组件##emuhint_apply"))
            {
                const char *p = emuHint;
                while (*p != '\0' && std::isspace(static_cast<unsigned char>(*p)))
                    ++p;
                char *end = nullptr;
                errno = 0;
                const unsigned long long v = (*p != '\0') ? std::strtoull(p, &end, 16) : 0ULL;
                if (end != nullptr)
                {
                    while (*end != '\0' && std::isspace(static_cast<unsigned char>(*end)))
                        ++end;
                }
                const bool valid =
                    (*p != '\0') &&
                    errno == 0 &&
                    end != nullptr &&
                    end != p &&
                    *end == '\0' &&
                    v >= 0x10000000ULL &&
                    v <= 0x0000FFFFFFFFFFFFULL &&
                    (v & 0x7ULL) == 0ULL;
                if (valid)
                {
                    emuHintInvalid = false;
                    emu::SetLastError("应用组件: 0x%llX", v);
                    emu::SetComponentHint(static_cast<uint64_t>(v));
                    emu::RetryNow();
                }
                else
                {
                    emuHintInvalid = true;
                }
            }
            if (emuHintInvalid)
            {
                ImGui::SameLine(0.0f, 8.0f);
                qqly::ui::Badge("地址无效", qqly::ui::Danger());
            }
        }
        qqly::ui::EndCard();
    }
    else if (config.decrypt_method == 8)
    {
        if (qqly::ui::BeginCard("##card_dec_dynkey", "外部模拟·动态取钥（无断点）"))
        {
            const emu::dynkey::Status ds = emu::dynkey::GetStatus();
            char buf[256]{};
            std::snprintf(buf, sizeof(buf), "%s | %s | 管线 %s | mode=%u",
                          ds.wanted ? "开" : "关",
                          ds.attached ? "已附加" : "未附加",
                          ds.pipelineOk ? "OK" : "未就绪",
                          static_cast<unsigned>(ds.pipelineMode));
            qqly::ui::KpiRow("动态取钥", buf);

            std::snprintf(buf, sizeof(buf), "%s | decryptFn=0x%llX | GameThread=%llu | TLS=%s",
                          ds.engineReady ? "Unicorn OK" : "Unicorn 未建",
                          static_cast<unsigned long long>(ds.decryptFn),
                          static_cast<unsigned long long>(ds.gameThreadTid),
                          ds.tls != 0 ? "OK" : "0(需 TwT)");
            qqly::ui::KpiRow("引擎", buf);

            std::snprintf(buf, sizeof(buf), "解出 %llu | 缓存 %llu | 失败 %llu | 入表 %llu",
                          static_cast<unsigned long long>(ds.ok),
                          static_cast<unsigned long long>(ds.cacheHits),
                          static_cast<unsigned long long>(ds.fail),
                          static_cast<unsigned long long>(ds.stored));
            qqly::ui::KpiRow("坐标成功", buf);

            std::snprintf(buf, sizeof(buf), "超时 %llu | 读页失败 %llu | 结果无效 %llu | 其它 %llu | 均耗时 %lluus",
                          static_cast<unsigned long long>(ds.failTimeout),
                          static_cast<unsigned long long>(ds.failUnmapped),
                          static_cast<unsigned long long>(ds.failInvalid),
                          static_cast<unsigned long long>(ds.failOther),
                          static_cast<unsigned long long>(ds.avgEmuUs));
            qqly::ui::KpiRow("失败明细", buf);

            std::snprintf(buf, sizeof(buf), "队列 %u | 退避 %u | 代码页 %llu | PACGA %llu | SVC %llu | 明文跳过 %llu",
                          ds.queued, ds.backoff,
                          static_cast<unsigned long long>(ds.codePages),
                          static_cast<unsigned long long>(ds.pacgaCount),
                          static_cast<unsigned long long>(ds.svcCount),
                          static_cast<unsigned long long>(ds.plainSkips));
            qqly::ui::KpiRow("运行", buf);

            if (ds.lastError[0] != '\0')
                qqly::ui::KpiRow("最近错误", ds.lastError, &dangerCol);
        }
        qqly::ui::EndCard();
    }
    else if (config.decrypt_method == 6 || config.decrypt_method == 7)
    {
        // v103: 只剩断点解密3（method 6；旧 ini 的 7 加载时已迁到 6），走 TwT vecbp 管线。
        const bool isBp2 = false;
        const bool isVecBp = true;
        if (qqly::ui::BeginCard("##card_dec_bp", "断点解密3（TwT 硬件断点 · 明文向量 · vecbp）"))
        {
            const QingQingliyuanBreakpointDecrypt::Status bs =
                QingQingliyuanBreakpointDecrypt::GetStatus();
            char buf[256]{};
            if (isBp2)
            {
                std::snprintf(buf, sizeof(buf),
                              "phase=%s tid=%d(%s) rot=%d/%d entry=%llu ret=%llu probe=%llu stored=%llu",
                              bs.phase[0] ? bs.phase : "-",
                              bs.bp_tid,
                              bs.bp_tid_name[0] ? bs.bp_tid_name : "-",
                              bs.thread_idx, bs.thread_count,
                              static_cast<unsigned long long>(bs.entry_hits),
                              static_cast<unsigned long long>(bs.ret_hits),
                              static_cast<unsigned long long>(bs.probe_hits),
                              static_cast<unsigned long long>(bs.stored));
                qqly::ui::KpiRow("bp2 统计", buf);
            }

            std::snprintf(buf, sizeof(buf), "%s | %s | 断点 %s | BRP %d | %llus",
                          bs.wanted ? "开" : "关",
                          bs.phase[0] ? bs.phase : "-",
                          bs.installed ? "已安装" : "未安装",
                          bs.num_brps,
                          static_cast<unsigned long long>(bs.elapsed_ms / 1000));
            qqly::ui::KpiRow("实时进度", buf);

            std::snprintf(buf, sizeof(buf), "tid=%d(%s) | rot=%d/%d | entry=%llu ret=%llu",
                          bs.bp_tid,
                          bs.bp_tid_name[0] ? bs.bp_tid_name : "-",
                          bs.thread_idx, bs.thread_count,
                          static_cast<unsigned long long>(bs.entry_hits),
                          static_cast<unsigned long long>(bs.ret_hits));
            qqly::ui::KpiRow("线程/命中", buf);

            std::snprintf(buf, sizeof(buf), "热探针=%llu | 调用点命中=%llu | 待配对=%llu",
                          static_cast<unsigned long long>(bs.probe_hits),
                          static_cast<unsigned long long>(bs.probe_ret_hits),
                          static_cast<unsigned long long>(bs.queued));
            qqly::ui::KpiRow("探针/队列", buf);

            std::snprintf(buf, sizeof(buf), "entry=0x%llX ret=0x%llX | 命中 %llu | 待读 %llu",
                          static_cast<unsigned long long>(bs.entry_pc),
                          static_cast<unsigned long long>(bs.target_pc),
                          static_cast<unsigned long long>(bs.total_hits),
                          static_cast<unsigned long long>(bs.pending));
            qqly::ui::KpiRow("断点地址", buf);

            std::snprintf(buf, sizeof(buf), "入库 %llu | 丢弃 %llu | 表命中 %llu | 未命中 %llu",
                          static_cast<unsigned long long>(bs.stored),
                          static_cast<unsigned long long>(bs.dropped),
                          static_cast<unsigned long long>(bs.table_hits),
                          static_cast<unsigned long long>(bs.table_misses));
            qqly::ui::KpiRow("坐标表", buf);

            std::snprintf(buf, sizeof(buf), "回退 %llu | Hold %llu | 密文拦截 %llu | 跳变抑制 %llu",
                          static_cast<unsigned long long>(bs.fallback_hits),
                          static_cast<unsigned long long>(bs.hold_hits),
                          static_cast<unsigned long long>(bs.encrypted_skips),
                          static_cast<unsigned long long>(bs.jump_rejects));
            qqly::ui::KpiRow("采样回退", buf);

            if (bs.last_error[0] != '\0' && std::strcmp(bs.last_error, "-") != 0)
                qqly::ui::KpiRow("最近错误", bs.last_error, &dangerCol);

            if (qqly::ui::GhostButton("重置并重新扫描断点##bp_reset", ImVec2(-FLT_MIN, 0.0f)))
                QingQingliyuanBreakpointDecrypt::Reset();

            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            if (isVecBp)
            {
                ImGui::TextWrapped("vecbp 明文向量（TwT 硬件执行断点）：断点挂在 libUE4+0x10451E40（B decryptFn 返回点，安装前校验指令字 0x17FFFFB8）。"
                                   "命中时取 x20=目标组件、Q0 的 3 个 float 作为解密世界坐标，按组件 +0x238/+0x220/+0x210 及组件基址写入坐标表，"
                                   "供 SampleCoordinate 绘制查询；仅当实体自身 Mesh/Root 变换已加密时才使用表值，内存明文可用（人机/未加密目标）时始终用每帧新鲜坐标。"
                                   "8s 无命中自动轮换线程。method 7 与 method 6 共用这条已验证的 TwT 稳定管线。");
            }
            ImGui::PopStyleColor();
        }
        qqly::ui::EndCard();
    }

    if (qqly::ui::BeginCard("##card_dec_tune", "微调"))
    {
        qqly::ui::SliderRowInt("坐标补偿", &config.coordinate_compensation, -200, 200, "%d");
        qqly::ui::ToggleRow("脱框时打开##unlock", &config.frame_unlock);
        ImGui::Dummy(ImVec2(0.0f, 2.0f));
        if (qqly::ui::GhostButton(
                config.decrypt_debug ? "解密调试：开###dec_debug" : "解密调试：关###dec_debug",
                ImVec2(-FLT_MIN, 0.0f)))
        {
            config.decrypt_debug = !config.decrypt_debug;
        }
    }
    qqly::ui::EndCard();

    const qingqingliyuan::udp::PipelineStats udp =
        qingqingliyuan::udp::SharedPipeline().GetStats();

    if (qqly::ui::BeginCard("##card_dec_capture",
                            "抓包统计",
                            qingqingliyuan::udp::StateName(udp.state)))
    {
        if (ImGui::CollapsingHeader("统计详情##cap_detail", ImGuiTreeNodeFlags_DefaultOpen))
        {
            unsigned long long packets = 0;
            unsigned long long coordinates = 0;
            DFMPlayerEsp::GetUnpackCounters(packets, coordinates);

            char buf[256]{};
            std::snprintf(buf, sizeof(buf),
                          "%llu 包 | 坐标 %llu",
                          packets, coordinates);
            qqly::ui::KpiRow("解包", buf);

            if (qqly::ui::GhostButton("清空计数##unpack", ImVec2(-FLT_MIN, 0.0f)))
                DFMPlayerEsp::ResetUnpackCounters();

            ImGui::Dummy(ImVec2(0.0f, 4.0f));

            std::snprintf(buf, sizeof(buf),
                          "%s | 后端 %s | %s",
                          qingqingliyuan::udp::StateName(udp.state),
                          udp.capture_userspace ? "用户态 AF_PACKET"
                                                : (udp.capture_twt ? "内核 TwT" : "内核 DFM"),
                          udp.capture_bound ? "已绑定端口" : "未绑定端口");
            qqly::ui::KpiRow("UDP 状态", buf);

            const bool kernelFd = driver && driver->is_kernel_driver_connected();
            const bool kernelReady = driver && driver->udp_capture_kernel_ready();
            std::snprintf(buf, sizeof(buf),
                          "主 fd %s | 抓包 %s | TwT fd %s",
                          kernelFd ? "在" : "无",
                          kernelReady ? "可试" : "不可用",
                          udp.capture_twt ? "已启用" : "未启用");
            qqly::ui::KpiRow("内核通道", buf);

            if (udp.last_error[0] != '\0')
                qqly::ui::KpiRow("抓包", udp.last_error, &dangerCol);

            std::snprintf(buf, sizeof(buf),
                          "抓包 %llu | 魔数 %llu | 解出 %llu (A %llu / B %llu / C %llu)",
                          static_cast<unsigned long long>(udp.packets_seen),
                          static_cast<unsigned long long>(udp.packets_magic),
                          static_cast<unsigned long long>(udp.decoded),
                          static_cast<unsigned long long>(udp.decoded_a),
                          static_cast<unsigned long long>(udp.decoded_b),
                          static_cast<unsigned long long>(udp.decoded_c));
            qqly::ui::KpiRow("包计数", buf);

            if (udp.capture_userspace)
            {
                ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
                ImGui::TextWrapped("用户态抓包：socket 直读，未调用任何内核 ioctl");
                ImGui::PopStyleColor();
            }

            std::snprintf(buf, sizeof(buf),
                          "captured %llu | overflow %llu | truncated %llu",
                          static_cast<unsigned long long>(udp.capture.captured),
                          static_cast<unsigned long long>(udp.capture.overflow),
                          static_cast<unsigned long long>(udp.capture.truncated));
            qqly::ui::KpiRow("内核", buf);

            std::snprintf(buf, sizeof(buf),
                          "0x%llx | 游戏 socket fd %d",
                          static_cast<unsigned long long>(
                              driver ? driver->udp_capture_handle() : 0),
                          static_cast<int>(udp.capture_fd));
            qqly::ui::KpiRow("DFM 绑定句柄", buf);

            if (udp.last_type != 0)
            {
                std::snprintf(buf, sizeof(buf),
                              "type=0x%X stream=0x%08X records=%u len=%llu",
                              static_cast<unsigned int>(udp.last_type),
                              static_cast<unsigned int>(udp.last_stream),
                              static_cast<unsigned int>(udp.last_records),
                              static_cast<unsigned long long>(udp.last_packet_len));
                qqly::ui::KpiRow("末包", buf);
            }
        }
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_dec_key",
                            "密钥链",
                            qingqingliyuan::udp::KeySourceName(udp.key_source)))
    {
        if (ImGui::CollapsingHeader("密钥与自检##key_detail", ImGuiTreeNodeFlags_DefaultOpen))
        {
            char buf[256]{};
            std::snprintf(buf, sizeof(buf),
                          "%s | 尝试 %llu | 解压 %llu",
                          qingqingliyuan::udp::KeySourceName(udp.key_source),
                          static_cast<unsigned long long>(udp.key_attempts),
                          static_cast<unsigned long long>(udp.inflate_hits));
            qqly::ui::KpiRow("密钥", buf);

            std::snprintf(buf, sizeof(buf),
                          "候选 %llu | 节点 %llu | container 0x%llx | first 0x%llx | count %llu | 严格 %llu / 宽松 %llu",
                          static_cast<unsigned long long>(udp.key_candidates),
                          static_cast<unsigned long long>(udp.key_nodes),
                          static_cast<unsigned long long>(udp.chain_container),
                          static_cast<unsigned long long>(udp.chain_first),
                          static_cast<unsigned long long>(udp.chain_count),
                          static_cast<unsigned long long>(udp.chain_strict),
                          static_cast<unsigned long long>(udp.chain_relaxed));
            qqly::ui::KpiRow("密钥链", buf);

            if (udp.state == qingqingliyuan::udp::PipelineState::NeedKey ||
                udp.key_source == qingqingliyuan::udp::KeySource::None)
            {
                static char keyHex[64] = {};
                ImGui::Dummy(ImVec2(0.0f, 4.0f));
                ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.68f, 160.0f));
                ImGui::InputText("手动密钥##udpkey", keyHex, sizeof(keyHex));
                if (qqly::ui::PrimaryButton("应用密钥##udpkey_apply", ImVec2(-FLT_MIN, 0.0f)))
                {
                    if (qingqingliyuan::udp::SharedPipeline().SetKeyHex(keyHex))
                        std::snprintf(keyHex, sizeof(keyHex), "%s", "");
                }
                ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
                ImGui::TextWrapped(
                    "密钥静态不可得：先试 DFM_SGAME_PAYLOAD_KEY，"
                    "再走 libapollo 对象链；仍失败时在此填 32 位 hex。");
                ImGui::PopStyleColor();
            }

            ImGui::Dummy(ImVec2(0.0f, 4.0f));
            if (qqly::ui::GhostButton("解码自检##udpselftest", ImVec2(-FLT_MIN, 0.0f)))
                qingqingliyuan::udp::RunDecoderSelfTest();
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
            ImGui::TextWrapped("%s", qingqingliyuan::udp::LastSelfTestReport());
            ImGui::PopStyleColor();
        }
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_dec_coord", "坐标表"))
    {
        if (ImGui::CollapsingHeader("坐标表与明细##coord_detail", ImGuiTreeNodeFlags_DefaultOpen))
        {
            unsigned long long hits = 0;
            unsigned long long tableSize = 0;
            unsigned long long walked = 0;
            unsigned long long scanned = 0;
            DFMPlayerEsp::GetUdpCoordCounters(hits, tableSize, walked, scanned);

            char buf[256]{};
            std::snprintf(buf, sizeof(buf),
                          "%llu 条 | 命中 %llu | 走表 %llu | 扫描 %llu",
                          tableSize, hits, walked, scanned);
            qqly::ui::KpiRow("坐标表", buf);

            const qingqingliyuan::udp::CoordinateStats coord =
                qingqingliyuan::udp::SharedCoordinates().GetStats();
            std::snprintf(buf, sizeof(buf),
                          "绑定 %llu | 过期 %llu | 未命中 %llu | 丢弃 %llu",
                          static_cast<unsigned long long>(coord.associated),
                          static_cast<unsigned long long>(coord.expired),
                          static_cast<unsigned long long>(coord.misses),
                          static_cast<unsigned long long>(coord.rejected));
            qqly::ui::KpiRow("绑定", buf);

            if (tableSize == 0 && udp.decoded > 0)
            {
                ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
                ImGui::TextWrapped("已解出包但未解析出坐标：记录体布局与预期不符。");
                ImGui::PopStyleColor();
            }

            const std::vector<qingqingliyuan::udp::CoordSample> udpSamples =
                qingqingliyuan::udp::SharedCoordinates().Snapshot(8);
            if (!udpSamples.empty())
            {
                char hdrBuf[64]{};
                std::snprintf(hdrBuf, sizeof(hdrBuf),
                              "解出坐标 %u 条（最近 8 条）",
                              static_cast<unsigned int>(udpSamples.size()));
                qqly::ui::SectionHeader(hdrBuf);

                int rowIdx = 0;
                for (const qingqingliyuan::udp::CoordSample &sample : udpSamples)
                {
                    char lineBuf[128]{};
                    std::snprintf(lineBuf, sizeof(lineBuf),
                                  "id=%08X sub=%u  x=%.1f y=%.1f z=%.1f",
                                  static_cast<unsigned int>(sample.id),
                                  static_cast<unsigned int>(sample.subtype),
                                  sample.x, sample.y, sample.z);
                    qqly::ui::ZebraRow(rowIdx++, lineBuf);
                }
            }
        }
    }
    qqly::ui::EndCard();

    if (config.decrypt_debug)
    {
        if (qqly::ui::BeginCard("##card_dec_debug", "调试帧"))
        {
            if (ImGui::CollapsingHeader("帧诊断##dbg_detail", ImGuiTreeNodeFlags_DefaultOpen))
            {
                const QingQingliyuanCoordinates::Diagnostics debug =
                    QingQingliyuanCoordinates::GetDiagnostics();
                char buf[256]{};

                std::snprintf(buf, sizeof(buf),
                              "#%llu | 采样 %u | 成功 %u | 失败 %u",
                              static_cast<unsigned long long>(debug.frame),
                              static_cast<unsigned int>(debug.sampled),
                              static_cast<unsigned int>(debug.succeeded),
                              static_cast<unsigned int>(debug.failed));
                qqly::ui::KpiRow("调试帧", buf);

                std::snprintf(buf, sizeof(buf),
                              "尝试 %u 读 %u 有效 %u 选中 %u",
                              static_cast<unsigned int>(debug.mesh.attempted),
                              static_cast<unsigned int>(debug.mesh.readOk),
                              static_cast<unsigned int>(debug.mesh.valid),
                              static_cast<unsigned int>(debug.mesh.selected));
                qqly::ui::KpiRow("Mesh", buf);

                std::snprintf(buf, sizeof(buf),
                              "尝试 %u 读 %u 有效 %u 选中 %u",
                              static_cast<unsigned int>(debug.root.attempted),
                              static_cast<unsigned int>(debug.root.readOk),
                              static_cast<unsigned int>(debug.root.valid),
                              static_cast<unsigned int>(debug.root.selected));
                qqly::ui::KpiRow("Root", buf);

                std::snprintf(buf, sizeof(buf),
                              "%s | XYZ %.2f / %.2f / %.2f",
                              QingQingliyuanCoordinates::SourceName(debug.lastSource),
                              debug.lastX, debug.lastY, debug.lastZ);
                qqly::ui::KpiRow("最后来源", buf);

                qqly::ui::KpiRow(
                    "读命令",
                    config.frame_unlock
                        ? "0xC0204405 缓存维护读（脱框时打开）"
                        : "0xC0204403 普通读");
            }
        }
        qqly::ui::EndCard();
    }
}

void DrawTabPlayer()
{
    if (qqly::ui::BeginCard("##card_player_esp", "视野标注"))
    {
        qqly::ui::ToggleRow("射线", &config.line);
        qqly::ui::ToggleRow("方框", &config.box);
        qqly::ui::ToggleRow("骨骼", &config.bone);
        qqly::ui::ToggleRow("名字", &config.name);
        qqly::ui::ToggleRow("距离", &config.distance);
        qqly::ui::ToggleRow("血量总开关", &config.health);
        if (config.health)
        {
            qqly::ui::ToggleRow("血条", &config.health_bar);
            qqly::ui::ToggleRow("圈圈血量", &config.health_ring);
        }
        qqly::ui::ToggleRow("头像徽标", &config.avatar);
        if (config.avatar)
            qqly::ui::SliderRowInt("头像大小", &config.avatar_size, 8, 96, "%d px");
        qqly::ui::ToggleRow("武器", &config.weapon);
        qqly::ui::ToggleRow("装备", &config.equipment);
        qqly::ui::ToggleRow("屏外箭头", &config.outofscreen);
        qqly::ui::ToggleRow("重量", &config.weight);
        qqly::ui::SliderRowInt("最大绘制距离", &config.dfm_player_max_distance, 50, 1000, "%d m");
        qqly::ui::SliderRowFloat("方框/骨骼线宽", &config.dfm_box_thickness, 1.0f, 4.0f, "%.1f px");

        if (qqly::ui::SliderRowFloat("视野校准", &config.dfm_fov_scale, 0.50f, 2.00f, "%.2f"))
            DFMEspRuntime::SetFovScale(config.dfm_fov_scale);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_player_vis", "可视与特殊识别"))
    {
        qqly::ui::ToggleRow("掩体变色/可视检测", &config.visualize);
        qqly::ui::ToggleRow("模型射线", &config.model_draw);
        qqly::ui::ToggleRow("Boss / 特殊 AI 高亮", &config.dfm_boss_ai_highlight);
        qqly::ui::ToggleRow("身份标签 (AI兵种/Boss)", &config.identity);
        qqly::ui::ToggleRow("武器外观入口 v2 [UNSUPPORTED]", &config.dfm_weapon_appearance);
        ImGui::SetItemTooltip("UNSUPPORTED: 进程内换肤写入依赖未公开内核/客户端内存挂钩，当前版本仅保留配置占位。");
    }
    qqly::ui::EndCard();
}

void DrawTabAim()
{
    const DFMAimbot::Status aimSt = DFMAimbot::GetStatus();
    if (qqly::ui::BeginCard("##card_aim_main", "坐标辅助与主开关"))
    {
        qqly::ui::ToggleRow("自瞄总开关", &config.aimbot);
        qqly::ui::ToggleRow("坐标辅助锁敌 (解密/胶囊坐标引导)##dfm_ca", &config.dfm_coord_assist);
        if (config.dfm_run_mode == 0)
        {
            ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::Warn());
            ImGui::TextWrapped("当前处于「0.单透线程[安全]」，仅绘制引导准星指示，触摸/陀螺仪输出已暂停。");
            ImGui::PopStyleColor();
        }
        static const char *const kTouchModes[] = {
            "触摸", "触摸 AimV2", "陀螺仪"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.62f, 160.0f));
        ImGui::Combo("输出通道##aim_touch_mode", &config.touch_mode, kTouchModes, 3);
        qqly::ui::ToggleRow("自瞄曲线 (平滑)", &config.aim_humanized);
        qqly::ui::ToggleRow("防打空 / 掩体不锁", &config.model_miss_prevention);

        const ImVec4 okCol = qqly::ui::Ok();
        const ImVec4 warnCol = qqly::ui::Warn();
        qqly::ui::KpiRow("输出通道状态", aimSt.channelName,
                         aimSt.targetLocked ? &okCol : &warnCol);
        char lockBuf[128]{};
        std::snprintf(lockBuf, sizeof(lockBuf), "actor=0x%llX | 误差=%.2f° | %s",
                      static_cast<unsigned long long>(aimSt.lockedActor),
                      aimSt.errorDeg,
                      aimSt.note);
        qqly::ui::KpiRow("锁定状态", lockBuf);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_aim_ext", "自动扳机与 HUD 按键探测"))
    {
        qqly::ui::ToggleRow("自动扳机 (自动开火)##dfm_at", &config.dfm_auto_trigger);
        if (config.dfm_auto_trigger)
        {
            qqly::ui::SliderRowInt("开火点 X (0=自动右侧)##fire_x", &config.dfm_fire_btn_x, 0, 3200, "%d px");
            qqly::ui::SliderRowInt("开火点 Y (0=自动右侧)##fire_y", &config.dfm_fire_btn_y, 0, 2000, "%d px");
        }
        qqly::ui::ToggleRow("HUD 开火/跳跃按键视图探测##dfm_hud_btn", &config.dfm_hud_button_view);
        const DFMEspRuntime::HudButtonProbeStatus hudSt =
            DFMEspRuntime::GetHudButtonProbeStatus();
        qqly::ui::KpiRow("HUD 视图探测", hudSt.summary);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_aim_dir", "方向"))
    {
        qqly::ui::ToggleRow("X轴反转", &config.aim_invert_x);
        qqly::ui::ToggleRow("Y轴反转", &config.aim_invert_y);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_aim_target", "目标与骨骼优先级"))
    {
        static const char *const kBoneItems[] = {"头", "胸", "颈", "盆", "智能"};
        qqly::ui::SegmentedInt("##aim_bone", &config.aim_bone_priority, kBoneItems, 5);

        static const char *const kTargetItems[] = {"准星最近", "距离最近"};
        qqly::ui::SegmentedInt("##aim_target", &config.aim_target_priority, kTargetItems, 2);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_aim_trigger", "触发"))
    {
        qqly::ui::ToggleRow("开镜", &config.aim_scope_trigger);
        qqly::ui::ToggleRow("开火", &config.aim_fire_trigger);
        qqly::ui::ToggleRow("开火持锁", &config.aim_continuous);
        qqly::ui::ToggleRow("倒地不瞄", &config.aim_ignore_down);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_aim_params", "参数"))
    {
        qqly::ui::SliderRowInt("范围", &config.aim_range, 20, 500, "%d");
        qqly::ui::SliderRowInt("平滑/速度", &config.aim_strength, 1, 100, "%d");
        qqly::ui::SliderRowFloat("子弹速度", &config.aim_bullet_speed, 1000.0f, 120000.0f, "%.0f");
        qqly::ui::SliderRowFloat("预判", &config.aim_prediction_factor, 0.1f, 5.0f, "%.2f");
        qqly::ui::SliderRowFloat("压枪", &config.aim_recoil_strength, 0.0f, 8.0f, "%.2f");
    }
    qqly::ui::EndCard();
}

void DrawTabLoot()
{
    const DFMLootEsp::Stats ls = DFMLootEsp::GetStats();
    if (qqly::ui::BeginCard("##card_loot_stats", "物资实时统计"))
    {
        char buf[160]{};
        std::snprintf(buf, sizeof(buf),
                      "候选 %d | 绘制 %d (物品 %d / 容器 %d / 门卡 %d)",
                      ls.totalLootActors, ls.drawnLoot,
                      ls.materials, ls.containers, ls.keycards);
        qqly::ui::KpiRow("本帧物资", buf);
        std::snprintf(buf, sizeof(buf),
                      "电脑 %d | 密码门 %d | 盒子 %d",
                      ls.computers, ls.doors, ls.deadBoxes);
        qqly::ui::KpiRow("交互/盒子", buf);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_loot_show", "显示"))
    {
        qqly::ui::ToggleRow("物资", &config.material);
        qqly::ui::ToggleRow("容器", &config.container);
        qqly::ui::ToggleRow("电脑", &config.computer);
        qqly::ui::ToggleRow("保险箱", &config.safe_box);
        qqly::ui::ToggleRow("航空箱", &config.air_box);
        qqly::ui::ToggleRow("密码门", &config.password_door);
        qqly::ui::ToggleRow("门卡 / 门卡包", &config.dfm_keycard);
        qqly::ui::ToggleRow("物资券", &config.loot_voucher);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_loot_filter", "筛选"))
    {
        qqly::ui::ToggleRow("显示未知容器", &config.show_unknown_container);
        qqly::ui::SliderRowInt("物品价格", &config.item_price, 0, 10, "%d");
        qqly::ui::SliderRowInt("密码门/电脑距离", &config.password_computer_distance, 0, 500, "%d");
        qqly::ui::SliderRowInt("普通物资最大距离", &config.dfm_loot_max_distance, 20, 500, "%d m");
    }
    qqly::ui::EndCard();
}

void DrawTabFilter()
{
    if (qqly::ui::BeginCard("##card_filter_player", "玩家"))
    {
        qqly::ui::ToggleRow("屏蔽队友", &config.block_teammate);
        qqly::ui::ToggleRow("忽略人机", &config.ignore_bot);
        qqly::ui::ToggleRow("靶场模式", &config.shooting_range_mode);
        qqly::ui::ToggleRow("大战场模式", &config.large_battlefield_mode);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_filter_box", "盒子"))
    {
        qqly::ui::ToggleRow("玩家盒子", &config.player_box);
        qqly::ui::ToggleRow("人机盒子", &config.bot_box);
        qqly::ui::ToggleRow("隐藏已开容器", &config.hide_opened_container);
        qqly::ui::ToggleRow("隐藏已开盒子", &config.hide_opened_box);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_filter_class", "类名"))
    {
        const DFMPlayerEsp::Stats espSt = DFMPlayerEsp::GetStats();
        char cntBuf[96]{};
        std::snprintf(cntBuf, sizeof(cntBuf),
                      "缓存 Actor %d | 通过过滤 %d",
                      espSt.actorRecords, espSt.preparedPlayers);
        qqly::ui::KpiRow("过滤统计", cntBuf);

        qqly::ui::ToggleRow("类名过滤", &config.class_filter_enable);
        qqly::ui::ToggleRow("类名日志", &config.class_log_dump);
        qqly::ui::ToggleRow("未知类名也画", &config.class_filter_unknown);
        ImGui::SetItemTooltip(
            "默认只画 Character / Pawn / PlayerController；\n"
            "打开后未识别类名也进入绘制（v11 全画行为）。");

        ImGui::Dummy(ImVec2(0.0f, 4.0f));
        ImGui::PushStyleColor(ImGuiCol_Text, qqly::ui::TextDim());
        ImGui::TextUnformatted("类名(逗号分隔)");
        ImGui::PopStyleColor();
        char classFilterBuf[96]{};
        std::snprintf(classFilterBuf, sizeof(classFilterBuf), "%s",
                      config.class_filter.c_str());
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::InputText("##class_filter_input",
                             classFilterBuf,
                             sizeof(classFilterBuf)))
        {
            config.class_filter = classFilterBuf;
        }
    }
    qqly::ui::EndCard();
}

void DrawTabRadar()
{
    if (qqly::ui::BeginCard("##card_radar_main", "雷达"))
    {
        qqly::ui::ToggleRow("雷达", &config.radar);
        qqly::ui::ToggleRow("雷达移动", &config.radar_move);
        qqly::ui::ToggleRow("大地图", &config.big_map);
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_radar_map", "地图外观"))
    {
        static const char *const kMapPositions[] = {
            "小地图 (手动坐标)", "大地图居中", "右下大图", "右上大图", "左大图"};
        ImGui::SetNextItemWidth(std::max(ImGui::GetContentRegionAvail().x * 0.62f, 160.0f));
        if (ImGui::Combo("地图位置##map_pos", &config.map_position, kMapPositions, 5))
        {
            if (config.map_position == 0)
            {
                config.radar_center_x = 400;
                config.radar_center_y = 400;
            }
        }
        ImGui::Dummy(ImVec2(0.0f, 2.0f));
        qqly::ui::SliderRowInt("地图缩放", &config.map_zoom, 25, 400, "%d%%");
        qqly::ui::SliderRowInt("雷达探测半径", &config.dfm_radar_range_m, 100, 800, "%d m");
        qqly::ui::ToggleRow("图标跟随头像", &config.icon_follow_avatar);
        qqly::ui::SliderRowInt("雷达节点", &config.radar_nodes, 0, 4, "%d");

        char posBuf[64]{};
        std::snprintf(posBuf, sizeof(posBuf), "(%d, %d)",
                      config.radar_center_x, config.radar_center_y);
        qqly::ui::KpiRow("雷达中心", posBuf);
        if (qqly::ui::GhostButton("重置雷达中心##radar_reset_center", ImVec2(-FLT_MIN, 0.0f)))
        {
            config.map_position = 0;
            config.radar_center_x = 400;
            config.radar_center_y = 400;
        }
    }
    qqly::ui::EndCard();

    if (qqly::ui::BeginCard("##card_radar_web", "网页雷达 WebRadar"))
    {
        const DFMWebRadar::Status wr = DFMWebRadar::GetStatus();
        const ImVec4 okCol = qqly::ui::Ok();
        const ImVec4 warnCol = qqly::ui::Warn();
        const ImVec4 errCol = qqly::ui::Danger();

        qqly::ui::ToggleRow("开启网页雷达 WebRadar", &config.dfm_web_radar);
        qqly::ui::ToggleRow("Pitch / Elevation 遥测头", &config.dfm_radar_telemetry);
        ImGui::SetItemTooltip("附加 X-DFM-Radar-View-Pitch / X-DFM-Radar-Elevation 遥测头与 JSON 字段。");

        char hostBuf[96]{};
        std::snprintf(hostBuf, sizeof(hostBuf), "%s", config.dfm_radar_host.c_str());
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::InputText("监听地址 (--radar-host)##radar_host", hostBuf, sizeof(hostBuf)))
            config.dfm_radar_host = hostBuf;
        qqly::ui::SliderRowInt("雷达端口", &config.dfm_radar_port, 1024, 65535, "%d");

        if (wr.bound)
        {
            char urlBuf[160]{};
            std::snprintf(urlBuf, sizeof(urlBuf),
                          "监听中 http://%s:%d/dfm/",
                          wr.host.c_str(), wr.port);
            qqly::ui::KpiRow("WebRadar 服务", urlBuf, &okCol);
        }
        else if (wr.errorText[0] != '\0')
        {
            qqly::ui::KpiRow("WebRadar 错误", wr.errorText, &errCol);
        }
        else
        {
            qqly::ui::KpiRow("WebRadar 服务",
                             config.dfm_web_radar ? "启动中..." : "已停止",
                             &warnCol);
        }

        char telBuf[160]{};
        std::snprintf(telBuf, sizeof(telBuf),
                      "请求 %llu | 帧#%llu | 玩家 %d 物资 %d | Pitch=%.1f° Elev=%.0fcm",
                      static_cast<unsigned long long>(wr.requests),
                      static_cast<unsigned long long>(wr.frameSeq),
                      wr.playerCount,
                      wr.lootCount,
                      wr.viewPitch,
                      wr.elevation);
        qqly::ui::KpiRow("推送统计", telBuf);
    }
    qqly::ui::EndCard();
}

} // namespace

void init_My_drawdata()
{
    qqly::ui::ApplyTheme();
    ImGui::GetStyle().ScaleAllSizes(2.0f);
    (void)ImGui::My_Android_LoadSystemFont(27.0f);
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
                    "QingQingliyuan",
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
    if (!config.dfm_lock_orientation && orientation != displayInfo.orientation)
    {
        orientation = displayInfo.orientation;
        Touch::setOrientation(static_cast<int>(displayInfo.orientation));
        g_reset_window_pos_next = true;
    }
    else if (orientation == UINT32_MAX)
    {
        orientation = displayInfo.orientation;
        Touch::setOrientation(static_cast<int>(displayInfo.orientation));
    }
    return true;
}

void Layout_tick_UI()
{
    if (g_menu_collapsed)
    {
        static bool s_fab_dragged = false;
        if (!g_fab_pos_init)
        {
            g_fab_pos = ImVec2(
                static_cast<float>(abs_ScreenX) - 120.0f,
                static_cast<float>(abs_ScreenY) - 260.0f);
            g_fab_pos_init = true;
        }
        const float maxX = std::max(0.0f, static_cast<float>(abs_ScreenX) - 80.0f);
        const float minY = std::min(200.0f, std::max(0.0f, static_cast<float>(abs_ScreenY) - 80.0f));
        const float maxY = std::max(minY, static_cast<float>(abs_ScreenY) - 80.0f);
        g_fab_pos.x = std::clamp(g_fab_pos.x, 0.0f, maxX);
        g_fab_pos.y = std::clamp(g_fab_pos.y, minY, maxY);

        ImGui::SetNextWindowPos(g_fab_pos, ImGuiCond_Always);
        ImGui::SetNextWindowSize(ImVec2(0.0f, 0.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(2.0f, 2.0f));
        const ImGuiWindowFlags fabFlags =
            ImGuiWindowFlags_NoTitleBar |
            ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoScrollbar |
            ImGuiWindowFlags_NoScrollWithMouse |
            ImGuiWindowFlags_NoBackground |
            ImGuiWindowFlags_NoSavedSettings |
            ImGuiWindowFlags_AlwaysAutoResize;
        const bool fabOpen = ImGui::Begin("##qqly_fab", nullptr, fabFlags);
        ImGui::PopStyleVar();
        if (fabOpen)
        {
            const bool clicked = ImGui::InvisibleButton("##fab_hit", ImVec2(76.0f, 76.0f));
            const ImVec2 bMin = ImGui::GetItemRectMin();
            const ImVec2 bMax = ImGui::GetItemRectMax();

            if (ImGui::IsItemActive() && ImGui::IsMouseDragging(0))
            {
                s_fab_dragged = true;
                const ImVec2 delta = ImGui::GetIO().MouseDelta;
                g_fab_pos.x += delta.x;
                g_fab_pos.y += delta.y;
                g_fab_pos.x = std::clamp(g_fab_pos.x, 0.0f, maxX);
                g_fab_pos.y = std::clamp(g_fab_pos.y, minY, maxY);
            }
            else if (clicked)
            {
                if (!s_fab_dragged)
                    g_menu_collapsed = false;
                s_fab_dragged = false;
            }
            else if (!ImGui::IsItemActive() && !ImGui::IsMouseDown(0))
            {
                s_fab_dragged = false;
            }

            ImDrawList *dl = ImGui::GetWindowDrawList();
            dl->AddRectFilled(bMin, bMax, ImGui::GetColorU32(qqly::ui::CardBg()), 14.0f);
            dl->AddRect(bMin, bMax, ImGui::GetColorU32(qqly::ui::BorderColor()), 14.0f, 0, 1.0f);
            const char *fabLabel = "菜单";
            const ImVec2 textSize = ImGui::CalcTextSize(fabLabel);
            const ImVec2 textPos(
                bMin.x + (76.0f - textSize.x) * 0.5f,
                bMin.y + (76.0f - textSize.y) * 0.5f);
            dl->AddText(textPos, ImGui::GetColorU32(qqly::ui::Accent()), fabLabel);
            g_window = ImGui::GetCurrentWindow();
        }
        ImGui::End();
        return;
    }

    ImGui::SetNextWindowSizeConstraints(
        ImVec2(480.0f, 560.0f),
        ImVec2(FLT_MAX, FLT_MAX));
    ImGui::SetNextWindowSize(ImVec2(680.0f, 880.0f), ImGuiCond_FirstUseEver);
    if (g_reset_window_pos_next)
    {
        ImGui::SetNextWindowPos(ImVec2(100.0f, 125.0f), ImGuiCond_Always);
        g_reset_window_pos_next = false;
    }
    else
    {
        ImGui::SetNextWindowPos(ImVec2(100.0f, 125.0f), ImGuiCond_FirstUseEver);
    }

    const ImGuiWindowFlags windowFlags =
        ImGuiWindowFlags_NoTitleBar |
        ImGuiWindowFlags_NoCollapse |
        ImGuiWindowFlags_NoScrollbar |
        ImGuiWindowFlags_NoScrollWithMouse;

    if (ImGui::Begin("QingQingliyuan", nullptr, windowFlags))
    {
        const float fps = ImGui::GetIO().Framerate;
        DrawTopBar(fps);

        const float footerH = ImGui::GetFrameHeight() + 26.0f;
        const float bodyH = std::max(ImGui::GetContentRegionAvail().y - footerH, 160.0f);

        // 左侧导航栏
        ImGui::PushStyleColor(ImGuiCol_ChildBg, qqly::ui::CardBg());
        ImGui::PushStyleColor(ImGuiCol_Border, qqly::ui::BorderColor());
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8.0f, 8.0f));
        const bool sidebarOpen = ImGui::BeginChild(
            "##sidebar",
            ImVec2(150.0f, bodyH),
            ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding,
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor(2);

        if (sidebarOpen)
        {
            static const char *const kTabs[] = {
                "总览", "系统", "解密", "人物", "坐标辅助", "物资", "过滤", "雷达"};
            for (int i = 0; i < 8; ++i)
            {
                if (qqly::ui::NavItem(kTabs[i], g_active_tab == i))
                    g_active_tab = i;
            }
        }
        ImGui::EndChild();

        ImGui::SameLine(0.0f, 10.0f);

        // 右侧可滚动内容区
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
        const bool contentOpen = ImGui::BeginChild(
            "##content",
            ImVec2(0.0f, bodyH),
            ImGuiChildFlags_None,
            ImGuiWindowFlags_AlwaysVerticalScrollbar);
        ImGui::PopStyleColor();

        if (contentOpen)
        {
            switch (g_active_tab)
            {
            case 0: DrawTabOverview(fps); break;
            case 1: DrawTabSystem();      break;
            case 2: DrawTabDecrypt();     break;
            case 3: DrawTabPlayer();      break;
            case 4: DrawTabAim();         break;
            case 5: DrawTabLoot();        break;
            case 6: DrawTabFilter();      break;
            case 7: DrawTabRadar();       break;
            default: DrawTabOverview(fps); break;
            }
        }
        ImGui::EndChild();

        // 底栏操作区
        ImGui::Dummy(ImVec2(0.0f, 2.0f));
        ImGui::Separator();
        ImGui::Dummy(ImVec2(0.0f, 4.0f));

        const float availFooterW = ImGui::GetContentRegionAvail().x;
        const float btnH = ImGui::GetFrameHeight() + 4.0f;
        const float gap = 8.0f;
        const float usableW = std::max(availFooterW - gap * 3.0f, 240.0f);
        const float wSave = std::min(144.0f, usableW * 0.27f);
        const float wRef = std::min(144.0f, usableW * 0.27f);
        const float wReset = std::min(126.0f, usableW * 0.24f);
        const float closeBtnW = std::min(116.0f, std::max(usableW - wSave - wRef - wReset, 68.0f));

        if (qqly::ui::PrimaryButton("保存设置##footer_save", ImVec2(wSave, btnH)))
            saveConfig();
        ImGui::SameLine(0.0f, gap);
        if (qqly::ui::GhostButton("刷新进程##footer_refresh", ImVec2(wRef, btnH)))
            init_game();
        ImGui::SameLine(0.0f, gap);
        if (qqly::ui::GhostButton("复位窗口##footer_reset", ImVec2(wReset, btnH)))
            g_reset_window_pos_next = true;
        ImGui::SameLine();
        const float closeX = ImGui::GetCursorPosX() +
                             std::max(ImGui::GetContentRegionAvail().x - closeBtnW, 0.0f);
        ImGui::SetCursorPosX(closeX);
        if (qqly::ui::DangerButton("关闭##footer_close", ImVec2(closeBtnW, btnH)))
            running_flag = false;

        g_window = ImGui::GetCurrentWindow();
    }
    ImGui::End();
}

void DrawWatermark(ImDrawList *draw)
{
    if (draw == nullptr)
        return;

    static char text[128]{};
    static ImVec2 szTime(0.0f, 0.0f);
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
            "QingQingliyuan  %04d-%02d-%02d %02d:%02d:%02d",
            local.tm_year + 1900,
            local.tm_mon + 1,
            local.tm_mday,
            local.tm_hour,
            local.tm_min,
            local.tm_sec);
        szTime = ImGui::CalcTextSize(text);
    }

    const DFMPlayerEsp::Stats stats = DFMPlayerEsp::GetStats();
    const char *runtimeStatus = DFMEspRuntime::Status();
    const dfm::coord::MappingDiagnostics mapDiag =
        dfm::coord::SharedMapping().GetDiagnostics();

    static char counts[192]{};
    static ImVec2 szCounts(0.0f, 0.0f);
    static int lastDrawn = -1, lastScreen = -1, lastRecords = -1, lastBone = -1;
    static char lastStatus[128]{};
    if (stats.drawnPlayers != lastDrawn ||
        stats.screenPlayers != lastScreen ||
        stats.actorRecords != lastRecords ||
        stats.boneSuccess != lastBone ||
        std::strcmp(lastStatus, runtimeStatus) != 0)
    {
        lastDrawn = stats.drawnPlayers;
        lastScreen = stats.screenPlayers;
        lastRecords = stats.actorRecords;
        lastBone = stats.boneSuccess;
        std::snprintf(lastStatus, sizeof(lastStatus), "%s", runtimeStatus);
        std::snprintf(
            counts,
            sizeof(counts),
            "人物 绘制 %d / 屏内 %d / 缓存 %d / 骨骼 %d ｜ %s",
            stats.drawnPlayers,
            stats.screenPlayers,
            stats.actorRecords,
            stats.boneSuccess,
            runtimeStatus);
        szCounts = ImGui::CalcTextSize(counts);
    }

    static char coord[256]{};
    static ImVec2 szCoord(0.0f, 0.0f);
    static int lastCoordOk = -1, lastCoordFail = -1;
    static int lastCoordMesh = -1, lastCoordRoot = -1, lastCoordUdp = -1, lastCoordEmu = -1, lastCoordBp = -1;
    static dfm::coord::CoordinateSource lastCoordSrc = dfm::coord::CoordinateSource::None;
    static bool coordCached = false;
    if (!coordCached ||
        stats.coordOk != lastCoordOk ||
        stats.coordFail != lastCoordFail ||
        stats.coordMesh != lastCoordMesh ||
        stats.coordRoot != lastCoordRoot ||
        stats.coordUdp != lastCoordUdp ||
        stats.coordEmu != lastCoordEmu ||
        stats.coordBp != lastCoordBp ||
        mapDiag.currentSource != lastCoordSrc)
    {
        coordCached = true;
        lastCoordOk = stats.coordOk;
        lastCoordFail = stats.coordFail;
        lastCoordMesh = stats.coordMesh;
        lastCoordRoot = stats.coordRoot;
        lastCoordUdp = stats.coordUdp;
        lastCoordEmu = stats.coordEmu;
        lastCoordBp = stats.coordBp;
        lastCoordSrc = mapDiag.currentSource;
        std::snprintf(
            coord,
            sizeof(coord),
            "坐标 ok %d / fail %d ｜ 来源:%s ｜ 网格 %d 根 %d UDP %d 外部 %d 断点 %d",
            stats.coordOk,
            stats.coordFail,
            dfm::coord::SourceName(mapDiag.currentSource),
            stats.coordMesh,
            stats.coordRoot,
            stats.coordUdp,
            stats.coordEmu,
            stats.coordBp);
        szCoord = ImGui::CalcTextSize(coord);
    }

    static char fourthLine[160]{};
    static ImVec2 szFourth(0.0f, 0.0f);
    static ImU32 fourthColor = 0;
    static bool hasFourthLine = false;
    static int lastSuspect = -1;
    static bool lastZeroRecords = false;
    static bool fourthCached = false;
    const bool zeroRecords = (stats.actorRecords == 0);
    if (!fourthCached || stats.coordSuspect != lastSuspect || zeroRecords != lastZeroRecords)
    {
        fourthCached = true;
        lastSuspect = stats.coordSuspect;
        lastZeroRecords = zeroRecords;
        hasFourthLine = false;
        szFourth = ImVec2(0.0f, 0.0f);
        if (stats.coordSuspect > 0)
        {
            std::snprintf(
                fourthLine,
                sizeof(fourthLine),
                "坐标疑似加密：%d 个实体候选被拒 → 解密页开坐标/UDP/外部模拟",
                stats.coordSuspect);
            fourthColor = IM_COL32(255, 120, 120, 235);
            hasFourthLine = true;
            szFourth = ImGui::CalcTextSize(fourthLine);
        }
        else if (zeroRecords)
        {
            std::snprintf(
                fourthLine,
                sizeof(fourthLine),
                "%s",
                "缓存 0：迷雾/服务器只同步视野内实体（不是绘制故障）");
            fourthColor = IM_COL32(200, 200, 200, 190);
            hasFourthLine = true;
            szFourth = ImGui::CalcTextSize(fourthLine);
        }
    }

    // 计算文本块外接框，先绘制圆角半透明底板与 1px 描边
    // v33: 行距必须按实际字体行高算。v32 写死 22px，而 27px 字体行高约 33px，
    // 真机上四行会互相压叠；这里改成从最底一行向上按 lineStep 堆叠。
    const float baseX = 168.0f;
    const float lineStep = ImGui::GetTextLineHeight() + 4.0f;
    const float yTime = static_cast<float>(abs_ScreenY - 70);
    const float yCounts = yTime - lineStep;
    const float yCoord = yCounts - lineStep;
    const float yFourth = yCoord - lineStep;

    const float maxW = std::max(
        std::max(szTime.x, szCounts.x),
        std::max(szCoord.x, szFourth.x));
    const float topY = hasFourthLine ? yFourth : yCoord;
    const float bottomY = yTime + szTime.y;
    const ImVec2 boxMin(baseX - 8.0f, topY - 8.0f);
    const ImVec2 boxMax(baseX + maxW + 8.0f, bottomY + 8.0f);

    draw->AddRectFilled(boxMin, boxMax, IM_COL32(16, 18, 24, 170), 8.0f);
    draw->AddRect(boxMin, boxMax, IM_COL32(255, 255, 255, 24), 8.0f, 0, 1.0f);

    draw->AddText(
        ImVec2(baseX, yTime),
        IM_COL32(255, 255, 255, 190),
        text);

    draw->AddText(
        ImVec2(baseX, yCounts),
        stats.drawnPlayers > 0 ? IM_COL32(120, 255, 120, 230)
                               : IM_COL32(255, 210, 120, 230),
        counts);

    draw->AddText(
        ImVec2(baseX, yCoord),
        stats.coordFail > 0 ? IM_COL32(255, 190, 110, 220)
                            : IM_COL32(160, 220, 255, 210),
        coord);

    if (hasFourthLine)
    {
        draw->AddText(
            ImVec2(baseX, yFourth),
            fourthColor,
            fourthLine);
    }
}
