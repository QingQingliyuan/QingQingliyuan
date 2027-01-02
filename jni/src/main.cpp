#include "AndroidImgui.h"
#include "Android_touch/TouchHelperA.h"
#include "GraphicsManager.h"
#include "draw.h"
#include "dfm_esp_runtime.h"
#include "dfm_player_esp.h"
#include "dfm_web_radar.h"
#include "driver/driver.h"
#include "emu/emu_log.h"
#include "emu/emu_runtime.h"
#include "emu/dynkey_decrypt.h"
#include "decrypt/breakpoint_decrypt.h"
#include "frame_pacer.h"
#include "native_surface/ANativeWindowCreator.h"

#include <algorithm>
#include <android/log.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <cxxabi.h>
#include <dirent.h>
#include <exception>
#include <fcntl.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <unwind.h>
#include <vector>

#define QQLY_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuan", __VA_ARGS__)
#define QQLY_LOGE(...) \
    __android_log_print(ANDROID_LOG_ERROR, "QingQingliyuan", __VA_ARGS__)

// Android arm64 Bionic requires PT_TLS to advertise at least 64-byte
// alignment.  The migrated Embree/tasking archives only contribute small
// 8-byte-aligned TLS objects, so keep one live 64-byte TLS anchor in the final
// executable to raise the program-header alignment.
alignas(64) thread_local volatile unsigned char g_dfm_tls_alignment_anchor
    __attribute__((used)) = 0;

namespace
{
constexpr int kMaxBacktrace = 24;

struct BacktraceState
{
    uintptr_t pc[kMaxBacktrace]{};
    int count = 0;
};

_Unwind_Reason_Code CollectFrame(_Unwind_Context *context, void *argument)
{
    BacktraceState *state = static_cast<BacktraceState *>(argument);
    const uintptr_t pc = static_cast<uintptr_t>(_Unwind_GetIP(context));
    if (pc != 0 && state->count < kMaxBacktrace)
        state->pc[state->count++] = pc;
    return _URC_NO_REASON;
}

void TerminateHandler()
{
    const char *typeName = "unknown";
    if (std::type_info *info = abi::__cxa_current_exception_type())
        typeName = info->name();
    EMU_LOGE("std::terminate! type=%s", typeName);

    const std::exception_ptr current = std::current_exception();
    if (current)
    {
        try
        {
            std::rethrow_exception(current);
        }
        catch (const std::exception &error)
        {
            EMU_LOGE("terminate what(): %s", error.what());
        }
        catch (...)
        {
            EMU_LOGE("terminate: 非 std::exception");
        }
    }

    BacktraceState state;
    _Unwind_Backtrace(CollectFrame, &state);
    for (int i = 0; i < state.count; ++i)
    {
        EMU_LOGE("bt[%02d] 0x%llX", i,
                 static_cast<unsigned long long>(state.pc[i]));
    }
    std::_Exit(3);
}

class VolumeKeyMonitor
{
public:
    void Tick(bool enabled)
    {
        if (!enabled)
        {
            if (inited_)
                CloseAll();
            std::snprintf(status_, sizeof(status_), "未开启");
            return;
        }
        if (!inited_)
            Init();
        if (fds_.empty())
            return;

        input_event ev{};
        for (int fd : fds_)
        {
            while (::read(fd, &ev, sizeof(ev)) == static_cast<ssize_t>(sizeof(ev)))
            {
                if (ev.type == EV_KEY &&
                    ev.value == 1 &&
                    (ev.code == KEY_VOLUMEDOWN || ev.code == KEY_VOLUMEUP))
                {
                    const auto now = std::chrono::steady_clock::now();
                    if (now - lastToggle_ >= std::chrono::milliseconds(220))
                    {
                        lastToggle_ = now;
                        g_menu_collapsed = !g_menu_collapsed;
                    }
                }
            }
        }
    }

    void CloseAll()
    {
        for (int fd : fds_)
        {
            if (fd >= 0)
                ::close(fd);
        }
        fds_.clear();
        inited_ = false;
    }

    const char *Status() const { return status_; }

private:
    static bool HasKeyBit(const uint8_t *bits, int key)
    {
        return (bits[key / 8] & (1u << (key % 8))) != 0;
    }

    void Init()
    {
        inited_ = true;
        fds_.clear();
        DIR *dir = ::opendir("/dev/input");
        if (!dir)
        {
            std::snprintf(status_, sizeof(status_), "[DFM]音量键输入初始化失败");
            return;
        }
        while (dirent *ent = ::readdir(dir))
        {
            if (std::strncmp(ent->d_name, "event", 5) != 0)
                continue;
            char path[64]{};
            std::snprintf(path, sizeof(path), "/dev/input/%s", ent->d_name);
            const int fd = ::open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (fd < 0)
                continue;
            uint8_t evBits[(EV_MAX + 7) / 8]{};
            uint8_t keyBits[(KEY_MAX + 7) / 8]{};
            if (::ioctl(fd, EVIOCGBIT(0, sizeof(evBits)), evBits) >= 0 &&
                HasKeyBit(evBits, EV_KEY) &&
                ::ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keyBits)), keyBits) >= 0 &&
                (HasKeyBit(keyBits, KEY_VOLUMEDOWN) || HasKeyBit(keyBits, KEY_VOLUMEUP)))
            {
                fds_.push_back(fd);
            }
            else
            {
                ::close(fd);
            }
        }
        ::closedir(dir);

        if (fds_.empty())
            std::snprintf(status_, sizeof(status_), "[DFM]音量键输入初始化失败");
        else
            std::snprintf(status_, sizeof(status_), "已就绪 (%zu 个按键设备)", fds_.size());
    }

    bool inited_ = false;
    std::vector<int> fds_;
    std::chrono::steady_clock::time_point lastToggle_{};
    char status_[64] = "未开启";
};

VolumeKeyMonitor g_volumeKeyMonitor;
char g_activeRenderName[32] = "Unknown";
} // namespace

const char *volume_key_status()
{
    return g_volumeKeyMonitor.Status();
}

const char *active_render_name()
{
    return g_activeRenderName;
}

int main()
{
    std::set_terminate(TerminateHandler);
    g_dfm_tls_alignment_anchor = 1;
    emu::InitLog();
    EMU_LOGI("QingQingliyuan start, log=%s", emu::LogPath());
    driver = new paradise_driver();
    // v27 驱动门禁（三态）：
    //   FdReady    -> 内核后端可用，继续
    //   ModuleOnly -> 模块在但拿不到 fd，警告后按 proc-mem 继续（解密可能无效）
    //   NotLoaded  -> 没刷入驱动，提示后退出（退出码 2）
    // 调试可跳过：export QQLY_SKIP_DRIVER_GATE=1
    {
        const char *const skipGate = std::getenv("QQLY_SKIP_DRIVER_GATE");
        const bool gateSkipped = skipGate != nullptr && std::strcmp(skipGate, "1") == 0;
        DriverState state = DriverState::NotLoaded;
        if (driver != nullptr)
        {
            state = driver->probe_kernel_driver();
            // ModuleOnly 说明内核模块（如 /sys/module/TwT 或 /sys/kernel/btf/TwT）已加载，
            // 但尚未持有可用 fd（例如受旧启动脚本环境变量影响）；不得直接固定为 proc-mem 终态，
            // 立即在此尝试握手激活驱动并刷新后端状态与版本号。
            if (!gateSkipped && state == DriverState::ModuleOnly)
            {
                if (driver->activate_kernel_driver("startup-gate"))
                {
                    state = driver->probe_kernel_driver();
                    QQLY_LOGI("driver gate RECOVERED: module-only -> %s backend=%s gen=%u (%s)",
                              paradise_driver::driver_state_name(state),
                              driver->backend_name(),
                              driver->backend_generation(),
                              driver->probe_diagnostic());
                    EMU_LOGI("driver gate RECOVERED: module-only -> %s backend=%s gen=%u (%s)",
                             paradise_driver::driver_state_name(state),
                             driver->backend_name(),
                             driver->backend_generation(),
                             driver->probe_diagnostic());
                }
            }
        }

        if (gateSkipped)
        {
            QQLY_LOGI("driver gate SKIPPED (QQLY_SKIP_DRIVER_GATE=1), probe=%s (%s)",
                      paradise_driver::driver_state_name(state),
                      driver ? driver->probe_diagnostic() : "driver=null");
            EMU_LOGI("driver gate SKIPPED, probe=%s (%s)",
                     paradise_driver::driver_state_name(state),
                     driver ? driver->probe_diagnostic() : "driver=null");
        }
        else if (state == DriverState::NotLoaded)
        {
            QQLY_LOGE("driver gate WARN: 未探测到内核驱动（TwT / DFM），"
                      "按 proc-mem 继续运行 (%s)",
                      driver ? driver->probe_diagnostic() : "driver=null");
            EMU_LOGW("driver gate WARN: not-loaded, continuing with proc-mem (%s)",
                     driver ? driver->probe_diagnostic() : "driver=null");
            {
                const bool devTwt = ::access("/dev/TwT_driver", F_OK) == 0;
                const bool devTwtShort = ::access("/dev/TWT", F_OK) == 0;
                const bool sysDfm = ::access("/sys/module/dfm", F_OK) == 0;
                const bool sysTwt = ::access("/sys/module/TwT", F_OK) == 0;
                const bool btfTwt = ::access("/sys/kernel/btf/TwT", F_OK) == 0;
                char hits[256] = {};
                std::size_t used = 0;
                int total = 0;
                FILE *mods = std::fopen("/proc/modules", "r");
                if (mods != nullptr)
                {
                    char line[512]{};
                    while (std::fgets(line, sizeof(line), mods) != nullptr)
                    {
                        ++total;
                        bool match = false;
                        for (const char *p = line; *p != '\0'; ++p)
                        {
                            if (std::tolower(static_cast<unsigned char>(p[0])) == 't' &&
                                std::tolower(static_cast<unsigned char>(p[1])) == 'w' &&
                                std::tolower(static_cast<unsigned char>(p[2])) == 't')
                            {
                                match = true;
                                break;
                            }
                            if (std::tolower(static_cast<unsigned char>(p[0])) == 'd' &&
                                std::tolower(static_cast<unsigned char>(p[1])) == 'f' &&
                                std::tolower(static_cast<unsigned char>(p[2])) == 'm')
                            {
                                match = true;
                                break;
                            }
                        }
                        if (!match)
                            continue;
                        std::size_t n = 0;
                        while (line[n] != '\0' && line[n] != ' ' && line[n] != '\t')
                            ++n;
                        if (n == 0 || used + n + 2 >= sizeof(hits))
                            continue;
                        if (used != 0)
                            hits[used++] = ',';
                        std::memcpy(hits + used, line, n);
                        used += n;
                        hits[used] = '\0';
                    }
                    std::fclose(mods);
                }
                EMU_LOGW("driver probe detail: /dev/TwT_driver=%d /dev/TWT=%d "
                         "/sys/module/dfm=%d /sys/module/TwT=%d /sys/kernel/btf/TwT=%d "
                         "modules(all=%d twt/dfm=[%s])",
                         devTwt ? 1 : 0, devTwtShort ? 1 : 0, sysDfm ? 1 : 0,
                         sysTwt ? 1 : 0, btfTwt ? 1 : 0,
                         total, used != 0 ? hits : "none");
            }
            std::fprintf(stderr,
                "\n[QingQingliyuan] 警告：没探测到内核驱动（TwT / DFM），"
                "本次按 proc-mem 运行（解密可能无效）。\n"
                "  诊断：%s\n"
                "  检查：ls -ld /sys/module/TwT /sys/kernel/btf/TwT /dev/TwT_driver\n"
                "  可选覆盖：export QQLY_DRIVER_MODE=auto（或 twt / dfm / proc）\n\n",
                driver ? driver->probe_diagnostic() : "driver=null");
            std::fflush(stderr);
        }
        else if (state == DriverState::ModuleOnly)
        {
            QQLY_LOGE("driver gate WARN: 驱动模块已加载但握手仍未获取可用 fd，回退 proc-mem (%s)",
                      driver ? driver->probe_diagnostic() : "driver=null");
            EMU_LOGW("driver gate WARN: module-only after handshake retry, falling back to proc-mem (%s)",
                     driver ? driver->probe_diagnostic() : "driver=null");
            std::fprintf(stderr,
                "\n[QingQingliyuan] 警告：驱动模块已加载，但握手未获取到内核 fd，"
                "本次按 proc-mem 运行（解密可能无效）。\n"
                "  诊断：%s\n\n",
                driver ? driver->probe_diagnostic() : "driver=null");
            std::fflush(stderr);
        }
        else
        {
            QQLY_LOGI("driver gate OK: fd-ready backend=%s gen=%u (%s)",
                      driver->backend_name(),
                      driver->backend_generation(),
                      driver->probe_diagnostic());
            EMU_LOGI("driver gate OK: fd-ready backend=%s gen=%u (%s)",
                     driver->backend_name(),
                     driver->backend_generation(),
                     driver->probe_diagnostic());
            std::fprintf(stderr,
                "\n[QingQingliyuan] 驱动获取成功（fd-ready, %s, %s），继续运行。\n\n",
                driver->backend_name(),
                driver->probe_diagnostic());
            std::fflush(stderr);
        }
    }
    loadConfig();
    DFMEspRuntime::SetFovScale(config.dfm_fov_scale);
    init_game();

    screen_config();
    native_window_screen_x = abs_ScreenX;
    native_window_screen_y = abs_ScreenY;
    QQLY_LOGI(
        "display: %dx%d orientation=%d",
        native_window_screen_x,
        native_window_screen_y,
        displayInfo.orientation);
    if (native_window_screen_x <= 0 || native_window_screen_y <= 0)
    {
        QQLY_LOGE(
            "invalid display size: %dx%d",
            native_window_screen_x,
            native_window_screen_y);
        return 1;
    }

    const auto initGraphics = [&](GraphicsManager::GraphicsAPI api) {
        graphics = GraphicsManager::getGraphicsInterface(api);
        if (!graphics)
            return false;

        window = android::ANativeWindowCreator::Create(
            "QingQingliyuanOverlay",
            native_window_screen_x,
            native_window_screen_y,
            config.dfm_anti_screen_record);
        if (window != nullptr &&
            graphics->Init_Render(
                window,
                static_cast<float>(native_window_screen_x),
                static_cast<float>(native_window_screen_y)))
        {
            std::snprintf(
                g_activeRenderName,
                sizeof(g_activeRenderName),
                "%s",
                graphics->RenderName[0] != '\0' ? graphics->RenderName : "Unknown");
            QQLY_LOGI("graphics initialized (%s, skipScreenshot=%d)",
                      g_activeRenderName,
                      config.dfm_anti_screen_record ? 1 : 0);
            return true;
        }

        QQLY_LOGE(
            "%s graphics initialization failed",
            graphics ? graphics->RenderName : "unknown");
        if (window != nullptr)
            android::ANativeWindowCreator::Destroy(window);
        window = nullptr;
        graphics.reset();
        return false;
    };

    bool gfxReady = false;
    if (config.dfm_render_api == 1)
        gfxReady = initGraphics(GraphicsManager::VULKAN) || initGraphics(GraphicsManager::OPENGL);
    else if (config.dfm_render_api == 2)
        gfxReady = initGraphics(GraphicsManager::OPENGL) || initGraphics(GraphicsManager::VULKAN);
    else
        gfxReady = initGraphics(GraphicsManager::VULKAN) || initGraphics(GraphicsManager::OPENGL);

    if (!gfxReady)
    {
        QQLY_LOGE("no graphics backend could create the overlay window");
        return 1;
    }

    (void)Touch::Init(
        {static_cast<float>(abs_ScreenX),
         static_cast<float>(abs_ScreenY)},
        true);
    Touch::setOrientation(static_cast<int>(displayInfo.orientation));

    // v103: 收到 TERM/INT/HUP 时走正常退出路径（Reset() 卸载 TwT 硬件断点）。
    // 之前被 pkill 直接杀死不会执行卸载，驱动里的 BRP 槽位被死进程占住，
    // 之后每次 twt_bp_inst 都返回 ENOSPC，断点解密再也装不上（真机 17:07 正常 →
    // 17:10 起 ENOSPC 即此原因）。
    {
        const auto requestStop = [](int) { running_flag = false; };
        std::signal(SIGTERM, requestStop);
        std::signal(SIGINT, requestStop);
        std::signal(SIGHUP, requestStop);
    }

    init_My_drawdata();
    FramePacer pacer;
    uint32_t lastBackendGen =
        driver ? driver->backend_generation() : 0;
    bool gameReady = game_pid > 0 && libUE4 != 0 && GName != 0;
    auto nextGameProbe = std::chrono::steady_clock::now();
    auto nextHeartbeat =
        std::chrono::steady_clock::now() + std::chrono::seconds(2);

    while (running_flag)
    {
        const auto now = std::chrono::steady_clock::now();
        if (now >= nextGameProbe)
        {
            if (gameReady && !validate_game_target())
                gameReady = false;
            if (!gameReady)
            {
                init_game();
                const bool ready =
                    game_pid > 0 && libUE4 != 0 && GName != 0;
                if (ready && !gameReady)
                {
                    EMU_LOGI("gameReady=1 pid=%d world=0x%llX status=%s",
                             static_cast<int>(game_pid),
                             static_cast<unsigned long long>(game_world()),
                             game_runtime_status());
                }
                gameReady = ready;
            }

            nextGameProbe = now + std::chrono::seconds(1);
        }

        if (!drawBegin())
            break;

        if (driver != nullptr)
        {
            const uint32_t curBackendGen = driver->backend_generation();
            if (curBackendGen != lastBackendGen)
            {
                lastBackendGen = curBackendGen;
                refresh_game_backend_status();
                EMU_LOGI("driver backend updated: backend=%s gen=%u dfm=%s twt=%s status=%s",
                         driver->backend_name(),
                         curBackendGen,
                         driver->dfm_status_summary(),
                         driver->twt_status_summary(),
                         game_runtime_status());
            }
        }

        try
        {
            g_volumeKeyMonitor.Tick(config.dfm_volume_key_toggle);
            if (config.dfm_mirror_display)
                android::ANativeWindowCreator::ProcessMirrorDisplay();
            DFMWebRadar::Tick(
                config.dfm_web_radar,
                config.dfm_radar_host,
                config.dfm_radar_port,
                config.dfm_radar_telemetry);

            emu::Tick(gameReady ? game_pid : 0,
                      gameReady ? libUE4 : 0);
            QingQingliyuanBreakpointDecrypt::Tick(
                gameReady ? static_cast<int32_t>(game_pid) : 0,
                gameReady ? static_cast<uint64_t>(libUE4) : 0);
            // v106: 外部模拟解密·动态取钥（无断点）——只在解密页选了 method 8 时启动工作线程。
            emu::dynkey::Tick(
                gameReady && config.emu_dynkey,
                gameReady ? game_pid : 0,
                gameReady ? static_cast<uint64_t>(libUE4) : 0);

            graphics->NewFrame();
            Layout_tick_UI();
            DrawPlayer(ImGui::GetBackgroundDrawList());
            DrawLoot(ImGui::GetBackgroundDrawList());
            if (config.dfm_overlay_hud)
                DrawWatermark(ImGui::GetBackgroundDrawList());
            graphics->EndFrame();
        }
        catch (const std::exception &error)
        {
            EMU_LOGE("frame exception: %s", error.what());
        }
        catch (...)
        {
            EMU_LOGE("frame exception: unknown");
        }

        if (now >= nextHeartbeat)
        {
            const DFMPlayerEsp::Stats esp = DFMPlayerEsp::GetStats();
            const QingQingliyuanBreakpointDecrypt::Status bp =
                QingQingliyuanBreakpointDecrypt::GetStatus();
            // v106: method 8（动态取钥，无断点）时心跳改显示 dynkey 统计：
            //   tid=GameThread  rot=mode/2  p=缓存命中  e=解出  r=失败  s=入表  h=队列
            const bool dynkeyMode = config.decrypt_method == 8;
            const emu::dynkey::Status dk = dynkeyMode ? emu::dynkey::GetStatus() : emu::dynkey::Status{};
            EMU_LOGI("loop: fps=%.1f ready=%d world=0x%llX actors=%d "
                     "prep=%d tf=%d/%d drawn=%d screen=%d bone=%d/%d "
                     "coord=%d/%d [M%d R%d U%d E%d B%d] "
                     "valid(R%d M%d) method=%d %s:tid=%d/%s rot=%d/%d p=%llu e=%llu r=%llu s=%llu h=%llu | %s",
                     ImGui::GetIO().Framerate,
                     gameReady ? 1 : 0,
                     static_cast<unsigned long long>(game_world()),
                     esp.actorRecords,
                     esp.preparedPlayers,
                     esp.transformSuccess,
                     esp.transformFailure,
                     esp.drawnPlayers,
                     esp.screenPlayers,
                     esp.boneSuccess,
                     esp.boneFailure,
                     esp.coordOk,
                     esp.coordFail,
                     esp.coordMesh,
                     esp.coordRoot,
                     esp.coordUdp,
                     esp.coordEmu,
                     esp.coordBp,
                     esp.coordRootValid,
                     esp.coordMeshValid,
                     config.decrypt_method,
                     dynkeyMode ? "dynkey" : (bp.mode == 3 ? "vecbp" : (bp.mode == 2 ? "bp2" : "bp")),
                     dynkeyMode ? static_cast<int>(dk.gameThreadTid) : bp.bp_tid,
                     dynkeyMode ? "GameThread" : (bp.bp_tid_name[0] ? bp.bp_tid_name : "-"),
                     dynkeyMode ? static_cast<int>(dk.pipelineMode) : bp.thread_idx,
                     dynkeyMode ? 2 : bp.thread_count,
                     static_cast<unsigned long long>(dynkeyMode ? dk.cacheHits : bp.probe_hits),
                     static_cast<unsigned long long>(dynkeyMode ? dk.ok : bp.entry_hits),
                     static_cast<unsigned long long>(dynkeyMode ? dk.fail : bp.ret_hits),
                     static_cast<unsigned long long>(dynkeyMode ? dk.stored : bp.stored),
                     static_cast<unsigned long long>(dynkeyMode ? dk.queued : bp.table_hits),
                     DFMEspRuntime::Status());
            nextHeartbeat = now + std::chrono::seconds(2);
        }

        pacer.SetTargetFps(
            std::clamp(config.renderTargetFps, 15, 200));
        pacer.Wait();
    }

    g_volumeKeyMonitor.CloseAll();
    DFMWebRadar::Shutdown();
    QingQingliyuanBreakpointDecrypt::Reset();
    Touch::Close();
    if (graphics)
        graphics->Shutdown();
    if (window != nullptr)
        android::ANativeWindowCreator::Destroy(window);
    window = nullptr;
    graphics.reset();
    EMU_LOGI("main exit");
    // 跳过静态析构：后台线程/全局 std::thread 在退出阶段容易触发
    // "terminate" 和已销毁互斥锁的 FORTIFY abort，直接退出更干净。
    std::_Exit(0);
}
