#include "AndroidImgui.h"
#include "Android_touch/TouchHelperA.h"
#include "GraphicsManager.h"
#include "draw.h"
#include "dfm_esp_runtime.h"
#include "dfm_player_esp.h"
#include "driver/driver.h"
#include "emu/emu_log.h"
#include "emu/emu_runtime.h"
#include "decrypt/breakpoint_decrypt.h"
#include "frame_pacer.h"
#include "native_surface/ANativeWindowCreator.h"

#include <algorithm>
#include <android/log.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <exception>
#include <unistd.h>
#include <unwind.h>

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
} // namespace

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
            state = driver->probe_kernel_driver();

        if (gateSkipped)
        {
            QQLY_LOGI("driver gate SKIPPED (QQLY_SKIP_DRIVER_GATE=1), probe=%s",
                      paradise_driver::driver_state_name(state));
            EMU_LOGI("driver gate SKIPPED, probe=%s",
                     paradise_driver::driver_state_name(state));
        }
        else if (state == DriverState::NotLoaded)
        {
            // v38: 不再硬退。旧逻辑在这里 return 2，窗口来不及创建，
            // 表现就是「刷了驱动、点了没反应、没有悬浮窗」。
            // 探测为 not-loaded 的常见原因：模块名带后缀（dfm61）、
            // 本进程 /proc/self/fd 里还没有 anon_inode、142 未被 KO 接管。
            // 这些都不该让界面起不来 —— 改成按 proc-mem 继续，并打印探测细节。
            QQLY_LOGE("driver gate WARN: 未探测到内核驱动（TwT / DFM），"
                      "按 proc-mem 继续运行");
            EMU_LOGW("driver gate WARN: not-loaded, continuing with proc-mem");
            {
                const bool devTwt = ::access("/dev/TwT_driver", F_OK) == 0;
                const bool devTwtShort = ::access("/dev/TWT", F_OK) == 0;
                const bool sysDfm = ::access("/sys/module/dfm", F_OK) == 0;
                const bool sysTwt = ::access("/sys/module/TwT", F_OK) == 0 ||
                                    ::access("/sys/kernel/btf/TwT", F_OK) == 0;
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
                         "/sys/module/dfm=%d /sys/module/TwT=%d modules(all=%d twt/dfm=[%s])",
                         devTwt ? 1 : 0, devTwtShort ? 1 : 0, sysDfm ? 1 : 0, sysTwt ? 1 : 0,
                         total, used != 0 ? hits : "none");
            }
            std::fprintf(stderr,
                "\n[QingQingliyuan] 警告：没探测到内核驱动（TwT / DFM），"
                "本次按 proc-mem 运行（解密可能无效）。\n"
                "  检查：cat /proc/modules | grep -iE 'twt|dfm' 或 ls -l /dev/TwT_driver\n"
                "  强制指定后端：export QQLY_DRIVER_MODE=twt（或 dfm / proc）\n\n");
            std::fflush(stderr);
        }
        else if (state == DriverState::ModuleOnly)
        {
            QQLY_LOGE("driver gate WARN: 驱动模块已加载，但本进程拿不到可用 fd "
                      "(magic install 未成功)，已回退 proc-mem，解密可能无效");
            EMU_LOGW("driver gate WARN: module-only, falling back to proc-mem");
            std::fprintf(stderr,
                "\n[QingQingliyuan] 警告：驱动模块已加载，但拿不到内核 fd，"
                "本次按 proc-mem 运行（解密可能无效）。\n\n");
            std::fflush(stderr);
        }
        else
        {
            QQLY_LOGI("driver gate OK: fd-ready backend=%s", driver->backend_name());
            EMU_LOGI("driver gate OK: fd-ready backend=%s", driver->backend_name());
            std::fprintf(stderr,
                "\n[QingQingliyuan] 驱动获取成功（fd-ready, %s），继续运行。\n\n",
                driver->backend_name());
            std::fflush(stderr);
        }
    }
    loadConfig();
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
            false);
        if (window != nullptr &&
            graphics->Init_Render(
                window,
                static_cast<float>(native_window_screen_x),
                static_cast<float>(native_window_screen_y)))
        {
            QQLY_LOGI("graphics initialized");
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

    if (!initGraphics(GraphicsManager::VULKAN) &&
        !initGraphics(GraphicsManager::OPENGL))
    {
        QQLY_LOGE("no graphics backend could create the overlay window");
        return 1;
    }

    (void)Touch::Init(
        {static_cast<float>(abs_ScreenX),
         static_cast<float>(abs_ScreenY)},
        true);
    Touch::setOrientation(static_cast<int>(displayInfo.orientation));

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
                EMU_LOGI("driver backend updated: backend=%s dfm=%s twt=%s status=%s",
                         driver->backend_name(),
                         driver->is_dfm_connected() ? "connected" : "not-connected",
                         driver->is_twt_connected() ? "connected" : "not-connected",
                         game_runtime_status());
            }
        }

        try
        {
            emu::Tick(gameReady ? game_pid : 0,
                      gameReady ? libUE4 : 0);
            QingQingliyuanBreakpointDecrypt::Tick(
                gameReady ? static_cast<int32_t>(game_pid) : 0,
                gameReady ? static_cast<uint64_t>(libUE4) : 0);

            graphics->NewFrame();
            Layout_tick_UI();
            DrawPlayer(ImGui::GetBackgroundDrawList());
            DrawLoot(ImGui::GetBackgroundDrawList());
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
            EMU_LOGI("loop: fps=%.1f ready=%d world=0x%llX actors=%d "
                     "prep=%d tf=%d/%d drawn=%d screen=%d bone=%d/%d "
                     "coord=%d/%d [M%d R%d U%d E%d] "
                     "valid(R%d M%d) method=%d | %s",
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
                     esp.coordRootValid,
                     esp.coordMeshValid,
                     config.decrypt_method,
                     DFMEspRuntime::Status());
            nextHeartbeat = now + std::chrono::seconds(2);
        }

        pacer.SetTargetFps(
            std::clamp(config.renderTargetFps, 15, 200));
        pacer.Wait();
    }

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
