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
#include <cstdlib>
#include <cxxabi.h>
#include <exception>
#include <unwind.h>

#define QINGQINGLIYUAN_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuan", __VA_ARGS__)
#define QINGQINGLIYUAN_LOGE(...) \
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
    loadConfig();
    init_game();

    screen_config();
    native_window_screen_x = abs_ScreenX;
    native_window_screen_y = abs_ScreenY;
    QINGQINGLIYUAN_LOGI(
        "display: %dx%d orientation=%d",
        native_window_screen_x,
        native_window_screen_y,
        displayInfo.orientation);
    if (native_window_screen_x <= 0 || native_window_screen_y <= 0)
    {
        QINGQINGLIYUAN_LOGE(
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
            QINGQINGLIYUAN_LOGI("graphics initialized");
            return true;
        }

        QINGQINGLIYUAN_LOGE(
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
        QINGQINGLIYUAN_LOGE("no graphics backend could create the overlay window");
        return 1;
    }

    (void)Touch::Init(
        {static_cast<float>(abs_ScreenX),
         static_cast<float>(abs_ScreenY)},
        true);
    Touch::setOrientation(static_cast<int>(displayInfo.orientation));

    init_My_drawdata();
    FramePacer pacer;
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

        try
        {
            emu::Tick(gameReady ? game_pid : 0,
                      gameReady ? libUE4 : 0);
            QingQingliyuanBreakpointDecrypt::Tick(gameReady ? game_pid : 0,
                                                  gameReady ? libUE4 : 0);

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
                     "coord=%d/%d [A%d B%d M%d R%d U%d E%d] "
                     "valid(R%d M%d) ABmismatch=%d max=%.0fcm method=%d | %s",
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
                     esp.coordA,
                     esp.coordB,
                     esp.coordMesh,
                     esp.coordRoot,
                     esp.coordUdp,
                     esp.coordEmu,
                     esp.coordRootValid,
                     esp.coordMeshValid,
                     esp.coordAbMismatch,
                     static_cast<double>(esp.coordAbMaxCm),
                     config.decrypt_method,
                     DFMEspRuntime::Status());
            nextHeartbeat = now + std::chrono::seconds(2);
        }

        pacer.SetTargetFps(
            std::clamp(config.renderTargetFps, 15, 200));
        pacer.Wait();
    }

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

