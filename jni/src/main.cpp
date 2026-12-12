#include "AndroidImgui.h"
#include "Android_touch/TouchHelperA.h"
#include "GraphicsManager.h"
#include "draw.h"
#include "driver/driver.h"
#include "emu/emu_log.h"
#include "emu/emu_runtime.h"
#include "frame_pacer.h"
#include "native_surface/ANativeWindowCreator.h"

#include <algorithm>
#include <android/log.h>
#include <chrono>

#define JOJO_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "JoJo", __VA_ARGS__)
#define JOJO_LOGE(...) \
    __android_log_print(ANDROID_LOG_ERROR, "JoJo", __VA_ARGS__)

// Android arm64 Bionic requires PT_TLS to advertise at least 64-byte
// alignment.  The migrated Embree/tasking archives only contribute small
// 8-byte-aligned TLS objects, so keep one live 64-byte TLS anchor in the final
// executable to raise the program-header alignment.
alignas(64) thread_local volatile unsigned char g_dfm_tls_alignment_anchor
    __attribute__((used)) = 0;

namespace
{

} // namespace

int main()
{
    g_dfm_tls_alignment_anchor = 1;
    emu::InitLog();
    EMU_LOGI("JoJo start, log=%s", emu::LogPath());
    driver = new paradise_driver();
    loadConfig();
    init_game();

    screen_config();
    native_window_screen_x = abs_ScreenX;
    native_window_screen_y = abs_ScreenY;
    JOJO_LOGI(
        "display: %dx%d orientation=%d",
        native_window_screen_x,
        native_window_screen_y,
        displayInfo.orientation);
    if (native_window_screen_x <= 0 || native_window_screen_y <= 0)
    {
        JOJO_LOGE(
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
            "JoJoOverlay",
            native_window_screen_x,
            native_window_screen_y,
            false);
        if (window != nullptr &&
            graphics->Init_Render(
                window,
                static_cast<float>(native_window_screen_x),
                static_cast<float>(native_window_screen_y)))
        {
            JOJO_LOGI("graphics initialized");
            return true;
        }

        JOJO_LOGE(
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
        JOJO_LOGE("no graphics backend could create the overlay window");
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
                gameReady = game_pid > 0 && libUE4 != 0 && GName != 0;
            }

            nextGameProbe = now + std::chrono::seconds(1);
        }

        if (!drawBegin())
            break;

        emu::Tick(gameReady ? game_pid : 0,
                  gameReady ? libUE4 : 0);

        graphics->NewFrame();
        Layout_tick_UI();
        DrawPlayer(ImGui::GetBackgroundDrawList());
        DrawLoot(ImGui::GetBackgroundDrawList());
        DrawWatermark(ImGui::GetBackgroundDrawList());
        graphics->EndFrame();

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
    return 0;
}
