#include <algorithm>
#include <cstdlib>
#include <memory>
#include <android/native_window.h>
#include "AndroidImgui.h"
#include "imgui.h"
#include "my_imgui_impl_android.h"
#include "stb_image.h"

bool AndroidImgui::Init_Render(ANativeWindow *window, float width, float height) {
    if (window == nullptr || m_Initialized)
        return false;

    m_Window = window;
    m_Width = width;
    m_Height = height;

    ANativeWindow_acquire(window);
    if (!Create()) {
        ReleaseWindow();
        return false;
    }

    // Setup Dear ImGui context
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO &io = ImGui::GetIO();

    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.DisplaySize = {width, height};
    if (!My_ImGui_ImplAndroid_Init(window)) {
        ImGui::DestroyContext();
        Cleanup();
        ReleaseWindow();
        return false;
    }

    Setup();
    m_Initialized = true;
    return true;
}

void AndroidImgui::NewFrame(bool resize) {
    if (!m_Initialized)
        return;

    PrepareFrame(resize);
    My_ImGui_ImplAndroid_NewFrame(resize);
    ImGui::NewFrame();
}

void AndroidImgui::EndFrame() {
    if (!m_Initialized)
        return;

    ImGui::Render();
    Render(ImGui::GetDrawData());
}

void AndroidImgui::Shutdown() {
    if (!m_Initialized)
        return;

    for (auto *texture : m_Textures) {
        RemoveTexture(texture);
    }
    m_Textures.clear();
    PrepareShutdown();
    My_ImGui_ImplAndroid_Shutdown();
    ImGui::DestroyContext();
    Cleanup();
    ReleaseWindow();
    m_Initialized = false;
}

void AndroidImgui::ReleaseWindow() {
    ANativeWindow_release(m_Window);
    m_Window = nullptr;
    m_Width = 0.0f;
    m_Height = 0.0f;
}

namespace {
using Image = std::unique_ptr<stbi_uc, decltype(&stbi_image_free)>;
constexpr int kChannels = STBI_rgb_alpha;
} // namespace

TextureInfo AndroidImgui::UploadTexture(BaseTexData info, unsigned char *pixels) {
    if (!pixels || info.Width <= 0 || info.Height <= 0)
        return {};

    info.Channels = kChannels;
    auto release = [this](BaseTexData *texture) { RemoveTexture(texture); };
    std::unique_ptr<BaseTexData, decltype(release)> texture(LoadTexture(&info, pixels), release);
    if (!texture)
        return {};

    m_Textures.push_back(texture.get());
    const auto *result = texture.release();
    return {reinterpret_cast<unsigned long long>(result->DS), result->Width, result->Height};
}

TextureInfo AndroidImgui::LoadTextureFromFile(const char *filepath) {
    if (!m_Initialized || !filepath || !*filepath)
        return {};

    BaseTexData info;
    Image pixels(stbi_load(filepath, &info.Width, &info.Height, nullptr, kChannels), stbi_image_free);
    return UploadTexture(info, pixels.get());
}

TextureInfo AndroidImgui::LoadTextureFromMemory(void *data, int len) {
    if (!m_Initialized || !data || len <= 0)
        return {};

    BaseTexData info;
    Image pixels(stbi_load_from_memory(static_cast<const stbi_uc *>(data), len,
                                       &info.Width, &info.Height, nullptr, kChannels),
                 stbi_image_free);
    return UploadTexture(info, pixels.get());
}

TextureInfo_gif AndroidImgui::LoadTextureFromMemory_gif(void *data, int len) {
    if (!m_Initialized || !data || len <= 0)
        return {};

    BaseTexData info;
    int frames = 0;
    int channels = 0;
    int *delays = nullptr;
    Image pixels(stbi_load_gif_from_memory(static_cast<const stbi_uc *>(data), len, &delays,
                                           &info.Width, &info.Height, &frames, &channels, kChannels),
                 stbi_image_free);
    // On allocation failure stb already freed delays and may leave a dangling pointer.
    if (!pixels)
        return {};

    std::unique_ptr<int, decltype(&stbi_image_free)> times(delays, stbi_image_free);
    if (frames <= 0 || info.Width <= 0 || info.Height <= 0)
        return {};

    using FrameId = unsigned long long;
    std::unique_ptr<FrameId[], decltype(&std::free)> ids(
        static_cast<FrameId *>(std::calloc(frames, sizeof(FrameId))), std::free);
    if (!ids)
        return {};

    const auto stride = static_cast<std::size_t>(info.Width) * info.Height * kChannels;
    for (int i = 0; i < frames; ++i)
        ids[i] = UploadTexture(info, pixels.get() + i * stride).DS;

    return {ids.release(), times.release(), frames, info.Width, info.Height};
}

void AndroidImgui::FreeGifMetadata(TextureInfo_gif &gif) {
    std::free(gif.DS);
    stbi_image_free(gif.delays);
    gif = {};
}

void AndroidImgui::EraseTexture(std::vector<BaseTexData *>::iterator it) {
    if (it == m_Textures.end())
        return;

    BaseTexData *texture = *it;
    m_Textures.erase(it);
    RemoveTexture(texture);
}

void AndroidImgui::DeleteTexture(BaseTexData *tex_data) {
    EraseTexture(std::find(m_Textures.begin(), m_Textures.end(), tex_data));
}

void AndroidImgui::DeleteTextureByID(unsigned long long texture_id) {
    EraseTexture(std::find_if(m_Textures.begin(), m_Textures.end(),
                             [texture_id](const BaseTexData *texture) {
                                 return reinterpret_cast<unsigned long long>(texture->DS) == texture_id;
                             }));
}
