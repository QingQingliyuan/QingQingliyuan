#include "AndroidImgui.h"
#include "my_imgui_impl_android.h"
#include "ui_theme.h"
#include <android/native_window.h>

#include <cassert>
#include <cstdio>
#include <cstring>

static bool platformAvailable = true;
bool My_ImGui_ImplAndroid_Init(ANativeWindow *) { return platformAvailable; }
void My_ImGui_ImplAndroid_Shutdown() {}
void My_ImGui_ImplAndroid_NewFrame(bool) {}

namespace {

class TestRenderer final : public AndroidImgui {
public:
    bool canCreate = true;
    bool rejectUpload = false;
    int removed = 0;
    int cleaned = 0;
    int rendered = 0;

    std::size_t textureCount() const { return m_Textures.size(); }
    BaseTexData *lastTexture() const { return m_Textures.back(); }

private:
    bool Create() override { return canCreate; }
    void Setup() override {
        unsigned char *pixels;
        int width, height;
        ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
    }
    void PrepareFrame(bool) override {}
    void Render(ImDrawData *data) override {
        assert(data && data->TotalVtxCount > 0 && data->TotalIdxCount > 0);
        ++rendered;
    }
    void PrepareShutdown() override { assert(m_Textures.empty()); }
    void Cleanup() override { ++cleaned; }

    BaseTexData *LoadTexture(BaseTexData *info, void *pixels) override {
        assert(info->Channels == 4 && pixels);
        if (rejectUpload)
            return nullptr;
        auto *texture = new BaseTexData(*info);
        texture->DS = texture;
        return texture;
    }
    void RemoveTexture(BaseTexData *texture) override {
        ++removed;
        delete texture;
    }
};

void checkWidgets(TestRenderer &renderer) {
    using namespace qqly::ui;
    ApplyTheme();
    renderer.NewFrame();
    ImGui::SetNextWindowSize({400, 400});
    ImGui::SetNextWindowPos({10, 10});
    ImGui::Begin("Widgets");
    const ImGuiStyle before = ImGui::GetStyle();
    int count = 7;
    float value = 0.25f;
    bool enabled = true;
    assert(!ToggleRow("Enabled##toggle", &enabled));
    assert(!SliderRowInt("Count##int", &count, 0, 10, nullptr));
    assert(!SliderRowFloat("Value##float", &value, 0, 1, ""));
    assert(!SliderRowInt("Constant", &count, 7, 7));
    assert(!SliderRowFloat("Missing", nullptr, 0, 1));
    assert(count == 7 && value == 0.25f && enabled);
    assert(!PrimaryButton("Apply"));
    assert(!GhostButton("Cancel"));
    assert(!DangerButton("Delete"));
    const auto &after = ImGui::GetStyle();
    assert(before.FrameBorderSize == after.FrameBorderSize);
    assert(before.FrameRounding == after.FrameRounding);
    assert(std::memcmp(before.Colors, after.Colors, sizeof(before.Colors)) == 0);
    ImGui::End();
    renderer.EndFrame();
    assert(renderer.rendered == 1);
}

void checkTextures(TestRenderer &renderer) {
    // Two 1x1 frames, with delays encoded in hundredths of a second.
    unsigned char gif[] = {
        'G','I','F','8','9','a', 1,0,1,0, 0x80,0,0, 0,0,0, 255,255,255,
        0x21,0xf9,4,0,3,0,0,0, 0x2c,0,0,0,0,1,0,1,0,0, 2,2,0x44,1,0,
        0x21,0xf9,4,0,5,0,0,0, 0x2c,0,0,0,0,1,0,1,0,0, 2,2,0x4c,1,0, 0x3b
    };

    assert(renderer.LoadTextureFromFile(nullptr).DS == 0);
    assert(renderer.LoadTextureFromMemory(nullptr, 1).DS == 0);
    assert(renderer.LoadTextureFromMemory(gif, -1).DS == 0);
    assert(renderer.LoadTextureFromMemory_gif(gif, 3).frames == 0);
    assert(renderer.textureCount() == 0);

    const auto image = renderer.LoadTextureFromMemory(gif, sizeof(gif));
    assert(image.DS && image.w == 1 && image.h == 1);
    renderer.DeleteTextureByID(image.DS);
    renderer.DeleteTextureByID(image.DS);
    assert(renderer.removed == 1 && renderer.textureCount() == 0);

    renderer.rejectUpload = true;
    auto rejected = renderer.LoadTextureFromMemory_gif(gif, sizeof(gif));
    assert(rejected.frames == 2 && rejected.DS[0] == 0 && rejected.DS[1] == 0);
    assert(renderer.textureCount() == 0);
    renderer.FreeGifMetadata(rejected);

    renderer.rejectUpload = false;
    auto animation = renderer.LoadTextureFromMemory_gif(gif, sizeof(gif));
    assert(animation.frames == 2 && animation.w == 1 && animation.h == 1);
    assert(animation.delays[0] == 30 && animation.delays[1] == 50);
    assert(animation.DS[0] && animation.DS[1] && animation.DS[0] != animation.DS[1]);
    renderer.FreeGifMetadata(animation);
    renderer.FreeGifMetadata(animation);
    assert(!animation.DS && !animation.delays && animation.frames == 0);
    assert(renderer.textureCount() == 2);
    renderer.DeleteTexture(renderer.lastTexture());
    assert(renderer.textureCount() == 1);
}

} // namespace

int main() {
    ANativeWindow window;
    TestRenderer renderer;
    renderer.canCreate = false;
    assert(!renderer.Init_Render(&window, 640, 480));
    assert(window.references == 0);

    renderer.canCreate = true;
    platformAvailable = false;
    assert(!renderer.Init_Render(&window, 640, 480));
    assert(window.references == 0 && !ImGui::GetCurrentContext() && renderer.cleaned == 1);

    platformAvailable = true;
    assert(renderer.Init_Render(&window, 640, 480));
    assert(!renderer.Init_Render(&window, 640, 480));
    assert(window.references == 1);
    checkWidgets(renderer);
    checkTextures(renderer);
    renderer.Shutdown();
    renderer.Shutdown();
    assert(renderer.removed == 3 && renderer.cleaned == 2);
    assert(window.references == 0 && !ImGui::GetCurrentContext());
    std::puts("Graphics tests passed");
}
