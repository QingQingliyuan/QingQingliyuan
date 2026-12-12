#ifndef ANDROIDIMGUI_SOFTWAREGRAPHICS_H
#define ANDROIDIMGUI_SOFTWAREGRAPHICS_H

#include "AndroidImgui.h"
#include <cstdint>
#include <vector>
#include "imgui.h"

class SoftwareGraphics : public AndroidImgui {
public:
    struct SoftwareTextureData : BaseTexData {
        std::vector<uint32_t> Pixels; // RGBA8888 CPU-side pixel data
        std::vector<uint8_t> AlphaPixels;
        int TexWidth = 0;
        int TexHeight = 0;
        bool AlphaOnly = false;
    };

private:
    int m_FbWidth = 0;
    int m_FbHeight = 0;
    SoftwareTextureData *m_FontTexture = nullptr;

public:
    bool Create() override;
    void Setup() override;
    void PrepareFrame(bool resize) override;
    void Render(ImDrawData *drawData) override;
    void PrepareShutdown() override;
    void Cleanup() override;
    BaseTexData *LoadTexture(BaseTexData *tex_data, void *pixel_data) override;
    void RemoveTexture(BaseTexData *tex_data) override;

private:
    void CreateFontsTexture();
    void DestroyFontsTexture();

    void RenderTriangle(
        const ImVec2 &p0, const ImVec2 &p1, const ImVec2 &p2,
        const ImVec2 &uv0, const ImVec2 &uv1, const ImVec2 &uv2,
        ImU32 col0, ImU32 col1, ImU32 col2,
        const SoftwareTextureData *tex,
        const ImVec4 &clipRect,
        uint32_t *buffer, int stride, int framebufferWidth, int framebufferHeight);

    void RenderQuad(
        const ImVec2 &p0, const ImVec2 &p2,
        const ImVec2 &uv0, const ImVec2 &uv2,
        ImU32 color,
        const SoftwareTextureData *tex,
        const ImVec4 &clipRect,
        uint32_t *buffer, int stride, int framebufferWidth, int framebufferHeight);
};

#endif // ANDROIDIMGUI_SOFTWAREGRAPHICS_H
