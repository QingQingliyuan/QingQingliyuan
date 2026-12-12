#include <android/native_window.h>
#include <arm_neon.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>

#include "SoftwareGraphics.h"
#include "imgui.h"

#define SW_LOGI(...) ((void)0)
#define SW_LOGE(...) ((void)0)

namespace {

static inline float ClampFloat(float value, float minValue, float maxValue) {
    return value < minValue ? minValue : (value > maxValue ? maxValue : value);
}

static inline uint32_t Div255(uint32_t value) {
    return (value + 128 + ((value + 128) >> 8)) >> 8;
}

static inline uint32x4_t Div255Neon(uint32x4_t value) {
    value = vaddq_u32(value, vdupq_n_u32(128));
    return vshrq_n_u32(vaddq_u32(value, vshrq_n_u32(value, 8)), 8);
}

static inline uint32_t PackRgba(uint32_t r, uint32_t g, uint32_t b, uint32_t a) {
    return (a << 24) | (b << 16) | (g << 8) | r;
}

static inline uint32_t MultiplyColorScalar(uint32_t texel, uint32_t color) {
    const uint32_t r = Div255((texel & 0xFF) * (color & 0xFF));
    const uint32_t g = Div255(((texel >> 8) & 0xFF) * ((color >> 8) & 0xFF));
    const uint32_t b = Div255(((texel >> 16) & 0xFF) * ((color >> 16) & 0xFF));
    const uint32_t a = Div255((texel >> 24) * (color >> 24));
    return PackRgba(r, g, b, a);
}

static inline uint32x4_t MultiplyColorNeon(uint32x4_t texel, uint32x4_t color) {
    const uint32x4_t channelMask = vdupq_n_u32(0xFF);
    const uint32x4_t r = Div255Neon(vmulq_u32(
        vandq_u32(texel, channelMask),
        vandq_u32(color, channelMask)));
    const uint32x4_t g = Div255Neon(vmulq_u32(
        vandq_u32(vshrq_n_u32(texel, 8), channelMask),
        vandq_u32(vshrq_n_u32(color, 8), channelMask)));
    const uint32x4_t b = Div255Neon(vmulq_u32(
        vandq_u32(vshrq_n_u32(texel, 16), channelMask),
        vandq_u32(vshrq_n_u32(color, 16), channelMask)));
    const uint32x4_t a = Div255Neon(vmulq_u32(
        vshrq_n_u32(texel, 24),
        vshrq_n_u32(color, 24)));

    return vorrq_u32(
        vorrq_u32(r, vshlq_n_u32(g, 8)),
        vorrq_u32(vshlq_n_u32(b, 16), vshlq_n_u32(a, 24)));
}

static inline uint32_t ApplyAlphaMaskScalar(uint32_t alphaTexel, uint32_t color) {
    const uint32_t alpha = Div255((alphaTexel >> 24) * (color >> 24));
    return (color & 0x00FFFFFF) | (alpha << 24);
}

static inline uint32x4_t ApplyAlphaMaskNeon(
    uint32x4_t alphaTexel,
    uint32x4_t color) {
    const uint32x4_t alpha = Div255Neon(vmulq_u32(
        vshrq_n_u32(alphaTexel, 24),
        vshrq_n_u32(color, 24)));
    return vorrq_u32(
        vandq_u32(color, vdupq_n_u32(0x00FFFFFF)),
        vshlq_n_u32(alpha, 24));
}

static inline uint32_t BlendPixelScalar(uint32_t dst, uint32_t src) {
    const uint32_t srcAlpha = src >> 24;
    if (srcAlpha == 0)
        return dst;
    if (srcAlpha == 255)
        return src;

    const uint32_t invAlpha = 255 - srcAlpha;
    const uint32_t r = Div255(
        (src & 0xFF) * srcAlpha +
        (dst & 0xFF) * invAlpha);
    const uint32_t g = Div255(
        ((src >> 8) & 0xFF) * srcAlpha +
        ((dst >> 8) & 0xFF) * invAlpha);
    const uint32_t b = Div255(
        ((src >> 16) & 0xFF) * srcAlpha +
        ((dst >> 16) & 0xFF) * invAlpha);
    const uint32_t a = srcAlpha + Div255((dst >> 24) * invAlpha);
    return PackRgba(r, g, b, a);
}

static inline uint32x4_t BlendPixelsNeon(uint32x4_t dst, uint32x4_t src) {
    const uint32x4_t channelMask = vdupq_n_u32(0xFF);
    const uint32x4_t srcAlpha = vshrq_n_u32(src, 24);
    const uint32x4_t invAlpha = vsubq_u32(vdupq_n_u32(255), srcAlpha);

    const uint32x4_t r = Div255Neon(vmlaq_u32(
        vmulq_u32(vandq_u32(src, channelMask), srcAlpha),
        vandq_u32(dst, channelMask),
        invAlpha));
    const uint32x4_t g = Div255Neon(vmlaq_u32(
        vmulq_u32(vandq_u32(vshrq_n_u32(src, 8), channelMask), srcAlpha),
        vandq_u32(vshrq_n_u32(dst, 8), channelMask),
        invAlpha));
    const uint32x4_t b = Div255Neon(vmlaq_u32(
        vmulq_u32(vandq_u32(vshrq_n_u32(src, 16), channelMask), srcAlpha),
        vandq_u32(vshrq_n_u32(dst, 16), channelMask),
        invAlpha));
    const uint32x4_t a = vaddq_u32(
        srcAlpha,
        Div255Neon(vmulq_u32(vshrq_n_u32(dst, 24), invAlpha)));

    return vorrq_u32(
        vorrq_u32(r, vshlq_n_u32(g, 8)),
        vorrq_u32(vshlq_n_u32(b, 16), vshlq_n_u32(a, 24)));
}

static inline uint32x4_t PackColorNeon(
    float32x4_t r,
    float32x4_t g,
    float32x4_t b,
    float32x4_t a) {
    const float32x4_t zero = vdupq_n_f32(0.0f);
    const float32x4_t maxValue = vdupq_n_f32(255.0f);
    const uint32x4_t ri = vcvtq_u32_f32(vminq_f32(vmaxq_f32(r, zero), maxValue));
    const uint32x4_t gi = vcvtq_u32_f32(vminq_f32(vmaxq_f32(g, zero), maxValue));
    const uint32x4_t bi = vcvtq_u32_f32(vminq_f32(vmaxq_f32(b, zero), maxValue));
    const uint32x4_t ai = vcvtq_u32_f32(vminq_f32(vmaxq_f32(a, zero), maxValue));

    return vorrq_u32(
        vorrq_u32(ri, vshlq_n_u32(gi, 8)),
        vorrq_u32(vshlq_n_u32(bi, 16), vshlq_n_u32(ai, 24)));
}

static inline float EdgeFunction(const ImVec2 &a, const ImVec2 &b, const ImVec2 &p) {
    return (p.x - a.x) * (b.y - a.y) -
           (p.y - a.y) * (b.x - a.x);
}

static inline bool AnyMask(uint32x4_t mask) {
    const uint64x2_t lanes = vreinterpretq_u64_u32(mask);
    return (vgetq_lane_u64(lanes, 0) | vgetq_lane_u64(lanes, 1)) != 0;
}

static inline bool AllMask(uint32x4_t mask) {
    const uint64x2_t lanes = vreinterpretq_u64_u32(mask);
    return vgetq_lane_u64(lanes, 0) == UINT64_MAX &&
           vgetq_lane_u64(lanes, 1) == UINT64_MAX;
}

static inline uint32_t SampleTexture(
    const uint32_t *rgbaPixels,
    const uint8_t *alphaPixels,
    bool alphaOnly,
    int width,
    int height,
    float u,
    float v) {
    int x = static_cast<int>(u * static_cast<float>(width - 1));
    int y = static_cast<int>(v * static_cast<float>(height - 1));
    x = std::max(0, std::min(x, width - 1));
    y = std::max(0, std::min(y, height - 1));
    const int index = y * width + x;
    return alphaOnly
        ? 0x00FFFFFFu | (static_cast<uint32_t>(alphaPixels[index]) << 24)
        : rgbaPixels[index];
}

} // namespace

bool SoftwareGraphics::Create() {
    m_FbWidth = static_cast<int>(m_Width);
    m_FbHeight = static_cast<int>(m_Height);
    ANativeWindow_setBuffersGeometry(
        m_Window,
        m_FbWidth,
        m_FbHeight,
        WINDOW_FORMAT_RGBA_8888);
    SW_LOGI("Software renderer created: %dx%d", m_FbWidth, m_FbHeight);
    return true;
}

void SoftwareGraphics::Setup() {
    ImGuiIO &io = ImGui::GetIO();
    ImGuiStyle &style = ImGui::GetStyle();

    io.BackendRendererName = "imgui_impl_software";
    io.BackendFlags |= ImGuiBackendFlags_RendererHasVtxOffset;
    io.Fonts->Flags |=
        ImFontAtlasFlags_NoBakedLines |
        ImFontAtlasFlags_NoMouseCursors |
        ImFontAtlasFlags_NoPowerOfTwoHeight;
    io.Fonts->TexGlyphPadding = 1;
    io.Fonts->FontBuilderFlags = 0;

    style.AntiAliasedLines = false;
    style.AntiAliasedLinesUseTex = false;
    style.AntiAliasedFill = false;
    style.WindowRounding = 0.0f;
    style.ChildRounding = 0.0f;
    style.PopupRounding = 0.0f;
    style.FrameRounding = 0.0f;
    style.ScrollbarRounding = 0.0f;
    style.GrabRounding = 0.0f;
    style.TabRounding = 0.0f;
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 0.0f;
    style.PopupBorderSize = 0.0f;
    style.FrameBorderSize = 0.0f;
    style.TabBorderSize = 0.0f;
    style.TabBarBorderSize = 0.0f;
    style.CurveTessellationTol = 4.0f;
    style.CircleTessellationMaxError = 4.0f;
    SW_LOGI("Software renderer backend initialized");
}

void SoftwareGraphics::PrepareFrame(bool resize) {
    if (m_FontTexture == nullptr)
        CreateFontsTexture();

    if (resize) {
        m_FbWidth = static_cast<int>(m_Width);
        m_FbHeight = static_cast<int>(m_Height);
        ANativeWindow_setBuffersGeometry(
            m_Window,
            m_FbWidth,
            m_FbHeight,
            WINDOW_FORMAT_RGBA_8888);
    }
}

void SoftwareGraphics::Render(ImDrawData *drawData) {
    if (drawData == nullptr || m_FbWidth <= 0 || m_FbHeight <= 0)
        return;

    ANativeWindow_Buffer windowBuffer;
    if (ANativeWindow_lock(m_Window, &windowBuffer, nullptr) != 0) {
        SW_LOGE("Failed to lock ANativeWindow");
        return;
    }

    auto *framebuffer = static_cast<uint32_t *>(windowBuffer.bits);
    const int framebufferWidth = windowBuffer.width;
    const int framebufferHeight = windowBuffer.height;
    const int framebufferStride = windowBuffer.stride;

    memset(
        framebuffer,
        0,
        static_cast<size_t>(framebufferStride) *
            static_cast<size_t>(framebufferHeight) *
            sizeof(uint32_t));

    const ImVec2 clipOffset = drawData->DisplayPos;
    const ImVec2 clipScale = drawData->FramebufferScale;

    for (int listIndex = 0; listIndex < drawData->CmdListsCount; ++listIndex) {
        const ImDrawList *cmdList = drawData->CmdLists[listIndex];
        const ImDrawVert *vertexBuffer = cmdList->VtxBuffer.Data;
        const ImDrawIdx *indexBuffer = cmdList->IdxBuffer.Data;

        for (int commandIndex = 0;
             commandIndex < cmdList->CmdBuffer.Size;
             ++commandIndex) {
            const ImDrawCmd &command = cmdList->CmdBuffer[commandIndex];

            if (command.UserCallback != nullptr) {
                if (command.UserCallback != ImDrawCallback_ResetRenderState)
                    command.UserCallback(cmdList, &command);
                continue;
            }

            const auto *texture =
                reinterpret_cast<const SoftwareTextureData *>(
                    static_cast<intptr_t>(command.GetTexID()));

            const ImVec4 clipRect(
                (command.ClipRect.x - clipOffset.x) * clipScale.x,
                (command.ClipRect.y - clipOffset.y) * clipScale.y,
                (command.ClipRect.z - clipOffset.x) * clipScale.x,
                (command.ClipRect.w - clipOffset.y) * clipScale.y);

            if (clipRect.x >= framebufferWidth ||
                clipRect.y >= framebufferHeight ||
                clipRect.z <= 0.0f ||
                clipRect.w <= 0.0f ||
                clipRect.z <= clipRect.x ||
                clipRect.w <= clipRect.y) {
                continue;
            }

            for (unsigned int index = 0;
                 index + 2 < command.ElemCount;) {
                const ImDrawIdx index0 =
                    indexBuffer[command.IdxOffset + index];
                const ImDrawIdx index1 =
                    indexBuffer[command.IdxOffset + index + 1];
                const ImDrawIdx index2 =
                    indexBuffer[command.IdxOffset + index + 2];
                const ImDrawVert &v0 = vertexBuffer[
                    command.VtxOffset + index0];
                const ImDrawVert &v1 = vertexBuffer[
                    command.VtxOffset + index1];
                const ImDrawVert &v2 = vertexBuffer[
                    command.VtxOffset + index2];

                const ImVec2 p0(
                    (v0.pos.x - clipOffset.x) * clipScale.x,
                    (v0.pos.y - clipOffset.y) * clipScale.y);
                const ImVec2 p1(
                    (v1.pos.x - clipOffset.x) * clipScale.x,
                    (v1.pos.y - clipOffset.y) * clipScale.y);
                const ImVec2 p2(
                    (v2.pos.x - clipOffset.x) * clipScale.x,
                    (v2.pos.y - clipOffset.y) * clipScale.y);

                if (index + 5 < command.ElemCount) {
                    const ImDrawIdx index3 =
                        indexBuffer[command.IdxOffset + index + 3];
                    const ImDrawIdx index4 =
                        indexBuffer[command.IdxOffset + index + 4];
                    const ImDrawIdx index5 =
                        indexBuffer[command.IdxOffset + index + 5];

                    if (index0 == index3 && index2 == index4) {
                        const ImDrawVert &v3 = vertexBuffer[
                            command.VtxOffset + index5];
                        const ImVec2 p3(
                            (v3.pos.x - clipOffset.x) * clipScale.x,
                            (v3.pos.y - clipOffset.y) * clipScale.y);

                        const bool axisAlignedQuad =
                            p0.x < p2.x && p0.y < p2.y &&
                            p0.y == p1.y &&
                            p1.x == p2.x &&
                            p2.y == p3.y &&
                            p3.x == p0.x &&
                            v0.uv.y == v1.uv.y &&
                            v1.uv.x == v2.uv.x &&
                            v2.uv.y == v3.uv.y &&
                            v3.uv.x == v0.uv.x &&
                            v0.col == v1.col &&
                            v1.col == v2.col &&
                            v2.col == v3.col;

                        if (axisAlignedQuad) {
                            RenderQuad(
                                p0,
                                p2,
                                v0.uv,
                                v2.uv,
                                v0.col,
                                texture,
                                clipRect,
                                framebuffer,
                                framebufferStride,
                                framebufferWidth,
                                framebufferHeight);
                            index += 6;
                            continue;
                        }
                    }
                }

                RenderTriangle(
                    p0,
                    p1,
                    p2,
                    v0.uv,
                    v1.uv,
                    v2.uv,
                    v0.col,
                    v1.col,
                    v2.col,
                    texture,
                    clipRect,
                    framebuffer,
                    framebufferStride,
                    framebufferWidth,
                    framebufferHeight);
                index += 3;
            }
        }
    }

    ANativeWindow_unlockAndPost(m_Window);
}

void SoftwareGraphics::PrepareShutdown() {
    DestroyFontsTexture();

    ImGuiIO &io = ImGui::GetIO();
    io.BackendRendererName = nullptr;
    io.BackendFlags &= ~ImGuiBackendFlags_RendererHasVtxOffset;
}

void SoftwareGraphics::Cleanup() {
    m_FbWidth = 0;
    m_FbHeight = 0;
}

BaseTexData *SoftwareGraphics::LoadTexture(BaseTexData *tex, void *pixelData) {
    auto *texture = new SoftwareTextureData();
    texture->Width = tex->Width;
    texture->Height = tex->Height;
    texture->Channels = tex->Channels;
    texture->TexWidth = tex->Width;
    texture->TexHeight = tex->Height;
    texture->Pixels.resize(
        static_cast<size_t>(tex->Width) *
        static_cast<size_t>(tex->Height));
    memcpy(
        texture->Pixels.data(),
        pixelData,
        texture->Pixels.size() * sizeof(uint32_t));
    texture->DS = texture;
    return texture;
}

void SoftwareGraphics::RemoveTexture(BaseTexData *tex) {
    delete static_cast<SoftwareTextureData *>(tex);
}

void SoftwareGraphics::CreateFontsTexture() {
    ImGuiIO &io = ImGui::GetIO();
    unsigned char *pixels = nullptr;
    int width = 0;
    int height = 0;
    io.Fonts->GetTexDataAsAlpha8(&pixels, &width, &height);

    m_FontTexture = new SoftwareTextureData();
    m_FontTexture->Width = width;
    m_FontTexture->Height = height;
    m_FontTexture->Channels = 1;
    m_FontTexture->TexWidth = width;
    m_FontTexture->TexHeight = height;
    m_FontTexture->AlphaOnly = true;
    m_FontTexture->AlphaPixels.assign(
        pixels,
        pixels + static_cast<size_t>(width) * static_cast<size_t>(height));
    m_FontTexture->DS = m_FontTexture;
    io.Fonts->SetTexID(
        static_cast<ImTextureID>(
            reinterpret_cast<intptr_t>(m_FontTexture->DS)));
}

void SoftwareGraphics::DestroyFontsTexture() {
    if (m_FontTexture == nullptr)
        return;

    ImGui::GetIO().Fonts->SetTexID(0);
    RemoveTexture(m_FontTexture);
    m_FontTexture = nullptr;
}

void SoftwareGraphics::RenderQuad(
    const ImVec2 &p0,
    const ImVec2 &p2,
    const ImVec2 &uv0,
    const ImVec2 &uv2,
    ImU32 color,
    const SoftwareTextureData *texture,
    const ImVec4 &clipRect,
    uint32_t *buffer,
    int stride,
    int framebufferWidth,
    int framebufferHeight) {
    int minX = std::max(
        static_cast<int>(std::ceil(p0.x - 0.5f)),
        std::max(static_cast<int>(clipRect.x), 0));
    int maxX = std::min(
        static_cast<int>(std::ceil(p2.x - 0.5f)),
        std::min(static_cast<int>(clipRect.z), framebufferWidth));
    int minY = std::max(
        static_cast<int>(std::ceil(p0.y - 0.5f)),
        std::max(static_cast<int>(clipRect.y), 0));
    int maxY = std::min(
        static_cast<int>(std::ceil(p2.y - 0.5f)),
        std::min(static_cast<int>(clipRect.w), framebufferHeight));

    if (minX >= maxX || minY >= maxY)
        return;

    const bool alphaOnlyTexture =
        texture != nullptr && texture->AlphaOnly;
    const bool hasTexture =
        texture != nullptr &&
        texture->TexWidth > 0 &&
        texture->TexHeight > 0 &&
        (alphaOnlyTexture
            ? !texture->AlphaPixels.empty()
            : !texture->Pixels.empty());
    const uint32_t *texturePixels =
        hasTexture && !alphaOnlyTexture
            ? texture->Pixels.data()
            : nullptr;
    const uint8_t *textureAlphaPixels =
        hasTexture && alphaOnlyTexture
            ? texture->AlphaPixels.data()
            : nullptr;
    const int textureWidth = hasTexture ? texture->TexWidth : 0;
    const int textureHeight = hasTexture ? texture->TexHeight : 0;

    const bool constantUv =
        !hasTexture ||
        (uv0.x == uv2.x && uv0.y == uv2.y);
    uint32_t constantColor = color;
    if (hasTexture && constantUv) {
        const uint32_t texel = SampleTexture(
            texturePixels,
            textureAlphaPixels,
            alphaOnlyTexture,
            textureWidth,
            textureHeight,
            uv0.x,
            uv0.y);
        constantColor = alphaOnlyTexture
            ? ApplyAlphaMaskScalar(texel, color)
            : MultiplyColorScalar(texel, color);
    }

    if (constantUv) {
        const uint32_t alpha = constantColor >> 24;
        if (alpha == 0)
            return;

        if (alpha == 255) {
            for (int y = minY; y < maxY; ++y) {
                std::fill(
                    buffer + y * stride + minX,
                    buffer + y * stride + maxX,
                    constantColor);
            }
            return;
        }

        const uint32x4_t sourceVector =
            vdupq_n_u32(constantColor);
        for (int y = minY; y < maxY; ++y) {
            uint32_t *pixel = buffer + y * stride + minX;
            int x = minX;
            for (; x <= maxX - 4; x += 4, pixel += 4) {
                vst1q_u32(
                    pixel,
                    BlendPixelsNeon(
                        vld1q_u32(pixel),
                        sourceVector));
            }
            for (; x < maxX; ++x, ++pixel)
                *pixel = BlendPixelScalar(*pixel, constantColor);
        }
        return;
    }

    const float inverseWidth = 1.0f / (p2.x - p0.x);
    const float inverseHeight = 1.0f / (p2.y - p0.y);
    const float stepU = (uv2.x - uv0.x) * inverseWidth;
    const float stepV = (uv2.y - uv0.y) * inverseHeight;
    const float startU =
        uv0.x +
        ((static_cast<float>(minX) + 0.5f) - p0.x) * stepU;
    float rowV =
        uv0.y +
        ((static_cast<float>(minY) + 0.5f) - p0.y) * stepV;
    const uint32x4_t colorVector = vdupq_n_u32(color);
    const uint32x4_t zero = vdupq_n_u32(0);
    const uint32x4_t fullAlpha = vdupq_n_u32(255);

    for (int y = minY; y < maxY; ++y) {
        float u = startU;
        uint32_t *pixel = buffer + y * stride + minX;
        int x = minX;

        for (; x <= maxX - 4; x += 4, pixel += 4) {
            alignas(16) uint32_t sampledTexels[4];
            float sampleU = u;
            for (int lane = 0; lane < 4; ++lane) {
                sampledTexels[lane] = SampleTexture(
                    texturePixels,
                    textureAlphaPixels,
                    alphaOnlyTexture,
                    textureWidth,
                    textureHeight,
                    sampleU,
                    rowV);
                sampleU += stepU;
            }

            const uint32x4_t textureColor =
                vld1q_u32(sampledTexels);
            const uint32x4_t sourceColor = alphaOnlyTexture
                ? ApplyAlphaMaskNeon(textureColor, colorVector)
                : (color == IM_COL32_WHITE
                    ? textureColor
                    : MultiplyColorNeon(textureColor, colorVector));
            const uint32x4_t sourceAlpha =
                vshrq_n_u32(sourceColor, 24);
            const uint32x4_t writeMask =
                vcgtq_u32(sourceAlpha, zero);

            if (AnyMask(writeMask)) {
                const uint32x4_t binaryAlphaMask = vorrq_u32(
                    vceqq_u32(sourceAlpha, zero),
                    vceqq_u32(sourceAlpha, fullAlpha));
                const bool binaryAlpha =
                    AllMask(binaryAlphaMask);

                if (binaryAlpha && AllMask(writeMask)) {
                    vst1q_u32(pixel, sourceColor);
                } else {
                    const uint32x4_t destinationColor =
                        vld1q_u32(pixel);
                    if (binaryAlpha) {
                        vst1q_u32(
                            pixel,
                            vbslq_u32(
                                writeMask,
                                sourceColor,
                                destinationColor));
                    } else {
                        vst1q_u32(
                            pixel,
                            vbslq_u32(
                                writeMask,
                                BlendPixelsNeon(
                                    destinationColor,
                                    sourceColor),
                                destinationColor));
                    }
                }
            }

            u += stepU * 4.0f;
        }

        for (; x < maxX; ++x, ++pixel) {
            const uint32_t texel = SampleTexture(
                texturePixels,
                textureAlphaPixels,
                alphaOnlyTexture,
                textureWidth,
                textureHeight,
                u,
                rowV);
            const uint32_t sourceColor = alphaOnlyTexture
                ? ApplyAlphaMaskScalar(texel, color)
                : (color == IM_COL32_WHITE
                    ? texel
                    : MultiplyColorScalar(texel, color));
            *pixel = BlendPixelScalar(*pixel, sourceColor);
            u += stepU;
        }

        rowV += stepV;
    }
}

void SoftwareGraphics::RenderTriangle(
    const ImVec2 &p0,
    const ImVec2 &p1,
    const ImVec2 &p2,
    const ImVec2 &uv0,
    const ImVec2 &uv1,
    const ImVec2 &uv2,
    ImU32 color0,
    ImU32 color1,
    ImU32 color2,
    const SoftwareTextureData *texture,
    const ImVec4 &clipRect,
    uint32_t *buffer,
    int stride,
    int framebufferWidth,
    int framebufferHeight) {
    int minX = static_cast<int>(std::floor(std::min({p0.x, p1.x, p2.x})));
    int maxX = static_cast<int>(std::ceil(std::max({p0.x, p1.x, p2.x})));
    int minY = static_cast<int>(std::floor(std::min({p0.y, p1.y, p2.y})));
    int maxY = static_cast<int>(std::ceil(std::max({p0.y, p1.y, p2.y})));

    minX = std::max(minX, std::max(static_cast<int>(clipRect.x), 0));
    maxX = std::min(
        maxX,
        std::min(static_cast<int>(clipRect.z), framebufferWidth));
    minY = std::max(minY, std::max(static_cast<int>(clipRect.y), 0));
    maxY = std::min(
        maxY,
        std::min(static_cast<int>(clipRect.w), framebufferHeight));

    if (minX >= maxX || minY >= maxY)
        return;

    float area = EdgeFunction(p0, p1, p2);
    if (std::fabs(area) < 0.1f)
        return;

    const ImVec2 startPoint(
        static_cast<float>(minX) + 0.5f,
        static_cast<float>(minY) + 0.5f);

    float w0Row = EdgeFunction(p1, p2, startPoint);
    float w1Row = EdgeFunction(p2, p0, startPoint);
    float w2Row = EdgeFunction(p0, p1, startPoint);

    float stepXW0 = p2.y - p1.y;
    float stepXW1 = p0.y - p2.y;
    float stepXW2 = p1.y - p0.y;
    float stepYW0 = p1.x - p2.x;
    float stepYW1 = p2.x - p0.x;
    float stepYW2 = p0.x - p1.x;

    float inverseArea = 1.0f / area;
    if (area < 0.0f) {
        w0Row = -w0Row;
        w1Row = -w1Row;
        w2Row = -w2Row;
        stepXW0 = -stepXW0;
        stepXW1 = -stepXW1;
        stepXW2 = -stepXW2;
        stepYW0 = -stepYW0;
        stepYW1 = -stepYW1;
        stepYW2 = -stepYW2;
        inverseArea = -inverseArea;
    }

    const bool alphaOnlyTexture =
        texture != nullptr && texture->AlphaOnly;
    const bool hasTexture =
        texture != nullptr &&
        texture->TexWidth > 0 &&
        texture->TexHeight > 0 &&
        (alphaOnlyTexture
            ? !texture->AlphaPixels.empty()
            : !texture->Pixels.empty());
    const uint32_t *texturePixels =
        hasTexture && !alphaOnlyTexture
            ? texture->Pixels.data()
            : nullptr;
    const uint8_t *textureAlphaPixels =
        hasTexture && alphaOnlyTexture
            ? texture->AlphaPixels.data()
            : nullptr;
    const int textureWidth = hasTexture ? texture->TexWidth : 0;
    const int textureHeight = hasTexture ? texture->TexHeight : 0;

    float uRow = 0.0f;
    float vRow = 0.0f;
    float stepXU = 0.0f;
    float stepYU = 0.0f;
    float stepXV = 0.0f;
    float stepYV = 0.0f;

    const auto setupAttribute = [&](
        float value0,
        float value1,
        float value2,
        float &rowValue,
        float &stepX,
        float &stepY) {
        rowValue =
            (w0Row * value0 + w1Row * value1 + w2Row * value2) *
            inverseArea;
        stepX =
            (stepXW0 * value0 + stepXW1 * value1 + stepXW2 * value2) *
            inverseArea;
        stepY =
            (stepYW0 * value0 + stepYW1 * value1 + stepYW2 * value2) *
            inverseArea;
    };

    const bool constantUv =
        hasTexture &&
        uv0.x == uv1.x && uv1.x == uv2.x &&
        uv0.y == uv1.y && uv1.y == uv2.y;

    if (hasTexture && !constantUv) {
        setupAttribute(uv0.x, uv1.x, uv2.x, uRow, stepXU, stepYU);
        setupAttribute(uv0.y, uv1.y, uv2.y, vRow, stepXV, stepYV);
    } else if (constantUv) {
        uRow = uv0.x;
        vRow = uv0.y;
    }

    const bool flatColor = color0 == color1 && color1 == color2;
    const bool constantSource = flatColor && (!hasTexture || constantUv);
    uint32_t constantSourceColor = color0;
    if (flatColor && constantUv) {
        const uint32_t texel = SampleTexture(
            texturePixels,
            textureAlphaPixels,
            alphaOnlyTexture,
            textureWidth,
            textureHeight,
            uRow,
            vRow);
        constantSourceColor = alphaOnlyTexture
            ? ApplyAlphaMaskScalar(texel, color0)
            : MultiplyColorScalar(texel, color0);
    }

    float redRow = static_cast<float>(color0 & 0xFF);
    float greenRow = static_cast<float>((color0 >> 8) & 0xFF);
    float blueRow = static_cast<float>((color0 >> 16) & 0xFF);
    float alphaRow = static_cast<float>(color0 >> 24);
    float stepXRed = 0.0f;
    float stepYRed = 0.0f;
    float stepXGreen = 0.0f;
    float stepYGreen = 0.0f;
    float stepXBlue = 0.0f;
    float stepYBlue = 0.0f;
    float stepXAlpha = 0.0f;
    float stepYAlpha = 0.0f;

    if (!flatColor) {
        setupAttribute(
            static_cast<float>(color0 & 0xFF),
            static_cast<float>(color1 & 0xFF),
            static_cast<float>(color2 & 0xFF),
            redRow,
            stepXRed,
            stepYRed);
        setupAttribute(
            static_cast<float>((color0 >> 8) & 0xFF),
            static_cast<float>((color1 >> 8) & 0xFF),
            static_cast<float>((color2 >> 8) & 0xFF),
            greenRow,
            stepXGreen,
            stepYGreen);
        setupAttribute(
            static_cast<float>((color0 >> 16) & 0xFF),
            static_cast<float>((color1 >> 16) & 0xFF),
            static_cast<float>((color2 >> 16) & 0xFF),
            blueRow,
            stepXBlue,
            stepYBlue);
        setupAttribute(
            static_cast<float>(color0 >> 24),
            static_cast<float>(color1 >> 24),
            static_cast<float>(color2 >> 24),
            alphaRow,
            stepXAlpha,
            stepYAlpha);
    }

    static const float laneOffsetValues[4] = {0.0f, 1.0f, 2.0f, 3.0f};
    const float32x4_t laneOffsets = vld1q_f32(laneOffsetValues);
    const float32x4_t zeroFloat = vdupq_n_f32(0.0f);
    const uint32x4_t flatColorVector = vdupq_n_u32(color0);
    const uint32x4_t constantSourceVector =
        vdupq_n_u32(constantSourceColor);

    if (constantSource && (constantSourceColor >> 24) == 0)
        return;

    const float stepXW0Four = stepXW0 * 4.0f;
    const float stepXW1Four = stepXW1 * 4.0f;
    const float stepXW2Four = stepXW2 * 4.0f;
    const float stepXUFour = stepXU * 4.0f;
    const float stepXVFour = stepXV * 4.0f;
    const float stepXRedFour = stepXRed * 4.0f;
    const float stepXGreenFour = stepXGreen * 4.0f;
    const float stepXBlueFour = stepXBlue * 4.0f;
    const float stepXAlphaFour = stepXAlpha * 4.0f;

    for (int y = minY; y < maxY; ++y) {
        float w0 = w0Row;
        float w1 = w1Row;
        float w2 = w2Row;
        float u = uRow;
        float v = vRow;
        float red = redRow;
        float green = greenRow;
        float blue = blueRow;
        float alpha = alphaRow;

        uint32_t *pixel = buffer + y * stride + minX;
        int x = minX;

        for (; x <= maxX - 4; x += 4) {
            const float32x4_t w0Vector = vaddq_f32(
                vdupq_n_f32(w0),
                vmulq_n_f32(laneOffsets, stepXW0));
            const float32x4_t w1Vector = vaddq_f32(
                vdupq_n_f32(w1),
                vmulq_n_f32(laneOffsets, stepXW1));
            const float32x4_t w2Vector = vaddq_f32(
                vdupq_n_f32(w2),
                vmulq_n_f32(laneOffsets, stepXW2));

            const uint32x4_t coverageMask = vandq_u32(
                vcgeq_f32(w0Vector, zeroFloat),
                vandq_u32(
                    vcgeq_f32(w1Vector, zeroFloat),
                    vcgeq_f32(w2Vector, zeroFloat)));
            if (AnyMask(coverageMask)) {
                uint32x4_t sourceColor;
                if (constantSource) {
                    sourceColor = constantSourceVector;
                } else if (flatColor) {
                    sourceColor = flatColorVector;
                } else {
                    sourceColor = PackColorNeon(
                        vaddq_f32(
                            vdupq_n_f32(red),
                            vmulq_n_f32(laneOffsets, stepXRed)),
                        vaddq_f32(
                            vdupq_n_f32(green),
                            vmulq_n_f32(laneOffsets, stepXGreen)),
                        vaddq_f32(
                            vdupq_n_f32(blue),
                            vmulq_n_f32(laneOffsets, stepXBlue)),
                        vaddq_f32(
                            vdupq_n_f32(alpha),
                            vmulq_n_f32(laneOffsets, stepXAlpha)));
                }

                if (hasTexture && !constantSource) {
                    alignas(16) uint32_t sampledTexels[4];
                    float sampleU = u;
                    float sampleV = v;
                    for (int lane = 0; lane < 4; ++lane) {
                        sampledTexels[lane] = SampleTexture(
                            texturePixels,
                            textureAlphaPixels,
                            alphaOnlyTexture,
                            textureWidth,
                            textureHeight,
                            sampleU,
                            sampleV);
                        sampleU += stepXU;
                        sampleV += stepXV;
                    }

                    const uint32x4_t textureColor =
                        vld1q_u32(sampledTexels);
                    sourceColor = alphaOnlyTexture
                        ? ApplyAlphaMaskNeon(textureColor, sourceColor)
                        : (flatColor && color0 == IM_COL32_WHITE
                            ? textureColor
                            : MultiplyColorNeon(textureColor, sourceColor));
                }

                const uint32x4_t sourceAlpha =
                    vshrq_n_u32(sourceColor, 24);
                const uint32x4_t writeMask = vandq_u32(
                    coverageMask,
                    vcgtq_u32(sourceAlpha, vdupq_n_u32(0)));

                if (AnyMask(writeMask)) {
                    const uint32x4_t binaryAlphaMask = vorrq_u32(
                        vceqq_u32(sourceAlpha, vdupq_n_u32(0)),
                        vceqq_u32(sourceAlpha, vdupq_n_u32(255)));
                    const bool binaryAlpha =
                        AllMask(binaryAlphaMask);

                    if (binaryAlpha && AllMask(writeMask)) {
                        vst1q_u32(pixel, sourceColor);
                    } else {
                        const uint32x4_t destinationColor =
                            vld1q_u32(pixel);
                        if (binaryAlpha) {
                            vst1q_u32(
                                pixel,
                                vbslq_u32(
                                    writeMask,
                                    sourceColor,
                                    destinationColor));
                        } else {
                            const uint32x4_t blendedColor =
                                BlendPixelsNeon(
                                    destinationColor,
                                    sourceColor);
                            vst1q_u32(
                                pixel,
                                vbslq_u32(
                                    writeMask,
                                    blendedColor,
                                    destinationColor));
                        }
                    }
                }
            }

            w0 += stepXW0Four;
            w1 += stepXW1Four;
            w2 += stepXW2Four;
            u += stepXUFour;
            v += stepXVFour;
            red += stepXRedFour;
            green += stepXGreenFour;
            blue += stepXBlueFour;
            alpha += stepXAlphaFour;
            pixel += 4;
        }

        for (; x < maxX; ++x) {
            if (w0 >= 0.0f && w1 >= 0.0f && w2 >= 0.0f) {
                uint32_t sourceColor;
                if (constantSource) {
                    sourceColor = constantSourceColor;
                } else if (flatColor) {
                    sourceColor = color0;
                } else {
                    sourceColor = PackRgba(
                        static_cast<uint32_t>(
                            ClampFloat(red, 0.0f, 255.0f)),
                        static_cast<uint32_t>(
                            ClampFloat(green, 0.0f, 255.0f)),
                        static_cast<uint32_t>(
                            ClampFloat(blue, 0.0f, 255.0f)),
                        static_cast<uint32_t>(
                            ClampFloat(alpha, 0.0f, 255.0f)));
                }

                if (hasTexture && !constantSource) {
                    const uint32_t texel = SampleTexture(
                        texturePixels,
                        textureAlphaPixels,
                        alphaOnlyTexture,
                        textureWidth,
                        textureHeight,
                        u,
                        v);
                    if (alphaOnlyTexture)
                        sourceColor =
                            ApplyAlphaMaskScalar(texel, sourceColor);
                    else if (sourceColor == IM_COL32_WHITE)
                        sourceColor = texel;
                    else
                        sourceColor =
                            MultiplyColorScalar(texel, sourceColor);
                }

                *pixel = BlendPixelScalar(*pixel, sourceColor);
            }

            w0 += stepXW0;
            w1 += stepXW1;
            w2 += stepXW2;
            u += stepXU;
            v += stepXV;
            red += stepXRed;
            green += stepXGreen;
            blue += stepXBlue;
            alpha += stepXAlpha;
            ++pixel;
        }

        w0Row += stepYW0;
        w1Row += stepYW1;
        w2Row += stepYW2;
        uRow += stepYU;
        vRow += stepYV;
        redRow += stepYRed;
        greenRow += stepYGreen;
        blueRow += stepYBlue;
        alphaRow += stepYAlpha;
    }
}
