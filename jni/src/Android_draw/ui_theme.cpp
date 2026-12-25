#include "ui_theme.h"

#include <algorithm>
#include <cfloat>
#include <cstdio>
#include <cstring>

namespace qqly::ui
{

namespace
{

constexpr ImVec4 kWindowBg    = ImVec4(0.063f, 0.071f, 0.094f, 0.96f); // #101218
constexpr ImVec4 kCardBg      = ImVec4(0.098f, 0.114f, 0.149f, 0.94f); // #191D26
constexpr ImVec4 kSurfaceBg   = ImVec4(0.122f, 0.141f, 0.188f, 0.98f); // #1F2430
constexpr ImVec4 kBorderCol   = ImVec4(1.000f, 1.000f, 1.000f, 0.06f); // rgba(255,255,255,0.06)
constexpr ImVec4 kTextPrimary = ImVec4(0.902f, 0.914f, 0.941f, 1.00f); // #E6E9F0
constexpr ImVec4 kTextDim     = ImVec4(0.541f, 0.576f, 0.651f, 1.00f); // #8A93A6
constexpr ImVec4 kAccent      = ImVec4(0.298f, 0.761f, 1.000f, 1.00f); // #4CC2FF
constexpr ImVec4 kOk          = ImVec4(0.282f, 0.835f, 0.592f, 1.00f); // #48D597
constexpr ImVec4 kWarn        = ImVec4(1.000f, 0.757f, 0.369f, 1.00f); // #FFC15E
constexpr ImVec4 kDanger      = ImVec4(1.000f, 0.420f, 0.420f, 1.00f); // #FF6B6B

inline ImVec4 WithAlpha(const ImVec4 &c, float a)
{
    return ImVec4(c.x, c.y, c.z, a);
}

inline const char *DisplayEnd(const char *label)
{
    if (label == nullptr)
        return "";
    const char *hash = std::strstr(label, "##");
    return hash != nullptr ? hash : (label + std::strlen(label));
}

} // namespace

ImVec4 WindowBg()    { return kWindowBg; }
ImVec4 CardBg()      { return kCardBg; }
ImVec4 SurfaceBg()   { return kSurfaceBg; }
ImVec4 BorderColor() { return kBorderCol; }
ImVec4 TextPrimary() { return kTextPrimary; }
ImVec4 TextDim()     { return kTextDim; }
ImVec4 Accent()      { return kAccent; }
ImVec4 Ok()          { return kOk; }
ImVec4 Warn()        { return kWarn; }
ImVec4 Danger()      { return kDanger; }

void ApplyTheme()
{
    ImGuiStyle &style = ImGui::GetStyle();

    // 1x 逻辑像素尺寸，配合 init_My_drawdata 中的 ScaleAllSizes(2.0f)
    style.WindowRounding    = 7.0f;
    style.ChildRounding     = 5.0f;
    style.FrameRounding     = 4.0f;
    style.PopupRounding     = 5.0f;
    style.GrabRounding      = 4.0f;
    style.TabRounding       = 4.0f;
    style.ScrollbarRounding = 4.0f;

    style.WindowPadding     = ImVec2(7.0f, 7.0f);
    style.FramePadding      = ImVec2(6.0f, 4.0f);
    style.ItemSpacing       = ImVec2(5.0f, 4.0f);
    style.ItemInnerSpacing  = ImVec2(4.0f, 3.0f);
    style.TouchExtraPadding = ImVec2(1.5f, 1.5f);

    style.ScrollbarSize     = 6.0f;
    style.GrabMinSize       = 10.0f;

    style.WindowBorderSize  = 1.0f;
    style.ChildBorderSize   = 1.0f;
    style.FrameBorderSize   = 0.0f;
    style.PopupBorderSize   = 1.0f;

    style.WindowTitleAlign    = ImVec2(0.0f, 0.5f);
    style.ButtonTextAlign     = ImVec2(0.5f, 0.5f);
    style.SelectableTextAlign = ImVec2(0.0f, 0.5f);

    ImVec4 *c = style.Colors;
    c[ImGuiCol_Text]                 = kTextPrimary;
    c[ImGuiCol_TextDisabled]         = kTextDim;
    c[ImGuiCol_WindowBg]             = kWindowBg;
    c[ImGuiCol_ChildBg]              = kCardBg;
    c[ImGuiCol_PopupBg]              = kSurfaceBg;
    c[ImGuiCol_Border]               = kBorderCol;
    c[ImGuiCol_BorderShadow]         = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);

    // 滑轨与输入底色（ImGui 1.92 无独立滑轨色槽，滑轨复用 FrameBg*）
    c[ImGuiCol_FrameBg]              = kSurfaceBg;
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.153f, 0.180f, 0.239f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.184f, 0.216f, 0.286f, 1.00f);

    c[ImGuiCol_TitleBg]              = kWindowBg;
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.082f, 0.098f, 0.137f, 1.00f);
    c[ImGuiCol_TitleBgCollapsed]     = WithAlpha(kWindowBg, 0.85f);
    c[ImGuiCol_MenuBarBg]            = kCardBg;

    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.063f, 0.071f, 0.094f, 0.35f);
    c[ImGuiCol_ScrollbarGrab]        = WithAlpha(kTextDim, 0.32f);
    c[ImGuiCol_ScrollbarGrabHovered] = WithAlpha(kTextDim, 0.54f);
    c[ImGuiCol_ScrollbarGrabActive]  = WithAlpha(kAccent, 0.78f);

    c[ImGuiCol_CheckMark]            = kAccent;
    c[ImGuiCol_SliderGrab]           = WithAlpha(kAccent, 0.94f);
    c[ImGuiCol_SliderGrabActive]     = ImVec4(0.455f, 0.824f, 1.000f, 1.00f);

    c[ImGuiCol_Button]               = ImVec4(0.137f, 0.161f, 0.212f, 1.00f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.173f, 0.204f, 0.271f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.204f, 0.243f, 0.322f, 1.00f);

    c[ImGuiCol_Header]               = WithAlpha(kAccent, 0.14f);
    c[ImGuiCol_HeaderHovered]        = WithAlpha(kAccent, 0.24f);
    c[ImGuiCol_HeaderActive]         = WithAlpha(kAccent, 0.34f);

    c[ImGuiCol_Separator]            = ImVec4(1.0f, 1.0f, 1.0f, 0.08f);
    c[ImGuiCol_SeparatorHovered]     = WithAlpha(kAccent, 0.45f);
    c[ImGuiCol_SeparatorActive]      = kAccent;

    c[ImGuiCol_ResizeGrip]           = WithAlpha(kAccent, 0.24f);
    c[ImGuiCol_ResizeGripHovered]    = WithAlpha(kAccent, 0.62f);
    c[ImGuiCol_ResizeGripActive]     = kAccent;

    c[ImGuiCol_InputTextCursor]      = kAccent;

    c[ImGuiCol_Tab]                  = kCardBg;
    c[ImGuiCol_TabHovered]           = WithAlpha(kAccent, 0.26f);
    c[ImGuiCol_TabSelected]          = WithAlpha(kAccent, 0.20f);
    c[ImGuiCol_TabSelectedOverline]  = kAccent;
    c[ImGuiCol_TabDimmed]            = ImVec4(0.082f, 0.094f, 0.125f, 1.00f);
    c[ImGuiCol_TabDimmedSelected]    = kSurfaceBg;
    c[ImGuiCol_TabDimmedSelectedOverline] = WithAlpha(kAccent, 0.40f);

    c[ImGuiCol_TextSelectedBg]       = WithAlpha(kAccent, 0.28f);
    c[ImGuiCol_NavCursor]            = kAccent;
    c[ImGuiCol_TableHeaderBg]        = kSurfaceBg;
    c[ImGuiCol_TableBorderStrong]    = ImVec4(1.0f, 1.0f, 1.0f, 0.10f);
    c[ImGuiCol_TableBorderLight]     = kBorderCol;
    c[ImGuiCol_TableRowBg]           = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(1.0f, 1.0f, 1.0f, 0.025f);
}

bool SectionHeader(const char *title, const char *subtitle)
{
    ImGui::Dummy(ImVec2(0.0f, 3.0f));
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const float availW = std::max(ImGui::GetContentRegionAvail().x, 60.0f);
    const float fontH = ImGui::GetTextLineHeight();
    ImDrawList *dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(
        ImVec2(pos.x, pos.y + 2.0f),
        ImVec2(pos.x + 4.0f, pos.y + fontH - 2.0f),
        ImGui::GetColorU32(kAccent),
        2.0f);

    const char *safeTitle = title != nullptr ? title : "";
    const ImVec2 titleSize = ImGui::CalcTextSize(safeTitle);
    dl->AddText(
        ImVec2(pos.x + 11.0f, pos.y),
        ImGui::GetColorU32(kTextPrimary),
        safeTitle);

    if (subtitle != nullptr && subtitle[0] != '\0')
    {
        dl->AddText(
            ImVec2(pos.x + 11.0f + titleSize.x + 10.0f, pos.y),
            ImGui::GetColorU32(kTextDim),
            subtitle);
    }

    ImGui::Dummy(ImVec2(availW, fontH + 3.0f));
    return true;
}

bool BeginCard(const char *id, const char *title, const char *right_text)
{
    ImGui::PushStyleColor(ImGuiCol_ChildBg, kCardBg);
    ImGui::PushStyleColor(ImGuiCol_Border, kBorderCol);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f, 12.0f));

    const bool open = ImGui::BeginChild(
        id,
        ImVec2(0.0f, 0.0f),
        ImGuiChildFlags_Borders |
            ImGuiChildFlags_AutoResizeY |
            ImGuiChildFlags_AlwaysUseWindowPadding,
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);

    // 立即配平，防止内边距/圆角泄漏给卡片内部弹出层与子控件
    ImGui::PopStyleVar(3);
    ImGui::PopStyleColor(2);

    if (open && ((title != nullptr && title[0] != '\0') ||
                 (right_text != nullptr && right_text[0] != '\0')))
    {
        const ImVec2 headerPos = ImGui::GetCursorScreenPos();
        const float availW = std::max(ImGui::GetContentRegionAvail().x, 60.0f);
        const float lineH = ImGui::GetTextLineHeight();
        ImDrawList *dl = ImGui::GetWindowDrawList();

        dl->AddRectFilled(
            ImVec2(headerPos.x, headerPos.y + 3.0f),
            ImVec2(headerPos.x + 3.5f, headerPos.y + lineH - 3.0f),
            ImGui::GetColorU32(kAccent),
            2.0f);

        if (title != nullptr && title[0] != '\0')
        {
            dl->AddText(
                ImVec2(headerPos.x + 10.0f, headerPos.y),
                ImGui::GetColorU32(kTextPrimary),
                title);
        }

        if (right_text != nullptr && right_text[0] != '\0')
        {
            const ImVec2 rtSize = ImGui::CalcTextSize(right_text);
            const float rightX =
                std::max(headerPos.x + 10.0f, headerPos.x + availW - rtSize.x);
            dl->AddText(
                ImVec2(rightX, headerPos.y),
                ImGui::GetColorU32(kTextDim),
                right_text);
        }

        const float sepY = headerPos.y + lineH + 7.0f;
        dl->AddLine(
            ImVec2(headerPos.x, sepY),
            ImVec2(headerPos.x + availW, sepY),
            ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, 0.06f)),
            1.0f);

        ImGui::Dummy(ImVec2(availW, lineH + 13.0f));
    }

    return open;
}

void EndCard()
{
    ImGui::EndChild();
    ImGui::Dummy(ImVec2(0.0f, 4.0f));
}

bool ToggleRow(const char *label, bool *v, const char *hint)
{
    if (v == nullptr)
        return false;

    const char *textStart = label != nullptr ? label : "";
    const char *textEnd = DisplayEnd(textStart);
    const bool hasHint = (hint != nullptr && hint[0] != '\0');

    const float availW = std::max(ImGui::GetContentRegionAvail().x, 120.0f);
    const float pillW = 50.0f;
    const float pillH = 26.0f;
    const float padX = 6.0f;
    const float padY = 6.0f;
    const float lineH = ImGui::GetTextLineHeight();
    const float textAreaW = std::max(availW - pillW - padX * 2.0f - 12.0f, 40.0f);

    float hintH = 0.0f;
    if (hasHint)
    {
        const ImVec2 hintSize = ImGui::GetFont()->CalcTextSizeA(
            ImGui::GetFontSize() * 0.85f,
            textAreaW,
            textAreaW,
            hint);
        hintH = hintSize.y + 3.0f;
    }

    const float rowH = std::max(pillH + padY * 2.0f, lineH + hintH + padY * 2.0f);
    const ImVec2 pos = ImGui::GetCursorScreenPos();

    // 使用原始 label 作为 ID，保留调用方 ##id 后缀并支持 SetItemTooltip
    const bool clicked = ImGui::InvisibleButton(
        textStart[0] != '\0' ? textStart : "##toggle_row",
        ImVec2(availW, rowH));
    const bool hovered = ImGui::IsItemHovered();
    const bool held = ImGui::IsItemActive();

    if (clicked)
        *v = !*v;

    ImDrawList *dl = ImGui::GetWindowDrawList();

    if (hovered || held)
    {
        const float alpha = held ? 0.07f : 0.035f;
        dl->AddRectFilled(
            pos,
            ImVec2(pos.x + availW, pos.y + rowH),
            ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, alpha)),
            7.0f);
    }

    const float textY = hasHint
                            ? (pos.y + padY)
                            : (pos.y + (rowH - lineH) * 0.5f);
    dl->AddText(
        ImVec2(pos.x + padX, textY),
        ImGui::GetColorU32(kTextPrimary),
        textStart,
        textEnd);

    if (hasHint)
    {
        dl->AddText(
            ImGui::GetFont(),
            ImGui::GetFontSize() * 0.85f,
            ImVec2(pos.x + padX, textY + lineH + 2.0f),
            ImGui::GetColorU32(kTextDim),
            hint,
            nullptr,
            textAreaW);
    }

    const float pillX = pos.x + availW - padX - pillW;
    const float pillY = pos.y + (rowH - pillH) * 0.5f;
    const float radius = pillH * 0.5f;

    const ImVec4 trackCol = *v
                                ? (hovered ? ImVec4(0.39f, 0.80f, 1.0f, 1.0f) : kAccent)
                                : (hovered ? ImVec4(0.22f, 0.25f, 0.33f, 1.0f)
                                           : ImVec4(0.17f, 0.20f, 0.26f, 1.0f));
    dl->AddRectFilled(
        ImVec2(pillX, pillY),
        ImVec2(pillX + pillW, pillY + pillH),
        ImGui::GetColorU32(trackCol),
        radius);
    dl->AddRect(
        ImVec2(pillX, pillY),
        ImVec2(pillX + pillW, pillY + pillH),
        ImGui::GetColorU32(*v ? WithAlpha(kAccent, 0.65f)
                              : ImVec4(1.0f, 1.0f, 1.0f, 0.10f)),
        radius,
        0,
        1.0f);

    const float knobR = radius - 3.5f;
    const float knobCx = *v ? (pillX + pillW - radius) : (pillX + radius);
    const float knobCy = pillY + radius;
    const ImVec4 knobCol = *v ? ImVec4(0.97f, 0.99f, 1.00f, 1.0f)
                              : ImVec4(0.68f, 0.72f, 0.80f, 1.0f);
    dl->AddCircleFilled(
        ImVec2(knobCx, knobCy),
        knobR,
        ImGui::GetColorU32(knobCol),
        20);

    return clicked;
}

bool SliderRowInt(const char *label, int *v, int vmin, int vmax, const char *fmt)
{
    if (v == nullptr)
        return false;

    const char *textStart = label != nullptr ? label : "";
    const char *textEnd = DisplayEnd(textStart);
    const char *format = (fmt != nullptr && fmt[0] != '\0') ? fmt : "%d";

    char valBuf[64]{};
    std::snprintf(valBuf, sizeof(valBuf), format, *v);

    const float availW = std::max(ImGui::GetContentRegionAvail().x, 100.0f);
    const ImVec2 headerPos = ImGui::GetCursorScreenPos();
    const float lineH = ImGui::GetTextLineHeight();
    const ImVec2 valSize = ImGui::CalcTextSize(valBuf);
    ImDrawList *dl = ImGui::GetWindowDrawList();

    ImGui::PushID(textStart);

    // 顶部一行：左标签 + 右强调色数值（使用 DrawList + Dummy 避免 SetCursorPos 边界告警）
    dl->AddText(
        headerPos,
        ImGui::GetColorU32(kTextPrimary),
        textStart,
        textEnd);
    const float valX = std::max(headerPos.x + 8.0f, headerPos.x + availW - valSize.x);
    dl->AddText(
        ImVec2(valX, headerPos.y),
        ImGui::GetColorU32(kAccent),
        valBuf);
    ImGui::Dummy(ImVec2(availW, lineH + 2.0f));

    ImGui::SetNextItemWidth(-FLT_MIN);
    const bool changed = ImGui::SliderInt(
        "##slider_int",
        v,
        vmin,
        vmax,
        "",
        ImGuiSliderFlags_AlwaysClamp | ImGuiSliderFlags_NoInput);

    const ImVec2 itemMin = ImGui::GetItemRectMin();
    const ImVec2 itemMax = ImGui::GetItemRectMax();
    if (vmax > vmin && itemMax.x > itemMin.x)
    {
        const float ratio = std::clamp(
            static_cast<float>(*v - vmin) / static_cast<float>(vmax - vmin),
            0.0f,
            1.0f);
        const float fillX = itemMin.x + (itemMax.x - itemMin.x) * ratio;
        if (fillX > itemMin.x + 2.0f)
        {
            dl->AddRectFilled(
                ImVec2(itemMin.x, itemMin.y),
                ImVec2(fillX, itemMax.y),
                ImGui::GetColorU32(WithAlpha(kAccent, 0.24f)),
                ImGui::GetStyle().FrameRounding);
        }
    }

    ImGui::PopID();
    ImGui::Dummy(ImVec2(0.0f, 2.0f));
    return changed;
}

bool SliderRowFloat(const char *label,
                    float *v,
                    float vmin,
                    float vmax,
                    const char *fmt)
{
    if (v == nullptr)
        return false;

    const char *textStart = label != nullptr ? label : "";
    const char *textEnd = DisplayEnd(textStart);
    const char *format = (fmt != nullptr && fmt[0] != '\0') ? fmt : "%.2f";

    char valBuf[64]{};
    std::snprintf(valBuf, sizeof(valBuf), format, *v);

    const float availW = std::max(ImGui::GetContentRegionAvail().x, 100.0f);
    const ImVec2 headerPos = ImGui::GetCursorScreenPos();
    const float lineH = ImGui::GetTextLineHeight();
    const ImVec2 valSize = ImGui::CalcTextSize(valBuf);
    ImDrawList *dl = ImGui::GetWindowDrawList();

    ImGui::PushID(textStart);

    dl->AddText(
        headerPos,
        ImGui::GetColorU32(kTextPrimary),
        textStart,
        textEnd);
    const float valX = std::max(headerPos.x + 8.0f, headerPos.x + availW - valSize.x);
    dl->AddText(
        ImVec2(valX, headerPos.y),
        ImGui::GetColorU32(kAccent),
        valBuf);
    ImGui::Dummy(ImVec2(availW, lineH + 2.0f));

    ImGui::SetNextItemWidth(-FLT_MIN);
    const bool changed = ImGui::SliderFloat(
        "##slider_float",
        v,
        vmin,
        vmax,
        "",
        ImGuiSliderFlags_AlwaysClamp | ImGuiSliderFlags_NoInput);

    const ImVec2 itemMin = ImGui::GetItemRectMin();
    const ImVec2 itemMax = ImGui::GetItemRectMax();
    if (vmax > vmin && itemMax.x > itemMin.x)
    {
        const float ratio = std::clamp((*v - vmin) / (vmax - vmin), 0.0f, 1.0f);
        const float fillX = itemMin.x + (itemMax.x - itemMin.x) * ratio;
        if (fillX > itemMin.x + 2.0f)
        {
            dl->AddRectFilled(
                ImVec2(itemMin.x, itemMin.y),
                ImVec2(fillX, itemMax.y),
                ImGui::GetColorU32(WithAlpha(kAccent, 0.24f)),
                ImGui::GetStyle().FrameRounding);
        }
    }

    ImGui::PopID();
    ImGui::Dummy(ImVec2(0.0f, 2.0f));
    return changed;
}

bool SegmentedInt(const char *id,
                  int *v,
                  const char *const *items,
                  int count)
{
    if (v == nullptr || items == nullptr || count <= 0)
        return false;

    const float availW = std::max(ImGui::GetContentRegionAvail().x, 100.0f);
    const float height = ImGui::GetTextLineHeight() + 18.0f;
    const float pad = 3.0f;
    const float segW = (availW - pad * 2.0f) / static_cast<float>(count);
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    ImDrawList *dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(
        origin,
        ImVec2(origin.x + availW, origin.y + height),
        ImGui::GetColorU32(ImVec4(0.075f, 0.090f, 0.122f, 1.00f)),
        9.0f);
    dl->AddRect(
        origin,
        ImVec2(origin.x + availW, origin.y + height),
        ImGui::GetColorU32(kBorderCol),
        9.0f,
        0,
        1.0f);

    bool changed = false;
    ImGui::PushID(id != nullptr ? id : "##segmented");
    for (int i = 0; i < count; ++i)
    {
        const ImVec2 segMin(origin.x + pad + segW * static_cast<float>(i),
                            origin.y + pad);
        const ImVec2 segMax(segMin.x + segW, origin.y + height - pad);

        ImGui::SetCursorScreenPos(segMin);
        ImGui::PushID(i);
        const bool clicked = ImGui::InvisibleButton(
            "##seg",
            ImVec2(std::max(segW, 1.0f), std::max(height - pad * 2.0f, 1.0f)));
        const bool hovered = ImGui::IsItemHovered();
        ImGui::PopID();

        if (clicked && *v != i)
        {
            *v = i;
            changed = true;
        }

        const bool selected = (*v == i);
        if (selected)
        {
            dl->AddRectFilled(
                segMin,
                segMax,
                ImGui::GetColorU32(WithAlpha(kAccent, 0.22f)),
                7.0f);
            dl->AddRect(
                segMin,
                segMax,
                ImGui::GetColorU32(WithAlpha(kAccent, 0.65f)),
                7.0f,
                0,
                1.0f);
        }
        else if (hovered)
        {
            dl->AddRectFilled(
                segMin,
                segMax,
                ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, 0.05f)),
                7.0f);
        }

        const char *text = items[i] != nullptr ? items[i] : "";
        const ImVec2 textSize = ImGui::CalcTextSize(text);
        const ImVec2 textPos(
            segMin.x + (segW - textSize.x) * 0.5f,
            segMin.y + ((segMax.y - segMin.y) - textSize.y) * 0.5f);
        dl->AddText(
            textPos,
            ImGui::GetColorU32(selected ? kAccent : kTextDim),
            text);
    }
    ImGui::PopID();

    ImGui::SetCursorScreenPos(ImVec2(origin.x, origin.y + height));
    ImGui::Dummy(ImVec2(availW, 2.0f));
    return changed;
}

bool PrimaryButton(const char *label, const ImVec2 &size)
{
    ImGui::PushStyleColor(ImGuiCol_Button, kAccent);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.420f, 0.816f, 1.000f, 1.00f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.220f, 0.678f, 0.922f, 1.00f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.047f, 0.067f, 0.098f, 1.00f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 8.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
    const bool clicked = ImGui::Button(label, size);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(4);
    return clicked;
}

bool GhostButton(const char *label, const ImVec2 &size)
{
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(1.0f, 1.0f, 1.0f, 0.04f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(1.0f, 1.0f, 1.0f, 0.09f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(1.0f, 1.0f, 1.0f, 0.14f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1.0f, 1.0f, 1.0f, 0.12f));
    ImGui::PushStyleColor(ImGuiCol_Text, kTextPrimary);
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 8.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    const bool clicked = ImGui::Button(label, size);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(5);
    return clicked;
}

bool DangerButton(const char *label, const ImVec2 &size)
{
    ImGui::PushStyleColor(ImGuiCol_Button, WithAlpha(kDanger, 0.18f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, WithAlpha(kDanger, 0.30f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, WithAlpha(kDanger, 0.42f));
    ImGui::PushStyleColor(ImGuiCol_Border, WithAlpha(kDanger, 0.55f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.000f, 0.620f, 0.620f, 1.00f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 8.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    const bool clicked = ImGui::Button(label, size);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(5);
    return clicked;
}

void StatCard(const char *label,
              const char *value,
              const ImVec4 &value_color,
              float width)
{
    const float cardW =
        width > 0.0f ? width : std::max(ImGui::GetContentRegionAvail().x, 96.0f);
    const float lineH = ImGui::GetTextLineHeight();
    const float padX = 12.0f;
    const float padY = 10.0f;
    const float cardH = lineH * 2.15f + padY * 2.0f + 4.0f;

    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList *dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(
        pos,
        ImVec2(pos.x + cardW, pos.y + cardH),
        ImGui::GetColorU32(kSurfaceBg),
        8.0f);
    dl->AddRect(
        pos,
        ImVec2(pos.x + cardW, pos.y + cardH),
        ImGui::GetColorU32(kBorderCol),
        8.0f,
        0,
        1.0f);

    dl->AddRectFilled(
        ImVec2(pos.x + 12.0f, pos.y + 1.0f),
        ImVec2(pos.x + 36.0f, pos.y + 3.0f),
        ImGui::GetColorU32(WithAlpha(value_color, 0.85f)),
        1.0f);

    ImFont *font = ImGui::GetFont();
    const float baseSize = ImGui::GetFontSize();

    dl->AddText(
        font,
        baseSize * 0.86f,
        ImVec2(pos.x + padX, pos.y + padY),
        ImGui::GetColorU32(kTextDim),
        label != nullptr ? label : "");

    dl->AddText(
        font,
        baseSize * 1.15f,
        ImVec2(pos.x + padX, pos.y + padY + lineH * 0.95f + 4.0f),
        ImGui::GetColorU32(value_color),
        value != nullptr ? value : "");

    ImGui::Dummy(ImVec2(cardW, cardH));
}

void Badge(const char *text, const ImVec4 &color)
{
    const char *safeText = text != nullptr ? text : "";
    ImFont *font = ImGui::GetFont();
    const float fontSize = ImGui::GetFontSize() * 0.88f;
    const ImVec2 textSize = font->CalcTextSizeA(fontSize, FLT_MAX, 0.0f, safeText);
    const float padX = 9.0f;
    const float padY = 4.0f;
    const ImVec2 boxSize(textSize.x + padX * 2.0f, textSize.y + padY * 2.0f);

    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList *dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(
        pos,
        ImVec2(pos.x + boxSize.x, pos.y + boxSize.y),
        ImGui::GetColorU32(WithAlpha(color, 0.15f)),
        6.0f);
    dl->AddRect(
        pos,
        ImVec2(pos.x + boxSize.x, pos.y + boxSize.y),
        ImGui::GetColorU32(WithAlpha(color, 0.45f)),
        6.0f,
        0,
        1.0f);
    dl->AddText(
        font,
        fontSize,
        ImVec2(pos.x + padX, pos.y + padY),
        ImGui::GetColorU32(color),
        safeText);

    ImGui::Dummy(boxSize);
}

void KpiRow(const char *label, const char *value, const ImVec4 *value_color)
{
    const char *safeLabel = label != nullptr ? label : "";
    const char *safeValue = value != nullptr ? value : "";
    const ImVec4 valCol = value_color != nullptr ? *value_color : kTextPrimary;

    const float availW = std::max(ImGui::GetContentRegionAvail().x, 80.0f);
    const ImVec2 labelSize = ImGui::CalcTextSize(safeLabel);
    const ImVec2 valSize = ImGui::CalcTextSize(safeValue);
    const float lineH = ImGui::GetTextLineHeight();
    const float gap = 12.0f;

    if (labelSize.x + valSize.x + gap <= availW)
    {
        const ImVec2 pos = ImGui::GetCursorScreenPos();
        ImDrawList *dl = ImGui::GetWindowDrawList();
        dl->AddText(pos, ImGui::GetColorU32(kTextDim), safeLabel);
        dl->AddText(
            ImVec2(pos.x + availW - valSize.x, pos.y),
            ImGui::GetColorU32(valCol),
            safeValue);
        ImGui::Dummy(ImVec2(availW, lineH + 2.0f));
    }
    else
    {
        ImGui::PushStyleColor(ImGuiCol_Text, kTextDim);
        ImGui::TextUnformatted(safeLabel);
        ImGui::PopStyleColor();

        ImGui::Indent(8.0f);
        ImGui::PushStyleColor(ImGuiCol_Text, valCol);
        ImGui::TextWrapped("%s", safeValue);
        ImGui::PopStyleColor();
        ImGui::Unindent(8.0f);
    }
}

bool NavItem(const char *label, bool selected, float height)
{
    const char *safeLabel = label != nullptr ? label : "";
    const float availW = std::max(ImGui::GetContentRegionAvail().x, 80.0f);
    const float rowH = std::max(height, ImGui::GetTextLineHeight() + 14.0f);
    const ImVec2 pos = ImGui::GetCursorScreenPos();

    ImGui::PushID(safeLabel);
    const bool clicked = ImGui::InvisibleButton("##nav_item", ImVec2(availW, rowH));
    const bool hovered = ImGui::IsItemHovered();
    ImGui::PopID();

    ImDrawList *dl = ImGui::GetWindowDrawList();
    if (selected)
    {
        dl->AddRectFilled(
            pos,
            ImVec2(pos.x + availW, pos.y + rowH),
            ImGui::GetColorU32(WithAlpha(kAccent, 0.16f)),
            8.0f);
        dl->AddRectFilled(
            ImVec2(pos.x, pos.y + 8.0f),
            ImVec2(pos.x + 3.5f, pos.y + rowH - 8.0f),
            ImGui::GetColorU32(kAccent),
            2.0f);
    }
    else if (hovered)
    {
        dl->AddRectFilled(
            pos,
            ImVec2(pos.x + availW, pos.y + rowH),
            ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, 0.05f)),
            8.0f);
    }

    const ImVec2 textSize = ImGui::CalcTextSize(safeLabel);
    const ImVec2 textPos(
        pos.x + 14.0f,
        pos.y + (rowH - textSize.y) * 0.5f);
    dl->AddText(
        textPos,
        ImGui::GetColorU32(selected ? kAccent : kTextDim),
        safeLabel);

    return clicked;
}

void ZebraRow(int index, const char *text, const ImVec4 *color)
{
    const char *safeText = text != nullptr ? text : "";
    const ImVec4 textCol = color != nullptr ? *color : kTextPrimary;
    const float availW = std::max(ImGui::GetContentRegionAvail().x, 80.0f);
    ImFont *font = ImGui::GetFont();
    const float fontSize = ImGui::GetFontSize() * 0.88f;
    const ImVec2 textSize = font->CalcTextSizeA(fontSize, availW - 14.0f, availW - 14.0f, safeText);
    const float rowH = textSize.y + 8.0f;

    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList *dl = ImGui::GetWindowDrawList();
    const float bgAlpha = (index % 2 == 0) ? 0.045f : 0.015f;
    dl->AddRectFilled(
        pos,
        ImVec2(pos.x + availW, pos.y + rowH),
        ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, bgAlpha)),
        4.0f);
    dl->AddText(
        font,
        fontSize,
        ImVec2(pos.x + 7.0f, pos.y + 4.0f),
        ImGui::GetColorU32(textCol),
        safeText,
        nullptr,
        availW - 14.0f);

    ImGui::Dummy(ImVec2(availW, rowH));
}

} // namespace qqly::ui
