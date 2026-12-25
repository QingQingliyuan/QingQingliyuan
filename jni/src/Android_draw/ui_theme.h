#pragma once

#include "ImGui/imgui.h"

namespace qqly::ui
{

// 应用深色玻璃卡片风主题（在 ScaleAllSizes(2.0f) 之前调用，几何 token 为 1x 逻辑基准）
void ApplyTheme();

// 主题语义色 token
ImVec4 WindowBg();
ImVec4 CardBg();
ImVec4 SurfaceBg();
ImVec4 BorderColor();
ImVec4 TextPrimary();
ImVec4 TextDim();
ImVec4 Accent();
ImVec4 Ok();
ImVec4 Warn();
ImVec4 Danger();

// 分组标题（强调色竖条 + 标题 + 可选副标题）
bool SectionHeader(const char *title, const char *subtitle = nullptr);

// 圆角卡片容器（内部基于 BeginChild AutoResizeY；无论返回值如何都必须配对调用 EndCard）
bool BeginCard(const char *id,
               const char *title = nullptr,
               const char *right_text = nullptr);
void EndCard();

// 整行可点自绘 Pill 开关（支持 label 中的 ##id 后缀，调用后可用 SetItemTooltip 绑定提示）
bool ToggleRow(const char *label, bool *v, const char *hint = nullptr);

// 标签与当前值同行（右对齐强调色），下方整宽滑条
bool SliderRowInt(const char *label,
                  int *v,
                  int vmin,
                  int vmax,
                  const char *fmt = "%d");
bool SliderRowFloat(const char *label,
                    float *v,
                    float vmin,
                    float vmax,
                    const char *fmt = "%.2f");

// 整条胶囊分段选择器（替代 RadioButton 组）
bool SegmentedInt(const char *id,
                  int *v,
                  const char *const *items,
                  int count);

// 三种语义按钮
bool PrimaryButton(const char *label, const ImVec2 &size = ImVec2(0.0f, 0.0f));
bool GhostButton(const char *label, const ImVec2 &size = ImVec2(0.0f, 0.0f));
bool DangerButton(const char *label, const ImVec2 &size = ImVec2(0.0f, 0.0f));

// 统计小卡片（width <= 0 时自动取当前可用宽度）
void StatCard(const char *label,
              const char *value,
              const ImVec4 &value_color,
              float width = 0.0f);

// 行内胶囊徽标
void Badge(const char *text, const ImVec4 &color);

// 诊断键值行（左灰标签 + 右对齐值；超出单行宽度时自动折叠为两行防重叠）
void KpiRow(const char *label,
            const char *value,
            const ImVec4 *value_color = nullptr);

// 侧栏整宽导航项（选中时左侧 3px 强调色竖条 + 强调底色）
bool NavItem(const char *label, bool selected, float height = 46.0f);

// 斑马纹紧凑列表行（用于诊断列表/最近坐标明细）
void ZebraRow(int index,
              const char *text,
              const ImVec4 *color = nullptr);

} // namespace qqly::ui
