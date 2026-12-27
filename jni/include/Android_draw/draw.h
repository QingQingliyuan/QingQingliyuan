#pragma once

#include "AndroidImgui.h"
#include "ImGui/imgui.h"
#include "ImGui/imgui_internal.h"
#include "native_surface/ANativeWindowCreator.h"
#include "config.h"
#include "driver/driver.h"

#include <memory>
#include <sys/types.h>

extern bool running_flag;
extern bool g_menu_collapsed;
extern std::unique_ptr<AndroidImgui> graphics;
extern ANativeWindow *window;
extern android::ANativeWindowCreator::DisplayInfo displayInfo;
extern ImGuiWindow *g_window;
extern int abs_ScreenX;
extern int abs_ScreenY;
extern int native_window_screen_x;
extern int native_window_screen_y;
extern pid_t game_pid;
extern uintptr_t libUE4;
extern uintptr_t libtersafe;
extern uintptr_t GName;
// 本赛季 UWorld*：GObjects 枚举/槽扫描定位后由运行时维护（0 = 尚未就绪）
uintptr_t game_world();
void set_game_world(uintptr_t world);
// v28: 仅提交后台 GObjects 重扫，不在调用线程枚举；返回是否成功启动。
bool request_objects_rescan();

void screen_config();
bool drawBegin();
void init_My_drawdata();
void Layout_tick_UI();
void init_game();
bool validate_game_target();
const char *game_runtime_status();
void refresh_game_backend_status();
const char *active_region_label();
const char *active_region_slug();
const char *volume_key_status();
const char *active_render_name();
void DrawPlayer(ImDrawList *draw);
void DrawLoot(ImDrawList *draw);
void DrawWatermark(ImDrawList *draw);
