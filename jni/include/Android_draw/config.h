#pragma once

#include <cstdlib>
#include <string>
#include <fstream>
#include <unordered_map>
#include <sys/stat.h>
#include <unistd.h>
#include <mutex>

struct Config {
    int renderTargetFps = 120;

    // 人绘制
    bool box = true;
    bool line = true;
    bool bone = true;
    bool name = true;
    bool distance = true;
    bool health = true;
    bool weapon = true;
    bool equipment = true;
    bool outofscreen = true;
    bool weight = true;
    bool visualize = true;
    bool model_draw = false;
    bool material = true;
    bool container = true;
    bool computer = true;
    bool show_unknown_container = false;
    int item_price = 1;
    int password_computer_distance = 100;

    bool radar = true;
    bool radar_move = false;
    bool big_map = true;
    int radar_center_x = 400;
    int radar_center_y = 400;

    bool teammate = false;
    bool ignore_bot = false;
    bool shooting_range_mode = false;
    bool large_battlefield_mode = false;
    bool player_box = true;
    bool bot_box = true;
    bool hide_opened_container = false;
    bool hide_opened_box = false;

    bool aimbot = false;
    bool aim_humanized = false;
    bool aim_invert_x = false;
    bool aim_invert_y = false;
    int aim_bone_priority = 0;
    int aim_target_priority = 0;
    bool aim_scope_trigger = true;
    bool aim_fire_trigger = true;
    bool aim_continuous = true;
    bool aim_ignore_down = true;
    int aim_range = 500;
    int aim_strength = 20;
    int aim_prediction = 50;   // enen 预判分量 0-100（50 = 中性）
    int aim_recoil = 50;       // enen 压枪力度 0-100（50 = 中性）
    float aim_bullet_speed = 60000.0f;
    float aim_prediction_factor = 1.0f;
    float aim_recoil_strength = 0.0f;
    bool model_miss_prevention = false;
    // Append new fields to preserve the original Config member offsets.
    int coordinate_mode = 0;
    bool coordinate_scan = false;

    // ---- enen 内核 UI 对齐新增（一律追加，禁止插到中间，否则旧 ini 偏移错位） ----
    // 人物页
    bool ray_grid = false;              // 射线网格
    bool health_bar = true;             // 血条
    bool health_ring = false;           // 圈圈血量
    bool avatar = false;                // 头像
    int avatar_size = 24;               // 头像大小
    bool posture = false;               // 姿态
    bool identity = false;              // 身份
    bool cover_tint = true;             // 掩体变色
    bool cover_fast_refresh = false;    // 掩体快速刷新
    bool local_cover = false;           // 本地掩体

    // 物资页
    bool loot_list = false;             // 物资列表
    bool safe_box = true;               // 保险箱
    bool air_box = true;                // 航空箱
    bool void_item = true;              // 虚空物品
    bool loot_voucher = true;           // 物资券
    bool password_door = true;          // 密码门

    // 过滤页
    bool show_teammate = false;         // 显示队友
    bool real_box = true;               // 真人盒子

    // 雷达页
    int radar_nodes = 1;                // 雷达节点
    int map_position = 0;               // 0小地图 1大地图 2右下大图 3右上大图 4左大图
    int map_zoom = 100;                 // 地图缩放 %
    bool icon_follow_avatar = false;    // 图标大小跟小地图头像走

    // 解密页
    int coordinate_compensation = 0;    // 坐标补偿
    int page_offset = 0;                // 页偏移
    bool manual_fallback = false;       // 手动回退
    bool coordinate_decrypt = false;    // 坐标解密（默认关，用户自己在解密页选择）
    bool udp_decrypt = false;           // UDP解密
    // v15: 内核抓包必须显式授权。默认关时管线不碰任何内核 ioctl/syscall，
    // 避免部分环境一开 UDP 就被游戏自保护直接重启。
    bool udp_kernel_allow = false;      // 允许内核抓包（可能触发游戏重启）
    bool software_flash_guard = false;  // 软件防闪
    bool decrypt_debug = false;         // 解密调试

    // 碰撞页
    bool collision_sample = false;      // 碰撞采样

    // 自瞄页
    int touch_mode = 0;                 // 0 触摸 1 触摸AimV2 2 陀螺仪
    bool aim_debug_record = false;      // 开始记录调试

    // 总览页
    bool frame_unlock = false;          // 脱框时打开

    // ---- enen 第二轮对齐（继续追加，禁止插到中间） ----
    bool aim_preaim = false;            // 预瞄开关 (enen 0x674)
    bool aim_hold = false;              // 按住瞄准 (enen 0x694)
    int mouse_compensation = 0;         // 鼠标补偿 (enen 0x6a4)
    int unpack_packets = 0;             // 解包计数（运行时统计，仅落盘）
    int unpack_coordinates = 0;         // 坐标解密成功计数
    int room_id = 0;                    // 房间号（运行时统计）

    // ---- enen 第三轮对齐（共享页，继续追加） ----
    bool share_enabled = false;         // 开启分享 / 停止分享
    int share_node = 0;                 // 节点：开启时自动选择

    // ---- 解密方式（enen 0x67b698 同组单选：0=关闭 1=内存直读 2=UDP） ----
    // 追加在末尾，保证旧 ini 偏移不变。
    int decrypt_method = 0;             // 0 关闭 / 1 内存直读+候选校验 / 2 UDP / 3 外部模拟
    // UDP 优先：开启时先用 UDP 坐标，命中不到再回落内存直读；
    // 关闭时反过来，只用内存坐标并顺便把 UDP 样本与 actor 就近绑定。
    bool udp_priority = true;

    // ---- 外部模拟解密（Unicorn，自动定位 + dump，追加在末尾）----
    bool emu_decrypt = false;        // 总开关：开启后自动扫描桥对象并仿真
    bool emu_dump_shellcode = true;  // 首次定位成功后 dump 16MiB 窗口
    int config_revision = 0;         // 配置布局版本：<1 的旧 ini 首次加载强制解密关
    // v40: 断点解密（decrypt_method == 4）—— TwT 硬件执行断点 + 0xc220f8 数据流
    bool breakpoint_decrypt = false;

    // ---- v11 类名过滤 / 类名日志（追加在末尾，保证旧 ini 偏移不变）----
    bool class_filter_enable = false;   // 自定义类名过滤开关（默认关 = 全画）
    std::string class_filter;           // 类名关键字，逗号分隔（子串匹配）
    bool class_log_dump = true;         // 每 5 秒把 Actor 类名清单输出到日志

    // ---- v14：内置类名过滤兜底 / UDP 抓包后端 ----
    // 内置过滤默认只画 Character / Pawn / PlayerController；
    // 打开这个开关后，未识别的类名也照旧全部进入绘制（v11 行为）。
    bool class_filter_unknown = false;
    // 0 = 自动（TwT 优先，失败后 DFM）, 1 = 仅 TwT, 2 = 仅 DFM
    int udp_backend = 0;

    // ---- QingQingliyuan DFM UI & 坐标映射移植（追加在末尾，保持旧 ini 偏移兼容） ----
    // 运行 / 输入 / 渲染 / 区服 / 提示
    int dfm_run_mode = 0;               // 0 单透线程[安全] / 1 内核触摸[安全] / 2 普通触摸[高危]
    bool dfm_anti_screen_record = false;// 防录屏（SurfaceComposer skipScreenshot，启动生效）
    bool dfm_volume_key_toggle = false; // 音量键开关菜单显示/隐藏
    bool dfm_mirror_display = false;    // 镜像显示探测
    bool dfm_lock_orientation = false;  // 锁定启动屏幕方向
    int dfm_render_api = 0;             // 0 自动(Vulkan优先) / 1 Vulkan / 2 OpenGL
    int dfm_region = 0;                 // 0 自动 / 1 国服(dfm-cn) / 2 国际(dfm-global) / 3 台服(dfm-tw) / 4 越南(dfm-vn)
    bool dfm_show_announcement = true;  // 公告面板开关
    bool dfm_show_channels = true;      // 正版发布频道与安全提示
    bool dfm_update_prompt = true;      // 更新与启动配置迁移提示
    bool dfm_overlay_hud = true;        // DFMOverlay 悬浮状态水印

    // DFM 坐标映射管线
    bool dfm_coord_mapping = true;      // 启用 DFM 坐标映射（100cm 跳变抑制 + last-good hold）
    int dfm_coord_priority = 0;         // 0 QingQingliyuan默认 / 1 引擎世界优先 / 2 仅RepMovement / 3 仅解释器
    bool dfm_coord_interpreter = false; // coordinate DFM interpreter 开关
    bool dfm_jump_suppress = true;      // 100cm 跳变抑制
    int dfm_jump_threshold_cm = 100;    // 跳变抑制阈值 (cm)
    bool dfm_last_good_hold = true;     // 失真/断帧时保持最后有效坐标
    int dfm_hold_max_frames = 12;       // last-good hold 最大帧数
    bool dfm_coord_log = true;          // 输出 dfm-coordinate session/entry/execution/output/context 日志

    // DFM 人物 / AI / 武器外观扩展
    bool dfm_boss_ai_highlight = true;  // Boss / 特殊兵种 AI 识别高亮
    bool dfm_weapon_appearance = false; // QingQingliyuan DFM 武器外观/托管入口 v2（待接线）

    // DFM 自瞄 / 触发 / HUD 扩展
    bool dfm_coord_assist = false;      // 坐标辅助瞄准（待接线）
    bool dfm_auto_trigger = false;      // 自动扳机（待接线）
    bool dfm_hud_button_view = false;   // HUD 开火/跳跃按键视图探测（待接线）

    // DFM 物资 / 门卡 / 网页雷达
    bool dfm_keycard = true;            // 门卡/高级门卡包显示过滤
    bool dfm_web_radar = false;         // WebRadar 网页雷达开关（待接线）
    std::string dfm_radar_host = "0.0.0.0"; // --radar-host 绑定地址
    int dfm_radar_port = 8080;          // 网页雷达监听端口
    bool dfm_radar_telemetry = true;    // X-DFM-Radar-View-Pitch / Elevation 上报（待接线）
};

extern struct Config config;

class ConfigSystem {
private:
    std::unordered_map<std::string, bool*> bools;
    std::unordered_map<std::string, int*> ints;
    std::unordered_map<std::string, float*> floats;
    std::unordered_map<std::string, std::string*> strings;
    std::string baseDir;
    std::string configPath;
    mutable std::mutex configMutex;

    #define BIND_BOOL(v) bools[#v] = &config.v
    #define BIND_INT(v) ints[#v] = &config.v
    #define BIND_FLOAT(v) floats[#v] = &config.v
    #define BIND_STRING(v) strings[#v] = &config.v

    void BindAll() {
        BIND_INT(renderTargetFps);
        BIND_INT(coordinate_mode);
        BIND_BOOL(coordinate_scan);

        // 绘制
        BIND_BOOL(box);
        BIND_BOOL(line);
        BIND_BOOL(bone);
        BIND_BOOL(name);
        BIND_BOOL(distance);
        BIND_BOOL(health);
        BIND_BOOL(weapon);
        BIND_BOOL(equipment);
        BIND_BOOL(outofscreen);
        BIND_BOOL(weight);
        BIND_BOOL(visualize);
        BIND_BOOL(material);
        BIND_BOOL(container);
        BIND_BOOL(computer);
        BIND_BOOL(show_unknown_container);
        BIND_INT(item_price);
        BIND_INT(password_computer_distance);

        BIND_BOOL(radar);
        BIND_BOOL(radar_move);
        BIND_BOOL(big_map);
        BIND_INT(radar_center_x);
        BIND_INT(radar_center_y);

        BIND_BOOL(teammate);
        BIND_BOOL(ignore_bot);
        BIND_BOOL(shooting_range_mode);
        BIND_BOOL(large_battlefield_mode);
        BIND_BOOL(player_box);
        BIND_BOOL(bot_box);
        BIND_BOOL(hide_opened_container);
        BIND_BOOL(hide_opened_box);

        BIND_BOOL(aimbot);
        BIND_BOOL(aim_humanized);
        BIND_BOOL(aim_invert_x);
        BIND_BOOL(aim_invert_y);
        BIND_INT(aim_bone_priority);
        BIND_INT(aim_target_priority);
        BIND_BOOL(aim_scope_trigger);
        BIND_BOOL(aim_fire_trigger);
        BIND_BOOL(aim_continuous);
        BIND_BOOL(aim_ignore_down);
        BIND_INT(aim_range);
        BIND_INT(aim_strength);
        BIND_INT(aim_prediction);
        BIND_INT(aim_recoil);

        // enen 对齐新增
        BIND_BOOL(ray_grid);
        BIND_BOOL(health_bar);
        BIND_BOOL(health_ring);
        BIND_BOOL(avatar);
        BIND_INT(avatar_size);
        BIND_BOOL(posture);
        BIND_BOOL(identity);
        BIND_BOOL(cover_tint);
        BIND_BOOL(cover_fast_refresh);
        BIND_BOOL(local_cover);
        BIND_BOOL(loot_list);
        BIND_BOOL(safe_box);
        BIND_BOOL(air_box);
        BIND_BOOL(void_item);
        BIND_BOOL(loot_voucher);
        BIND_BOOL(password_door);
        BIND_BOOL(show_teammate);
        BIND_BOOL(real_box);
        BIND_INT(radar_nodes);
        BIND_INT(map_position);
        BIND_INT(map_zoom);
        BIND_BOOL(icon_follow_avatar);
        BIND_INT(coordinate_compensation);
        BIND_INT(page_offset);
        BIND_BOOL(manual_fallback);
        BIND_BOOL(coordinate_decrypt);
        BIND_BOOL(udp_decrypt);
        BIND_BOOL(software_flash_guard);
        BIND_BOOL(decrypt_debug);
        BIND_BOOL(collision_sample);
        BIND_INT(touch_mode);
        BIND_BOOL(aim_debug_record);
        BIND_BOOL(frame_unlock);

        BIND_BOOL(aim_preaim);
        BIND_BOOL(aim_hold);
        BIND_INT(mouse_compensation);
        BIND_INT(unpack_packets);
        BIND_INT(unpack_coordinates);
        BIND_INT(room_id);
        BIND_BOOL(share_enabled);
        BIND_INT(share_node);
        BIND_INT(decrypt_method);
        BIND_BOOL(udp_priority);
        BIND_BOOL(emu_decrypt);
        BIND_BOOL(emu_dump_shellcode);
        BIND_BOOL(breakpoint_decrypt);
    BIND_INT(config_revision);
        BIND_BOOL(class_filter_enable);
        BIND_STRING(class_filter);
        BIND_BOOL(class_log_dump);
        BIND_BOOL(class_filter_unknown);
        BIND_INT(udp_backend);
    BIND_BOOL(udp_kernel_allow);

        BIND_BOOL(model_draw);
        BIND_BOOL(model_miss_prevention);
        BIND_FLOAT(aim_bullet_speed);
        BIND_FLOAT(aim_prediction_factor);
        BIND_FLOAT(aim_recoil_strength);

        // QingQingliyuan DFM 移植字段
        BIND_INT(dfm_run_mode);
        BIND_BOOL(dfm_anti_screen_record);
        BIND_BOOL(dfm_volume_key_toggle);
        BIND_BOOL(dfm_mirror_display);
        BIND_BOOL(dfm_lock_orientation);
        BIND_INT(dfm_render_api);
        BIND_INT(dfm_region);
        BIND_BOOL(dfm_show_announcement);
        BIND_BOOL(dfm_show_channels);
        BIND_BOOL(dfm_update_prompt);
        BIND_BOOL(dfm_overlay_hud);

        BIND_BOOL(dfm_coord_mapping);
        BIND_INT(dfm_coord_priority);
        BIND_BOOL(dfm_coord_interpreter);
        BIND_BOOL(dfm_jump_suppress);
        BIND_INT(dfm_jump_threshold_cm);
        BIND_BOOL(dfm_last_good_hold);
        BIND_INT(dfm_hold_max_frames);
        BIND_BOOL(dfm_coord_log);

        BIND_BOOL(dfm_boss_ai_highlight);
        BIND_BOOL(dfm_weapon_appearance);
        BIND_BOOL(dfm_coord_assist);
        BIND_BOOL(dfm_auto_trigger);
        BIND_BOOL(dfm_hud_button_view);
        BIND_BOOL(dfm_keycard);
        BIND_BOOL(dfm_web_radar);
        BIND_STRING(dfm_radar_host);
        BIND_INT(dfm_radar_port);
        BIND_BOOL(dfm_radar_telemetry);
    }

    void EnsureDirectoryExists() {
        std::string current;
        for (char ch : baseDir) {
            current.push_back(ch);
            if (ch != '/') {
                continue;
            }
            if (current.size() <= 1) {
                continue; // skip root "/"
            }
            struct stat st = {};
            if (stat(current.c_str(), &st) == -1) {
                mkdir(current.c_str(), 0755);
                chmod(current.c_str(), 0755);
            }
        }
    }

public:
    ConfigSystem() {
        baseDir = "/data/adb/AXIOM/config/";
        configPath = baseDir + "dfm.ini";
        EnsureDirectoryExists();
        BindAll();
    }

    static ConfigSystem& Get() {
        static ConfigSystem instance;
        return instance;
    }

    void Save(const std::string& file = "") {
        std::lock_guard<std::mutex> lock(configMutex);
        EnsureDirectoryExists();

        std::string path = file.empty() ? configPath : (baseDir + file);
        std::string tempPath = path + ".tmp";
        std::ofstream out(tempPath);
        if (!out.is_open()) {
            return;
        }

        out << "[Config]\n";
        for (auto& kv : bools) out << kv.first << "=" << (*kv.second ? "1" : "0") << "\n";
        for (auto& kv : ints) out << kv.first << "=" << *kv.second << "\n";
        for (auto& kv : floats) out << kv.first << "=" << *kv.second << "\n";
        for (auto& kv : strings) out << kv.first << "=" << *kv.second << "\n";
        out.close();

        if (out.fail()) {
            unlink(tempPath.c_str());
            return;
        }

        rename(tempPath.c_str(), path.c_str());
        chmod(path.c_str(), 0644);
    }

    void Load(const std::string& file = "") {
        std::lock_guard<std::mutex> lock(configMutex);

        std::string path = file.empty() ? configPath : (baseDir + file);
        std::ifstream in(path);
        if (!in.is_open()) {
            return;
        }

        auto trim = [](std::string& s) {
            while (!s.empty() && (unsigned char)s.back() <= ' ')
                s.pop_back();
            size_t i = 0;
            while (i < s.size() && (unsigned char)s[i] <= ' ')
                i++;
            if (i)
                s.erase(0, i);
        };

        std::string line;
        bool methodInFile = false;
        bool emuInFile = false;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '[' || line[0] == '#') continue;
            size_t eq = line.find('=');
            if (eq == std::string::npos) continue;

            std::string key = line.substr(0, eq);
            std::string val = line.substr(eq + 1);
            trim(key);
            trim(val);
            if (key.empty()) continue;

            // v40: 迁移判定必须先于 bools/ints 分派记录；emu_decrypt 是 BIND_BOOL，
            // 之前把它写在 ints 分支里导致 emuInFile 恒为 false，每次 Load 都把
            // decrypt_method 强制清 0（断点解密选 4 后重启不保持）。
            if (key == "decrypt_method") methodInFile = true;
            if (key == "emu_decrypt") emuInFile = true;

            auto bit = bools.find(key);
            if (bit != bools.end()) {
                if (val == "1" || val == "true" || val == "True" || val == "yes" || val == "YES")
                    *bit->second = true;
                else if (val == "0" || val == "false" || val == "False" || val == "no" || val == "NO")
                    *bit->second = false;
                else {
                    char* end = nullptr;
                    long n = std::strtol(val.c_str(), &end, 10);
                    if (end != val.c_str())
                        *bit->second = (n != 0);
                }
                continue;
            }
            auto iit = ints.find(key);
            if (iit != ints.end()) {
                char* end = nullptr;
                long n = std::strtol(val.c_str(), &end, 10);
                if (end != val.c_str()) {
                    *iit->second = static_cast<int>(n);
                }
                continue;
            }
            auto sit = strings.find(key);
            if (sit != strings.end()) {
                *sit->second = val;
                continue;
            }
            auto fit = floats.find(key);
            if (fit != floats.end()) {
                char* end = nullptr;
                float f = std::strtof(val.c_str(), &end);
                if (end != val.c_str())
                    *fit->second = f;
            }
        }
        if (config.item_price < 0)
            config.item_price = 0;
        else if (config.item_price > 10)
            config.item_price = 10;
        if (config.coordinate_mode < 0 || config.coordinate_mode > 2)
            config.coordinate_mode = 0;
        if (config.password_computer_distance < 0)
            config.password_computer_distance = 0;
        else if (config.password_computer_distance > 500)
            config.password_computer_distance = 500;
        if (config.aim_bone_priority < 0)
            config.aim_bone_priority = 0;
        else if (config.aim_bone_priority > 4)
            config.aim_bone_priority = 4;
        config.aim_target_priority =
            config.aim_target_priority == 1 ? 1 : 0;
        if (config.aim_range < 20)
            config.aim_range = 20;
        else if (config.aim_range > 500)
            config.aim_range = 500;
        if (config.aim_strength < 1)
            config.aim_strength = 1;
        else if (config.aim_strength > 100)
            config.aim_strength = 100;
        if (config.aim_prediction < 0)
            config.aim_prediction = 0;
        else if (config.aim_prediction > 100)
            config.aim_prediction = 100;
        if (config.aim_recoil < 0)
            config.aim_recoil = 0;
        else if (config.aim_recoil > 100)
            config.aim_recoil = 100;

        // enen 对齐新增字段 clamp
        if (config.avatar_size < 8)
            config.avatar_size = 8;
        else if (config.avatar_size > 96)
            config.avatar_size = 96;
        if (config.radar_nodes < 0)
            config.radar_nodes = 0;
        else if (config.radar_nodes > 4)
            config.radar_nodes = 4;
        if (config.map_position < 0)
            config.map_position = 0;
        else if (config.map_position > 4)
            config.map_position = 4;
        if (config.map_zoom < 25)
            config.map_zoom = 25;
        else if (config.map_zoom > 400)
            config.map_zoom = 400;
        if (config.coordinate_compensation < -200)
            config.coordinate_compensation = -200;
        else if (config.coordinate_compensation > 200)
            config.coordinate_compensation = 200;
        if (config.page_offset < -64)
            config.page_offset = -64;
        else if (config.page_offset > 64)
            config.page_offset = 64;
        if (config.touch_mode < 0)
            config.touch_mode = 0;
        else if (config.touch_mode > 2)
            config.touch_mode = 2;
        if (config.aim_bone_priority > 4)
            config.aim_bone_priority = 4;
        if (config.mouse_compensation < -50)
            config.mouse_compensation = -50;
        else if (config.mouse_compensation > 50)
            config.mouse_compensation = 50;
        if (config.unpack_packets < 0)
            config.unpack_packets = 0;
        if (config.unpack_coordinates < 0)
            config.unpack_coordinates = 0;
        if (config.room_id < 0)
            config.room_id = 0;
        else if (config.room_id > 9999)
            config.room_id = 9999;
        if (config.share_node < 0)
            config.share_node = 0;
        else if (config.share_node > 4)
            config.share_node = 4;
        if (config.decrypt_method < 0)
            config.decrypt_method = 0;
        else if (config.decrypt_method > 4)
            config.decrypt_method = 0;
        // 旧 ini 没有 decrypt_method 时，从两个旧开关反推单选值，避免丢配置
        if (!methodInFile) {
            if (config.udp_decrypt)
                config.decrypt_method = 2;
            else if (config.coordinate_decrypt)
                config.decrypt_method = 1;
            else
                config.decrypt_method = 0;
        }
        // 第一次带外部模拟解密的启动：一律先走「无解密」，由用户在解密页选方案，
        // 保存设置后 config_revision=1，之后才按用户选择持久化。
        if (!emuInFile || config.config_revision < 1)
        {
            config.decrypt_method = 0;
            config.config_revision = 1;
        }
        // 单选组 → 开关，保持旧字段语义一致（0 关 / 1 坐标 / 2 UDP / 3 外部模拟）
        config.coordinate_decrypt = (config.decrypt_method == 1);
        config.udp_decrypt = (config.decrypt_method == 2);
        config.emu_decrypt = (config.decrypt_method == 3);
        config.breakpoint_decrypt = (config.decrypt_method == 4);

        // QingQingliyuan DFM 移植字段 clamp
        if (config.dfm_run_mode < 0 || config.dfm_run_mode > 2)
            config.dfm_run_mode = 0;
        if (config.dfm_render_api < 0 || config.dfm_render_api > 2)
            config.dfm_render_api = 0;
        if (config.dfm_region < 0 || config.dfm_region > 4)
            config.dfm_region = 0;
        if (config.dfm_coord_priority < 0 || config.dfm_coord_priority > 3)
            config.dfm_coord_priority = 0;
        if (config.dfm_jump_threshold_cm < 10)
            config.dfm_jump_threshold_cm = 10;
        else if (config.dfm_jump_threshold_cm > 2000)
            config.dfm_jump_threshold_cm = 2000;
        if (config.dfm_hold_max_frames < 1)
            config.dfm_hold_max_frames = 1;
        else if (config.dfm_hold_max_frames > 120)
            config.dfm_hold_max_frames = 120;
        if (config.dfm_radar_port < 1024 || config.dfm_radar_port > 65535)
            config.dfm_radar_port = 8080;
        if (config.dfm_radar_host.empty())
            config.dfm_radar_host = "0.0.0.0";
    }

    bool Delete(const std::string& file) {
        std::lock_guard<std::mutex> lock(configMutex);
        return unlink((baseDir + file).c_str()) == 0;
    }
};

inline void loadConfig(const char* name = "") {
    ConfigSystem::Get().Load(name ? std::string(name) : std::string());
}

inline void saveConfig(const char* name = "") {
    ConfigSystem::Get().Save(name ? std::string(name) : std::string());
}

inline bool deleteConfig(const char* name) {
    return ConfigSystem::Get().Delete(name ? std::string(name) : std::string());
}
