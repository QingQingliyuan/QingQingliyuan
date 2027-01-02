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
    // v85: 显式「屏蔽队友」开关（默认开）。旧 teammate 字段语义是"显示队友"，保留兼容。
    bool block_teammate = true;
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
    float aim_bullet_speed = 60000.0f;
    float aim_prediction_factor = 1.0f;
    float aim_recoil_strength = 0.0f;
    bool model_miss_prevention = false;

    // 人物页
    bool health_bar = true;             // 血条
    bool health_ring = false;           // 圈圈血量
    bool avatar = false;                // 头像
    int avatar_size = 24;               // 头像大小
    bool identity = false;              // 身份

    // 物资页
    bool safe_box = true;               // 保险箱
    bool air_box = true;                // 航空箱
    bool loot_voucher = true;           // 物资券
    bool password_door = true;          // 密码门

    // 雷达页
    int radar_nodes = 1;                // 雷达节点
    int map_position = 0;               // 0小地图 1大地图 2右下大图 3右上大图 4左大图
    int map_zoom = 100;                 // 地图缩放 %
    bool icon_follow_avatar = false;    // 图标大小跟小地图头像走

    // 解密页
    int coordinate_compensation = 0;    // 坐标补偿
    bool coordinate_decrypt = false;    // 坐标解密（默认关，用户自己在解密页选择）
    bool udp_decrypt = false;           // UDP解密
    // v15: 内核抓包必须显式授权。默认关时管线不碰任何内核 ioctl/syscall，
    // 避免部分环境一开 UDP 就被游戏自保护直接重启。
    bool udp_kernel_allow = false;      // 允许内核抓包（可能触发游戏重启）
    bool decrypt_debug = false;         // 解密调试

    // 自瞄页
    int touch_mode = 0;                 // 0 触摸 1 触摸AimV2 2 陀螺仪

    // 总览页
    bool frame_unlock = false;          // 脱框时打开

    // ---- 解密方式（0=关闭 1=内存直读 2=UDP 3=外部模拟 4=断点解密 5=断点解密2） ----
    int decrypt_method = 0;             // 0 关闭 / 1 内存直读+候选校验 / 2 UDP / 3 外部模拟 / 4 断点解密 / 5 断点解密2（全量复刻） / 6 断点解密3（明文向量） / 7 TwT硬件断点（稳定通道）
    // UDP 优先：开启时先用 UDP 坐标，命中不到再回落内存直读；
    // 关闭时反过来，只用内存坐标并顺便把 UDP 样本与 actor 就近绑定。
    bool udp_priority = true;

    // ---- 外部模拟解密（Unicorn，自动定位 + dump，追加在末尾）----
    bool emu_decrypt = false;        // 总开关：开启后自动扫描桥对象并仿真
    bool emu_dump_shellcode = true;  // 首次定位成功后 dump 16MiB 窗口
    int config_revision = 0;         // 配置布局版本：<1 的旧 ini 首次加载强制解密关
    // v40: 断点解密（decrypt_method == 4）—— TwT 硬件执行断点 + 0xc220f8 数据流
    bool breakpoint_decrypt = false;
    // v41: 断点解密2（decrypt_method == 5）—— 全量复刻 libUE4+0x200beb60 decryptFn 入口/RET + 热探针
    bool breakpoint_decrypt_v2 = false;
    // v48: 断点解密3（decrypt_method == 6）—— A 方案：TwT 硬件执行断点挂在 libUE4+0x10451B58
    // （函数入口第一条 ldr q0,[x1]），入口处 x1 指向明文 FVector 源、x0 指向写入目标组件
    // （明文写 x0+0x168、handler 在 x0+0x174）；命中即采 x1 的三浮点，读失败/不可信时回退 sp+0xE0。
    bool breakpoint_vec = false;
    // v107: 外部模拟解密 = 动态取钥版（decrypt_method == 3，emu_decrypt），旧 BridgeLocator 版已删除；
    // 与断点解密3 之间无数据依赖（自带组件登记队列与结果表）。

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
    // v102: 渲染代理明文变换探测（诊断开关，默认关）。开启后在 Mesh 组件指针字段里扫描
    // 保存逐帧明文世界变换的代理对象，输出 proxy-probe 日志，用于校准加密实体的逐帧坐标来源。
    bool dfm_proxy_probe = false;

    // DFM 人物 / AI / 武器外观扩展
    bool dfm_boss_ai_highlight = true;  // Boss / 特殊兵种 AI 识别高亮
    bool dfm_weapon_appearance = false; // 武器外观托管入口 v2（UNSUPPORTED: 进程内换肤写入未接入）
    int dfm_player_max_distance = 500;  // 人物最大绘制距离 (m)
    float dfm_box_thickness = 1.0f;     // 方框与骨骼线宽 (px)
    float dfm_fov_scale = 1.0f;         // 投影视野校准倍率

    // DFM 坐标辅助 / 自瞄 / 触发 / HUD 扩展
    bool dfm_coord_assist = false;      // 坐标辅助瞄准（基于坐标解密/映射结果锁敌与引导）
    bool dfm_auto_trigger = false;      // 自动扳机（目标可见且在准星阈值内自动触发开火）
    int dfm_fire_btn_x = 0;             // 自动扳机开火点 X（0=自动右侧默认区）
    int dfm_fire_btn_y = 0;             // 自动扳机开火点 Y（0=自动右侧默认区）
    bool dfm_hud_button_view = false;   // HUD 开火/跳跃按键视图探测

    // DFM 物资 / 门卡 / 网页雷达 / 日志
    bool dfm_keycard = true;            // 门卡/高级门卡包显示过滤
    int dfm_loot_max_distance = 300;    // 物资/容器最大绘制距离 (m)
    int dfm_radar_range_m = 400;        // 小雷达半径对应游戏距离 (m)
    bool dfm_web_radar = false;         // WebRadar 局域网网页雷达开关
    std::string dfm_radar_host = "0.0.0.0"; // --radar-host 绑定地址
    int dfm_radar_port = 8080;          // 网页雷达监听端口
    bool dfm_radar_telemetry = true;    // X-DFM-Radar-View-Pitch / Elevation 上报
    int dfm_log_filter = 0;             // 日志区过滤：0全部 / 1警告错误 / 2坐标 / 3解密
    bool dfm_log_autoscroll = true;     // 日志区自动滚动到底部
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
        BIND_BOOL(block_teammate);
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

        BIND_BOOL(health_bar);
        BIND_BOOL(health_ring);
        BIND_BOOL(avatar);
        BIND_INT(avatar_size);
        BIND_BOOL(identity);
        BIND_BOOL(safe_box);
        BIND_BOOL(air_box);
        BIND_BOOL(loot_voucher);
        BIND_BOOL(password_door);
        BIND_INT(radar_nodes);
        BIND_INT(map_position);
        BIND_INT(map_zoom);
        BIND_BOOL(icon_follow_avatar);
        BIND_INT(coordinate_compensation);
        BIND_BOOL(coordinate_decrypt);
        BIND_BOOL(udp_decrypt);
        BIND_BOOL(decrypt_debug);
        BIND_INT(touch_mode);
        BIND_BOOL(frame_unlock);

        BIND_INT(decrypt_method);
        BIND_BOOL(udp_priority);
        BIND_BOOL(emu_decrypt);
        BIND_BOOL(emu_dump_shellcode);
        BIND_BOOL(breakpoint_decrypt);
        BIND_BOOL(breakpoint_decrypt_v2);
        BIND_BOOL(breakpoint_vec);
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
        BIND_BOOL(dfm_proxy_probe);

        BIND_BOOL(dfm_boss_ai_highlight);
        BIND_BOOL(dfm_weapon_appearance);
        BIND_INT(dfm_player_max_distance);
        BIND_FLOAT(dfm_box_thickness);
        BIND_FLOAT(dfm_fov_scale);
        BIND_BOOL(dfm_coord_assist);
        BIND_BOOL(dfm_auto_trigger);
        BIND_INT(dfm_fire_btn_x);
        BIND_INT(dfm_fire_btn_y);
        BIND_BOOL(dfm_hud_button_view);
        BIND_BOOL(dfm_keycard);
        BIND_INT(dfm_loot_max_distance);
        BIND_INT(dfm_radar_range_m);
        BIND_BOOL(dfm_web_radar);
        BIND_STRING(dfm_radar_host);
        BIND_INT(dfm_radar_port);
        BIND_BOOL(dfm_radar_telemetry);
        BIND_INT(dfm_log_filter);
        BIND_BOOL(dfm_log_autoscroll);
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
        bool blockTeammateInFile = false;
        bool teammateInFile = false;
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
            if (key == "block_teammate") blockTeammateInFile = true;
            if (key == "teammate") teammateInFile = true;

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
        if (config.touch_mode < 0)
            config.touch_mode = 0;
        else if (config.touch_mode > 2)
            config.touch_mode = 2;
        if (config.decrypt_method < 0)
            config.decrypt_method = 0;
        else if (config.decrypt_method == 1)
            config.decrypt_method = 0; // v107: 「坐标解密」只读明文、解不出加密坐标，已移除
        else if (config.decrypt_method == 4 || config.decrypt_method == 5)
            config.decrypt_method = 0; // v98: 断点解密1/2 已从主路删除，旧 ini 自动迁回“解密关”
        else if (config.decrypt_method == 7)
            config.decrypt_method = 6; // v103: 断点解密4 已移除，旧 ini 的 7 迁到断点解密3
        else if (config.decrypt_method == 8)
            config.decrypt_method = 3; // v107: v106 的动态取钥(8) 并入「外部模拟解密」(3)
        else if (config.decrypt_method > 6)
            config.decrypt_method = 0;
        if (config.decrypt_method != 6 && config.decrypt_method != 7 && methodInFile &&
            config.decrypt_method >= 4 && config.decrypt_method <= 5)
            config.decrypt_method = 0;
        // 旧 ini 没有 decrypt_method 时，从两个旧开关反推单选值，避免丢配置
        if (!methodInFile) {
            if (config.udp_decrypt)
                config.decrypt_method = 2;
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
        // 单选组 → 开关（v107: 只保留 0 关 / 2 UDP / 3 外部模拟(动态取钥) / 6 断点解密3；各方式互不借数据）
        config.coordinate_decrypt = false; // v107: 「坐标解密」已移除，字段仅为旧 ini 兼容
        config.udp_decrypt = (config.decrypt_method == 2);
        config.emu_decrypt = (config.decrypt_method == 3);
        config.breakpoint_decrypt = false;
        config.breakpoint_decrypt_v2 = false;
        config.breakpoint_vec = (config.decrypt_method == 6);

        // QingQingliyuan DFM 移植字段 clamp
        if (config.dfm_run_mode < 0 || config.dfm_run_mode > 2)
            config.dfm_run_mode = 0;
        if (config.dfm_render_api < 0 || config.dfm_render_api > 2)
            config.dfm_render_api = 0;
        if (config.dfm_region < 0 || config.dfm_region > 4)
            config.dfm_region = 0;
        if (config.dfm_coord_priority < 0 || config.dfm_coord_priority > 3)
            config.dfm_coord_priority = 0;
        if (config.dfm_coord_priority > 2)
            config.dfm_coord_priority = 0; // v108: 「仅解释器」优先级随 DFM 坐标解释器开关一起下架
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
        if (config.dfm_player_max_distance < 50)
            config.dfm_player_max_distance = 50;
        else if (config.dfm_player_max_distance > 1000)
            config.dfm_player_max_distance = 1000;
        if (config.dfm_box_thickness < 1.0f)
            config.dfm_box_thickness = 1.0f;
        else if (config.dfm_box_thickness > 4.0f)
            config.dfm_box_thickness = 4.0f;
        if (config.dfm_fov_scale < 0.50f)
            config.dfm_fov_scale = 0.50f;
        else if (config.dfm_fov_scale > 2.00f)
            config.dfm_fov_scale = 2.00f;
        if (config.dfm_loot_max_distance < 20)
            config.dfm_loot_max_distance = 20;
        else if (config.dfm_loot_max_distance > 500)
            config.dfm_loot_max_distance = 500;
        if (config.dfm_radar_range_m < 100)
            config.dfm_radar_range_m = 100;
        else if (config.dfm_radar_range_m > 800)
            config.dfm_radar_range_m = 800;
        if (config.dfm_fire_btn_x < 0)
            config.dfm_fire_btn_x = 0;
        if (config.dfm_fire_btn_y < 0)
            config.dfm_fire_btn_y = 0;
        if (config.dfm_log_filter < 0 || config.dfm_log_filter > 3)
            config.dfm_log_filter = 0;
        // v85: 旧配置只有"显示队友"开关。若它被显式打开而新键还不存在，迁移为不屏蔽队友。
        if (!blockTeammateInFile && teammateInFile && config.teammate)
            config.block_teammate = false;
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
