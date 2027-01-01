#include "draw.h"

#include "Android_draw/Offsets.h"
#include "dfm_esp_runtime.h"
#include "dfm_loot_esp.h"
#include "dfm_player_esp.h"
#include "driver/driver.h"
#include "decrypt/udp_pipeline.h"
#include "emu/emu_log.h"
#include "world_locator.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <cstdlib>
#include <thread>

namespace
{

constexpr const char *kGamePackageCn = "com.tencent.tmgp.dfm";
constexpr const char *kGamePackageGlobal = "com.proxima.dfm";
constexpr const char *kGamePackageTw = "com.garena.game.dfm";
constexpr const char *kGamePackageVn = "com.vng.dfm";
constexpr const char *kGamePackageVnAlt = "com.garena.game.dfmvn";

char g_activePackage[64] = "com.tencent.tmgp.dfm";
int g_detectedRegion = 0; // 0=未识别 1=cn 2=global 3=tw 4=vn

constexpr std::uintptr_t kMinGamePointer = 0x0000001000000000ULL;
constexpr std::uintptr_t kMaxGamePointer = 0x0000FFFFFFFFFFFFULL;

bool IsGamePointer(std::uintptr_t value)
{
    return value >= kMinGamePointer &&
           value <= kMaxGamePointer;
}

bool IsDecimalName(const char *name)
{
    if (!name || *name == '\0')
        return false;
    for (const char *cursor = name; *cursor != '\0'; ++cursor)
    {
        if (*cursor < '0' || *cursor > '9')
            return false;
    }
    return true;
}

bool ReadProcCmdline(pid_t pid, char *out, std::size_t outSize)
{
    if (!out || outSize == 0)
        return false;
    char path[64]{};
    std::snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    FILE *file = std::fopen(path, "rb");
    if (!file)
        return false;

    const std::size_t length =
        std::fread(out, 1, outSize - 1, file);
    std::fclose(file);
    out[length] = '\0';
    return length > 0;
}

int MatchDfmPackageRegion(const char *cmdline, int desiredRegion)
{
    if (!cmdline || cmdline[0] == '\0')
        return 0;
    const auto matchesRegion = [&](int region) -> bool {
        switch (region)
        {
        case 1: return std::strcmp(cmdline, kGamePackageCn) == 0;
        case 2: return std::strcmp(cmdline, kGamePackageGlobal) == 0;
        case 3: return std::strcmp(cmdline, kGamePackageTw) == 0;
        case 4: return std::strcmp(cmdline, kGamePackageVn) == 0 ||
                       std::strcmp(cmdline, kGamePackageVnAlt) == 0;
        default: return false;
        }
    };
    if (desiredRegion >= 1 && desiredRegion <= 4)
        return matchesRegion(desiredRegion) ? desiredRegion : 0;
    for (int r = 1; r <= 4; ++r)
    {
        if (matchesRegion(r))
            return r;
    }
    return 0;
}

const char *RegionPrimaryPackage(int region)
{
    switch (region)
    {
    case 2: return kGamePackageGlobal;
    case 3: return kGamePackageTw;
    case 4: return kGamePackageVn;
    case 1:
    default:
        return kGamePackageCn;
    }
}

bool HasExactCmdline(pid_t pid, const char *expected)
{
    char command[256]{};
    if (!ReadProcCmdline(pid, command, sizeof(command)))
        return false;
    return std::strcmp(command, expected) == 0;
}

pid_t FindGameProcessWithUe4(std::uintptr_t &ue4,
                             std::uintptr_t &tersafe)
{
    ue4 = 0;
    tersafe = 0;
    if (!driver)
        return 0;

    DIR *directory = ::opendir("/proc");
    if (!directory)
        return 0;

    pid_t selected = 0;
    std::uintptr_t selectedUe4 = 0;
    std::uintptr_t selectedTersafe = 0;
    int selectedRegion = 0;
    char selectedPkg[64]{};
    char cmdline[256]{};

    while (dirent *entry = ::readdir(directory))
    {
        if (!IsDecimalName(entry->d_name))
            continue;
        const pid_t candidate =
            static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
        if (candidate <= 0 || !ReadProcCmdline(candidate, cmdline, sizeof(cmdline)))
            continue;
        const int matchedRegion = MatchDfmPackageRegion(cmdline, config.dfm_region);
        if (matchedRegion == 0)
            continue;

        const std::uintptr_t candidateUe4 =
            driver->get_module_base_process(candidate, "libUE4.so");
        if (!IsGamePointer(candidateUe4))
            continue;

        const std::uintptr_t candidateTersafe =
            driver->get_module_base_process(candidate, "libtersafe.so");
        if (selected == 0 || candidate > selected)
        {
            selected = candidate;
            selectedUe4 = candidateUe4;
            selectedTersafe = candidateTersafe;
            selectedRegion = matchedRegion;
            std::snprintf(selectedPkg, sizeof(selectedPkg), "%s", cmdline);
        }
    }
    ::closedir(directory);

    if (selected > 0)
    {
        g_detectedRegion = selectedRegion;
        std::snprintf(g_activePackage, sizeof(g_activePackage), "%s", selectedPkg);
    }
    else
    {
        g_detectedRegion = config.dfm_region;
        std::snprintf(g_activePackage, sizeof(g_activePackage), "%s",
                      RegionPrimaryPackage(config.dfm_region));
    }

    ue4 = selectedUe4;
    tersafe = selectedTersafe;
    return selected;
}

} // namespace

pid_t game_pid = 0;
uintptr_t libUE4 = 0;
uintptr_t libtersafe = 0;
uintptr_t GName = 0;
Config config;

namespace
{
char g_gameStatus[160] = "尚未探测游戏";

void SetGameStatus(const char *status)
{
    if (!status)
        status = "unknown";
    std::snprintf(
        g_gameStatus,
        sizeof(g_gameStatus),
        "%s",
        status);
}

// ---- GWorld 自扫描：偏移失效时后台扫 libUE4 的全局槽，找到后写盘复用 ----
std::atomic<uintptr_t> g_worldScanOffset{0};
std::atomic<bool> g_worldScanRunning{false};
std::atomic<long long> g_worldScanLastMs{0};
// ---- 本赛季：GWorld 无静态偏移，用 FUObjectArray 枚举直接拿 UWorld* ----
std::atomic<uintptr_t> g_worldDirect{0};
std::atomic<bool> g_objectsScanRunning{false};
std::atomic<long long> g_objectsScanLastMs{0};
std::atomic<long long> g_worldValidateMs{0};
std::atomic<bool> g_worldValidating{false};
std::atomic<uint64_t> g_gameSessionGen{1};
std::atomic<int> g_worldSlotFailStreak{0};
// v60: GWorld 自愈。v59 现场：对局结算时旧 world 的 Actor 链被清空，校验线程
// 一次失败就作废 g_worldDirect 并触发 GObjects 枚举；枚举里只剩这个已死的
// world（structural=1 live=0 dead=1），回退的槽扫描也全部校验失败。此后
// game_world() 看到 world==0 直接 return 0，再没有任何路径重新发起定位，
// 于是一直停在 world=0x0 不绘制（loop 里的 actors/drawn 还是上一帧的陈旧统计）。
// 这里补两件事：① 校验连续失败 kWorldFailDebounce 次才作废（去抖）；
// ② world==0 期间由 game_world() 驱动后台周期重试，直到重新拿到活 world。
std::atomic<int> g_worldFailStreak{0};
std::atomic<unsigned> g_recoverAttempt{0};
std::atomic<long long> g_lastRecoverScheduleMs{0};
constexpr long long kWorldRecoverIntervalMs = 3000;
constexpr int kWorldFailDebounce = 2;
constexpr unsigned kWorldScanEscalateEvery = 5;

long long SteadyNowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

const char *const kWorldOffsetFiles[] = {
    "/sdcard/QingQingliyuan_gworld.txt",
    "/data/adb/AXIOM/config/qingqingliyuan_gworld.txt",
};

void LoadWorldOffsetOverride()
{
    static bool loaded = false;
    if (loaded)
        return;
    loaded = true;

    for (const char *path : kWorldOffsetFiles)
    {
        FILE *file = std::fopen(path, "r");
        if (!file)
            continue;
        char text[64]{};
        const size_t n = std::fread(text, 1, sizeof(text) - 1, file);
        std::fclose(file);
        text[n] = '\0';
        char *end = nullptr;
        const unsigned long long value = std::strtoull(text, &end, 0);
        if (end == text || value < 0x100000ULL || value > 0x10000000ULL)
        {
            EMU_LOGW("GWorld 偏移文件 %s 内容无效: \"%s\"", path, text);
            continue;
        }
        Offset::Module::GWorld = static_cast<uintptr_t>(value);
        EMU_LOGI("GWorld 偏移载入: 0x%llX (from %s)",
                 static_cast<unsigned long long>(Offset::Module::GWorld), path);
        return;
    }
}

void SaveWorldOffsetOverride(uintptr_t offset)
{
    for (const char *path : kWorldOffsetFiles)
    {
        FILE *file = std::fopen(path, "w");
        if (!file)
            continue;
        std::fprintf(file, "0x%llX\n", static_cast<unsigned long long>(offset));
        std::fclose(file);
        EMU_LOGI("GWorld 偏移已保存: %s", path);
        return;
    }
    EMU_LOGW("GWorld 偏移保存失败：两个路径都不可写");
}

void ClearWorldOffsetOverride(const char *reason)
{
    for (const char *path : kWorldOffsetFiles)
        std::remove(path);
    Offset::Module::GWorld = 0;
    g_worldScanOffset.store(0);
    g_worldSlotFailStreak.store(0);
    EMU_LOGW("清除无效 GWorld 缓存并重新定位（%s）", reason);
}

void StartWorldScan(pid_t pid, uintptr_t ue4)
{
    if (g_worldScanRunning.exchange(true))
        return;

    EMU_LOGI("GWorld 自扫描启动: pid=%d libUE4=0x%llX（后台线程）",
             static_cast<int>(pid),
             static_cast<unsigned long long>(ue4));

    const uint64_t sessionGen = g_gameSessionGen.load(std::memory_order_acquire);
    std::thread worker([pid, ue4, sessionGen]() {
        qingqingliyuan::WorldSlot hits[8]{};
        uintptr_t moduleEnd = 0;
        char detail[512]{};
        const int count = qingqingliyuan::FindGWorldSlots(pid, ue4, hits, 8, &moduleEnd,
                                                detail, sizeof(detail), &g_worldDirect);
        if (g_gameSessionGen.load(std::memory_order_acquire) != sessionGen)
        {
            g_worldScanLastMs.store(SteadyNowMs());
            g_worldScanRunning.store(false);
            return;
        }
        if (count > 0)
        {
            EMU_LOGI("world-scan HIT: %s", detail);
            int applied = 0;
            for (int i = 0; i < count; ++i)
            {
                char check[256]{};
                if (!qingqingliyuan::ValidateWorld(pid, hits[i].world, ue4,
                                         ue4 + 0x40000000ULL,
                                         check, sizeof(check)))
                {
                    EMU_LOGW("world-scan 候选 #%d 校验失败 slot=+0x%llX "
                             "world=0x%llX: %s",
                             i,
                             static_cast<unsigned long long>(hits[i].slot - ue4),
                             static_cast<unsigned long long>(hits[i].world),
                             check);
                    continue;
                }
                const uintptr_t offset = hits[i].slot - ue4;
                g_worldScanOffset.store(offset);
                SaveWorldOffsetOverride(offset);
                EMU_LOGI("world-scan apply: GWorld=0x%llX slot=0x%llX "
                         "world=0x%llX plOff=0x%X ownOff=0x%X score=%d | %s",
                         static_cast<unsigned long long>(offset),
                         static_cast<unsigned long long>(hits[i].slot),
                         static_cast<unsigned long long>(hits[i].world),
                         hits[i].levelOffset,
                         hits[i].ownerOffset,
                         hits[i].score,
                         check);
                g_worldDirect.store(hits[i].world);
                g_worldValidateMs.store(SteadyNowMs());
                g_worldFailStreak.store(0);
                g_recoverAttempt.store(0);
                g_lastRecoverScheduleMs.store(SteadyNowMs());
                ++applied;
                break;
            }
            if (applied == 0)
                EMU_LOGW("world-scan: 所有候选都没通过校验（不写缓存）");
        }
        else
        {
            EMU_LOGW("world-scan MISS: %s", detail);
        }
        g_worldScanLastMs.store(SteadyNowMs());
        g_worldScanRunning.store(false);
    });
    worker.detach();
}

bool StartObjectsScan(pid_t pid, uintptr_t ue4)
{
    if (g_objectsScanRunning.exchange(true))
        return false;

    const uintptr_t arrayOffset = Offset::Module::GUObject;
    const uint64_t sessionGen = g_gameSessionGen.load(std::memory_order_acquire);
    const unsigned attempt = g_recoverAttempt.fetch_add(1) + 1;
    EMU_LOGI("GObjects 枚举启动(第 %u 轮): pid=%d libUE4=0x%llX UObjectArray=0x%llX（后台线程）",
             attempt,
             static_cast<int>(pid),
             static_cast<unsigned long long>(ue4),
             static_cast<unsigned long long>(arrayOffset));

    std::thread worker([pid, ue4, arrayOffset, sessionGen, attempt]() {
        char detail[512]{};
        uintptr_t world = 0;
        if (arrayOffset != 0)
        {
            world = qingqingliyuan::FindWorldViaObjects(pid, ue4, ue4 + 0x40000000ULL,
                                              arrayOffset, detail, sizeof(detail));
        }
        else
        {
            std::snprintf(detail, sizeof(detail), "UObjectArray 偏移为 0");
        }

        if (g_gameSessionGen.load(std::memory_order_acquire) != sessionGen)
        {
            g_objectsScanLastMs.store(SteadyNowMs());
            g_objectsScanRunning.store(false);
            return;
        }

        char check[256]{};
        if (world != 0 &&
            qingqingliyuan::ValidateWorld(pid, world, ue4, ue4 + 0x40000000ULL,
                                check, sizeof(check)))
        {
            EMU_LOGI("objects-scan HIT: %s | %s", detail, check);
            if (g_gameSessionGen.load(std::memory_order_acquire) == sessionGen)
            {
                g_worldDirect.store(world);
                g_worldValidateMs.store(SteadyNowMs());
                g_worldFailStreak.store(0);
                g_recoverAttempt.store(0);
                g_lastRecoverScheduleMs.store(SteadyNowMs());
                EMU_LOGI("world 重新定位成功: world=0x%llX（第 %u 轮 GObjects 枚举）",
                         static_cast<unsigned long long>(world), attempt);
            }
        }
        else
        {
            if (world != 0)
                EMU_LOGW("objects-scan 命中但校验失败 world=0x%llX: %s",
                         static_cast<unsigned long long>(world), check);
            else
                EMU_LOGW("objects-scan MISS: %s", detail);
            // v13/v30：GObjects 没找到活 World 时，显式传入 pid/ue4/namePool 反查一次
            // （修复冷启动 init_game 尚未写入全局 game_pid/libUE4/GName 时永远报未就绪的 bug）。
            char recoverDetail[256]{};
            const uintptr_t recovered =
                DFMEspRuntime::RecoverWorldViaObjects(
                    pid, ue4, ue4 + Offset::Module::GName,
                    recoverDetail, sizeof(recoverDetail));
            if (g_gameSessionGen.load(std::memory_order_acquire) != sessionGen)
            {
                g_objectsScanLastMs.store(SteadyNowMs());
                g_objectsScanRunning.store(false);
                return;
            }
            char recoverCheck[192]{};
            if (recovered != 0 &&
                qingqingliyuan::ValidateWorld(pid, recovered, ue4, ue4 + 0x40000000ULL,
                                    recoverCheck, sizeof(recoverCheck)))
            {
                EMU_LOGI("objects-scan HIT(recover): %s | %s",
                         recoverDetail, recoverCheck);
                set_game_world(recovered);
            }
            else
            {
                EMU_LOGW("objects-scan recover MISS（第 %u 轮）: %s", attempt, recoverDetail);
                // GObjects 失败 -> 退到模块全局槽扫描（不依赖任何静态偏移）。
                // v60: 槽扫描要扫 libUE4 全部 rw 页，只在第 1/6/11… 轮升级执行；
                // 其余轮次只做 GObjects 枚举，由 game_world() 每 3s 驱动重试。
                if ((attempt % kWorldScanEscalateEvery) == 1)
                    StartWorldScan(pid, ue4);
            }
        }
        g_objectsScanLastMs.store(SteadyNowMs());
        g_objectsScanRunning.store(false);
    });
    worker.detach();
    return true;
}
}

// v28: 渲染线程发现当前 world 解析不到 LocalPlayer 时，只提交后台重扫。
// StartObjectsScan 自带 exchange 去重并在成功后发布 g_worldDirect；其失败
// 回退也会在后台完成，调用者不等待任何驱动枚举。
bool request_objects_rescan()
{
    if (game_pid <= 0 || libUE4 == 0 || Offset::Module::GUObject == 0)
        return false;
    if (g_objectsScanRunning.load())
        return false;
    const long long lastScanMs = g_objectsScanLastMs.load();
    if (lastScanMs > 0 && SteadyNowMs() - lastScanMs < 10000)
        return false;
    return StartObjectsScan(game_pid, libUE4);
}

// v60: world==0 时的周期重试（后台扫描在途时跳过；成功后 game_world() 不再调用）。
// 首次由校验失败路径立即触发，之后每 kWorldRecoverIntervalMs 重试一轮 GObjects 枚举；
// 槽扫描只在特定轮次升级执行（见 StartObjectsScan）。
void MaybeScheduleWorldRecovery()
{
    if (game_pid <= 0 || libUE4 == 0 || Offset::Module::GUObject == 0)
        return;
    if (g_objectsScanRunning.load() || g_worldScanRunning.load())
        return;
    const long long now = SteadyNowMs();
    const long long last = g_lastRecoverScheduleMs.load();
    if (last > 0 && now - last < kWorldRecoverIntervalMs)
        return;
    g_lastRecoverScheduleMs.store(now);
    EMU_LOGI("world 重试定位: 第 %u 轮（world=0，重新发起 GObjects 枚举）",
             g_recoverAttempt.load() + 1);
    StartObjectsScan(game_pid, libUE4);
}

uintptr_t game_world()
{
    if (game_pid <= 0)
        return g_worldDirect.load();

    const uintptr_t world = g_worldDirect.load();
    if (world == 0)
    {
        // v60: 作废后必须自己重新发起定位，不能只依赖一次性触发。
        MaybeScheduleWorldRecovery();
        return 0;
    }
    // 有活 world：把重试计数清零，下次失效重新从第 1 轮开始。
    if (g_recoverAttempt.load(std::memory_order_relaxed) != 0)
        g_recoverAttempt.store(0, std::memory_order_relaxed);
    if (g_lastRecoverScheduleMs.load(std::memory_order_relaxed) != 0)
        g_lastRecoverScheduleMs.store(0, std::memory_order_relaxed);

    const long long now = SteadyNowMs();
    if (now - g_worldValidateMs.load() < 1000)
        return world;

    // v29/v30: 校验下沉到后台线程，并绑定 g_gameSessionGen 防止进程切换后旧线程误作废或用旧 PID 重扫
    if (!g_worldValidating.exchange(true))
    {
        const pid_t pid = game_pid;
        const uintptr_t ue4 = libUE4;
        const uint64_t sessionGen = g_gameSessionGen.load(std::memory_order_acquire);
        std::thread([pid, ue4, world, sessionGen]() {
            char detail[256]{};
            const bool ok = qingqingliyuan::ValidateWorld(
                pid, world, ue4, ue4 + 0x40000000ULL, detail, sizeof(detail));
            const long long doneMs = SteadyNowMs();
            if (g_gameSessionGen.load(std::memory_order_acquire) == sessionGen)
            {
                if (ok)
                {
                    g_worldFailStreak.store(0);
                    if (g_worldDirect.load() == world)
                        g_worldValidateMs.store(doneMs);
                }
                else if (g_worldDirect.load() == world)
                {
                    // v60: 切图/结算瞬间 Actor 链可能短暂为空，先连续失败
                    // kWorldFailDebounce 次再作废，避免一次瞬时抖动扔掉可用 world。
                    const int streak = g_worldFailStreak.fetch_add(1) + 1;
                    g_worldValidateMs.store(doneMs); // 节流：下次校验至少 1s 后
                    if (streak < kWorldFailDebounce)
                    {
                        EMU_LOGW("game_world(后台) 校验失败(第 %d/%d 次)，暂保留: %s",
                                 streak, kWorldFailDebounce, detail);
                    }
                    else
                    {
                        uintptr_t expected = world;
                        if (g_worldDirect.compare_exchange_strong(expected, 0))
                        {
                            g_worldFailStreak.store(0);
                            g_recoverAttempt.store(0);
                            g_lastRecoverScheduleMs.store(doneMs);
                            EMU_LOGW("game_world(后台) 连续 %d 次校验失败，作废指针: %s",
                                     streak, detail);
                            if (!g_objectsScanRunning.load() && !g_worldScanRunning.load())
                            {
                                EMU_LOGI("game_world 失效，触发后台重扫");
                                StartObjectsScan(pid, ue4);
                            }
                        }
                    }
                }
            }
            g_worldValidating.store(false);
        }).detach();
    }
    return world;
}

// v13：后台反查（GObjects -> Actor.Outer -> ULevel -> OwningWorld）命中后写回，
// 并重置冷却计时，避免同一个 World 立刻再触发一次扫描。
void set_game_world(uintptr_t world)
{
    g_worldDirect.store(world);
    g_worldValidateMs.store(SteadyNowMs());
    g_objectsScanLastMs.store(SteadyNowMs());
    g_worldSlotFailStreak.store(0);
    g_worldFailStreak.store(0);
    g_recoverAttempt.store(0);
    g_lastRecoverScheduleMs.store(0);
}

void init_game()
{
    LoadWorldOffsetOverride();

    DFMEspRuntime::Reset();
    DFMPlayerEsp::Reset();

    const pid_t prevPid = game_pid;
    const uintptr_t prevUe4 = libUE4;
    game_pid = 0;
    libUE4 = 0;
    libtersafe = 0;
    GName = 0;

    SetGameStatus("开始探测游戏");

    if (!driver)
    {
        SetGameStatus("driver为空");
        return;
    }

    const char *const backend = driver->backend_name();
    EMU_LOGI("init_game: backend=%s gen=%u dfm=%s twt=%s",
             backend,
             driver->backend_generation(),
             driver->dfm_status_summary(),
             driver->twt_status_summary());

    std::uintptr_t ue4 = 0;
    std::uintptr_t tersafe = 0;
    pid_t pid = FindGameProcessWithUe4(ue4, tersafe);
    if (pid <= 0)
    {
        /* Keep the original driver lookup as a fallback for restricted /proc. */
        const char *fallbackPkg = RegionPrimaryPackage(config.dfm_region);
        pid = driver->get_pid(fallbackPkg);
        if (pid > 0)
        {
            std::snprintf(g_activePackage, sizeof(g_activePackage), "%s", fallbackPkg);
            g_detectedRegion = config.dfm_region != 0 ? config.dfm_region : 1;
            ue4 = driver->get_module_base_process(pid, "libUE4.so");
            tersafe =
                driver->get_module_base_process(pid, "libtersafe.so");
        }
    }
    if (pid <= 0)
    {
        std::snprintf(
            g_gameStatus,
            sizeof(g_gameStatus),
            "未找到 DFM 进程（%s | %s）",
            active_region_slug(),
            backend);
        EMU_LOGW("init_game FAIL: 无法识别当前 DFM 区服或未启动 (%s, backend=%s)",
                 g_activePackage, backend);
        return;
    }

    EMU_LOGI("init_game: pid=%d libUE4=0x%llX libtersafe=0x%llX",
             static_cast<int>(pid),
             static_cast<unsigned long long>(ue4),
             static_cast<unsigned long long>(tersafe));

    if (!IsGamePointer(ue4))
    {
        SetGameStatus("libUE4基址无效");
        EMU_LOGW("init_game FAIL: libUE4 基址无效 0x%llX (pid=%d backend=%s)",
                 static_cast<unsigned long long>(ue4),
                 static_cast<int>(pid),
                 backend);
        return;
    }

    // read_process 已经带目标 PID，不依赖当前 initialize 状态；
    // 这里同时初始化默认读写路径，兼容旧版 Paradise 驱动实现。
    driver->initialize(pid);

    // v30: 仅当目标进程/基址确实变化时才递增会话代数并作废旧 world，
    // 避免 init_game() 周期性重试等待后台扫描时误取消正在进行中的同类扫描。
    if (prevPid != 0 && (prevPid != pid || prevUe4 != ue4))
    {
        g_gameSessionGen.fetch_add(1, std::memory_order_acq_rel);
        g_worldDirect.store(0);
    }

    const uintptr_t scannedOffset = g_worldScanOffset.load();
    if (scannedOffset != 0 && Offset::Module::GWorld != scannedOffset)
    {
        Offset::Module::GWorld = scannedOffset;
        EMU_LOGI("应用自扫描 GWorld 偏移: 0x%llX",
                 static_cast<unsigned long long>(scannedOffset));
    }

    // 本赛季 GWorld 无静态偏移，World 解析优先级：
    //   1) 已知/缓存 GWorld 槽（磁盘缓存 QingQingliyuan_gworld.txt 或 SDK 给出偏移时）
    //   2) FUObjectArray 枚举直接拿到的 UWorld*（g_worldDirect）
    //   3) 后台：GObjects 枚举 -> 失败再退模块全局槽扫描（都不依赖静态偏移）
    uintptr_t world = 0;
    char worldDetail[256]{};

    if (Offset::Module::GWorld != 0)
    {
        bool worldRead = driver->read_process(
            pid,
            ue4 + Offset::Module::GWorld,
            &world,
            sizeof(world));
        if (worldRead && IsGamePointer(world) &&
            qingqingliyuan::ValidateWorld(pid, world, ue4, ue4 + 0x40000000ULL,
                                worldDetail, sizeof(worldDetail)))
        {
            EMU_LOGI("GWorld 槽命中: off=0x%llX %s",
                     static_cast<unsigned long long>(Offset::Module::GWorld),
                     worldDetail);
            g_worldSlotFailStreak.store(0);
            g_worldDirect.store(world);
            g_worldValidateMs.store(SteadyNowMs());
        }
        else
        {
            EMU_LOGW("GWorld 槽未通过: off=0x%llX read=%d world=0x%llX %s",
                     static_cast<unsigned long long>(Offset::Module::GWorld),
                     worldRead ? 1 : 0,
                     static_cast<unsigned long long>(world),
                     worldDetail);
            world = 0;
            if (g_worldSlotFailStreak.fetch_add(1) + 1 >= 3)
                ClearWorldOffsetOverride("连续 3 次槽校验失败");
        }
    }

    if (world == 0)
    {
        const uintptr_t direct = g_worldDirect.load();
        if (direct != 0)
        {
            if (qingqingliyuan::ValidateWorld(pid, direct, ue4, ue4 + 0x40000000ULL,
                                    worldDetail, sizeof(worldDetail)))
            {
                world = direct;
                EMU_LOGI("GObjects World 命中: %s", worldDetail);
            }
            else
            {
                EMU_LOGW("GObjects World 已失效: %s", worldDetail);
                g_worldDirect.store(0);
            }
        }
    }

    if (world == 0)
    {
        std::snprintf(g_gameStatus,
                      sizeof(g_gameStatus),
                      "正在定位 World（GObjects 枚举 / 槽扫描）");
        EMU_LOGW("init_game: World 未就绪 (pid=%d base=0x%llX GNameOff=0x%llX "
                 "UObjectArray=0x%llX backend=%s)",
                 static_cast<int>(pid),
                 static_cast<unsigned long long>(ue4),
                 static_cast<unsigned long long>(Offset::Module::GName),
                 static_cast<unsigned long long>(Offset::Module::GUObject),
                 backend);

        char nameCheck[256]{};
        const bool gnamesOk = qingqingliyuan::ValidateGNames(
            pid, ue4 + Offset::Module::GName, nameCheck, sizeof(nameCheck));
        EMU_LOGW("globals: GNames(0x%llX) %s -> %s; FUObjectArray(0x%llX)",
                 static_cast<unsigned long long>(ue4 + Offset::Module::GName),
                 gnamesOk ? "OK" : "BAD",
                 nameCheck,
                 static_cast<unsigned long long>(ue4 + Offset::Module::GUObject));

        const long long now = SteadyNowMs();
        if (!g_objectsScanRunning.load() &&
            now - g_objectsScanLastMs.load() >= 4000)
        {
            StartObjectsScan(pid, ue4);
        }
        else if (!g_objectsScanRunning.load() &&
                 !g_worldScanRunning.load() &&
                 now - g_worldScanLastMs.load() >= 30000)
        {
            StartWorldScan(pid, ue4);
        }
        return;
    }

    game_pid = pid;
    libUE4 = ue4;
    libtersafe = tersafe;
    GName = libUE4 + Offset::Module::GName;
    char nameCheck[256]{};
    const bool gnamesOk = qingqingliyuan::ValidateGNames(
        pid, GName, nameCheck, sizeof(nameCheck));
    EMU_LOGI("init_game OK: pid=%d world=0x%llX GName=0x%llX(%s) backend=%s",
             static_cast<int>(pid),
             static_cast<unsigned long long>(world),
             static_cast<unsigned long long>(GName),
             gnamesOk ? nameCheck : "BAD",
             backend);
    if (IsGamePointer(libtersafe))
        std::snprintf(
            g_gameStatus,
            sizeof(g_gameStatus),
            "游戏已连接（%s），模块已找到",
            backend);
    else
        std::snprintf(
            g_gameStatus,
            sizeof(g_gameStatus),
            "游戏已连接（%s），模块不全（ESP初始化）",
            backend);
}

bool validate_game_target()
{
    if (!driver ||
        game_pid <= 0 ||
        libUE4 == 0 ||
        GName == 0)
    {
        return false;
    }

    int alive = 0;
    if (!driver->is_process_alive(game_pid, &alive) || alive == 0)
        return false;

    if (!HasExactCmdline(game_pid, g_activePackage))
        return false;

    const uintptr_t currentUe4 =
        driver->get_module_base_process(game_pid, "libUE4.so");
    const uintptr_t currentTersafe =
        driver->get_module_base_process(game_pid, "libtersafe.so");
    if (currentUe4 != libUE4 ||
        (libtersafe != 0 && currentTersafe != libtersafe))
        return false;

    driver->initialize(game_pid);
    return true;
}

const char *game_runtime_status()
{
    return g_gameStatus;
}

void refresh_game_backend_status()
{
    if (!driver || game_pid <= 0 || libUE4 == 0 || GName == 0)
        return;
    const char *const backend = driver->backend_name();
    if (IsGamePointer(libtersafe))
        std::snprintf(
            g_gameStatus,
            sizeof(g_gameStatus),
            "游戏已连接（%s），模块已找到",
            backend);
    else
        std::snprintf(
            g_gameStatus,
            sizeof(g_gameStatus),
            "游戏已连接（%s），模块不全（ESP初始化）",
            backend);
}

const char *active_region_label()
{
    const int r = g_detectedRegion != 0 ? g_detectedRegion : config.dfm_region;
    switch (r)
    {
    case 1: return "三角洲行动国服 (DFM: China)";
    case 2: return "三角洲行动国际 (DFM: Global)";
    case 3: return "三角洲行动台湾 (DFM: Taiwan)";
    case 4: return "三角洲行动越南 (DFM: Vietnam)";
    default: return "自动识别 (DFM)";
    }
}

const char *active_region_slug()
{
    const int r = g_detectedRegion != 0 ? g_detectedRegion : config.dfm_region;
    switch (r)
    {
    case 1: return "dfm-cn";
    case 2: return "dfm-global";
    case 3: return "dfm-tw";
    case 4: return "dfm-vn";
    default: return "dfm-auto";
    }
}

void DrawPlayer(ImDrawList *draw)
{
    if (!draw || !driver || game_pid <= 0 || libUE4 == 0 || GName == 0)
        return;

    // UDP 解密（大肥鱼粥 4.9 方式）：开启时每帧推进一次抓包/解密管线。
    // 与内存直读并存，互不影响；关闭时只在仍运行时停一次。
    {
        qingqingliyuan::udp::Pipeline &udp = qingqingliyuan::udp::SharedPipeline();
        if (config.udp_decrypt)
            udp.Tick(game_pid, config.udp_backend, config.udp_kernel_allow);
        else if (udp.Running())
            udp.Stop();
    }

    DFMPlayerEsp::Draw(draw);
}

void DrawLoot(ImDrawList *draw)
{
    if (!draw || !driver || game_pid <= 0 || libUE4 == 0 || GName == 0)
        return;
    DFMLootEsp::Draw(draw);
}
