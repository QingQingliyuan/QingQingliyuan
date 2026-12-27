// ============================================================================
//  paradise_driver.h —— QingQingliyuan 驱动后端 DFM 版头文件（草案）
//
//  定位：本文件是 jni/include/driver/driver.h 的**整体替换件**，沿用同一个
//        include guard（PARADISE_API_H），因此不会与旧头文件重复定义。
//        文件末尾 `typedef paradise_driver paradise_driver;` 保证：
//            extern paradise_driver *driver;        // 原样不动
//            driver->read<T>(addr)                  // 原样不动
//        全部调用方零改动。
//
//  命名：类名 paradise_driver；对外暴露的别名 paradise_driver 只是兼容层。
//        backend_name() 返回 "DFM kernel" / "proc mem (pure C)"。
//
//  纪律：PARADISE_* 宏与 paradise_* 结构体全部保留（标注 [PARADISE] 未使用），
//        避免其他 .cpp 引用时连锁编译错误。
// ============================================================================
#ifndef PARADISE_API_H
#define PARADISE_API_H

#include <stdint.h>
#include <sys/types.h>
#include <stddef.h>
#include <atomic>
#include <mutex>
#include <vector>

#include "driver/twt_udp_capture.h"

// ---------------------------------------------------------------------------
//  [PARADISE] 未使用 —— 以下宏/结构体仅为兼容保留，DFM 后端不读取
// ---------------------------------------------------------------------------
#define PARADISE_GYRO_MASK_GYRO (1u << 0)
#define PARADISE_GYRO_MASK_UNCAL (1u << 1)
#define PARADISE_GYRO_MASK_ALL (PARADISE_GYRO_MASK_GYRO | PARADISE_GYRO_MASK_UNCAL)

#define HW_BP_TYPE_R  1
#define HW_BP_TYPE_W  2
#define HW_BP_TYPE_RW 3
#define HW_BP_TYPE_X  4

#define MAX_MODIFY_REGS 10
#define MAX_HIT_RECORDS 16

typedef struct paradise_tracking_data {
    bool is_active;
    uintptr_t bp_addr;
    float x;
    float y;
    float z;
} TRACKING_DATA;

typedef struct paradise_hw_bp_info {
    pid_t pid;
    uintptr_t addr;
    int type;
    int len;
    bool is_write_gp_regs;
    int gp_reg_count;
    int gp_reg_indices[MAX_MODIFY_REGS];
    uint64_t gp_reg_values[MAX_MODIFY_REGS];
    bool is_write_fp_regs;
    int fp_reg_count;
    int fp_reg_indices[MAX_MODIFY_REGS];
    uint64_t fp_reg_values[MAX_MODIFY_REGS][2];
} HW_BP_INFO;

typedef struct paradise_regs_info {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
} REGS_INFO;

typedef struct paradise_hwbp_hit_item {
    pid_t task_id;
    uintptr_t hit_addr;
    uint64_t hit_time;
    REGS_INFO regs_info;
} HWBP_HIT_ITEM;

typedef struct paradise_hwbp_hit_args {
    pid_t pid;
    uintptr_t addr;
    HWBP_HIT_ITEM *out_buf;
    int out_len;
    int real_count;
} HWBP_HIT_ARGS;

// ---------------------------------------------------------------------------
//  DFM 协议常量
//  cmd 编码：bits[31:30]=dir  bits[29:16]=size  bits[15:8]=type('D'=0x44)  bits[7:0]=nr
// ---------------------------------------------------------------------------
#define DFM_IOC_TYPE 0x44u

// fd 安装：syscall(142, 0x44464D50, 0x504D4644, 0, &fd)
//   KO 侧 reboot_handler_pre@0xd30 命中（mov/movk 链 0xd5c-0xd80）
#define DFM_INSTALL_MAGIC0 0x44464D50UL   // "DFMP"
#define DFM_INSTALL_MAGIC1 0x504D4644UL   // "PMFD"

// --- 读写原语 ---
#define DFM_IOCTL_MEM_READ        0xC0204403UL  // 读目标进程内存（768 次调用点）
#define DFM_IOCTL_MEM_READ_CACHE  0xC0204405UL  // 读 + dc civac（同结构，方向同为读）
#define DFM_IOCTL_MEM_EXECUTE_PACGA 0xC020440CUL // pid + 两个 u64 → PACGA 结果

// --- 进程 / 模块 ---
#define DFM_IOCTL_MEM_GET_PID          0xC1044401UL  // 进程名 → pid
#define DFM_IOCTL_MEM_GET_MODULE_BASE  0xC1184402UL  // pid + 模块名 → base/end
#define DFM_IOCTL_MEM_GET_MODULE_BASE2 0xC1204418UL  // 同上，第二形态（布局未闭合）
#define DFM_IOCTL_MEM_GET_MODULE_PATH  0xC204440DUL  // pid + 模块名 → 路径
#define DFM_IOCTL_MEM_QUERY_SIGNAL     0xC048441FUL  // 进程存活 / 信号状态
#define DFM_IOCTL_MEM_QUERY_MAPPING    0xC028441DUL  // 地址 → 映射信息
#define DFM_IOCTL_MEM_QUERY_ACCESS     0xC028441EUL  // 地址 → 可访问性
#define DFM_IOCTL_MEM_OPEN_PROCESS_MEM 0xC0284424UL  // 开 process_mem fd（写入口）
#define DFM_IOCTL_MEM_GET_PIDS         0xC2084413UL  // 枚举进程（布局未闭合）

// --- TLS / 线程 ---
#define DFM_IOCTL_MEM_GET_TLS          0xC0104408UL  // tid → tpidr_el0
#define DFM_IOCTL_MEM_GET_THREAD_TID   0xC1084409UL  // pid + 线程名 → tid
#define DFM_IOCTL_MEM_GET_THREAD_TIDS  0xC5104419UL  // pid → tid 列表

// --- 触摸 ---
#define DFM_IOCTL_TOUCH_EVENT    0x40104407UL  // v1 触摸事件（本后端使用）
#define DFM_IOCTL_TOUCH_V2_EVENT 0x40104415UL  // v2 触摸事件（0x10 池，暂不使用）
#define DFM_IOCTL_TOUCH_INIT     0xC028441AUL  // 布局未闭合，不调用

// --- DFM 自带 UDP 抓包（布局已闭合，见 run/dfm_ioctl_layouts.md §3.5） ---
//   init  : 0x4010441A  W  0x10  { pid>=1, 0, u16 ring_items(0→0x10), u16 max_payload(0→0x800), 0 }
//   read  : 0xC028441B  RW 0x28  { u64 buf, u32 count(1..0x20), u32 out_count, u64, u64, u32==0 }
//           KO 0x159F0：drain 后按 0x828 步长整块 copy_to_user，元素布局与 twt::UdpCapPacket
//           逐字节相同（payload@+40 / len@+28 / 2088 B）。
//   bind  : 0xC0304429  RW 0x30  { u32==1, u32 pid>=1, u32 target_fd>=0, u32==0, u64 out, u64 out, u64==0, u64==0 }
//   stop  : 0x0000441C  W  0x28  无 buffer（0xC0284430 是兜底槽，落 -ENOTTY）
#define DFM_IOCTL_UDP_CAPTURE_INIT     0x4010441AUL
#define DFM_IOCTL_UDP_CAPTURE_READ     0xC028441BUL
#define DFM_IOCTL_UDP_CAPTURE_READ_V2  0xC040442CUL
#define DFM_IOCTL_UDP_CAPTURE_BIND_FD  0xC0304429UL
#define DFM_IOCTL_UDP_CAPTURE_STOP     0x0000441CUL
//
//
// v22 安全约束：这两条后端的 fd 安装**不再**由本进程发 syscall 完成。
// 历史实现用 syscall(142, 0x44464D50/0x114514, ...) 装 fd，aarch64 上
// 142 = __NR_reboot，游戏自保护会把它当异常调用直接杀进程/重启机器。
// 现在只遍历 /proc/self/fd 复用外部已经装好的 fd（只读，无 syscall）。

// --- 能力查询（用于 fd 有效性自检） ---
#define DFM_IOCTL_DFM_CAPABILITIES 0xC020442AUL

// ---------------------------------------------------------------------------
//  ioctl buffer 结构体
//  每条都带 static_assert（尺寸来自 cmd 编码的 bits[29:16]，是硬约束）
//  字段偏移只写有证据的；证据见 _layouts_evidence.md
// ---------------------------------------------------------------------------
#pragma pack(push, 8)

// 0xC0204403 / 0xC0204405 —— 0x20
// 证据：_cam_3D6ADC.c / _cam_3D6CA4.c  v8[0]=pid, v8[1]=addr, v8[2]=len, v8[3]=out
//       KO mem_read@0x4b74: ldr w0,[sp] / ldr x22,[sp,#8] / ldr x26,[sp,#0x10] / ldr x27,[sp,#0x18]
struct dfm_mem_rw_cmd {
    uint32_t pid;        // +0x00
    uint32_t reserved0;  // +0x04
    uint64_t addr;       // +0x08
    uint64_t len;        // +0x10
    uint64_t buf;        // +0x18  用户态缓冲地址
};
static_assert(sizeof(dfm_mem_rw_cmd) == 0x20, "dfm_mem_rw_cmd 必须是 0x20");
static_assert(offsetof(dfm_mem_rw_cmd, addr) == 0x08, "addr 必须在 +0x08");
static_assert(offsetof(dfm_mem_rw_cmd, len) == 0x10, "len 必须在 +0x10");
static_assert(offsetof(dfm_mem_rw_cmd, buf) == 0x18, "buf 必须在 +0x18");

// 0xC1044401 —— 0x104
// 证据：_aim_5120e4.c:1136-1141  name 在 +0x00（0x100），pid 在 +0x100
//       KO mem_get_pid@0xf5c: mov w2,#0x104 / strb wzr,[sp,#0xff] / str w8,[sp,#0x100]
struct dfm_get_pid_cmd {
    char name[0x100];  // +0x00
    int32_t pid;       // +0x100  返回；失败时内核写 -1
};
static_assert(sizeof(dfm_get_pid_cmd) == 0x104, "dfm_get_pid_cmd 必须是 0x104");
static_assert(offsetof(dfm_get_pid_cmd, pid) == 0x100, "pid 必须在 +0x100");

// 0xC1184402 —— 0x118
// 证据：dfm_anchor_3e3594.c:78-92 与 _cam_3E4AB8.c:64-75
//       栈布局：v26(int)=xbp-0x210，v27[252]=xbp-0x20C，v28(__int128)=xbp-0x110
//       → pid@+0x00，name@+0x04 实占 0xFC，v28.low@+0x100，v28.high@+0x108=base
//       调用点 strncpy(name,"libUE4.so",0xFF) 会溢出 3 字节到 +0x100，
//       所以 +0x100 必须当 padding 用，不能放有意义的 IN 字段。
struct dfm_get_module_base_cmd {
    int32_t pid;        // +0x00
    char name[0xFC];    // +0x04  模块名，NUL 结尾；调用方最多写 0xFF 字节
    uint64_t reserved0; // +0x100 内核清零区（用户态 strncpy 可能溢出到此）
    uint64_t base;      // +0x108 返回
    uint64_t end;       // +0x110 返回
};
static_assert(sizeof(dfm_get_module_base_cmd) == 0x118, "dfm_get_module_base_cmd 必须是 0x118");
static_assert(offsetof(dfm_get_module_base_cmd, name) == 0x04, "name 必须在 +0x04");
static_assert(offsetof(dfm_get_module_base_cmd, base) == 0x108, "base 必须在 +0x108");
static_assert(offsetof(dfm_get_module_base_cmd, end) == 0x110, "end 必须在 +0x110");

// 0xC204440D —— 0x204
// 证据：dfm_anchor_3e3594.c:93-101  status @+0x100，path @+0x104（0x100 字节）
//       __strncpy_chk2(v24, (char*)&v28+4, 255, -1, 256) → 源 = +0x104
//       v44(int) @ xbp-0x10 = +0x200 → status
struct dfm_get_module_path_cmd {
    int32_t pid;         // +0x00
    char name[0xFC];     // +0x04
    uint32_t status;     // +0x100
    char path[0x100];    // +0x104
};
static_assert(sizeof(dfm_get_module_path_cmd) == 0x204, "dfm_get_module_path_cmd 必须是 0x204");
static_assert(offsetof(dfm_get_module_path_cmd, path) == 0x104, "path 必须在 +0x104");

// 0xC048441F —— 0x48
// 证据：KO mem_query_signal@0x4720  ldr w0,[sp] / ldr w8,[sp,#4]（1..0x40）
//       输出记录 0x40 字节写在 +0x08：
//         stp x9,x10,[sp,#8]  / stp x11,x8,[sp,#0x18] / str x9,[sp,#0x28]
//         stp x10,x9,[sp,#0x30] / stp w11,w0,[sp,#0x40]
struct dfm_query_signal_cmd {
    uint32_t pid;      // +0x00  IN
    uint32_t count;    // +0x04  IN: 最多取几条（1..0x40）；OUT: 实际命中数
    uint8_t  record[0x40];  // +0x08  OUT: 单条信号记录
};
static_assert(sizeof(dfm_query_signal_cmd) == 0x48, "dfm_query_signal_cmd 必须是 0x48");
static_assert(offsetof(dfm_query_signal_cmd, record) == 0x08, "record 必须在 +0x08");

// 0xC028441E —— 0x28
// 证据：_y_3d5e28.c:22-32  {pid@0, addr@8, out[0x10..0x28]}
struct dfm_query_access_cmd {
    uint32_t pid;         // +0x00
    uint32_t reserved0;   // +0x04
    uint64_t addr;        // +0x08
    uint64_t out0;        // +0x10  返回（语义待定）
    uint64_t out1;        // +0x18  返回（语义待定）
    uint64_t out2;        // +0x20  返回（语义待定）
};
static_assert(sizeof(dfm_query_access_cmd) == 0x28, "dfm_query_access_cmd 必须是 0x28");

// 0x40104407 —— 0x10
// 证据（两侧闭合）：
//   用户态 _y_3dcee8.c: `LODWORD(v52[0])=9; HIDWORD(v52[0])=x; v52[1]=y|1<<32`
//   内核   touch_event@0x7f54: w8=buf[0] 当 slot（<=9），w10=buf[4]=x，w9=buf[8]=y，
//          buf[0xC]!=0 → 按下分支，buf[0xC]==0 → 抬起分支（0x81b8 cbz w8,#0x81cc）
struct dfm_touch_event_cmd {
    uint32_t slot;   // +0x00  手指索引 0..9
    uint32_t x;      // +0x04
    uint32_t y;      // +0x08
    uint32_t down;   // +0x0C  1=按下/移动，0=抬起
};
static_assert(sizeof(dfm_touch_event_cmd) == 0x10, "dfm_touch_event_cmd 必须是 0x10");
static_assert(offsetof(dfm_touch_event_cmd, down) == 0x0C, "down 必须在 +0x0C");

// 0xC0104408 —— 0x10
// 证据：_k_43FEE0.c:180-190  src[0]=(u32)tid, src[1]=tls
struct dfm_get_tls_cmd {
    uint32_t tid;       // +0x00
    uint32_t reserved0; // +0x04
    uint64_t tls;       // +0x08  返回 tpidr_el0
};
static_assert(sizeof(dfm_get_tls_cmd) == 0x10, "dfm_get_tls_cmd 必须是 0x10");

// 0xC0284424 —— 0x28  （写路径入口，用户态 + 内核双向确认）
// 用户态证据 _aim_5120e4.c:1177-1195：
//     HIDWORD(v515[0]) = pid;  LODWORD(v515[0]) = 1;      // +0x00 op, +0x04 pid
//     memset(&v515[1], 0, 32);  LODWORD(v515[1]) = -1;    // +0x08 = -1
//     ioctl(fd, 0xC0284424, v515);
//     HIDWORD(qword_681128) = v515[1];   // +0x08 低 32 位 = fd
//     qword_681138 = v515[2];            // +0x10
//     if ((v515[1] & 0x80000000) || HIDWORD(v515[1]) != 1000 || !v515[2] || !v515[3]) fail;
//     → +0x08 是 s32 fd（IN=-1，OUT=fd），+0x0C 是 u32 timeout（OUT=1000），
//       +0x10 / +0x18 是内核回写的两个非零 u64（语义待定，但必须保留可写）
// 内核证据 mem_open_process_mem@0x62b0 尾部 stp w22,w9,[sp,#0x48]（struct base=sp+0x40）
//     → 内核把自己的栈副本 +0x08/+0x0C 当 fd/timeout 写回
struct dfm_open_process_mem_cmd {
    uint32_t op;         // +0x00  IN: 1 = 打开
    int32_t  pid;        // +0x04  IN
    int32_t  fd;         // +0x08  IN: -1；OUT: 内核 fd_install 后的 fd 号
    uint32_t timeout_ms; // +0x0C  OUT: 内核回写 1000（调用方须校验）
    uint64_t token0;     // +0x10  OUT: 内核回写，必须非 0
    uint64_t token1;     // +0x18  OUT: 内核回写，必须非 0
    uint64_t reserved0;  // +0x20
};
static_assert(sizeof(dfm_open_process_mem_cmd) == 0x28, "dfm_open_process_mem_cmd 必须是 0x28");
static_assert(offsetof(dfm_open_process_mem_cmd, fd) == 0x08, "fd 必须在 +0x08");
static_assert(offsetof(dfm_open_process_mem_cmd, timeout_ms) == 0x0C, "timeout_ms 必须在 +0x0C");

// 0xC2084413 —— 0x208（布局未闭合：只确认 byte@0 / count@0x100 / total@0x104）
struct dfm_get_pids_cmd {
    uint8_t  head[0x100];
    uint32_t count;   // +0x100
    uint32_t total;   // +0x104
    uint8_t  tail[0x100];
};
static_assert(sizeof(dfm_get_pids_cmd) == 0x208, "dfm_get_pids_cmd 必须是 0x208");

// 0x4010441A —— 0x10（只写）
// 证据：KO 0x14BC0：0x14C68 copy_from_user 0x10；pid>=1；+0x04==0；+0x0A<=0x800；
//       +0x08 0→0x10；+0x08 必须 <= +0x0A；+0x0C==0。
//       payload 0x4B5F08：str w9,[sp,#0xab0] / strh w10,[sp,#0xab8] / strh w8,[sp,#0xaba]
struct dfm_udp_init_cmd {
    int32_t  pid;          // +0x00  必须 >= 1
    uint32_t reserved0;    // +0x04  必须 == 0
    uint16_t ring_items;   // +0x08  0 → 0x10；必须 <= max_payload
    uint16_t max_payload;  // +0x0A  0 → 0x800；上限 0x800
    uint32_t reserved1;    // +0x0C  必须 == 0
};
static_assert(sizeof(dfm_udp_init_cmd) == 0x10, "dfm_udp_init_cmd 必须是 0x10");
static_assert(offsetof(dfm_udp_init_cmd, ring_items) == 0x08, "ring_items 必须在 +0x08");
static_assert(offsetof(dfm_udp_init_cmd, max_payload) == 0x0A, "max_payload 必须在 +0x0A");

// 0xC028441B —— 0x28（IN + OUT + 数据块）
// 证据：KO 0x159F0：IN 0x15AA8（0x28）、0x15AF8 bl udp_capture_drain@0x15C60、
//       OUT 0x15B80（0x28）、数据块 0x15F00 copy_to_user、0x15E2C ldrh w27,[x1,#0x1c]。
//       count 判定 sub #0x21 / camn #0x20 → 1..0x20；+0x20 必须 == 0；元素步长 0x828。
struct dfm_udp_read_cmd {
    uint64_t buf;        // +0x00  IN：数据区，按 count*2088 写
    uint32_t max_count;  // +0x08  IN：1..0x20
    uint32_t out_count;  // +0x0C  OUT：实际条数
    uint64_t overflow;   // +0x10  OUT：全局计数对低半
    uint64_t captured;   // +0x18  OUT：全局计数对高半
    uint32_t reserved;   // +0x20  必须 == 0
};
static_assert(sizeof(dfm_udp_read_cmd) == 0x28, "dfm_udp_read_cmd 必须是 0x28");
static_assert(offsetof(dfm_udp_read_cmd, out_count) == 0x0C, "out_count 必须在 +0x0C");

// 0xC0304429 —— 0x30（IN + OUT）
// 证据：KO 0x15414：copy_from_user 0x30；+0x00==1；+0x04>=1；+0x08 tbnz #0x1f → -EINVAL；
//       +0x0C==0；+0x20/+0x28 必须 0；+0x0C 与全局 pid 比对；copy_to_user 0x30。
//       payload 0x4DC110 / dfm_4e0950.c：v11[0]=1, v11[1]=pid, LODWORD(v12)=target_fd，
//       成功后读 +0x10 / +0x18 两个非零 u64 才算绑定成立。
struct dfm_udp_bind_cmd {
    uint32_t version;    // +0x00  必须 == 1
    int32_t  pid;        // +0x04  必须 >= 1
    int32_t  target_fd;  // +0x08  必须 >= 0
    uint32_t flags;      // +0x0C  必须 == 0
    uint64_t out_handle; // +0x10  OUT：handle / fd
    uint64_t out_ktime;  // +0x18  OUT：ktime
    uint64_t reserved0;  // +0x20  必须 == 0
    uint64_t reserved1;  // +0x28  必须 == 0
};
static_assert(sizeof(dfm_udp_bind_cmd) == 0x30, "dfm_udp_bind_cmd 必须是 0x30");
static_assert(offsetof(dfm_udp_bind_cmd, target_fd) == 0x08, "target_fd 必须在 +0x08");
static_assert(offsetof(dfm_udp_bind_cmd, out_handle) == 0x10, "out_handle 必须在 +0x10");
static_assert(offsetof(dfm_udp_bind_cmd, out_ktime) == 0x18, "out_ktime 必须在 +0x18");

// 0xC020440C —— 0x20
// 证据：run/_cam_3D66BC.c（原始 payload 调用点）
//       v10[0] = (u32)pid；v10[1] = a2；v10[2] = a3
//       ioctl(fd, 0xC020440C, v10)；status = HIDWORD(v10[0])；
//       status != 0 时 *(u64*)(a5) = v11（v11 紧跟在 v10[3] 之后 = +0x18）
// KO 0x35A4：0x369C ldr w0,[sp,#8]=pid、0x36A8 str wzr,[sp,#0xc]（status 清零）、
//            0x37BC str x8,[sp,#0x20]=result(+0x18)、0x37C0 str w9,[sp,#0xc]（status=1）
struct dfm_execute_pacga_cmd {
    uint32_t pid;      // +0x00
    uint32_t status;   // +0x04  OUT: 1 = 已执行
    uint64_t value;    // +0x08  IN:  PACGA 第一个操作数
    uint64_t modifier; // +0x10  IN:  PACGA 第二个操作数
    uint64_t result;   // +0x18  OUT: PACGA 结果
};
static_assert(sizeof(dfm_execute_pacga_cmd) == 0x20, "dfm_execute_pacga_cmd 必须是 0x20");
static_assert(offsetof(dfm_execute_pacga_cmd, status) == 0x04, "status 必须在 +0x04");
static_assert(offsetof(dfm_execute_pacga_cmd, result) == 0x18, "result 必须在 +0x18");

#pragma pack(pop)

// ---------------------------------------------------------------------------
//  布局闸门
//  上面 9 个结构体全部有尺寸 + 关键偏移的 static_assert，编译期就挡住错位。
//  仍未闭合的命令（0xc1204418 / 0xc2084413 / 0x4010441a / 0xc040442c /
//  0x4110440f / 0xc010440e / 0xc0184410 / 0xcc484416）**没有**在这里定义结构体，
//  对应方法一律返回 false，等下一轮补布局后再加。
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
//  v31/v40: TwT 驱动完整协议常量与结构体（对齐 kernel_utf8.h）
// ---------------------------------------------------------------------------
#define TWT_ADDR_MASK_48   0x0000FFFFFFFFFFFFULL
#define TWT_PTR_UNTAG_MASK 0x00FFFFFFFFFFFFFFULL

#pragma pack(push, 8)
struct twt_request_cmd {
    pid_t     pid;
    uintptr_t addr;
    void     *buffer;
    size_t    size;
};
static_assert(sizeof(twt_request_cmd) == 32, "twt_request_cmd 必须是 32 字节");
static_assert(offsetof(twt_request_cmd, pid) == 0x00, "twt_request_cmd::pid 偏移错误");
static_assert(offsetof(twt_request_cmd, addr) == 0x08, "twt_request_cmd::addr 偏移错误");
static_assert(offsetof(twt_request_cmd, buffer) == 0x10, "twt_request_cmd::buffer 偏移错误");
static_assert(offsetof(twt_request_cmd, size) == 0x18, "twt_request_cmd::size 偏移错误");

struct twt_touch_event_cmd {
    int slot;
    int x;
    int y;
};
static_assert(sizeof(twt_touch_event_cmd) == 12, "twt_touch_event_cmd 必须是 12 字节");

struct twt_gyro_config_cmd {
    uint32_t enable;
    uint32_t x;
    uint32_t y;
};
static_assert(sizeof(twt_gyro_config_cmd) == 12, "twt_gyro_config_cmd 必须是 12 字节");

struct twt_tls_request_cmd {
    int32_t  pid;
    int32_t  tid;
    uint64_t tls_value;
    int32_t  result;
    uint32_t reserved;
};
static_assert(sizeof(twt_tls_request_cmd) == 24, "twt_tls_request_cmd 必须是 24 字节");
static_assert(offsetof(twt_tls_request_cmd, tls_value) == 0x08, "twt_tls_request_cmd::tls_value 偏移错误");
static_assert(offsetof(twt_tls_request_cmd, result) == 0x10, "twt_tls_request_cmd::result 偏移错误");

struct twt_pacga_request_cmd {
    int32_t  pid;
    uint32_t reserved0;
    uint64_t value;
    uint64_t modifier;
    uint64_t result_pac;
    int32_t  ok;
    uint32_t reserved1;
};
static_assert(sizeof(twt_pacga_request_cmd) == 40, "twt_pacga_request_cmd 必须是 40 字节");
static_assert(offsetof(twt_pacga_request_cmd, value) == 0x08, "twt_pacga_request_cmd::value 偏移错误");
static_assert(offsetof(twt_pacga_request_cmd, modifier) == 0x10, "twt_pacga_request_cmd::modifier 偏移错误");
static_assert(offsetof(twt_pacga_request_cmd, result_pac) == 0x18, "twt_pacga_request_cmd::result_pac 偏移错误");
static_assert(offsetof(twt_pacga_request_cmd, ok) == 0x20, "twt_pacga_request_cmd::ok 偏移错误");
#pragma pack(pop)

#define TWT_IOCTL_GET_PID        _IOW('T', 0, twt_request_cmd)
#define TWT_IOCTL_MODULE_BASE    _IOW('T', 1, twt_request_cmd)
#define TWT_IOCTL_MODULE_BSS     _IOW('T', 3, twt_request_cmd)
#define TWT_IOCTL_READ_MEM       _IOW('T', 4, twt_request_cmd)
#define TWT_IOCTL_WRITE_MEM      _IOW('T', 5, twt_request_cmd)
#define TWT_IOCTL_TOUCH_INIT     _IOW('T', 6, twt_touch_event_cmd)
#define TWT_IOCTL_TOUCH_DOWN     _IOW('T', 7, twt_touch_event_cmd)
#define TWT_IOCTL_TOUCH_UP       _IOW('T', 8, twt_touch_event_cmd)
#define TWT_IOCTL_GYRO_INIT      _IOW('T', 9, int)
#define TWT_IOCTL_GYRO_CONFIG    _IOWR('T', 10, twt_gyro_config_cmd)
#define TWT_IOCTL_READ_MEM_V2    _IOW('T', 11, twt_request_cmd)
#define TWT_IOCTL_GET_THREAD_TLS _IOWR('T', 12, twt_tls_request_cmd)
#define TWT_IOCTL_EXEC_PACGA     _IOWR('T', 13, twt_pacga_request_cmd)

// ---------------------------------------------------------------------------
// v40: TwT hardware-breakpoint ABI (kernel.h v1.60 BP_* ioctl 19..30)
// 这是断点解密（decrypt_method=4）使用的执行断点接口，独立于旧的 DFM hwbp。
// ---------------------------------------------------------------------------
#define TWT_BP_INIT_CMD        _IO('T', 19)
#define TWT_BP_GET_NUM_BRPS    _IO('T', 20)
#define TWT_BP_GET_NUM_WRPS    _IO('T', 21)
#define TWT_BP_INST            _IOWR('T', 22, char *)
#define TWT_BP_UNINST          _IOW('T', 23, char *)
#define TWT_BP_SUSPEND         _IOW('T', 24, char *)
#define TWT_BP_RESUME          _IOW('T', 25, char *)
#define TWT_BP_GET_HIT_COUNT   _IOWR('T', 26, char *)
#define TWT_BP_MODIFY          _IOW('T', 27, char *)
#define TWT_BP_GET_HIT_ITEMS   _IOWR('T', 28, char *)
#define TWT_BP_CHECK_INITED    _IO('T', 30)

#define TWT_HW_BREAKPOINT_LEN_4 4
#define TWT_HW_BREAKPOINT_X     4
#define TWT_BP_FLAG_RECORD      0x1

#pragma pack(1)
struct twt_bp_user_pt_regs
{
    uint64_t regs[31];              // x0-x30
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint64_t orig_x0;
    uint64_t syscallno;
    unsigned __int128 vregs[32];    // v0-v31 NEON/FP; vregs[0] 低 12B = Q0
};
struct twt_bp_hit_item
{
    uint64_t task_id;
    uint64_t hit_addr;
    uint64_t hit_time;
    struct twt_bp_user_pt_regs regs_info;
};
struct twt_bp_get_hit_count_arg
{
    uint64_t handle;
    uint64_t hit_total_count;
    uint64_t hit_item_arr_count;
};
struct twt_bp_get_hit_items_args
{
    uint64_t handle;
    uint64_t user_buffer_ptr;
    uint64_t max_bytes;
    uint64_t items_copied;
};
struct twt_bp_inst_args
{
    int32_t pid;
    uint64_t addr;
    uint32_t bp_len;
    uint32_t bp_type;
    uint64_t reg_modify_mask;
    uint64_t fp_reg_modify_mask;
    uint64_t regs_to_set_ptr;
    uint32_t flags;
};
struct twt_bp_modify_args
{
    uint64_t handle;
    uint64_t reg_modify_mask;
    uint64_t fp_reg_modify_mask;
    uint64_t regs_to_set_ptr;
};
#pragma pack()
static_assert(sizeof(twt_bp_user_pt_regs) == 0x320, "twt_bp_user_pt_regs 必须是 0x320 字节");
static_assert(offsetof(twt_bp_user_pt_regs, sp) == 0xF8, "twt_bp_user_pt_regs::sp 偏移错误");
static_assert(offsetof(twt_bp_user_pt_regs, pc) == 0x100, "twt_bp_user_pt_regs::pc 偏移错误");
static_assert(offsetof(twt_bp_user_pt_regs, vregs) == 0x120, "twt_bp_user_pt_regs::vregs 偏移错误");
static_assert(sizeof(twt_bp_hit_item) == 0x338, "twt_bp_hit_item 必须是 0x338 字节");
static_assert(offsetof(twt_bp_hit_item, regs_info) == 0x18, "twt_bp_hit_item::regs_info 偏移错误");
static_assert(sizeof(twt_bp_get_hit_count_arg) == 0x18, "twt_bp_get_hit_count_arg 必须是 0x18 字节");
static_assert(sizeof(twt_bp_get_hit_items_args) == 0x20, "twt_bp_get_hit_items_args 必须是 0x20 字节");
static_assert(sizeof(twt_bp_inst_args) == 0x30, "twt_bp_inst_args 必须是 0x30 字节");
static_assert(offsetof(twt_bp_inst_args, addr) == 0x04, "twt_bp_inst_args::addr 偏移错误");
static_assert(offsetof(twt_bp_inst_args, flags) == 0x2C, "twt_bp_inst_args::flags 偏移错误");
static_assert(sizeof(twt_bp_modify_args) == 0x20, "twt_bp_modify_args 必须是 0x20 字节");

// ---------------------------------------------------------------------------
//  v27/v31 三态驱动探测
//    NotLoaded  : 内核里没有 dfm/twt 模块，也没有现成 fd  -> 门禁失败，退出
//    ModuleOnly : 模块已 insmod，但本进程拿不到可用 fd   -> 警告，回退 proc-mem
//    FdReady    : 已有可用 DFM 或 TwT fd                 -> 内核后端
// ---------------------------------------------------------------------------
enum class DriverState
{
    NotLoaded = 0,
    ModuleOnly = 1,
    FdReady = 2
};

// ===========================================================================
//  paradise_driver
//  public 方法与 paradise_driver 逐条同名同参同返回，调用方零改动
// ===========================================================================
class paradise_driver {
private:
    pid_t pid;
    int   fd;                 // DFM 主 fd（drv_fops）
    int   twt_fd;             // v31: TwT 主 fd（anon_inode:TwT_driver / /dev/TwT_driver）
    int   configured_mode_ = 0; // 0=auto, 1=proc, 2=dfm, 3=twt
    bool  twt_fd_owned_ = false;
    bool  twt_read_v2_unsupported_ = false;
    bool  twt_touch_inited_ = false;
    std::atomic<uint32_t> backend_generation_{0};
    mutable std::mutex twt_io_mutex_;
    mutable std::mutex diag_mutex_;
    char  twt_diag_[192] = "not-connected(unprobed)";
    char  dfm_diag_[192] = "not-connected(unprobed)";
    int   twt_last_errno_ = 0;
    int   dfm_last_errno_ = 0;
    int   udp_fd;             // 保留字段（TwT 的 fd 由 qingqingliyuan::twt::UdpCapture 持有）
    long  udp_syscall_number; // 保留字段（恒 -1）

    // TwT 驱动 UDP 抓包后端（kernel.h 的 ABI），独立 fd，与 DFM 主 fd 并存
    qingqingliyuan::twt::UdpCapture twt_udp_;
    bool twt_udp_enabled_ = false;
    pid_t twt_udp_pid_ = 0;
    // v21: auto 模式试过一次 TwT 后缓存结果，避免每帧 reboot syscall
    bool twt_udp_probe_failed_ = false;
    int  twt_udp_probe_errno_ = 0;

    // DFM 主 fd 上的 UDP 抓包（0x4010441A / 0xC028441B / 0xC0304429 / 0x0000441C）
    bool  dfm_udp_enabled_ = false;
    pid_t dfm_udp_pid_ = 0;
    uint64_t dfm_udp_overflow_ = 0;
    uint64_t dfm_udp_captured_ = 0;
    bool  dfm_udp_bound_ = false;
    uint64_t dfm_udp_handle_ = 0;
    std::vector<uint8_t> dfm_udp_scratch_;

    // 写句柄：0xC0284424 拿到的 process_mem fd；失败时退回 /proc/<pid>/mem
    int   proc_mem_fd;
    pid_t proc_mem_pid;
    bool  proc_mem_is_dfm;    // true = DFM fd，false = /proc fd
    std::mutex proc_mem_mutex;

    int  install_dfm_fd();
    int  install_twt_fd(bool &owned_out, char *via_out = nullptr, size_t via_len = 0);
    void publish_twt_fd(int new_fd, bool owned, const char *via);
    void set_twt_diag(int err, const char *fmt, ...);
    void set_dfm_diag(int err, const char *fmt, ...);
    int  ensure_proc_mem_fd(pid_t target_pid);
    void close_proc_mem_fd_locked();
    void ensure_connected();
    bool twt_ioctl_locked(unsigned long cmd, void *arg) const;
    int  twt_ioctl_int_locked(unsigned long cmd, void *arg) const;

    // 内部：不做参数校验的裸读写（供 read/write/read_fast/write_fast 复用）
    bool raw_read(pid_t target_pid, uintptr_t addr, void *buffer, size_t size);
    bool raw_write(pid_t target_pid, uintptr_t addr, const void *buffer, size_t size);

public:
    // 构造时尝试安装 DFM fd；失败自动回退 /proc 纯 C
    paradise_driver();
    ~paradise_driver();

    bool is_kernel_driver_connected() const { return fd >= 0 || twt_fd >= 0; }
    bool is_dfm_connected() const { return fd >= 0; }
    bool is_twt_connected() const { return twt_fd >= 0; }
    uint32_t backend_generation() const { return backend_generation_.load(std::memory_order_acquire); }

    // v27/v31 驱动门禁：三态探测（同时支持 DFM 与 TwT 驱动）。
    DriverState probe_kernel_driver() const;
    // 启动门禁 ModuleOnly / 延迟加载时主动尝试探测与握手激活内核后端（TwT 优先 -> DFM），
    // 成功后同步更新 backend_name() / is_twt_connected() / UDP 共享 fd / backend_generation()。
    bool activate_kernel_driver(const char *reason = "gate");
    // 带探测点与 errno 的连接状态摘要，避免笼统输出 not-connected。
    const char *twt_status_summary() const;
    const char *dfm_status_summary() const;
    const char *probe_diagnostic() const;
    // 兼容旧调用点：NotLoaded 以外都算 present。
    bool is_any_kernel_driver_present() const;
    const char *backend_name() const {
        if (twt_fd >= 0) return "TwT kernel";
        if (fd >= 0) return "DFM kernel";
        return "proc mem (pure C)";
    }
    static const char *driver_state_name(DriverState state) {
        switch (state) {
        case DriverState::FdReady:    return "fd-ready";
        case DriverState::ModuleOnly: return "module-only";
        default:                      return "not-loaded";
        }
    }

    // 初始化目标 pid，读写前务必调用一次
    void initialize(pid_t target_pid);

    // 获取进程 pid：0xC1044401
    pid_t get_pid(const char *name);

    // 获取模块基址：0xC1184402
    uintptr_t get_module_base(const char *name);

    // 显式指定目标进程获取模块基址
    uintptr_t get_module_base_process(pid_t target_pid, const char *name);

    // [降级] DFM 无陀螺仪命令，恒返回 false
    bool gyro_update(float x, float y,
                     uint32_t type_mask = PARADISE_GYRO_MASK_ALL,
                     bool enable = true);

    // 进程存活：0xC048441F，失败回退 kill(pid,0)
    bool is_process_alive(pid_t check_pid, int *alive_out);

    // [降级] DFM 无进程隐藏
    bool hide_process(pid_t target_pid, bool hide);

    // [降级] DFM 无路径隐藏
    bool hide_path(const char *path, bool hide);

    // [降级] 0xC2084413 布局未闭合
    bool list_processes(uint8_t *bitmap, size_t bitmap_size,
                        size_t *process_count_out);

    // 读：0xC0204403
    bool read(uintptr_t addr, void *buffer, size_t size);

    // 写：0xC0284424 取 fd + pwrite64（切片 0x1000）
    bool write(uintptr_t addr, void *buffer, size_t size);

    bool read_process(pid_t target_pid, uintptr_t addr, void *buffer, size_t size);
    bool write_process(pid_t target_pid, uintptr_t addr, void *buffer, size_t size);

    // 快读：0xC0204405（带 cache 失效）
    bool read_fast(uintptr_t addr, void *buffer, size_t size);

    // 快写：DFM 无对应命令，合并到 write_process
    bool write_fast(uintptr_t addr, void *buffer, size_t size);

    // UDP 抓包：TwT 驱动后端（kernel.h ABI）
    //   init   → 装 fd + UDP_CAP_ENABLE(pid)，queue_bytes 保留但不使用
    //            （TwT 环形 buffer 由驱动侧决定，用户态不可配）
    //   read   → 读一批 twt_udp_cap_packet（2088 B/条），buffer 必须是
    //            至少 max_records*2088 字节的可写区；返回条数
    //   release→ UDP_CAP_STOP
    // backend: 0=自动（TwT→DFM）, 1=仅 TwT, 2=仅 DFM
    bool udp_capture_init(pid_t target_pid,
                          uint32_t queue_bytes = 0x08000010u,
                          int backend = 0);
    bool udp_capture_read(void *buffer, uint32_t max_records, uint32_t *records_read);
    bool udp_capture_release();
    long udp_capture_syscall_number() const;

    // 把抓包绑定到目标进程的具体 socket fd（精确匹配，可选）
    bool udp_capture_bind(pid_t target_pid, int target_fd);
    // TwT 后端统计：captured/overflow/read_packets/truncated/exact_bound
    qingqingliyuan::twt::Stats udp_capture_stats() const;
    bool udp_capture_available() const;
    // 当前抓包走的是哪条后端：true=TwT（独立 fd），false=DFM 主 fd
    bool udp_capture_twt_backend() const { return twt_udp_enabled_; }
    // v21: 内核抓包可用性探针。不看 DFM 主 fd（那只是内存通道），
    // 而是看「主 fd 或 TwT fd 至少有一条能开」。
    bool udp_capture_kernel_ready();
    // DFM 后端的绑定句柄（未绑定时为 0）
    uint64_t udp_capture_handle() const { return dfm_udp_handle_; }

    // TwT READ_MEM(_IOW('T',4,_request))：DFM 读失败时的第二条读通道
    //   req = { int pid; uintptr addr; void* buffer; size_t size; }
    bool twt_read_mem(pid_t target_pid, uintptr_t addr, void *buffer, size_t size);
    bool twt_available();

    // v40: TwT 硬件执行断点 ABI（断点解密 decrypt_method=4 使用）
    bool twt_bp_init();
    bool twt_bp_check_inited();
    int  twt_bp_get_num_brps();
    int  twt_bp_get_num_wrps();
    uint64_t twt_bp_inst(int32_t target_pid, uint64_t addr,
                         uint32_t bp_len = TWT_HW_BREAKPOINT_LEN_4,
                         uint32_t bp_type = TWT_HW_BREAKPOINT_X,
                         uint32_t flags = TWT_BP_FLAG_RECORD);
    bool twt_bp_uninst(uint64_t handle);
    bool twt_bp_get_hit_count(uint64_t handle, uint64_t *total_count,
                              uint64_t *item_arr_count);
    size_t twt_bp_get_hit_items(uint64_t handle, twt_bp_hit_item *buffer,
                                size_t max_items);

    // 触摸：0x40104407
    bool touch_init(int screen_width, int screen_height);
    bool touch_down(int slot, int x, int y);
    bool touch_move(int slot, int x, int y);
    bool touch_up(int slot);
    bool touch_destroy();

    // [降级] DFM 硬件断点族布局未闭合
    bool hwbp_add(const HW_BP_INFO *info);
    bool hwbp_get_hits(HWBP_HIT_ARGS *args);
    bool hwbp_enable(const HW_BP_INFO *info);
    bool hwbp_clear();
    bool hwbp_disable(pid_t target_pid, uintptr_t addr);
    bool hwbp_update_tracking(const TRACKING_DATA *data);

    // [降级] DFM 无 FPR/GPR 命令
    bool fpr_read(pid_t target_pid, uint32_t reg_mask,
                  uint8_t vregs_out[32][16], uint32_t *fpsr_out, uint32_t *fpcr_out);
    bool fpr_write(pid_t target_pid, uint32_t reg_mask, const uint8_t vregs[32][16]);
    bool gpr_read(pid_t target_pid, uint64_t regs_out[31],
                  uint64_t *sp_out, uint64_t *pc_out, uint64_t *pstate_out);
    bool gpr_write(pid_t target_pid, const uint64_t regs[31], uint64_t sp, uint64_t pc);
    bool fpr_write_floats(pid_t target_pid, uint32_t count,
                          const uint32_t reg_indices[8], const float values[8]);
    bool fpr_read_modify_write(pid_t target_pid, uint32_t read_mask,
                               uint32_t write_count, const uint32_t write_indices[8],
                               const float write_values[8], uint8_t out_vregs[32][16]);

    // [降级] DFM 无 "ELF0 基址" 命令（0xC0104408 返回的是 tpidr_el0）
    uintptr_t get_main_thread_elf0(pid_t target_pid);

    // 0xC0104408
    uintptr_t get_thread_tpidr_el0(pid_t tid);

    // 0xC020440C：在目标进程上下文执行 PACGA。
    // APGAKEY 是线程系统寄存器，EL0 读不到；DFM 用"执行签名"代替"取 key"，
    // 供 Unicorn 外部模拟解密里的 PACGA 指令当预言机使用。
    bool execute_pacga(pid_t target_pid, uint64_t value, uint64_t modifier,
                       uint64_t *result_out, uint32_t *status_out = nullptr);

    // [降级] DFM 无 PAC key 读取/绑定
    bool get_thread_pacga_key(pid_t tid, uint64_t *lo, uint64_t *hi, uint32_t *algo = nullptr);
    bool get_thread_pacia_key(pid_t tid, uint64_t *lo, uint64_t *hi, uint32_t *algo = nullptr);
    bool bind_thread_pacga_key(pid_t tid, pid_t target_tid);

    // 模板方法：调用点写法完全不变
    template <typename T>
    T read(uintptr_t addr)
    {
        T res{};
        if (this->read(addr, &res, sizeof(T)))
            return res;
        return {};
    }

    template <typename T>
    bool write(uintptr_t addr, T value)
    {
        return this->write(addr, &value, sizeof(T));
    }

    template <typename T>
    T read_fast(uintptr_t addr)
    {
        T res{};
        if (this->read_fast(addr, &res, sizeof(T)))
            return res;
        return {};
    }

    template <typename T>
    bool write_fast(uintptr_t addr, T value)
    {
        return this->write_fast(addr, &value, sizeof(T));
    }
};

// ---------------------------------------------------------------------------
//  兼容层：全局句柄类型名保持不变，调用方零改动
//  driver_state.cpp 里的 `paradise_driver *driver = nullptr;` 原样编译通过
// ---------------------------------------------------------------------------

extern paradise_driver *driver;

#endif // PARADISE_API_H
