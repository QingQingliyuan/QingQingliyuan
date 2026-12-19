#include "unicorn/unicorn.h"
#include <iostream>
#include <vector>
#include <cstring>
#include <asm-generic/unistd.h>
#include <fcntl.h>
#include "FindDec.h"
#include "pauth_helper.h"
#include "coord_driver_bridge.h"

extern "C" int qh_dec_read_mem(uint64_t address, void *buffer,
                                unsigned long size);

namespace coord_dec {
    void close_unicorn();

    static uc_arm64_reg convert_reg(arm64_reg reg) {
        // v30: 完整映射 Capstone ARM64 寄存器到 Unicorn 枚举；
        // Unicorn 中 X29/X30/SP/XZR 并不与 X0..X28 连续。
        if (reg >= ARM64_REG_X0 && reg <= ARM64_REG_X28)
            return static_cast<uc_arm64_reg>(UC_ARM64_REG_X0 + (reg - ARM64_REG_X0));
        if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28)
            return static_cast<uc_arm64_reg>(UC_ARM64_REG_X0 + (reg - ARM64_REG_W0));
        switch (reg) {
            case ARM64_REG_FP:  return UC_ARM64_REG_X29;
            case ARM64_REG_LR:  return UC_ARM64_REG_X30;
            case ARM64_REG_SP:
            case ARM64_REG_WSP: return UC_ARM64_REG_SP;
            case ARM64_REG_XZR: return UC_ARM64_REG_XZR;
            case ARM64_REG_WZR: return UC_ARM64_REG_WZR;
            default:            return UC_ARM64_REG_INVALID;
        }
    }

    static bool read_gp_reg(uc_engine *engine, uint32_t idx, bool sp_on_31, uint64_t &out) {
        out = 0;
        if (idx <= 28)
            return uc_reg_read(engine, UC_ARM64_REG_X0 + idx, &out) == UC_ERR_OK;
        if (idx == 29)
            return uc_reg_read(engine, UC_ARM64_REG_X29, &out) == UC_ERR_OK;
        if (idx == 30)
            return uc_reg_read(engine, UC_ARM64_REG_X30, &out) == UC_ERR_OK;
        if (idx == 31) {
            if (!sp_on_31) {
                out = 0; // XZR
                return true;
            }
            return uc_reg_read(engine, UC_ARM64_REG_SP, &out) == UC_ERR_OK;
        }
        return false;
    }

    static bool write_gp_reg(uc_engine *engine, uint32_t idx, uint64_t value) {
        if (idx <= 28)
            return uc_reg_write(engine, UC_ARM64_REG_X0 + idx, &value) == UC_ERR_OK;
        if (idx == 29)
            return uc_reg_write(engine, UC_ARM64_REG_X29, &value) == UC_ERR_OK;
        if (idx == 30)
            return uc_reg_write(engine, UC_ARM64_REG_X30, &value) == UC_ERR_OK;
        if (idx == 31)
            return true; // writes to XZR are discarded
        return false;
    }


    static int read_original_memory(uint64_t addr, uint8_t *buf, size_t size) {
        return qh_dec_read_mem(addr, buf, static_cast<unsigned long>(size));
    }

    static uc_engine *uc = nullptr;
    static std::vector<uint64_t> mmap;
    static uint32_t last_count = 0;

    bool any = false;

    static bool hook_mem_invalid(uc_engine *uc, uc_mem_type type,
                                 uint64_t address, int size, int64_t value, void *user_data) {
        (void) size;
        (void) value;
        (void) user_data;

        if (type == UC_MEM_READ_UNMAPPED ||
            type == UC_MEM_WRITE_UNMAPPED ||
            type == UC_MEM_FETCH_UNMAPPED) {
            uint64_t page_start = address & ~0xFFF;

            // 鍒嗛厤涓€椤?
            uc_err err = uc_mem_map(uc, page_start, 0x1000, UC_PROT_ALL);
            if (err) {
                printf("Failed on uc_mem_map with error returned: %u (%s)\n", err,
                       uc_strerror(err));
                return false;
            }

            uint8_t buf[0x1000];
            memset(buf, 0, sizeof(buf));
//            printf("mem_invalid! at %lx in page %lx\n ", address, page_start);

            // 浠庡師濮嬬▼搴忚鍙栨暟鎹～鍏?
            int ret = read_original_memory(page_start, buf, 0x1000);
            uint64_t pc;
            uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
        
            uint64_t sp, x0;
            uc_reg_read(uc, UC_ARM64_REG_SP, &sp);
            uc_reg_read(uc, UC_ARM64_REG_X0, &x0);

            if (ret != 0) {
                printf("[lazy-map] target read failed type=%d fault=0x%llx "
                       "page=0x%llx pc=0x%llx sp=0x%llx x0=0x%llx\n",
                       static_cast<int>(type),
                       static_cast<unsigned long long>(address),
                       static_cast<unsigned long long>(page_start),
                       static_cast<unsigned long long>(pc),
                       static_cast<unsigned long long>(sp),
                       static_cast<unsigned long long>(x0));
            }
     
            if (!ret) {
                err = uc_mem_write(uc, page_start, buf, 0x1000);
                if (err) {
                    uc_mem_unmap(uc, page_start, 0x1000);
                    printf("Failed on uc_mem_write with error returned: %u (%s)\n", err,
                           uc_strerror(err));
                    return false;
                }
                mmap.push_back(page_start);
                return true;
            }

            if (any) {
                mmap.push_back(page_start);
                return true;
            }

            uc_mem_unmap(uc, page_start, 0x1000);
            return false;
        }
        return false;
    }

    static constexpr uint64_t sp_base = 0x7ffff000;
    static constexpr uint64_t stack_base = 0x7ff00000;
    static constexpr uint64_t stack_size = 0x10000;
    static constexpr uint64_t return_trampoline = 0x7ffe0000;

    static bool returned_to_trampoline = false;

    static void return_trampoline_hook(uc_engine *uc, uint64_t address,
                                       uint32_t size, void *user_data) {
        (void) address;
        (void) size;
        (void) user_data;
        returned_to_trampoline = true;
        uc_emu_stop(uc);
    }

    static void begin_emulation_stage() {
        returned_to_trampoline = false;
        uint64_t lr = return_trampoline;
        uc_reg_write(uc, UC_ARM64_REG_LR, &lr);
    }

    static uint64_t v87_compute_start;
    static uint64_t v87_compute_end;
    static uc_arm64_reg v87_compute_reg;

    static uint64_t hash_binary_search_start;
    static uint64_t hash_binary_search_end;
    static uc_arm64_reg hash_binary_search_reg;

    static uint64_t all_params_exec_end;

    static uint64_t shellcode_end;

    static bool init_shellcode_offset(FindDec &findDec) {

        shellcode &code = *findDec.get_shellcode();

        method *entry = code.get_method("entry");
        if (!entry) return false;

        point *v87_exec_end = entry->get_point("v87_end");
        if (v87_exec_end) {
            v87_compute_start = entry->start_address();
            v87_compute_end = v87_exec_end->address;
            v87_compute_reg = convert_reg(v87_exec_end->reg);
        }
        else {
            // Degraded mode: v87 phase unavailable, pool refresh disabled.
            v87_compute_start = 0;
            v87_compute_end = 0;
            v87_compute_reg = UC_ARM64_REG_INVALID;
        }

        point *hash_exec_end = entry->get_point("hash_end");
        if (!hash_exec_end) return false;

        hash_binary_search_start = entry->start_address();
        hash_binary_search_end = hash_exec_end->address;
        hash_binary_search_reg = convert_reg(hash_exec_end->reg);

        point *exec_end = entry->get_point("all_params_exec_end");
        if (!exec_end)
            std::cout << "[warning] unicorn param all_params_exec_end not init" << std::endl;
        else {
            all_params_exec_end = exec_end->address;
        }

        shellcode_end = entry->end_address();
        return true;
    }

    static inline uint64_t read_ctr_el0(void) {
        uint64_t val;
        asm volatile("mrs %0, ctr_el0" : "=r"(val));
        return val;
    }

    static inline uint64_t read_cntfrq_el0(void) {
        uint64_t val;
        asm volatile("mrs %0, cntfrq_el0" : "=r"(val));
        return val;
    }

    static inline uint64_t read_cntvct() {
        uint64_t val;
        __asm__ volatile("mrs %0, cntvct_el0" : "=r"(val));
        return val;
    }

    // Handle MRS reads of system registers generically (CTR_EL0, CNTFRQ_EL0,
    // CNTVCT_EL0, CNTVCTSS_EL0). No static addresses required -> works on the
    // flattened build that scatters dozens of these timer reads as junk.
    static uint32_t hook_mrs(uc_engine *uc, uc_arm64_reg reg,
                             const uc_arm64_cp_reg *cp_reg, void *user_data) {
        if (!cp_reg) {
            return 0;
        }
        // op0==3, op1==3 covers the EL0-readable system registers used here.
        if (cp_reg->op0 == 3 && cp_reg->op1 == 3) {
            uint64_t v = 0;
            if (cp_reg->crn == 0 && cp_reg->crm == 0 && cp_reg->op2 == 1) {
                v = read_ctr_el0();                         // CTR_EL0
            } else if (cp_reg->crn == 14 && cp_reg->crm == 0 && cp_reg->op2 == 0) {
                v = read_cntfrq_el0();                       // CNTFRQ_EL0
            } else if (cp_reg->crn == 14 && cp_reg->crm == 0 && cp_reg->op2 == 2) {
                v = read_cntvct();                       // CNTVCT_EL0
            } else if (cp_reg->crn == 14 && cp_reg->crm == 0 && cp_reg->op2 == 6) {
                v = read_cntvct();                       // CNTVCTSS_EL0
            } else {
                return 0; // let unknown sysregs fall through to default behavior
            }
            uc_reg_write(uc, reg, &v);
            return 1; // handled: skip the real (trapping) read
        }
        return 0;
    }

    int init_unicorn(FindDec &findDec) {

        shellcode &code = *findDec.get_shellcode();

        uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc);
        if (err) {
            printf("Failed on uc_open() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        err = uc_ctl_set_cpu_model(uc, UC_CPU_ARM64_MAX);
        if (err != UC_ERR_OK) {
            printf("set cpu model warn %s\n", uc_strerror(err));
        }

        // 鏄犲皠涓€娈靛熀纭€鍐呭瓨锛堜唬鐮佸尯锛?
        err = uc_mem_map(uc, code.start_addr(), code.size(), UC_PROT_ALL);
        if (err) {
            close_unicorn();
            printf("Failed on uc_mem_map() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }
        err = uc_mem_write(uc, code.start_addr(), code.data(), code.size());
        if (err) {
            close_unicorn();
            printf("Failed on uc_mem_write() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        // 鏄犲皠鏍堝唴瀛橈紙鍙鍐欙紝涓嶅彲鎵ц锛?
        // The flattened routine addresses captured locals with positive SP
        // displacements (currently up to 0x768) while nested calls also grow
        // below SP. Map both sides of the synthetic stack top.
        err = uc_mem_map(uc, stack_base - stack_size, stack_size * 2,
                         UC_PROT_READ | UC_PROT_WRITE);
        if (err) {
            close_unicorn();
            printf("Failed on uc_mem_map() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        // X1
        err = uc_mem_map(uc, sp_base, 4096, UC_PROT_READ | UC_PROT_WRITE);
        if (err) {
            close_unicorn();
            printf("Failed on uc_mem_map() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        // 娉ㄥ唽鏈槧灏勫唴瀛?hook
        // Each public executor starts the routine as a fresh call. This
        // controlled return address prevents stale LR state from re-entering
        // code belonging to a previous emulation phase.
        err = uc_mem_map(uc, return_trampoline, 0x1000, UC_PROT_ALL);
        if (err) {
            close_unicorn();
            printf("Failed to map return trampoline: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }
        const uint32_t nop = 0xD503201F;
        err = uc_mem_write(uc, return_trampoline, &nop, sizeof(nop));
        if (err) {
            close_unicorn();
            printf("Failed to write return trampoline: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }
        uc_hook return_hook;
        err = uc_hook_add(uc, &return_hook, UC_HOOK_CODE,
                          (void *) return_trampoline_hook, nullptr,
                          return_trampoline, return_trampoline);
        if (err) {
            close_unicorn();
            printf("Failed to hook return trampoline: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        uc_hook hh;
        err = uc_hook_add(uc, &hh,
                          UC_HOOK_MEM_READ_UNMAPPED |
                          UC_HOOK_MEM_WRITE_UNMAPPED |
                          UC_HOOK_MEM_FETCH_UNMAPPED,
                          (void *) hook_mem_invalid, nullptr, 1, 0);
        if (err) {
            close_unicorn();
            printf("Failed on uc_hook_add() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        uc_hook hh3;
        err = uc_hook_add(uc, &hh3, UC_HOOK_INSN, (void *) hook_mrs, nullptr, 1, 0,
                          UC_ARM64_INS_MRS);
        if (err) {
            printf("[v2] add mrs hook fail %s\n", uc_strerror(err));
            close_unicorn();
            return -1;
        }

        if (!init_shellcode_offset(findDec)) {
            printf("failed init shellcode offset\n");
            close_unicorn();
            return -1;
        }

        return 0;
    }

    void close_unicorn() {
        if (uc != nullptr) {
            uc_close(uc);
            uc = nullptr;
        }
        mmap.clear();
        last_count = 0;
        any = false;
        returned_to_trampoline = false;
    }

    static std::function<void(uc_engine *uc, uint64_t address, uint32_t size,
                              void *user_data)> params_hook;

    static void get_params_hook(uc_engine *uc, uint64_t address, uint32_t size,
                                void *user_data) {
        params_hook(uc, address, size, user_data);
    }


    int execute_all_params(uint64_t X0, uint64_t X1, uint64_t el0, std::vector<VarParam> &varParams, std::vector<param> &memParams, uint64_t lo, uint64_t hi) {

           for (const auto &addr: mmap) {
            uc_mem_unmap(uc, addr, 0x1000);
        }
        mmap.clear();

        uint64_t stack_top = stack_base;

        uc_reg_write(uc, UC_ARM64_REG_SP, &stack_top);
        uc_reg_write(uc, UC_ARM64_REG_PC, &v87_compute_start);
        uc_reg_write(uc, UC_ARM64_REG_X0, &X0);
        uc_reg_write(uc, UC_ARM64_REG_TPIDR_EL0, &el0);

        uc_mem_write(uc, sp_base + 0x200, &X1, sizeof(X1));
        uc_reg_write(uc, UC_ARM64_REG_X1, &sp_base);

        uc_err err;

        uc_hook hh;
        err = uc_hook_add(uc, &hh, UC_HOOK_CODE, (void *) get_params_hook, NULL, 1, 0);
        if (err) {
            close_unicorn();
            printf("Failed on uc_hook_add() with error returned: %u (%s)\n", err,
                   uc_strerror(err));
            return -1;
        }

        params_hook = [&](uc_engine *uc, uint64_t address, uint32_t size,
                          void *user_data) {
            for (auto &p: varParams) {
                if (p.addr == address) {
                    uc_reg_read(uc, convert_reg(p.reg), &p.value);
                }
            }

            if (address == shellcode_end - 36) {
                uc_emu_stop(uc);
            }

   uint32_t insn;

            if (uc_mem_read(uc, address, &insn, 4) != UC_ERR_OK)
                return;

            const uint32_t PACGA_MASK = 0xFFE0FC00;
            const uint32_t PACGA_OPCODE = 0x9AC03000;

            if ((insn & PACGA_MASK) != PACGA_OPCODE)
                return;

            uint32_t rd = insn & 0x1f;
            uint32_t rn = (insn >> 5) & 0x1f;
            uint32_t rm = (insn >> 16) & 0x1f;

            uint64_t vd = 0, vn = 0, vm = 0;

            // v30: 修复 Unicorn 寄存器枚举不连续问题（X29=43, X30=44, X0..X28=241..269），
            // 并按 ARMv8.3-A PACGA Xd, Xn, Xm|SP 规范处理 rn=31(XZR) / rm=31(SP) / rd=31(丢弃)。
            read_gp_reg(uc, rn, false, vn);
            read_gp_reg(uc, rm, true, vm);

            // APGAKEYLO/HI_EL1 是线程系统寄存器，EL0 读不到；优先用 DFM
            // 0xC020440C 在目标进程里执行 PACGA，拿不到预言机再回退本机计算。
            if (!CoordDriverBridge::ComputePacga(vn, vm, vd))
                vd = pauth_computepac(vn, vm, {lo, hi}) & 0xFFFFFFFF00000000ULL;

            write_gp_reg(uc, rd, vd);


            printf("PACGA\n");
            printf(" Rd = X%d = 0x%llx\n", rd, (unsigned long long) vd);
            printf(" Rn = X%d = 0x%llx\n", rn, (unsigned long long) vn);
            printf(" Rm = X%d = 0x%llx\n", rm, (unsigned long long) vm);

            uint64_t pc = address + 4;
            uc_reg_write(uc, UC_ARM64_REG_PC, &pc);
        };


        std::cout << "[params]unicorn start: from-0x" << dfm_dec_format::Format("{:x}", v87_compute_start)
                  << " to-0x" << dfm_dec_format::Format("{:x}", v87_compute_start)
                  << std::endl;

        any = true;
        begin_emulation_stage();
        err = uc_emu_start(uc, v87_compute_start, all_params_exec_end, 1000 * 1000 * 10, 0);
        if (err) {
            uint64_t pc;
            uint64_t lr;
            uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
            uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
            printf("PC = 0x%lx\n", pc);
            printf("LR = 0x%lx\n", lr);
            printf("[params-for_SP]Failed on uc_emu_start() with error returned: %u (%s)\n", err, uc_strerror(err));
            //return -1;
        }

        if (returned_to_trampoline) {
            any = false;
            uc_hook_del(uc, hh);
            params_hook = nullptr;
            printf("[params-for_SP] routine returned before parameter boundary\n");
            return -2;
        }

        uint64_t sp;
        uc_reg_read(uc, UC_ARM64_REG_SP, &sp);
        for (auto &p: memParams) {
            // Capture the value produced by the emulated prologue. For a
            // chained memory expression this is the root pointer stored on
            // the stack, not the final leaf value. The caller resolves the
            // chain in target memory after this function returns.
            p.value = 0;
            const size_t capture_size = p.offset.empty() ? p.size : sizeof(p.value);
            const uc_err read_err = uc_mem_read(uc, sp + p.disp, &p.value, capture_size);
            if (read_err != UC_ERR_OK) {
                any = false;
                uc_hook_del(uc, hh);
                params_hook = nullptr;
                printf("[params] read stack param failed name=%s sp=0x%llx disp=%d size=%zu err=%u (%s)\n",
                       p.name.c_str(),
                       static_cast<unsigned long long>(sp),
                       p.disp,
                       capture_size,
                       read_err,
                       uc_strerror(read_err));
                return -1;
            }
        }

        stack_top = stack_base;
        uc_reg_write(uc, UC_ARM64_REG_SP, &stack_top);

        uc_reg_write(uc, UC_ARM64_REG_PC, &v87_compute_start);
        uc_reg_write(uc, UC_ARM64_REG_X0, &X0);
        uc_reg_write(uc, UC_ARM64_REG_TPIDR_EL0, &el0);

        uc_mem_write(uc, sp_base + 0x200, &X1, sizeof(X1));
        uc_reg_write(uc, UC_ARM64_REG_X1, &sp_base);

        std::cout << "[params]unicorn start: from-0x" << dfm_dec_format::Format("{:x}", v87_compute_start)
                  << " to-0x" << dfm_dec_format::Format("{:x}", all_params_exec_end)
                  << std::endl;

        begin_emulation_stage();
        // v30: 补充 10 秒超时上限，防止混淆控制流死循环永久卡死后台线程。
        err = uc_emu_start(uc, v87_compute_start, all_params_exec_end, 1000 * 1000 * 10, 0);
        if (err) {
            any = false;
            uc_hook_del(uc, hh);
            params_hook = nullptr;
            uint64_t pc;
            uint64_t lr;
            uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
            uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
            printf("PC = 0x%lx\n", pc);
            printf("LR = 0x%lx\n", lr);
            printf("[param-for_X?]Failed on uc_emu_start() with error returned: %u (%s)\n", err, uc_strerror(err));
            return -1;
        }


        if (returned_to_trampoline) {
            any = false;
            uc_hook_del(uc, hh);
            params_hook = nullptr;
            printf("[param-for_X?] routine returned before parameter boundary\n");
            return -2;
        }

        any = false;
        uc_hook_del(uc, hh);
        params_hook = nullptr;

        return 0;
    }

    int execute_hash_binary_search(uint64_t X0, uint64_t X1, uint32_t count, uint64_t &x8, uint64_t el0) {
        if (last_count != count) {
            last_count = count;
            for (const auto &addr: mmap) {
                uc_mem_unmap(uc, addr, 0x1000);
            }
            mmap.clear();
        }

        uint64_t stack_top = stack_base;    // 鍒濆 SP = 鏍堝簳锛堥珮鍦板潃锛?

        // 璁剧疆 SP 瀵勫瓨鍣?
        uc_reg_write(uc, UC_ARM64_REG_SP, &stack_top);

        // 璁剧疆 PC
        uc_reg_write(uc, UC_ARM64_REG_PC, &hash_binary_search_start);
        uc_reg_write(uc, UC_ARM64_REG_X0, &X0);
        uc_reg_write(uc, UC_ARM64_REG_TPIDR_EL0, &el0);
        uc_mem_write(uc, sp_base + 0x200, &X1, sizeof(X1));
        uc_reg_write(uc, UC_ARM64_REG_X1, &sp_base);

        // Discard translated blocks from parameter discovery before executing
        // the same flattened routine with the hash stop boundary.
        uc_ctl_flush_tb(uc);
        begin_emulation_stage();
        uc_err err = uc_emu_start(uc, hash_binary_search_start,
                                  hash_binary_search_end, 1000 * 100, 0);
        if (err) {
            uint64_t pc;
            uint64_t lr;
            uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
            uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
            printf("PC = 0x%lx\n", pc);
            printf("LR = 0x%lx\n", lr);
            printf("Failed on uc_emu_start() with error returned: %u (%s)\n", err, uc_strerror(err));
            return err;
        }

        if (returned_to_trampoline) {
            printf("[hash] routine returned before hash boundary\n");
            return -2;
        }

        uint64_t pc;
        uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
        if (pc != hash_binary_search_end) {
            printf("time out!\n");
            return -2;
        }

        x8 = 0;
        uc_reg_read(uc, hash_binary_search_reg, &x8);

        std::cout << "X8 = 0x" << dfm_dec_format::Format("{:x}", x8) << std::endl;

        return 0;
    }

    uint64_t execute_v87_compute(uint64_t X0) {
        if (v87_compute_end == 0)
            return 0;

           for (const auto &addr: mmap) {
            uc_mem_unmap(uc, addr, 0x1000);
        }
        mmap.clear();

        uint64_t stack_top = stack_base;

        uc_reg_write(uc, UC_ARM64_REG_SP, &stack_top);

        // 璁剧疆 PC
        uc_reg_write(uc, UC_ARM64_REG_PC, &v87_compute_start);
        uc_reg_write(uc, UC_ARM64_REG_X0, &X0);

        std::cout << "[v87]unicorn start: from-0x" << dfm_dec_format::Format("{:x}", v87_compute_start)
                  << " to-0x" << dfm_dec_format::Format("{:x}", v87_compute_end)
                  << std::endl;
        printf("x0: %llx\n", static_cast<unsigned long long>(X0));
        // 寮€濮嬫墽琛岋紙鎸囧畾 start 鍜?end锛?
        begin_emulation_stage();
        uc_err err = uc_emu_start(uc, v87_compute_start, v87_compute_end, 1000 * 1000 * 2, 0);
        if (err) {
            printf("[v87]Failed on uc_emu_start() with error returned: %u (%s)\n", err, uc_strerror(err));
            uint64_t pc;
            uint64_t lr;
            uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
            uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
            printf("PC = 0x%lx\n", pc);
            printf("LR = 0x%lx\n", lr);
            printf("Failed on uc_emu_start() with error returned: %u (%s)\n", err, uc_strerror(err));
            return 0;
        }
        // 璇诲彇 X8
        if (returned_to_trampoline) {
            printf("[v87] routine returned before v87 boundary\n");
            return 0;
        }

        uint64_t x8 = 0;
        uc_reg_read(uc, v87_compute_reg, &x8);

        // v87_compute_end points at the STR instruction itself and Unicorn's
        // end address is exclusive. Preserve the value in the stack slot that
        // the later hash path reloads.
        if (uc_mem_write(uc, stack_base + 0x768, &x8, sizeof(x8)) !=
            UC_ERR_OK) {
            printf("[v87] failed to persist stack slot\n");
            return 0;
        }

        std::cout << "X8 = 0x" << dfm_dec_format::Format("{:x}", x8) << std::endl;
        return x8;
    }
}
