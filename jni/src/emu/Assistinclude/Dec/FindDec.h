#pragma once
#include "Find.h"
#include "Analyze.h"

namespace coord_dec {
   
    struct param {
        std::string name;
        uint32_t size;
        int32_t disp;
        uint64_t value;
        std::vector<int32_t> offset;
    };

    class FindDec : public Find {

        uint32_t ring_offset = 0;
        uint32_t v87_str_point = 0;
        uint32_t ring_offset_madd_block = 0;
        uint32_t hash_end_madd = 0;

        method* entry = nullptr;

        std::string ring_index_param;

        std::unordered_map<std::string, uint64_t> params;

        bool find_v87_by_sysreg(arm64_sysreg sysreg);
        bool find_v87_str();
        bool analyze_base_index_calc();
        bool find_pool_ptr_offset();
        bool find_binary_search_end();

        bool analyze_index_calc();

        bool analyze_hash_binary_search();

        bool find_ring_offset();
        bool patch();
    public:
        // New-build adaptation: the CTR_EL0 anchor is gone from recent
        // libUE4 builds. Auto tries every known sysreg anchor and degrades
        // gracefully (v87 phase optional) when none is present.
        enum class AnchorMode {
            Auto = 0,
            CtrlEl0,
            CntVct,
            CntFrq,
        };
        AnchorMode anchor_mode = AnchorMode::Auto;
        bool v87_supported = false;

        Analyze analyze;
        std::shared_ptr<Expr> index_expr;
        std::vector<param> mem_param_list;
        int64_t index_offset = 0;
        int32_t pool_ptr_offset = 0;
        // v36: find_dec 失败时说明断在哪一级（create_method / 二分查找 /
        // index_calc / patch），直接写进 dec.txt 与主日志，不再只有一行 madd=N。
        std::string last_error;

        uint32_t get_ring_offset() {
            return ring_offset;
        }

        // 诊断：把 find_dec 失败时的入口方法反汇编落盘。
        uint64_t analyzed_end_address() {
            return entry ? entry->end_address() : 0;
        }

        // v17 P1: 只数方法体内（start_i..end_i）的 MADD/SMADDL。
        // 旧实现数到整个分析窗口（256KB + 1280KB）的末尾，日志里的
        // madd=890 其实是窗口里别的函数贡献的，会把人带偏。
        uint32_t analyzed_madd_count() {
            if (!entry) {
                return 0;
            }
            const uint32_t start = entry->start_i();
            const uint32_t stop = entry->end_i();
            uint32_t count = 0;
            for (uint32_t i = start; i < stop; ++i) {
                const int id = binary_.id_at(i);
                if (id == ARM64_INS_MADD || id == ARM64_INS_SMADDL) {
                    ++count;
                }
            }
            return count;
        }

        // 方法体字节数（end_address - start_address），失败行一起打印。
        uint64_t analyzed_method_size() {
            if (!entry) {
                return 0;
            }
            const uint64_t start = entry->start_address();
            const uint64_t end = entry->end_address();
            return end > start ? end - start : 0;
        }

        uint32_t analyzed_insn_count() {
            if (!entry) {
                return 0;
            }
            return entry->end_i() - entry->start_i();
        }

        void dump_entry_text(FILE* out, uint64_t address, uint32_t max_count) {
            binary_.dump_text(out, address, max_count);
        }

        int find_dec(uint64_t entry_address);

        void setup_param() {
            for (const auto &p: mem_param_list) {
                params[p.name] = p.value;
            }

            for (const auto &p :analyze.varParams) {
                params[p.name] = p.value;
            }
        }

        uint64_t decode_ring_slot(uint64_t index) {
            params[ring_index_param] = index;
            return index_expr->eval(params);
        }
    };
}
