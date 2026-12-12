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

        uint32_t get_ring_offset() {
            return ring_offset;
        }

        // 诊断：把 find_dec 失败时的入口方法反汇编落盘。
        uint64_t analyzed_end_address() {
            return entry ? entry->end_address() : 0;
        }

        uint32_t analyzed_madd_count() {
            if (!entry) {
                return 0;
            }
            const uint32_t stop = binary_.insn_count();
            uint32_t count = 0;
            for (uint32_t i = entry->start_i(); i < stop; ++i) {
                const int id = binary_.id_at(i);
                if (id == ARM64_INS_MADD || id == ARM64_INS_SMADDL) {
                    ++count;
                }
            }
            return count;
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
