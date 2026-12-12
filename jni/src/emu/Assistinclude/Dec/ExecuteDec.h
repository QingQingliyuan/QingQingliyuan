#pragma once

#include "FindDec.h"

namespace coord_dec {
    int execute_hash_binary_search(uint64_t X0, uint64_t X1, uint32_t count, uint64_t &x8, uint64_t el0 = 0);

    int execute_all_params(uint64_t X0, uint64_t X1, uint64_t el0, std::vector<VarParam> &varParams, std::vector<param> &memParams, uint64_t lo, uint64_t hi);

    uint64_t execute_v87_compute(uint64_t X0);

    int execute_salt_1p(uint64_t X0, uint64_t X1, uint64_t el0, uint64_t &retX0);

    int init_unicorn(FindDec &code);

    void close_unicorn();
}
