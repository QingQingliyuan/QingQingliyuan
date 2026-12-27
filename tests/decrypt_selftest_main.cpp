#include "decrypt/coordinate_decrypt_lab.h"

#include <cstdio>

int main()
{
    using namespace qingqingliyuan::decrypt::lab;

    const LabReport report = CoordinateDecryptLab::RunSelfTests();
    std::printf("================================================================\n");
    std::printf("CoordinateDecryptLab Offline Self-Test\n");
    std::printf("Notice: %s\n", report.disclaimer.c_str());
    std::printf("================================================================\n");

    for (const TrackReport &tr : report.tracks)
    {
        std::printf("\n[%s] %s | synthetic=%s | elapsed=%.3f ms\n",
                    tr.passed ? "PASS" : "FAIL",
                    tr.name.c_str(),
                    tr.is_synthetic ? "true" : "false",
                    tr.elapsed_ms);
        if (!tr.failure_reason.empty())
            std::printf("  Failure: %s\n", tr.failure_reason.c_str());
        for (const CaseResult &c : tr.cases)
        {
            std::printf("  - %-44s [%s] %s\n",
                        c.name.c_str(),
                        c.passed ? "PASS" : "FAIL",
                        c.detail.c_str());
        }
    }

    const auto &boundary = dfm::coord::pure::GetAlgorithmBoundaryInfo();
    std::printf("\n----------------------------------------------------------------\n");
    std::printf("Pure Algorithm vs Real-Game Boundary Summary\n");
    std::printf("  Matched models:\n");
    for (const char *m : boundary.matched_components)
        std::printf("    * %s\n", m);
    std::printf("  Live-only / unrecoverable offline:\n");
    for (const char *u : boundary.unrecoverable_live_only)
        std::printf("    * %s\n", u);

    std::printf("\n================================================================\n");
    std::printf("TOTAL: %s | %d/%d cases passed | %.3f ms\n",
                report.all_passed ? "PASS" : "FAIL",
                report.passed_cases,
                report.total_cases,
                report.total_elapsed_ms);
    std::printf("================================================================\n");
    return report.all_passed ? 0 : 1;
}
