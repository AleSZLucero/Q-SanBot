#pragma once

#include <cstdint>
#include <string>

namespace sanbot::core {

struct HostResources {
    std::string arch;
    int cpu_cores{1};
    std::uint64_t ram_mib{0};
    std::uint64_t swap_mib{0};
    int recommended_jobs{2};
    bool full_matrix{false};
};

[[nodiscard]] std::string detect_host_arch() noexcept;
[[nodiscard]] HostResources detect_host_resources() noexcept;

}

