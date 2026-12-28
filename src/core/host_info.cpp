#include "core/host_info.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <string_view>
#include <sys/utsname.h>
#include <thread>

namespace sanbot::core {

namespace {

std::uint64_t parse_meminfo_kib(std::string_view line, std::string_view key) noexcept {
    if (!line.starts_with(key)) return 0;
    line.remove_prefix(key.size());
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
        line.remove_prefix(1);
    }
    return static_cast<std::uint64_t>(std::strtoull(std::string(line).c_str(), nullptr, 10));
}

} 

std::string detect_host_arch() noexcept {
    struct utsname uts{};
    if (::uname(&uts) == 0 && uts.machine[0] != '\0') {
        return std::string(uts.machine);
    }
#if defined(__aarch64__)
    return "aarch64";
#elif defined(__x86_64__)
    return "x86_64";
#else
    return "unknown";
#endif
}

HostResources detect_host_resources() noexcept {
    HostResources info;
    info.arch = detect_host_arch();

    const unsigned int hc = std::thread::hardware_concurrency();
    info.cpu_cores = (hc > 0) ? static_cast<int>(hc) : 1;

    std::uint64_t mem_kib = 0;
    std::uint64_t swap_kib = 0;
    std::ifstream meminfo("/proc/meminfo");
    if (meminfo.is_open()) {
        std::string line;
        while (std::getline(meminfo, line)) {
            if (mem_kib == 0) {
                mem_kib = parse_meminfo_kib(line, "MemTotal:");
            }
            if (swap_kib == 0) {
                swap_kib = parse_meminfo_kib(line, "SwapTotal:");
            }
            if (mem_kib > 0 && swap_kib > 0) break;
        }
    }

    info.ram_mib = mem_kib / 1024;
    info.swap_mib = swap_kib / 1024;

    const std::uint64_t effective_mib = info.ram_mib + (info.swap_mib / 2);
    int max_mem_jobs = 1;
    if (effective_mib > 2048) {
        max_mem_jobs = static_cast<int>((effective_mib - 2048) / 2048);
    }
    max_mem_jobs = std::max(1, max_mem_jobs);

    info.recommended_jobs = std::max(1, std::min(info.cpu_cores, max_mem_jobs));
    info.full_matrix = (info.cpu_cores >= 16 && info.ram_mib >= 32768);
    return info;
}

}
