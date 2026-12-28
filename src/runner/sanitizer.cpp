#include "runner/sanitizer.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>

namespace sanbot::runner {

namespace {

struct RawFinding {
    std::size_t pos{0};
    std::string summary;
    std::string signature;
    std::string block;
};

std::string_view first_line(std::string_view sv) noexcept {
    auto nl = sv.find('\n');
    std::string_view line = (nl == std::string_view::npos) ? sv : sv.substr(0, nl);
    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
    }
    return line;
}

std::string extract_block(std::string_view text, std::size_t start_pos, std::size_t max_bytes) {
    std::size_t block_start = start_pos;
    auto prev_eq = text.rfind("====", start_pos);
    if (prev_eq != std::string_view::npos && (start_pos - prev_eq) < 120) {
        auto line_start = text.rfind('\n', prev_eq);
        block_start = (line_start == std::string_view::npos) ? 0 : line_start + 1;
    }

    std::size_t block_end = text.size();
    const std::size_t search_from = start_pos + 1;
    if (search_from < text.size()) {
        const auto next_tap = text.find("\n――――――――――", search_from);
        if (next_tap != std::string_view::npos) {
            block_end = std::min(block_end, next_tap);
        }
        const auto next_eq = text.find("\n=================================================================\n==", search_from);
        if (next_eq != std::string_view::npos) {
            block_end = std::min(block_end, next_eq);
        }
        const auto next_summary = text.find("SUMMARY: AddressSanitizer:", search_from);
        if (next_summary != std::string_view::npos) {
            auto sum_end = text.find('\n', next_summary);
            block_end = std::min(block_end, (sum_end == std::string_view::npos) ? text.size() : sum_end + 1);
        }
    }

    const std::size_t available = (block_end > block_start) ? (block_end - block_start) : 0;
    const std::size_t len = std::min(max_bytes, available);
    return std::string(text.substr(block_start, len));
}

bool is_all_digits(std::string_view sv) noexcept {
    if (sv.empty()) return false;
    for (char c : sv) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

bool has_ubsan_location_prefix(std::string_view prefix) noexcept {
    while (!prefix.empty() && std::isspace(static_cast<unsigned char>(prefix.front()))) {
        prefix.remove_prefix(1);
    }
    if (prefix.empty()) return false;

    const auto last_colon = prefix.rfind(':');
    if (last_colon == std::string_view::npos || last_colon == 0) return false;
    if (!is_all_digits(prefix.substr(last_colon + 1))) return false;

    std::string_view file_part = prefix.substr(0, last_colon);
    const auto prev_colon = file_part.rfind(':');
    if (prev_colon != std::string_view::npos && prev_colon > 0 &&
        is_all_digits(file_part.substr(prev_colon + 1))) {
        file_part = file_part.substr(0, prev_colon);
    }

    if (file_part.empty()) return false;
    for (char c : file_part) {
        if (std::isspace(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

std::string build_stack_signature(std::string_view block, std::string_view fallback) {
    std::string sig(fallback);
    std::size_t pos = 0;
    int frames = 0;
    while (pos < block.size() && frames < 4) {
        const auto nl = block.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos) ? block.substr(pos) : block.substr(pos, nl - pos);
        while (!line.empty() && std::isspace(static_cast<unsigned char>(line.front()))) {
            line.remove_prefix(1);
        }
        if (line.starts_with('#') && line.size() > 3 && std::isdigit(static_cast<unsigned char>(line[1]))) {
            const auto in_pos = line.find(" in ");
            if (in_pos != std::string_view::npos) {
                sig.push_back('|');
                sig.append(line.substr(in_pos + 4));
                ++frames;
            }
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return sig;
}

}

SanitizerFinding parse_sanitizer_output(std::string_view combined_output) {
    SanitizerFinding res;
    std::vector<RawFinding> findings;
    constexpr std::size_t kMaxBlockBytes = 16 * 1024;
    constexpr std::size_t kMaxTotalReportBytes = 64 * 1024;

    constexpr std::string_view lsan_marker = "ERROR: LeakSanitizer:";
    std::size_t pos = 0;
    while ((pos = combined_output.find(lsan_marker, pos)) != std::string_view::npos) {
        auto rest = combined_output.substr(pos + lsan_marker.size());
        std::string detail(first_line(rest));

        auto direct_pos = rest.find("Direct leak of ");
        if (direct_pos != std::string_view::npos && direct_pos < 512) {
            detail = std::string(first_line(rest.substr(direct_pos)));
        }
        std::string summary = "LSan:" + (detail.empty() ? " detected memory leaks" : " " + detail);
        std::string block = extract_block(combined_output, pos, kMaxBlockBytes);
        std::string sig = build_stack_signature(block, summary);

        findings.push_back({pos, std::move(summary), std::move(sig), std::move(block)});
        pos += lsan_marker.size();
    }

    constexpr std::string_view asan_marker = "ERROR: AddressSanitizer:";
    pos = 0;
    while ((pos = combined_output.find(asan_marker, pos)) != std::string_view::npos) {
        auto rest = combined_output.substr(pos + asan_marker.size());
        std::string detail(first_line(rest));
        std::string summary = "ASan:" + (detail.empty() ? " memory error" : detail);
        std::string block = extract_block(combined_output, pos, kMaxBlockBytes);
        std::string sig = build_stack_signature(block, summary);

        findings.push_back({pos, std::move(summary), std::move(sig), std::move(block)});
        pos += asan_marker.size();
    }

    constexpr std::string_view ubsan_marker = ": runtime error:";
    pos = 0;
    while ((pos = combined_output.find(ubsan_marker, pos)) != std::string_view::npos) {
        const auto line_start = combined_output.rfind('\n', pos);
        const std::size_t start = (line_start == std::string_view::npos) ? 0 : line_start + 1;
        const std::string_view prefix = combined_output.substr(start, pos - start);

        if (has_ubsan_location_prefix(prefix)) {
            auto rest = combined_output.substr(pos + ubsan_marker.size());
            std::string detail(first_line(rest));
            std::string summary = "UBSan:" + (detail.empty() ? " undefined behavior" : detail);
            std::string block = extract_block(combined_output, start, kMaxBlockBytes);
            std::string sig = std::string(prefix) + "|" + summary;

            findings.push_back({start, std::move(summary), std::move(sig), std::move(block)});
        }
        pos += ubsan_marker.size();
    }

    if (findings.empty()) {
        return res;
    }

    std::sort(findings.begin(), findings.end(), [](const RawFinding& a, const RawFinding& b) {
        return a.pos < b.pos;
    });

    // Deduplicar reportes idénticos entre distintos subtests
    std::vector<RawFinding> unique_findings;
    for (auto& f : findings) {
        const bool dup = std::any_of(unique_findings.begin(), unique_findings.end(),
                                     [&](const RawFinding& u) { return u.signature == f.signature; });
        if (!dup) {
            unique_findings.push_back(std::move(f));
        }
    }

    res.detected = true;
    if (unique_findings.size() == 1) {
        res.summary = unique_findings[0].summary;
        res.clean_report = unique_findings[0].block;
    } else {
        res.summary = unique_findings[0].summary + " (+" +
                      std::to_string(unique_findings.size() - 1) + " more)";
        for (std::size_t i = 0; i < unique_findings.size(); ++i) {
            if (res.clean_report.size() >= kMaxTotalReportBytes) {
                res.clean_report += "\n... [additional sanitizer reports truncated at 64 KiB] ...\n";
                break;
            }
            if (i > 0) {
                res.clean_report += "\n-----------------------------------------------------------------\n";
            }
            res.clean_report += "[Finding " + std::to_string(i + 1) + "/" +
                                std::to_string(unique_findings.size()) + "] " +
                                unique_findings[i].summary + "\n" +
                                unique_findings[i].block;
        }
    }

    return res;
}

} 
