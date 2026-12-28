#include "core/config.hpp"
#include "core/host_info.hpp"
#include "core/logger.hpp"
#include "core/process.hpp"
#include "runner/builder.hpp"
#include "runner/diff_router.hpp"
#include "runner/sanitizer.hpp"
#include "runner/test_runner.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifndef SANBOT_VERSION
#define SANBOT_VERSION "0.0.0-dev"
#endif

namespace fs = std::filesystem;

namespace {

constexpr std::string_view kVersion = SANBOT_VERSION;

void print_usage(const char* prog) noexcept {
    std::fprintf(stdout,
        "Q-PatchRipper %.*s — Local ASan/LSan/UBSan Sanitizer Runner for QEMU\n\n"
        "Usage: %s [OPTIONS] [file1.c file2.c ...]\n\n"
        "If no files are passed, modified/untracked files from 'git diff HEAD' are used.\n\n"
        "Options:\n"
        "  --extra <item>       Add an extra target (e.g. riscv64-softmmu) or test/suite\n"
        "                       (e.g. suite:block, qtest-x86_64/cxl-test) to the plan\n"
        "  --killpatch          Enable full all-targets build & cross-arch test matrix\n"
        "  --targeted           Force subsystem-targeted build (default on <16c/32GB)\n"
        "  --include-slow       Include Meson 'slow' test suite\n"
        "  --repo-dir <dir>     Path to local QEMU git repository (default: .)\n"
        "  --config-dir <dir>   Path to directory containing subsystems.toml\n"
        "  --cache-dir <dir>    Path to persistent sanitizer build profiles\n"
        "  --jobs <N>           Parallel build jobs for ninja (default: auto-detected)\n"
        "  --version            Print version information and exit\n"
        "  --help               Show this help message and exit\n",
        static_cast<int>(kVersion.size()), kVersion.data(), prog);
}

fs::path resolve_config_dir(const std::string& explicit_dir, const fs::path& repo_dir) {
    std::error_code ec;
    if (!explicit_dir.empty()) {
        return fs::path(explicit_dir);
    }

    std::vector<fs::path> candidates = {
        fs::current_path(ec) / "config",
        repo_dir / "config"
    };

    const fs::path self_exe = fs::canonical("/proc/self/exe", ec);
    if (!ec && self_exe.has_parent_path()) {
        const fs::path bin_dir = self_exe.parent_path();
        if (bin_dir.has_parent_path()) {
            candidates.push_back(bin_dir.parent_path() / "share" / "qpatchripper");
            candidates.push_back(bin_dir.parent_path() / "config");
        }
    }

    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg != '\0') {
        candidates.push_back(fs::path(xdg) / "qpatchripper");
    }
    if (const char* home = std::getenv("HOME"); home && *home != '\0') {
        candidates.push_back(fs::path(home) / ".config" / "qpatchripper");
    }
    candidates.emplace_back("/usr/local/share/qpatchripper");
    candidates.emplace_back("/usr/share/qpatchripper");

    for (const auto& dir : candidates) {
        if (fs::exists(dir / "subsystems.toml", ec)) {
            return dir;
        }
    }
    return fs::path("config");
}

std::string normalize_repo_relpath(const fs::path& repo_dir, const std::string& raw_path) {
    std::error_code ec;
    fs::path p(raw_path);
    if (p.is_absolute()) {
        fs::path rel = fs::relative(p, repo_dir, ec);
        if (!ec && !rel.empty() && !rel.native().starts_with("..")) {
            return rel.generic_string();
        }
    }
    std::string s = p.lexically_normal().generic_string();
    while (s.starts_with("./")) {
        s.erase(0, 2);
    }
    return s;
}

std::vector<std::string> detect_git_dirty_files(const fs::path& repo_dir) {
    std::vector<std::string> files;
    auto push_lines = [&](std::string_view text) {
        std::size_t pos = 0;
        while (pos < text.size()) {
            std::size_t eol = text.find('\n', pos);
            std::string_view line = (eol == std::string_view::npos)
                                        ? text.substr(pos)
                                        : text.substr(pos, eol - pos);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
                line.remove_suffix(1);
            }
            if (!line.empty()) {
                std::string norm = normalize_repo_relpath(repo_dir, std::string(line));
                if (std::find(files.begin(), files.end(), norm) == files.end()) {
                    files.push_back(std::move(norm));
                }
            }
            if (eol == std::string_view::npos) break;
            pos = eol + 1;
        }
    };

    sanbot::core::ProcessOptions opts;
    opts.working_dir = repo_dir.string();

    auto diff_res = sanbot::core::run_process({"git", "diff", "--name-only", "HEAD"}, opts);
    if (!diff_res.spawn_failed && diff_res.exit_code == 0) {
        push_lines(diff_res.stdout_data);
    }

    auto untracked_res = sanbot::core::run_process(
        {"git", "ls-files", "--others", "--exclude-standard"}, opts);
    if (!untracked_res.spawn_failed && untracked_res.exit_code == 0) {
        push_lines(untracked_res.stdout_data);
    }

    return files;
}

void push_unique_str(std::vector<std::string>& vec, const std::string& val) {
    if (std::find(vec.begin(), vec.end(), val) == vec.end()) {
        vec.push_back(val);
    }
}

void apply_extra_items(sanbot::runner::ExecutionPlan& plan,
                       const std::vector<std::string>& extras,
                       bool& force_rust) {
    for (const auto& item : extras) {
        if (item == "rust" || item == "--enable-rust") {
            force_rust = true;
            continue;
        }
        if (std::string_view(item).ends_with("-softmmu") ||
            std::string_view(item).ends_with("-linux-user") ||
            std::string_view(item).ends_with("-bsd-user")) {
            if (!plan.full_targets) {
                push_unique_str(plan.targets, item);
            }
            continue;
        }
        push_unique_str(plan.tests, item);
    }
}

std::string join_items(const std::vector<std::string>& items) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out += ", ";
        out += items[i];
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const sanbot::core::HostResources host = sanbot::core::detect_host_resources();

    std::string repo_dir_arg = ".";
    std::string config_dir_arg;
    std::string cache_dir_arg;
    int jobs = host.recommended_jobs;
    bool killpatch = host.full_matrix;
    bool include_slow = false;
    std::vector<std::string> extras;
    std::vector<std::string> raw_files;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "--version" || arg == "-v") {
            std::fprintf(stdout, "qpatchripper %.*s\n",
                         static_cast<int>(kVersion.size()), kVersion.data());
            return 0;
        }
        if (arg == "--killpatch")    { killpatch = true; continue; }
        if (arg == "--targeted")     { killpatch = false; continue; }
        if (arg == "--include-slow") { include_slow = true; continue; }
        if (arg == "--extra" && i + 1 < argc)      { extras.emplace_back(argv[++i]); continue; }
        if (arg == "--repo-dir" && i + 1 < argc)   { repo_dir_arg = argv[++i]; continue; }
        if (arg == "--config-dir" && i + 1 < argc) { config_dir_arg = argv[++i]; continue; }
        if (arg == "--cache-dir" && i + 1 < argc)  { cache_dir_arg = argv[++i]; continue; }
        if (arg == "--jobs" && i + 1 < argc)       { jobs = std::max(1, std::atoi(argv[++i])); continue; }

        if (arg.starts_with("-")) {
            sanbot::log::error("Unknown command-line option: " + std::string(arg));
            print_usage(argv[0]);
            return 1;
        }
        raw_files.emplace_back(arg);
    }

    std::error_code ec;
    const fs::path repo_dir = fs::canonical(repo_dir_arg, ec);
    if (ec || !fs::exists(repo_dir / "configure", ec)) {
        sanbot::log::error("Target directory does not look like a QEMU source tree (missing ./configure): " + repo_dir_arg);
        return 1;
    }

    const fs::path config_dir = resolve_config_dir(config_dir_arg, repo_dir);
    auto subsys_cfg = sanbot::core::load_subsystems((config_dir / "subsystems.toml").string());
    if (!subsys_cfg) {
        sanbot::log::error("Failed to load subsystems.toml from: " + config_dir.string());
        return 1;
    }

    std::vector<std::string> changed_files;
    if (!raw_files.empty()) {
        for (const auto& rf : raw_files) {
            changed_files.push_back(normalize_repo_relpath(repo_dir, rf));
        }
    } else {
        changed_files = detect_git_dirty_files(repo_dir);
    }

    if (changed_files.empty()) {
        sanbot::log::info("No files specified and no uncommitted changes found in " + repo_dir.string());
        return 0;
    }

    auto plan = sanbot::runner::build_execution_plan(
        changed_files, *subsys_cfg, host.arch, killpatch);

    if (plan.skip) {
        sanbot::log::info("All specified files are non-buildable documentation/metadata. Nothing to sanitize.");
        return 0;
    }

    bool touches_rust = killpatch ||
        std::any_of(changed_files.begin(), changed_files.end(), [](const std::string& f) {
            return std::string_view(f).starts_with("rust/");
        });

    apply_extra_items(plan, extras, touches_rust);

    const fs::path cache_root = cache_dir_arg.empty()
        ? (repo_dir / ".qpatchripper-builds")
        : fs::weakly_canonical(cache_dir_arg, ec);
    const fs::path builds_root = cache_root / "builds";
    fs::create_directories(builds_root, ec);

    std::fprintf(stdout,
        "========================================================================\n"
        " Q-PatchRipper %.*s | Mode: %s | Host: %s (%d cores, -j%d)\n"
        " Files:      %s\n"
        " Subsystems: %s\n"
        " Targets:    %s\n"
        "========================================================================\n",
        static_cast<int>(kVersion.size()), kVersion.data(),
        killpatch ? "KILLPATCH (all-targets)" : "TARGETED (smart-route)",
        host.arch.c_str(), host.cpu_cores, jobs,
        join_items(changed_files).c_str(),
        plan.matched_subsystems.empty() ? "default-fallback" : join_items(plan.matched_subsystems).c_str(),
        join_items(plan.targets).c_str());

    const int build_timeout = killpatch ? 3600 : 1800;
    const int test_timeout = killpatch ? 3600 : 1200;

    const auto build_res = sanbot::runner::configure_and_build_qemu(
        repo_dir, builds_root, plan.targets, touches_rust, jobs, build_timeout);

    if (!build_res.ok) {
        sanbot::log::error("Build failed: " + build_res.error_summary);
        const fs::path fail_log = cache_root / "last-run.log";
        std::ofstream ofs(fail_log);
        if (ofs.is_open()) ofs << build_res.raw_detail;
        std::fprintf(stderr, "Full build log written to: %s\n", fail_log.c_str());
        return 1;
    }

    const sanbot::runner::TestRunConfig test_cfg{
        config_dir,
        cache_root,
        repo_dir,
        build_res.resolved_build_dir,
        host.arch,
        jobs,
        test_timeout,
        include_slow
    };

    const auto test_res = sanbot::runner::run_sanitized_tests(test_cfg, plan, changed_files);
    const auto finding = sanbot::runner::parse_sanitizer_output(test_res.combined_log);

    const fs::path report_path = cache_root / "last-run.log";
    {
        std::ofstream ofs(report_path);
        if (ofs.is_open()) {
            ofs << test_res.combined_log;
        }
    }

    std::fprintf(stdout, "\n------------------------------------------------------------------------\n");
    if (finding.detected) {
        std::fprintf(stderr,
            "[RIPPED!] %s\n"
            "Full log: %s\n",
            finding.summary.c_str(),
            report_path.string().c_str());
        return 2;
    }

    if (test_res.timed_out || test_res.exit_code != 0) {
        std::fprintf(stderr,
            "[FAIL] Tests exited with code %d%s\n"
            "Full log: %s\n",
            test_res.exit_code,
            test_res.timed_out ? " (TIMED OUT)" : "",
            report_path.string().c_str());
        return 1;
    }

    std::fprintf(stdout,
        "[CLEAN] All sanitized tests passed! (Log: %s)\n",
        report_path.string().c_str());
    return 0;
}
