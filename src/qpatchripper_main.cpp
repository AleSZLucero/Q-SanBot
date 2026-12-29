#include "core/config.hpp"
#include "core/host_info.hpp"
#include "core/logger.hpp"
#include "core/process.hpp"
#include "runner/builder.hpp"
#include "runner/diff_router.hpp"
#include "runner/sanitizer.hpp"
#include "runner/test_runner.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <sstream>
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
        "If no files or --commits are passed, uncommitted/untracked files from 'git diff HEAD' are used.\n\n"
        "Options:\n"
        "  --commits <N>, -n <N> Include files touched in the last N git commits (HEAD~N..HEAD)\n"
        "  --dry-run             Show resolved subsystems, targets, and tests without building/running\n"
        "  --clean               Wipe cached sanitizer build profiles before configuring\n"
        "  --cleanall            Remove the entire .qpatchripper-builds cache directory and exit\n"
        "  --extra <item>        Add an extra target (e.g. riscv64-softmmu), test/suite\n"
        "                        (e.g. suite:block, qtest-x86_64/cxl-test), or 'rust'\n"
        "  --killpatch           Enable full all-targets build & cross-arch test matrix\n"
        "  --targeted            Force subsystem-targeted build (default on <16c/32GB)\n"
        "  --include-slow        Include Meson 'slow' test suite\n"
        "  --repo-dir <dir>      Path to local QEMU git repository (default: .)\n"
        "  --config-dir <dir>    Path to directory containing subsystems.toml\n"
        "  --cache-dir <dir>     Path to persistent sanitizer build profiles\n"
        "  --jobs <N>            Parallel build jobs for ninja (default: auto-detected)\n"
        "  --version             Print version information and exit\n"
        "  --help                Show this help message and exit\n",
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

std::vector<std::string> detect_git_changed_files(const fs::path& repo_dir, int commit_count) {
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

    if (commit_count > 0) {
        const std::string rev_range = "HEAD~" + std::to_string(commit_count) + "..HEAD";
        auto commit_res = sanbot::core::run_process({"git", "diff", "--name-only", rev_range}, opts);
        if (!commit_res.spawn_failed && commit_res.exit_code == 0) {
            push_lines(commit_res.stdout_data);
        } else {
            sanbot::log::warn("Failed to read commit range " + rev_range + " (check history depth)");
        }
    }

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

bool tool_available(const std::string& bin) noexcept {
    auto res = sanbot::core::run_process({bin, "--version"});
    return !res.spawn_failed && res.exit_code == 0;
}

fs::path compute_expected_build_dir(const fs::path& builds_root,
                                    const std::vector<std::string>& targets,
                                    bool rust_enabled) {
    std::string key;
    if (targets.empty() || std::find(targets.begin(), targets.end(), "all") != targets.end()) {
        key = "all-targets";
    } else {
        std::vector<std::string> sorted = targets;
        std::sort(sorted.begin(), sorted.end());
        sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
        for (std::size_t i = 0; i < sorted.size(); ++i) {
            if (i > 0) key.push_back(',');
            key.append(sorted[i]);
        }
    }
    if (rust_enabled) {
        key += "+rust";
    }

    std::uint64_t hash = 14695981039346656037ULL;
    for (char ch : key) {
        hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(ch));
        hash *= 1099511628211ULL;
    }

    char hex[20]{};
    std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(hash));
    return builds_root / (std::string("asan-ubsan-") + hex);
}

void print_dry_run_plan(const fs::path& repo_dir,
                        const fs::path& config_dir,
                        const fs::path& cache_root,
                        const fs::path& builds_root,
                        const sanbot::core::HostResources& host,
                        const std::vector<std::string>& changed_files,
                        const sanbot::runner::ExecutionPlan& base_plan,
                        bool touches_rust,
                        bool include_slow,
                        bool clean_cache,
                        int jobs) {
    std::error_code ec;
    const bool rust_effective = touches_rust && tool_available("rustc") && tool_available("bindgen");
    const fs::path expected_build_dir = compute_expected_build_dir(
        builds_root, base_plan.targets, rust_effective);
    const bool cache_hit = !clean_cache && fs::exists(expected_build_dir / "build.ninja", ec);

    sanbot::runner::ExecutionPlan resolved_plan = base_plan;
    std::vector<std::string> pruned_tests;
    std::vector<std::string> qgraph_notes;

    if (cache_hit) {
        const fs::path qemu_run = expected_build_dir / "run";
        const fs::path qemu_meson = expected_build_dir / "pyvenv" / "bin" / "meson";
        std::vector<std::string> list_argv;
        if (fs::exists(qemu_run, ec)) {
            list_argv = {qemu_run.string(), "meson", "test", "--list"};
        } else if (fs::exists(qemu_meson, ec)) {
            list_argv = {qemu_meson.string(), "test", "--list"};
        } else {
            list_argv = {"meson", "test", "--list"};
        }
        if (!include_slow) {
            list_argv.emplace_back("--no-suite");
            list_argv.emplace_back("slow");
        }

        sanbot::core::ProcessOptions list_opts;
        list_opts.working_dir = expected_build_dir.string();
        list_opts.timeout = std::chrono::seconds(20);
        auto list_res = sanbot::core::run_process(list_argv, list_opts);
        if (!list_res.spawn_failed && !list_res.timed_out && list_res.exit_code == 0) {
            sanbot::runner::augment_plan_with_meson_tests(
                resolved_plan, changed_files, list_res.stdout_data);
            pruned_tests = sanbot::runner::filter_unavailable_meson_tests(
                resolved_plan, list_res.stdout_data);
        }

        const fs::path qos_bin = expected_build_dir / "tests" / "qtest" / "qos-test";
        if (!include_slow && fs::exists(qos_bin, ec)) {
            for (const auto& pruned : pruned_tests) {
                constexpr std::string_view qos_suffix = "/qos-test";
                if (std::string_view(pruned).starts_with("qtest-") &&
                    std::string_view(pruned).ends_with(qos_suffix)) {
                    const std::string arch = pruned.substr(6, pruned.size() - 6 - qos_suffix.size());
                    const fs::path qemu_bin = expected_build_dir / ("qemu-system-" + arch);
                    if (!fs::exists(qemu_bin, ec)) continue;

                    sanbot::core::ProcessOptions qopts;
                    qopts.working_dir = expected_build_dir.string();
                    qopts.timeout = std::chrono::seconds(15);
                    qopts.extra_env = {"QTEST_QEMU_BINARY=" + qemu_bin.string()};
                    auto qres = sanbot::core::run_process({qos_bin.string(), "-l"}, qopts);
                    if (!qres.spawn_failed && !qres.timed_out && qres.exit_code == 0) {
                        const auto subpaths = sanbot::runner::resolve_qgraph_subpaths(
                            changed_files, qres.stdout_data);
                        for (const auto& sp : subpaths) {
                            qgraph_notes.push_back("qtest-" + arch + "/qos-test -p " + sp);
                        }
                    }
                }
            }
        }
    }

    std::fprintf(stdout,
        "========================================================================\n"
        " Q-PatchRipper %.*s — DRY RUN (No files modified, no build started)\n"
        "========================================================================\n"
        " Repo dir:   %s\n"
        " Config dir: %s\n"
        " Cache dir:  %s\n"
        " Build dir:  %s (%s)\n"
        " Host:       %s (%d cores, %llu MiB RAM, -j%d)\n"
        " Mode:       %s | Slow suite: %s | Rust: %s\n"
        "------------------------------------------------------------------------\n"
        " Files (%zu):\n",
        static_cast<int>(kVersion.size()), kVersion.data(),
        repo_dir.string().c_str(),
        config_dir.string().c_str(),
        cache_root.string().c_str(),
        expected_build_dir.string().c_str(),
        clean_cache ? "CLEAN requested -> fresh configure"
                    : (cache_hit ? "CACHED build.ninja found" : "CACHE MISS -> will configure"),
        host.arch.c_str(), host.cpu_cores,
        static_cast<unsigned long long>(host.ram_mib), jobs,
        resolved_plan.full_targets ? "KILLPATCH (all-targets)" : "TARGETED (smart-route)",
        include_slow ? "enabled" : "disabled (quick)",
        rust_effective ? "enabled (--enable-rust)" : "disabled",
        changed_files.size());

    for (const auto& f : changed_files) {
        std::fprintf(stdout, "   - %s\n", f.c_str());
    }

    std::fprintf(stdout,
        " Subsystems: %s\n"
        " Targets:    %s\n"
        " Tests (%zu):\n",
        resolved_plan.matched_subsystems.empty()
            ? "default-fallback"
            : join_items(resolved_plan.matched_subsystems).c_str(),
        join_items(resolved_plan.targets).c_str(),
        resolved_plan.tests.size());

    for (const auto& t : resolved_plan.tests) {
        std::fprintf(stdout, "   - %s\n", t.c_str());
    }
    for (const auto& qg : qgraph_notes) {
        std::fprintf(stdout, "   - %s [QGraph subtree]\n", qg.c_str());
    }
    if (!pruned_tests.empty()) {
        std::fprintf(stdout, " Excluded slow tests (%s): %s\n",
                     cache_hit ? "substituted by QGraph where applicable" : "requires --include-slow",
                     join_items(pruned_tests).c_str());
    } else if (!cache_hit && !include_slow) {
        std::fprintf(stdout,
                     " Note: Per-device Meson qtests and QGraph subtrees will be auto-discovered\n"
                     "       from 'meson test --list' right after configure finishes.\n");
    }
    std::fprintf(stdout, "========================================================================\n");
}

std::string tail_lines(std::string_view text, std::size_t max_lines) {
    std::size_t pos = text.size();
    std::size_t count = 0;
    while (pos > 0 && count < max_lines) {
        pos = text.rfind('\n', pos - 1);
        if (pos == std::string_view::npos) {
            pos = 0;
            break;
        }
        ++count;
    }
    if (pos > 0 && text[pos] == '\n') ++pos;
    return std::string(text.substr(pos));
}

std::string slice_around(std::string_view text, std::size_t hit_pos,
                         std::size_t lines_before, std::size_t lines_after) {
    std::size_t start = hit_pos;
    for (std::size_t i = 0; i <= lines_before && start > 0; ++i) {
        const auto prev = text.rfind('\n', start - 1);
        if (prev == std::string_view::npos) {
            start = 0;
            break;
        }
        start = prev;
    }
    if (start > 0 && text[start] == '\n') ++start;

    std::size_t end = hit_pos;
    for (std::size_t i = 0; i <= lines_after && end < text.size(); ++i) {
        const auto next = text.find('\n', end + 1);
        if (next == std::string_view::npos) {
            end = text.size();
            break;
        }
        end = next;
    }
    return std::string(text.substr(start, end - start));
}

std::string extract_console_excerpt(std::string_view text,
                                    std::initializer_list<std::string_view> markers) {
    const std::string tail = tail_lines(text, 35);
    const std::size_t tail_start = text.size() - tail.size();

    std::size_t earliest = std::string_view::npos;
    for (std::string_view marker : markers) {
        const auto pos = text.find(marker);
        if (pos != std::string_view::npos && (earliest == std::string_view::npos || pos < earliest)) {
            earliest = pos;
        }
    }

    if (earliest == std::string_view::npos || earliest >= tail_start) {
        return tail;
    }
    return slice_around(text, earliest, 4, 25) + "\n...\n" + tail;
}

} // namespace

int main(int argc, char** argv) {
    const sanbot::core::HostResources host = sanbot::core::detect_host_resources();

    std::string repo_dir_arg = ".";
    std::string config_dir_arg;
    std::string cache_dir_arg;
    int jobs = host.recommended_jobs;
    int commit_count = 0;
    bool dry_run = false;
    bool clean_cache = false;
    bool clean_all = false;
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
        if (arg == "--dry-run")      { dry_run = true; continue; }
        if (arg == "--clean")        { clean_cache = true; continue; }
        if (arg == "--cleanall")     { clean_all = true; continue; }
        if (arg == "--killpatch")    { killpatch = true; continue; }
        if (arg == "--targeted")     { killpatch = false; continue; }
        if (arg == "--include-slow") { include_slow = true; continue; }
        if ((arg == "--commits" || arg == "-n") && i + 1 < argc) {
            commit_count = std::max(0, std::atoi(argv[++i]));
            continue;
        }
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

    const fs::path cache_root = cache_dir_arg.empty()
        ? (repo_dir / ".qpatchripper-builds")
        : fs::weakly_canonical(cache_dir_arg, ec);

    if (clean_all) {
        if (dry_run) {
            std::fprintf(stdout, "[DRY-RUN] Would remove %s\n", cache_root.string().c_str());
            return 0;
        }
        if (fs::exists(cache_root, ec)) {
            const auto removed = fs::remove_all(cache_root, ec);
            if (ec) {
                sanbot::log::error("Failed to remove cache directory " + cache_root.string() + ": " + ec.message());
                return 1;
            }
            std::fprintf(stdout, "Removed %s (%llu entries deleted).\n",
                         cache_root.string().c_str(),
                         static_cast<unsigned long long>(removed));
        } else {
            std::fprintf(stdout, "Cache directory does not exist: %s\n", cache_root.string().c_str());
        }
        return 0;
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
        changed_files = detect_git_changed_files(repo_dir, commit_count);
    }

    if (changed_files.empty()) {
        sanbot::log::info("No files specified and no uncommitted/committed changes found in " + repo_dir.string());
        return 0;
    }

    auto plan = sanbot::runner::build_execution_plan(
        changed_files, *subsys_cfg, host.arch, killpatch);

    if (plan.skip) {
        sanbot::log::info("All specified files are non-buildable documentation/metadata. Nothing to sanitize.");
        return 0;
    }

    bool touches_rust =
        std::any_of(changed_files.begin(), changed_files.end(), [](const std::string& f) {
            return std::string_view(f).starts_with("rust/");
        });

    apply_extra_items(plan, extras, touches_rust);

    const fs::path builds_root = cache_root / "builds";

    if (dry_run) {
        print_dry_run_plan(
            repo_dir, config_dir, cache_root, builds_root, host,
            changed_files, plan, touches_rust, include_slow, clean_cache, jobs);
        return 0;
    }

    if (clean_cache && fs::exists(builds_root, ec)) {
        sanbot::log::info("Cleaning cached sanitizer build profiles in " + builds_root.string() + "...");
        fs::remove_all(builds_root, ec);
    }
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
        const std::string excerpt = extract_console_excerpt(
            build_res.raw_detail, {"FAILED: ", ": error: ", "ld.lld: error:"});
        std::fprintf(stderr, "\n%s\n------------------------------------------------------------------------\n"
                             "Full build log written to: %s\n",
                     excerpt.c_str(), fail_log.c_str());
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
            "[RIPPED!] %s\n\n%s\n"
            "------------------------------------------------------------------------\n"
            "Full log: %s\n",
            finding.summary.c_str(),
            finding.clean_report.c_str(),
            report_path.string().c_str());
        return 2;
    }

    if (test_res.timed_out || test_res.exit_code != 0) {
        const std::string excerpt = extract_console_excerpt(
            test_res.combined_log, {"FAIL          ", "ERROR           ", "TIMEOUT        "});
        std::fprintf(stderr,
            "[FAIL] Tests exited with code %d%s\n\n%s\n"
            "------------------------------------------------------------------------\n"
            "Full log: %s\n",
            test_res.exit_code,
            test_res.timed_out ? " (TIMED OUT)" : "",
            excerpt.c_str(),
            report_path.string().c_str());
        return 1;
    }

    std::fprintf(stdout,
        "[CLEAN] All sanitized tests passed! (Log: %s)\n",
        report_path.string().c_str());
    return 0;
}
