#include "runner/test_runner.hpp"
#include "core/logger.hpp"
#include "core/process.hpp"
#include "runner/sanitizer.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <initializer_list>
#include <sstream>
#include <string_view>
#include <system_error>

namespace sanbot::runner {

namespace fs = std::filesystem;

namespace {

std::string read_file_str(const fs::path& p) {
    std::ifstream ifs(p);
    if (!ifs.is_open()) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void write_file_str(const fs::path& p, std::string_view content) {
    std::ofstream ofs(p);
    if (ofs.is_open()) {
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
}

std::string prepare_lsan_env(const TestRunConfig& cfg) {
    std::string merged_supp = read_file_str(cfg.worktree_dir / "scripts" / "lsan_suppressions.txt");
    const std::string local_supp = read_file_str(cfg.config_dir / "lsan_suppressions.txt");
    if (!local_supp.empty()) {
        merged_supp += "\n" + local_supp + "\n";
    }
    const fs::path combined_supp = cfg.data_root / "combined_lsan_suppressions.txt";
    write_file_str(combined_supp, merged_supp);

    std::string lsan_env = "LSAN_OPTIONS=print_suppressions=0:exitcode=23:fast_unwind_on_malloc=0";
    if (!merged_supp.empty()) {
        lsan_env += ":suppressions=" + combined_supp.string();
    } else {
        sanbot::log::warn("No lsan_suppressions.txt found; known QEMU leaks may trigger LSan");
    }
    return lsan_env;
}

void push_unique_str(std::vector<std::string>& vec, const std::string& val) {
    if (std::find(vec.begin(), vec.end(), val) == vec.end()) {
        vec.push_back(val);
    }
}

bool meson_supports_max_lines(const std::vector<std::string>& base_meson_cmd) noexcept {
    std::vector<std::string> ver_cmd = base_meson_cmd;
    ver_cmd.emplace_back("--version");

    core::ProcessOptions opts;
    opts.timeout = std::chrono::seconds(10);
    auto res = core::run_process(ver_cmd, opts);
    if (res.spawn_failed || res.timed_out || res.exit_code != 0) {
        return false;
    }

    std::string_view sv = res.stdout_data;
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    const auto dot1 = sv.find('.');
    if (dot1 == std::string_view::npos) return false;

    const int major = std::atoi(std::string(sv.substr(0, dot1)).c_str());
    const std::string_view rest = sv.substr(dot1 + 1);
    const auto dot2 = rest.find('.');
    const int minor = std::atoi(std::string(rest.substr(0, dot2)).c_str());

    return (major > 1) || (major == 1 && minor >= 5);
}

std::vector<std::string> build_qtest_binary_env(const fs::path& build_dir,
                                                const fs::path& qemu_bin) {
    std::vector<std::string> env = {"QTEST_QEMU_BINARY=" + qemu_bin.string()};
    std::error_code ec;

    const fs::path qemu_img = build_dir / "qemu-img";
    if (fs::exists(qemu_img, ec)) {
        env.push_back("QTEST_QEMU_IMG=" + qemu_img.string());
    }

    const fs::path storage_daemon = build_dir / "storage-daemon" / "qemu-storage-daemon";
    if (fs::exists(storage_daemon, ec)) {
        env.push_back("QTEST_QEMU_STORAGE_DAEMON_BINARY=" + storage_daemon.string());
    }
    return env;
}

} 

TestRunResult run_sanitized_tests(
    const TestRunConfig& cfg,
    const ExecutionPlan& base_plan,
    const std::vector<std::string>& changed_files) noexcept {
    TestRunResult out;
    sanbot::log::info("Running targeted meson tests under ASan/LSan/UBSan...");

    const std::string lsan_env = prepare_lsan_env(cfg);
    const fs::path qemu_run = cfg.build_dir / "run";
    const fs::path qemu_meson = cfg.build_dir / "pyvenv" / "bin" / "meson";

    std::vector<std::string> base_meson_cmd;
    if (fs::exists(qemu_run)) {
        base_meson_cmd.push_back(qemu_run.string());
        base_meson_cmd.emplace_back("meson");
    } else if (fs::exists(qemu_meson)) {
        base_meson_cmd.push_back(qemu_meson.string());
    } else {
        base_meson_cmd.emplace_back("meson");
    }

    auto make_meson_cmd = [&](std::initializer_list<std::string> args) {
        std::vector<std::string> cmd = base_meson_cmd;
        cmd.insert(cmd.end(), args.begin(), args.end());
        return cmd;
    };

    ExecutionPlan active_plan = base_plan;
    std::vector<std::string> pruned_tests;
    {
        std::vector<std::string> list_argv = make_meson_cmd({"test", "--list"});
        if (!cfg.include_slow) {
            list_argv.emplace_back("--no-suite");
            list_argv.emplace_back("slow");
        }
        core::ProcessOptions list_opts;
        list_opts.working_dir = cfg.build_dir.string();
        list_opts.timeout = std::chrono::seconds(30);
        auto list_res = core::run_process(list_argv, list_opts);
        if (!list_res.spawn_failed && !list_res.timed_out && list_res.exit_code == 0) {
            augment_plan_with_meson_tests(active_plan, changed_files, list_res.stdout_data);
            pruned_tests = filter_unavailable_meson_tests(active_plan, list_res.stdout_data);
        }
    }

    const bool is_arm64 = (cfg.host_arch == "aarch64" || cfg.host_arch == "arm64");
    const bool supports_max_lines = meson_supports_max_lines(base_meson_cmd);
    const int max_test_procs = active_plan.full_targets ? 16 : 8;
    const int parallel_procs = std::max(1, std::min(cfg.jobs, max_test_procs));

    std::vector<std::string> parallel_items;
    bool has_block_suite = false;
    for (const auto& item : active_plan.tests) {
        if (item == "suite:block") {
            has_block_suite = true;
        } else {
            parallel_items.push_back(item);
        }
    }

    const std::vector<std::string> base_san_env = {
        "ASAN_OPTIONS=detect_leaks=1:abort_on_error=0:print_stacktrace=1:symbolize=1:fast_unwind_on_malloc=0",
        lsan_env,
        "UBSAN_OPTIONS=halt_on_error=1:exitcode=42:print_stacktrace=1",
        cfg.include_slow ? "SPEED=slow" : "SPEED=quick"
    };

    auto execute_meson_batch = [&](const std::vector<std::string>& items,
                                   int num_procs,
                                   std::chrono::seconds timeout_budget) -> core::ProcessResult {
        std::vector<std::string> argv = make_meson_cmd({"test", "--print-errorlogs"});
        if (supports_max_lines) {
            argv.emplace_back("--max-lines=1000");
        }
        if (!cfg.include_slow) {
            argv.emplace_back("--no-suite");
            argv.emplace_back("slow");
        }
        argv.emplace_back("--timeout-multiplier");
        argv.emplace_back(is_arm64 ? "6" : "4");
        argv.emplace_back("--num-processes");
        argv.push_back(std::to_string(num_procs));

        for (const auto& item : items) {
            if (item == "unit/*") {
                argv.emplace_back("--suite");
                argv.emplace_back("unit");
            } else if (std::string_view(item).starts_with("suite:")) {
                argv.emplace_back("--suite");
                argv.emplace_back(item.substr(6));
            } else {
                argv.push_back(item);
            }
        }

        core::ProcessOptions opts;
        opts.working_dir = cfg.build_dir.string();
        opts.timeout = timeout_budget;
        opts.max_output_bytes = 64 * 1024 * 1024;
        opts.extra_env = base_san_env;
        return core::run_process(argv, opts);
    };

    out.exit_code = 0;
    out.timed_out = false;
    out.executed_labels = active_plan.tests;
    auto remaining_budget = std::chrono::seconds(cfg.test_timeout_sec);

    if (!parallel_items.empty()) {
        auto par_res = execute_meson_batch(parallel_items, parallel_procs, remaining_budget);
        out.combined_log += par_res.stdout_data + "\n" + par_res.stderr_data;
        if (par_res.timed_out) {
            out.timed_out = true;
            out.exit_code = par_res.exit_code;
        } else if (par_res.exit_code != 0) {
            out.exit_code = par_res.exit_code;
        }
        remaining_budget -= std::chrono::duration_cast<std::chrono::seconds>(par_res.duration);
    }

    if (has_block_suite && !out.timed_out) {
        if (remaining_budget.count() < 15) {
            out.timed_out = true;
            out.combined_log += "\n[WARN] Insufficient time budget remaining to run serial suite:block\n";
        } else {
            std::error_code ec;
            fs::remove_all(cfg.build_dir / "scratch", ec);
            sanbot::log::info("Running serial suite:block under ASan/LSan/UBSan (--num-processes 1)...");
            auto blk_res = execute_meson_batch({"suite:block"}, 1, remaining_budget);
            out.combined_log += "\n" + blk_res.stdout_data + "\n" + blk_res.stderr_data;
            if (blk_res.timed_out) {
                out.timed_out = true;
                out.exit_code = blk_res.exit_code;
            } else if (blk_res.exit_code != 0) {
                out.exit_code = blk_res.exit_code;
            }
            remaining_budget -= std::chrono::duration_cast<std::chrono::seconds>(blk_res.duration);
        }
    }

    const fs::path qos_bin = cfg.build_dir / "tests" / "qtest" / "qos-test";

    if (!cfg.include_slow && !out.timed_out && fs::exists(qos_bin)) {
        std::vector<std::string> qos_arches;
        constexpr std::string_view qos_suffix = "/qos-test";
        for (const auto& pruned : pruned_tests) {
            if (std::string_view(pruned).starts_with("qtest-") &&
                std::string_view(pruned).ends_with(qos_suffix)) {
                push_unique_str(qos_arches, pruned.substr(6, pruned.size() - 6 - qos_suffix.size()));
            }
        }
        for (const auto& item : active_plan.tests) {
            if (std::string_view(item).starts_with("suite:qtest-")) {
                push_unique_str(qos_arches, item.substr(12));
            }
        }
        if (std::find(active_plan.tests.begin(), active_plan.tests.end(), "suite:qtest") != active_plan.tests.end()) {
            std::error_code ec;
            for (const auto& entry : fs::directory_iterator(cfg.build_dir, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                const std::string fname = entry.path().filename().string();
                constexpr std::string_view bin_prefix = "qemu-system-";
                if (std::string_view(fname).starts_with(bin_prefix) &&
                    fname.size() > bin_prefix.size()) {
                    push_unique_str(qos_arches, fname.substr(bin_prefix.size()));
                }
            }
        }

        for (const auto& target_arch : qos_arches) {
            if (remaining_budget.count() < 15) break;

            const fs::path qemu_bin = cfg.build_dir / ("qemu-system-" + target_arch);
            if (!fs::exists(qemu_bin)) continue;

            const auto qtest_bin_env = build_qtest_binary_env(cfg.build_dir, qemu_bin);

            core::ProcessOptions qlist_opts;
            qlist_opts.working_dir = cfg.build_dir.string();
            qlist_opts.timeout = std::chrono::seconds(20);
            qlist_opts.extra_env = qtest_bin_env;
            auto qlist_res = core::run_process({qos_bin.string(), "-l"}, qlist_opts);
            if (qlist_res.spawn_failed || qlist_res.timed_out || qlist_res.exit_code != 0) {
                continue;
            }

            const auto subpaths = resolve_qgraph_subpaths(changed_files, qlist_res.stdout_data);
            if (subpaths.empty()) continue;

            std::vector<std::string> qos_argv = {qos_bin.string(), "--tap", "-k"};
            std::string label_args;
            for (std::size_t i = 0; i < subpaths.size(); ++i) {
                qos_argv.emplace_back("-p");
                qos_argv.push_back(subpaths[i]);
                if (i > 0) label_args.push_back(' ');
                label_args += "-p " + subpaths[i];
            }

            core::ProcessOptions qos_opts;
            qos_opts.working_dir = cfg.build_dir.string();
            qos_opts.timeout = remaining_budget;
            qos_opts.max_output_bytes = 64 * 1024 * 1024;
            qos_opts.extra_env = base_san_env;
            qos_opts.extra_env.insert(qos_opts.extra_env.end(),
                                      qtest_bin_env.begin(), qtest_bin_env.end());

            sanbot::log::info("Running QGraph subtrees for qtest-" + target_arch + ": " + label_args);
            auto qos_res = core::run_process(qos_argv, qos_opts);
            out.combined_log += "\n" + qos_res.stdout_data + "\n" + qos_res.stderr_data;
            out.executed_labels.push_back("qtest-" + target_arch + "/qos-test[" + label_args + "]");

            remaining_budget -= std::chrono::duration_cast<std::chrono::seconds>(qos_res.duration);
            if (qos_res.timed_out) {
                out.timed_out = true;
                break;
            }
            if (qos_res.exit_code != 0) {
                out.exit_code = qos_res.exit_code;
            }
        }
    }

    return out;
}

} 
