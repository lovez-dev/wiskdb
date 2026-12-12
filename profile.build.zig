//! Build the library, co-located tests and runnable examples with Zig 0.17.1.

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Default releases retain safety checks; explicit modes apply to the library too.
    const optimize = b.option(
        std.builtin.Optimize,
        "optimize",
        "Prioritize performance, safety, or binary size",
    ) orelse b.standardOptimizeOption(.{
        .preferred_optimize_mode = switch (b.graph.release_mode) {
            .fast => .fast,
            .small => .small,
            else => .safe,
        },
    });
    const sanitize_thread = b.option(
        bool,
        "sanitize-thread",
        "Enable Thread Sanitizer",
    ) orelse false;
    const test_filter = b.option(
        []const u8,
        "test-filter",
        "Run tests whose names contain this string",
    );
    const filters: []const []const u8 = if (test_filter) |value| &.{value} else &.{};

    const mod = b.addModule("wiskdb", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
    });

    const lib_tests = b.addTest(.{ .root_module = mod, .filters = filters });
    const run_lib_tests = b.addRunArtifact(lib_tests);
    const test_step = b.step("test", "Run internal module tests");
    test_step.dependOn(&run_lib_tests.step);
    b.step("test-unit", "Run internal module tests").dependOn(&run_lib_tests.step);

    const fmt_step = b.step("fmt", "Check formatting (fails on non-conforming files)");
    fmt_step.dependOn(&b.addFmt(.{
        .paths = &.{
            b.path("build.zig"),
            b.path("build.zig.zon"),
            b.path("src"),
            b.path("examples"),
            b.path("benchmarks/profile_write_2bcfe64.zig"),
        },
        .check = true,
    }).step);
    const examples_step = b.step("examples", "Build runnable examples");
    const example_names = .{ "basic", "reopen", "batch", "crash_recovery", "collections" };
    inline for (example_names) |name| {
        const exe = b.addExecutable(.{
            .name = "wiskdb-" ++ name,
            .root_module = b.createModule(.{
                .root_source_file = b.path("examples/" ++ name ++ ".zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "wiskdb", .module = mod }},
            }),
        });
        const install = b.addInstallArtifact(exe, .{});
        examples_step.dependOn(&install.step);
    }

    const benchmark = b.addExecutable(.{
        .name = "wiskdb-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("benchmarks/profile_write_2bcfe64.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "wiskdb", .module = mod }},
        }),
    });
    b.step("bench", "Build the checked performance benchmark")
        .dependOn(&b.addInstallArtifact(benchmark, .{}).step);
    const benchmark_tests = b.addTest(.{
        .root_module = benchmark.root_module,
        .filters = &.{"benchmark validation"},
    });
    b.step("test-bench", "Test benchmark result validation")
        .dependOn(&b.addRunArtifact(benchmark_tests).step);
}
