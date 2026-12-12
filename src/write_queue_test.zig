//! Write-group persistence, ordering and concurrent caller-lifetime tests.

const std = @import("std");

const Db = @import("db.zig").Db;
const Op = @import("db.zig").Op;
const Io = @import("io/io.zig").Io;
const disk = @import("io/io.zig");

const Worker = struct {
    db: *Db,
    id: usize,
    batch: bool = false,
    failure: ?anyerror = null,

    fn run(self: *Worker) void {
        var key: [8]u8 = undefined;
        std.mem.writeInt(u64, &key, self.id, .big);
        var value: [128]u8 = @splat(@intCast(self.id + 1));
        defer @memset(&value, 0xee);
        if (self.batch) {
            var other: [8]u8 = undefined;
            std.mem.writeInt(u64, &other, self.id + 100, .big);
            const ops = [_]Op{
                .{ .put = .{ .key = &key, .value = &value } },
                .{ .put = .{ .key = &other, .value = &value } },
            };
            self.db.writeBatch(&ops) catch |err| {
                self.failure = err;
            };
        } else {
            self.db.put(&key, &value) catch |err| {
                self.failure = err;
            };
        }
    }
};

fn burst(db: *Db, with_batch: bool, inject_sync_failure: bool) ![8]Worker {
    if (inject_sync_failure) {
        db.io.test_faults.?.sync.arm(db.wal.file.handle, 0);
    }
    defer if (inject_sync_failure) {
        db.io.test_faults.?.sync.disarm();
    };

    var workers: [8]Worker = undefined;
    var threads: [workers.len]std.Thread = undefined;
    var started: usize = 0;
    db.write_mutex.lockUncancelable(db.io);
    var locked = true;
    defer {
        if (locked) {
            db.write_mutex.unlock(db.io);
        }
        for (threads[0..started]) |thread| {
            thread.join();
        }
    }

    const timer = std.Io.Clock.awake.now(std.testing.io);
    for (&workers, 0..) |*worker, i| {
        worker.* = .{
            .db = db,
            .id = i,
            .batch = with_batch and i == 3,
        };
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{worker});
        started += 1;
        // Keep the explicit batch between singleton groups regardless of the
        // scheduler's thread-start order. The write lock holds all callers.
        while (db.writeStats().requests != i + 1) {
            const elapsed = timer.untilNow(std.testing.io, .awake).nanoseconds;
            if (elapsed > 5 * std.time.ns_per_s) {
                return error.WriterQueueDidNotFill;
            }
            try std.Io.sleep(std.testing.io, .fromMicroseconds(100), .awake);
        }
    }

    db.write_mutex.unlock(db.io);
    locked = false;

    for (threads[0..started]) |thread| {
        thread.join();
    }
    started = 0;
    return workers;
}

fn verify(db: *Db, workers: []const Worker) !void {
    for (workers) |worker| {
        if (worker.failure) |err| {
            return err;
        }
        var key: [8]u8 = undefined;
        std.mem.writeInt(u64, &key, worker.id, .big);
        var buffer: [128]u8 = undefined;
        const value = (try db.getInto(&key, &buffer)) orelse return error.MissingQueuedValue;
        for (value) |byte| {
            try std.testing.expectEqual(@as(u8, @intCast(worker.id + 1)), byte);
        }
        if (worker.batch) {
            std.mem.writeInt(u64, &key, worker.id + 100, .big);
            const second = (try db.getInto(&key, &buffer)) orelse return error.MissingBatchValue;
            for (second) |byte| {
                try std.testing.expectEqual(@as(u8, @intCast(worker.id + 1)), byte);
            }
        }
    }
}

test "write queue: simultaneous sync callers share persistence and survive reopen" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var saved: [8]Worker = undefined;
    {
        var db = try Db.open(
            a,
            Io{ .backend = std.testing.io },
            tmp.dir,
            .{ .durability = .sync, .automatic_gc = false },
        );
        defer db.deinit();

        saved = try burst(&db, false, false);
        try verify(&db, &saved);
        const stats = db.writeStats();
        try std.testing.expectEqual(@as(u64, 8), stats.requests);
        try std.testing.expect(stats.groups < stats.requests);
        try std.testing.expect(stats.max_group_requests > 1);
        try std.testing.expectEqual(db.last_seq.load(.acquire), db.durable_seq.load(.acquire));
    }

    var reopened = try Db.open(
        a,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .automatic_gc = false },
    );
    defer reopened.deinit();

    try verify(&reopened, &saved);
}

test "write queue: byte limits and explicit multi-key barriers preserve all requests" {
    for ([_]usize{ 128, 328, 1048576 }) |limit| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();

        var db = try Db.open(
            std.testing.allocator,
            Io{ .backend = std.testing.io },
            tmp.dir,
            .{
                .durability = .async,
                .automatic_gc = false,
                .write_group_max_bytes = limit,
            },
        );
        defer db.deinit();

        const workers = try burst(&db, true, false);
        try verify(&db, &workers);
        const stats = db.writeStats();
        try std.testing.expectEqual(@as(u64, 8), stats.requests);

        if (limit == 128) {
            try std.testing.expectEqual(@as(usize, 1), stats.max_group_requests);
        }
        if (limit == 328) {
            try std.testing.expect(stats.max_group_requests <= 2);
        }
        try std.testing.expect(stats.groups >= 3);
    }
}

test "write queue: persistence failure releases every waiting caller" {
    var faults: disk.TestFaults = .{};
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io, .test_faults = &faults },
        tmp.dir,
        .{ .durability = .sync, .automatic_gc = false },
    );
    defer db.deinit();

    const workers = try burst(&db, false, true);
    var successes: usize = 0;
    var failures: usize = 0;

    for (workers) |worker| {
        if (worker.failure != null) {
            failures += 1;
        } else {
            successes += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), successes);
    try std.testing.expectEqual(@as(usize, 8), failures);
    try std.testing.expect(db.background_error != null);
    try std.testing.expectEqual(@as(u64, 0), db.durable_seq.load(.acquire));
    try std.testing.expectEqual(@as(u64, 2), db.writeStats().groups);
}

test "write queue: options are validated and unqueued operation stays available" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    for ([_]usize{ 0, 65 }) |limit| {
        try std.testing.expectError(error.InvalidOptions, Db.open(
            std.testing.allocator,
            Io{ .backend = std.testing.io },
            tmp.dir,
            .{ .write_group_max_requests = limit },
        ));
    }
    try std.testing.expectError(error.InvalidOptions, Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .write_group_max_bytes = 0 },
    ));

    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .write_group_max_requests = 1 },
    );
    defer db.deinit();

    try db.put("key", "value");
    var output: [16]u8 = undefined;
    try std.testing.expectEqualStrings("value", (try db.getInto("key", &output)).?);
    try std.testing.expectEqual(@as(u64, 0), db.writeStats().requests);
}

const DrainHarness = struct {
    first_entered: std.Io.Event = .unset,
    release_first: std.Io.Event = .unset,
    fail_later: bool,
    calls: usize = 0,
    first_thread: std.Thread.Id = undefined,
    same_thread: bool = false,

    fn perform(state: *DrainHarness, _: []const Op, _: ?[]const u32) !void {
        state.calls += 1;
        if (state.calls == 1) {
            state.first_thread = std.Thread.getCurrentId();
            state.first_entered.set(std.testing.io);
            state.release_first.waitUncancelable(std.testing.io);
        } else {
            state.same_thread = state.same_thread or
                std.Thread.getCurrentId() == state.first_thread;
            if (state.fail_later) {
                return error.InjectedDrainFailure;
            }
        }
    }

    const Job = struct {
        db: *Db,
        state: *DrainHarness,
        failure: ?anyerror = null,
        value: []const u8 = "value",

        fn run(self: *Job) void {
            const ops = [_]Op{.{ .put = .{ .key = "key", .value = self.value } }};
            @import("write_queue.zig").submit(
                self.db,
                &ops,
                self.state,
                perform,
            ) catch |err| {
                self.failure = err;
            };
        }
    };
};

test "write queue: bounded draining preserves each caller's own result and stack lifetime" {
    var observed_drain = false;
    const large_value: [8192]u8 = @splat(0x9d);
    for ([_]bool{ false, true }) |large_tail| {
        for ([_]bool{ false, true }) |fail_later| {
            var tmp = std.testing.tmpDir(.{ .iterate = true });
            defer tmp.cleanup();
            var db = try Db.open(
                std.testing.allocator,
                Io{ .backend = std.testing.io },
                tmp.dir,
                .{ .durability = .async, .automatic_gc = false },
            );
            defer db.deinit();

            var state = DrainHarness{ .fail_later = fail_later };
            var jobs: [8]DrainHarness.Job = undefined;
            var threads: [jobs.len]std.Thread = undefined;
            var started: usize = 0;
            defer {
                state.release_first.set(std.testing.io);
                for (threads[0..started]) |thread| {
                    thread.join();
                }
            }

            jobs[0] = .{ .db = &db, .state = &state };
            threads[0] = try std.Thread.spawn(.{}, DrainHarness.Job.run, .{&jobs[0]});
            started = 1;
            try state.first_entered.waitTimeout(std.testing.io, .{
                .duration = .{ .raw = .fromSeconds(5), .clock = .awake },
            });

            const admission_timer = std.Io.Clock.awake.now(std.testing.io);
            for (jobs[1..], 1..) |*job, i| {
                if (large_tail and i == jobs.len - 1) {
                    while (db.writeStats().requests != jobs.len - 1) {
                        const elapsed = admission_timer.untilNow(std.testing.io, .awake).nanoseconds;
                        if (elapsed > 5 * std.time.ns_per_s) {
                            return error.WriterQueueDidNotFill;
                        }
                        try std.Io.sleep(std.testing.io, .fromMicroseconds(100), .awake);
                    }
                }
                job.* = .{
                    .db = &db,
                    .state = &state,
                    .value = if (large_tail and i == jobs.len - 1)
                        &large_value
                    else
                        "value",
                };
                threads[i] = try std.Thread.spawn(.{}, DrainHarness.Job.run, .{job});
                started += 1;
            }

            const timer = std.Io.Clock.awake.now(std.testing.io);
            while (db.writeStats().requests != jobs.len) {
                const elapsed = timer.untilNow(std.testing.io, .awake).nanoseconds;
                if (elapsed > 5 * std.time.ns_per_s) {
                    return error.WriterQueueDidNotFill;
                }
                try std.Io.sleep(std.testing.io, .fromMicroseconds(100), .awake);
            }
            state.release_first.set(std.testing.io);
            for (threads[0..started]) |thread| {
                thread.join();
            }
            started = 0;

            try std.testing.expect(jobs[0].failure == null);
            for (jobs[1..]) |job| {
                if (fail_later) {
                    try std.testing.expectEqual(
                        error.InjectedDrainFailure,
                        job.failure.?,
                    );
                } else {
                    try std.testing.expect(job.failure == null);
                }
            }

            const stats = db.writeStats();
            observed_drain = observed_drain or stats.drained_groups != 0;
            try std.testing.expectEqual(@as(u64, 8), stats.requests);
            const expected_groups: u64 = if (large_tail and stats.drained_groups != 0) 3 else 2;
            try std.testing.expectEqual(expected_groups, stats.groups);
            if (large_tail and stats.drained_groups != 0) {
                try std.testing.expect(stats.max_group_requests <= 6);
            }
            try std.testing.expectEqual(stats.drained_groups != 0, state.same_thread);
            try std.testing.expect(db.write_queue.head == null and !db.write_queue.active);
        }
    }
    try std.testing.expect(observed_drain);
}

test "write queue: solitary requests complete without consulting the drain clock" {
    const ClockObserver = struct {
        resolution_calls: usize = 0,
        now_calls: usize = 0,
        perform_calls: usize = 0,
        fail: bool = false,

        fn resolution(
            raw: ?*anyopaque,
            _: std.Io.Clock,
        ) std.Io.Clock.ResolutionError!std.Io.Duration {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.resolution_calls += 1;
            return .fromNanoseconds(1);
        }

        fn now(raw: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.now_calls += 1;
            return .{ .nanoseconds = 0 };
        }

        fn perform(self: *@This(), _: []const Op, _: ?[]const u32) !void {
            self.perform_calls += 1;
            if (self.fail) return error.InjectedWriteFailure;
        }
    };

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async, .automatic_gc = false },
    );
    defer db.deinit();

    var observer = ClockObserver{};
    var vtable = std.testing.io.vtable.*;
    vtable.clockResolution = ClockObserver.resolution;
    vtable.now = ClockObserver.now;
    const original_io = db.io;
    // No waiting or disk I/O occurs in this synchronous submit callback. Restore
    // the real backend before closing the database and its filesystem handles.
    db.io.backend = .{ .userdata = &observer, .vtable = &vtable };
    defer db.io = original_io;

    const ops = [_]Op{.{ .put = .{ .key = "key", .value = "value" } }};
    try @import("write_queue.zig").submit(&db, &ops, &observer, ClockObserver.perform);
    observer.fail = true;
    try std.testing.expectError(
        error.InjectedWriteFailure,
        @import("write_queue.zig").submit(&db, &ops, &observer, ClockObserver.perform),
    );

    try std.testing.expectEqual(@as(usize, 2), observer.perform_calls);
    try std.testing.expectEqual(@as(usize, 0), observer.resolution_calls);
    try std.testing.expectEqual(@as(usize, 0), observer.now_calls);
    const stats = db.writeStats();
    try std.testing.expectEqual(@as(u64, 2), stats.requests);
    try std.testing.expectEqual(@as(u64, 2), stats.groups);
    try std.testing.expectEqual(@as(u64, 0), stats.drained_groups);
    try std.testing.expectEqual(@as(u64, 0), stats.handoffs);
    try std.testing.expect(db.write_queue.head == null and !db.write_queue.active);
}
