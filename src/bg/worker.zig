//! Runs queued and timed jobs serially on one thread. Jobs synchronize their
//! shared state; worker lock and condition waits cannot be canceled.

const std = @import("std");

const Io = @import("../io/io.zig").Io;
const disk = @import("../io/io.zig");

/// Borrow ctx for the lifetime documented by submit or setTimer.
/// The worker neither frees ctx nor invokes cleanup for abandoned jobs.
pub const Job = struct {
    run: *const fn (ctx: *anyopaque) void,
    ctx: *anyopaque,
};

/// Owns its thread and queue. Keep this value at a stable address from start
/// until stop/deinit returns; allocator and Io state must outlive deinit.
/// submit, setTimer, clearTimer and waitIdle synchronize with the worker.
/// The owner serializes start/stop/deinit and excludes other API calls during
/// stop/deinit. Call these lifecycle methods and waitIdle outside worker jobs.
pub const Worker = struct {
    allocator: std.mem.Allocator,
    io: Io,
    mutex: Io.Mutex = Io.Mutex.init,
    cond: Io.Condition = Io.Condition.init,
    queue: std.ArrayListUnmanaged(Job) = .empty,
    running: bool = false,
    stopping: bool = false,
    thread: ?std.Thread = null,
    timer: ?Job = null,
    deadline: ?Io.Timestamp = null,

    pub fn init(allocator: std.mem.Allocator, io: Io) Worker {
        return .{ .allocator = allocator, .io = io };
    }

    /// Start once, before stopping or deinitializing. A failed spawn is retryable.
    pub fn start(self: *Worker) std.Thread.SpawnError!void {
        std.debug.assert(self.thread == null);
        self.thread = try std.Thread.spawn(.{}, threadMain, .{self});
    }

    /// On success, borrow job.ctx until its callback finishes or stop returns.
    /// On failure, retain no part of job. Submission does not wait for execution.
    pub fn submit(self: *Worker, job: Job) error{ OutOfMemory, WorkerStopped }!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping) {
            return error.WorkerStopped;
        }
        try self.queue.append(self.allocator, job);
        self.cond.broadcast(self.io); // wake worker and idle-waiters alike: they share one cond
    }

    /// Repeat job at interval_ns nanoseconds until cleared, replaced or stopped.
    /// Keep its context valid until cancellation followed by waitIdle, or stop.
    /// Clock initialization failure leaves the previous timer unchanged.
    pub fn setTimer(
        self: *Worker,
        job: Job,
        interval_ns: u64,
    ) error{TimerUnsupported}!void {
        const deadline = try Io.Timestamp.fromNow(self.io, .{
            .clock = .awake,
            .raw = .{ .nanoseconds = interval_ns },
        });

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.timer = job;
        self.deadline = deadline;
        self.cond.broadcast(self.io);
    }

    /// Cancel future timer runs. An in-flight callback may still use its context;
    /// call waitIdle after clearing, with other submissions excluded, before freeing it.
    pub fn clearTimer(self: *Worker) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.timer = null;
        self.deadline = null;
        self.cond.broadcast(self.io);
    }

    /// Return once the queue is empty and no job is in flight. Clear any timer
    /// and exclude new submissions when using this as a context-lifetime barrier.
    pub fn waitIdle(self: *Worker) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (self.queue.items.len != 0 or self.running) {
            self.cond.waitUncancelable(self.io, &self.mutex);
        }
    }

    /// Wait for an in-flight callback and abandon queued jobs without freeing
    /// their contexts. For a draining shutdown, clear timers, exclude submissions
    /// and call waitIdle first. Stopped workers cannot be restarted.
    pub fn stop(self: *Worker) void {
        self.mutex.lockUncancelable(self.io);
        self.stopping = true;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.queue.clearRetainingCapacity();
    }

    /// Stop if needed, then release the owned queue. Caller still owns all job contexts.
    pub fn deinit(self: *Worker) void {
        if (self.thread != null) {
            self.stop();
        }
        self.queue.deinit(self.allocator);
    }
};

fn threadMain(self: *Worker) void {
    while (true) {
        self.mutex.lockUncancelable(self.io);
        var timer_due = false;
        while (!self.stopping) {
            if (self.deadline) |deadline| {
                timer_due = deadline.untilNow(self.io).raw.nanoseconds >= 0;
                if (timer_due) {
                    break;
                }
            }
            if (self.queue.items.len != 0) {
                break;
            }
            if (self.deadline) |deadline| {
                // The loop above rechecks the deadline, so a timeout needs no handling.
                self.cond.waitTimeout(self.io, &self.mutex, .{ .deadline = deadline }) catch {};
            } else {
                self.cond.waitUncancelable(self.io, &self.mutex);
            }
        }
        if (self.stopping) {
            self.mutex.unlock(self.io);
            return;
        }
        const take_timer = timer_due and self.queue.items.len == 0;
        const job = if (take_timer) self.timer.? else self.queue.orderedRemove(0);
        if (take_timer) {
            self.deadline.?.reset(self.io);
        }
        self.running = true;
        self.mutex.unlock(self.io);

        job.run(job.ctx);

        self.mutex.lockUncancelable(self.io);
        self.running = false;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
    }
}

const Log = struct {
    buf: [8]u8 = undefined,
    len: usize = 0,
    active: std.atomic.Value(u32) = .init(0),
    overlapped: std.atomic.Value(bool) = .init(false),
};

const LogJob = struct { log: *Log, id: u8 };

fn logRun(raw: *anyopaque) void {
    const j: *LogJob = @ptrCast(@alignCast(raw));
    const prev = j.log.active.fetchAdd(1, .acq_rel);
    defer _ = j.log.active.fetchSub(1, .release);
    if (prev != 0) {
        j.log.overlapped.store(true, .release);
        return;
    }

    j.log.buf[j.log.len] = j.id;
    j.log.len += 1;
}

test "worker: jobs run serially and in submission order" {
    var w = Worker.init(std.testing.allocator, Io{ .backend = std.testing.io });
    defer w.deinit();
    try w.start();

    var log = Log{};
    var jobs: [8]LogJob = undefined;
    for (&jobs, 0..) |*j, i| {
        j.* = .{ .log = &log, .id = @intCast(i) };
        try w.submit(.{ .run = logRun, .ctx = j });
    }
    w.waitIdle();
    try std.testing.expect(!log.overlapped.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), log.active.load(.acquire));
    try std.testing.expectEqual(@as(usize, 8), log.len);
    for (0..8) |i| {
        try std.testing.expectEqual(@as(u8, @intCast(i)), log.buf[i]);
    }
    w.stop();
}

const Counter = struct { n: usize = 0 };

fn countRun(raw: *anyopaque) void {
    const c: *Counter = @ptrCast(@alignCast(raw));
    c.n += 1;
}

test "worker: waitIdle is a barrier; submit after stop is refused" {
    var w = Worker.init(std.testing.allocator, Io{ .backend = std.testing.io });
    defer w.deinit();
    try w.start();

    var c = Counter{};
    for (0..4) |_| {
        try w.submit(.{ .run = countRun, .ctx = &c });
    }
    w.waitIdle();
    try std.testing.expectEqual(@as(usize, 4), c.n);

    w.stop();
    try std.testing.expectError(error.WorkerStopped, w.submit(.{ .run = countRun, .ctx = &c }));
}

test "worker: timer setup failure preserves the previous registration" {
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var worker = Worker.init(std.testing.allocator, io);
    defer worker.deinit();
    var first = Counter{};
    var replacement = Counter{};

    try worker.setTimer(.{ .run = countRun, .ctx = &first }, std.time.ns_per_min);
    faults.timer_unavailable.store(true, .release);
    try std.testing.expectError(error.TimerUnsupported, worker.setTimer(
        .{ .run = countRun, .ctx = &replacement },
        0,
    ));

    try std.testing.expectEqual(@as(*anyopaque, @ptrCast(&first)), worker.timer.?.ctx);
    try std.testing.expectEqual(@as(u64, std.time.ns_per_min), worker.deadline.?.delay_ns);
}

test "worker: periodic jobs reuse the initialized clock" {
    const Probe = struct {
        io: Io,
        faults: *disk.TestFaults,
        calls: usize = 0,
        completed: Io.Event = .{},

        fn run(raw: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.calls += 1;
            self.faults.timer_unavailable.store(true, .release);
            if (self.calls >= 2) {
                self.completed.set(self.io);
            }
        }
    };

    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var probe = Probe{ .io = io, .faults = &faults };
    var worker = Worker.init(std.testing.allocator, io);
    defer worker.deinit();

    try worker.setTimer(.{ .run = Probe.run, .ctx = &probe }, std.time.ns_per_ms);
    try worker.start();
    try probe.completed.waitTimeout(io, .{
        .duration = .{ .raw = .{ .nanoseconds = 3 * std.time.ns_per_s } },
    });
    worker.clearTimer();
    worker.waitIdle();

    try std.testing.expect(probe.calls >= 2);
}
