//! Synchronous filesystem and thread primitives used by the database.

const std = @import("std");
const builtin = @import("builtin");

pub const Io = struct {
    /// Borrowed test state; keep it alive until all users of this Io have stopped.
    test_faults: if (builtin.is_test) ?*TestFaults else void =
        if (builtin.is_test) null else {},

    /// Optional cleanup diagnostics; a null handler keeps the library silent.
    diagnostics: ?Diagnostics = null,

    pub const CleanupFailure = struct {
        /// Borrowed filename, valid only until the callback returns.
        path: []const u8,
        err: dir.DeleteFileError,
    };

    /// The context must outlive every caller and worker using this Io.
    /// Callbacks may run concurrently and while database locks are held: they
    /// must synchronize shared state and must not reenter database operations.
    /// The callback is synchronous and must not retain the borrowed filename.
    pub const Diagnostics = struct {
        context: ?*anyopaque = null,
        on_cleanup_failure: *const fn (?*anyopaque, CleanupFailure) void,
    };

    pub fn reportCleanupFailure(self: Io, path: []const u8, err: dir.DeleteFileError) void {
        if (self.diagnostics) |handler| {
            handler.on_cleanup_failure(handler.context, .{ .path = path, .err = err });
        }
    }

    pub const file = struct {
        pub const Handle = std.fs.File.Handle;
        pub const OpenError = std.fs.File.OpenError;
        pub const ReadPositionalError = std.fs.File.PReadError;
        pub const WritePositionalError = std.fs.File.PWriteError;
        pub const SyncError = std.fs.File.SyncError;
        pub const SetLengthError = std.fs.File.SetEndPosError;
    };

    pub const dir = struct {
        pub const Handle = std.fs.Dir.Handle;
        pub const RenameError = std.fs.Dir.RenameError;
        pub const DeleteFileError = std.fs.Dir.DeleteFileError;
        pub const CreateFileAtomicError = std.fs.File.OpenError || std.fs.Dir.RenameError;
    };

    pub const Mutex = struct {
        pub const State = enum(u8) { uncontended, contended };
        pub const init: Mutex = .{};

        inner: std.Thread.Mutex = .{},
        state: std.atomic.Value(State) = .init(.uncontended),

        pub fn lockUncancelable(self: *Mutex, _: Io) void {
            if (self.inner.tryLock()) {
                return;
            }

            self.state.store(.contended, .release);
            self.inner.lock();
        }

        pub fn lock(self: *Mutex, io: Io) void {
            self.lockUncancelable(io);
        }

        pub fn tryLock(self: *Mutex, _: Io) bool {
            const acquired = self.inner.tryLock();
            if (!acquired) {
                self.state.store(.contended, .release);
            }
            return acquired;
        }

        pub fn unlock(self: *Mutex, _: Io) void {
            self.inner.unlock();
            self.state.store(.uncontended, .release);
        }
    };

    pub const Duration = struct {
        clock: enum { awake } = .awake,
        raw: struct { nanoseconds: u64 },
    };

    pub const Timestamp = struct {
        timer: std.time.Timer,
        delay_ns: u64,

        /// Create a deadline, returning TimerUnsupported when no clock is available.
        pub fn fromNow(io: Io, duration: Duration) std.time.Timer.Error!Timestamp {
            if (comptime builtin.is_test) {
                if (io.test_faults) |faults| {
                    if (faults.timer_unavailable.load(.acquire)) {
                        return error.TimerUnsupported;
                    }
                }
            }

            return .{
                .timer = try std.time.Timer.start(),
                .delay_ns = duration.raw.nanoseconds,
            };
        }

        /// Restart the same duration using the already initialized clock.
        pub fn reset(self: *Timestamp, _: Io) void {
            self.timer.reset();
        }

        pub fn untilNow(self: Timestamp, _: Io) struct { raw: struct { nanoseconds: i128 } } {
            var timer = self.timer;
            return .{ .raw = .{ .nanoseconds = @as(i128, timer.read()) - self.delay_ns } };
        }
    };

    pub const WaitOptions = union(enum) {
        deadline: Timestamp,
        duration: Duration,
    };

    pub const Condition = struct {
        pub const init: Condition = .{};
        inner: std.Thread.Condition = .{},

        pub fn broadcast(self: *Condition, _: Io) void {
            self.inner.broadcast();
        }

        pub fn waitUncancelable(self: *Condition, _: Io, mutex: *Mutex) void {
            self.inner.wait(&mutex.inner);
        }

        pub fn waitTimeout(
            self: *Condition,
            io: Io,
            mutex: *Mutex,
            options: WaitOptions,
        ) error{Timeout}!void {
            const timeout_ns = switch (options) {
                .deadline => |deadline| -deadline.untilNow(io).raw.nanoseconds,
                .duration => |duration| duration.raw.nanoseconds,
            };

            if (timeout_ns <= 0) {
                return error.Timeout;
            }
            return self.inner.timedWait(&mutex.inner, @intCast(timeout_ns));
        }
    };

    pub const Event = struct {
        inner: std.Thread.ResetEvent = .{},

        pub fn set(self: *Event, _: Io) void {
            self.inner.set();
        }

        pub fn waitUncancelable(self: *Event, _: Io) void {
            self.inner.wait();
        }

        pub fn waitTimeout(self: *Event, _: Io, options: WaitOptions) error{Timeout}!void {
            const timeout_ns = switch (options) {
                .deadline => |deadline| -deadline.untilNow(.{}).raw.nanoseconds,
                .duration => |duration| duration.raw.nanoseconds,
            };
            if (timeout_ns <= 0) {
                return error.Timeout;
            }
            return self.inner.timedWait(@intCast(timeout_ns));
        }
    };
};

pub const File = std.fs.File;
pub const Dir = std.fs.Dir;

/// Short read: EOF before `buffer.len` was filled. Callers map it to their
/// domain error: truncated log tail, torn edit, short block, or dangling file.
pub const ReadError = error{UnexpectedEof} || std.fs.File.PReadError;

/// Read exactly `buffer.len` bytes at `offset`, or return UnexpectedEof.
pub fn preadAll(
    file: File,
    io: Io,
    buffer: []u8,
    offset: u64,
) ReadError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.read.shouldFail(file.handle)) {
                return error.InputOutput;
            }
        }
    }

    const n = try file.preadAll(buffer, offset);
    if (n != buffer.len) {
        return error.UnexpectedEof;
    }
}

/// Write every byte at `offset`.
pub fn pwriteAll(
    file: File,
    io: Io,
    bytes: []const u8,
    offset: u64,
) std.fs.File.PWriteError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.write.shouldFail(file.handle)) {
                return error.InputOutput;
            }
        }
    }
    try file.pwriteAll(bytes, offset);
}

/// Synchronize file contents and metadata.
pub fn fsync(file: File, io: Io) std.fs.File.SyncError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.sync.shouldFail(file.handle)) {
                return error.InputOutput;
            }
        }
    }
    try file.sync();
}

pub const DirectorySync = enum { synced, unsupported };
pub const directory_sync_supported = switch (builtin.os.tag) {
    .linux, .freebsd, .openbsd, .netbsd, .dragonfly => true,
    else => false,
};

/// Caller-owned fault injection shared by copies of one test Io.
/// Keep this value at a stable address until its callers and workers stop.
/// File faults use mutexes; clock availability uses an atomic flag.
pub const TestFaults = struct {
    timer_unavailable: std.atomic.Value(bool) = .init(false),
    directory_sync: Fault(Dir.Handle) = .{},
    read: Fault(File.Handle) = .{},
    write: Fault(File.Handle) = .{},
    sync: Fault(File.Handle) = .{},
    unlink: Fault(Dir.Handle) = .{},
};

fn Fault(comptime Handle: type) type {
    return struct {
        //! One-shot failure selection with synchronized per-context counters.

        const Self = @This();

        mutex: std.Thread.Mutex = .{},
        enabled: bool = false,
        target: ?Handle = null,
        fail_at: usize = std.math.maxInt(usize),
        calls: usize = 0,

        /// Reset counting and fail the zero-based matching call.
        /// A null target matches every handle; maxInt(usize) only counts calls.
        pub fn arm(self: *Self, target: ?Handle, fail_at: usize) void {
            self.mutex.lock();
            defer self.mutex.unlock();
            self.enabled = true;
            self.target = target;
            self.fail_at = fail_at;
            self.calls = 0;
        }

        pub fn disarm(self: *Self) void {
            self.mutex.lock();
            defer self.mutex.unlock();
            self.enabled = false;
        }

        pub fn resetCalls(self: *Self) void {
            self.mutex.lock();
            defer self.mutex.unlock();
            self.calls = 0;
        }

        pub fn callCount(self: *Self) usize {
            self.mutex.lock();
            defer self.mutex.unlock();
            return self.calls;
        }

        fn shouldFail(self: *Self, handle: Handle) bool {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (!self.enabled) {
                return false;
            }
            if (self.target) |target| {
                if (target != handle) {
                    return false;
                }
            }

            const call = self.calls;
            self.calls += 1;
            return call == self.fail_at;
        }
    };
}

pub const DirectorySyncError = File.OpenError || File.SyncError;

pub fn syncDirectory(dir: Dir, io: Io) DirectorySyncError!DirectorySync {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.directory_sync.shouldFail(dir.fd)) {
                return error.InputOutput;
            }
        }
    }
    if (comptime !directory_sync_supported) {
        return .unsupported;
    }
    const file = try dir.openFile(".", .{});
    defer file.close();
    try fsync(file, io);
    return .synced;
}

pub fn rename(
    from: Dir,
    from_path: []const u8,
    to: Dir,
    to_path: []const u8,
    _: Io,
) std.fs.Dir.RenameError!void {
    try std.fs.rename(from, from_path, to, to_path);
}

pub fn unlink(dir: Dir, io: Io, path: []const u8) std.fs.Dir.DeleteFileError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.unlink.shouldFail(dir.fd)) {
                return error.FileSystem;
            }
        }
    }
    try dir.deleteFile(path);
}

/// Remove an unreferenced file. Non-missing failures are sent to the optional
/// caller diagnostics handler and retried during a later recovery or maintenance pass.
pub fn removeFileBestEffort(dir: Dir, io: Io, path: []const u8) void {
    unlink(dir, io, path) catch |err| switch (err) {
        error.FileNotFound => {},
        else => io.reportCleanupFailure(path, err),
    };
}

pub const AtomicFile = struct {
    file: File,
    inner: std.fs.AtomicFile,

    pub fn replace(self: *AtomicFile, _: Io) std.fs.AtomicFile.FinishError!void {
        try self.inner.finish();
    }

    pub fn deinit(self: *AtomicFile, _: Io) void {
        self.inner.deinit();
    }
};

pub fn createFileAtomic(
    _: Io,
    dir: Dir,
    destination_name: []const u8,
    _: struct { replace: bool },
) Io.dir.CreateFileAtomicError!AtomicFile {
    const inner = try std.fs.AtomicFile.init(
        destination_name,
        File.default_mode,
        dir,
        false,
    );
    return .{ .file = inner.file, .inner = inner };
}

test "deadline: clock failures are recoverable and reset reuses the clock" {
    var faults: TestFaults = .{};
    const io = Io{ .test_faults = &faults };

    faults.timer_unavailable.store(true, .release);
    try std.testing.expectError(error.TimerUnsupported, Io.Timestamp.fromNow(
        io,
        .{ .raw = .{ .nanoseconds = std.time.ns_per_min } },
    ));

    faults.timer_unavailable.store(false, .release);
    var deadline = try Io.Timestamp.fromNow(
        io,
        .{ .raw = .{ .nanoseconds = std.time.ns_per_min } },
    );
    faults.timer_unavailable.store(true, .release);
    deadline.reset(io);
    try std.testing.expect(deadline.untilNow(io).raw.nanoseconds < 0);
}

test "deadline: future timestamps are negative and elapsed timestamps are due" {
    const future = try Io.Timestamp.fromNow(
        .{},
        .{ .raw = .{ .nanoseconds = std.time.ns_per_min } },
    );
    try std.testing.expect(future.untilNow(.{}).raw.nanoseconds < 0);
    const elapsed = try Io.Timestamp.fromNow(.{}, .{ .raw = .{ .nanoseconds = 0 } });
    try std.testing.expect(elapsed.untilNow(.{}).raw.nanoseconds >= 0);
}

test "deadline: condition and event waits preserve deadline direction" {
    const io = Io{};
    const future = try Io.Timestamp.fromNow(
        io,
        .{ .raw = .{ .nanoseconds = std.time.ns_per_min } },
    );
    const elapsed = try Io.Timestamp.fromNow(io, .{ .raw = .{ .nanoseconds = 0 } });
    var event = Io.Event{};
    try std.testing.expectError(error.Timeout, event.waitTimeout(io, .{ .deadline = elapsed }));
    event.set(io);
    try event.waitTimeout(io, .{ .deadline = future });

    var mutex: Io.Mutex = .init;
    var condition: Io.Condition = .init;
    mutex.lockUncancelable(io);
    defer mutex.unlock(io);
    try std.testing.expectError(
        error.Timeout,
        condition.waitTimeout(io, &mutex, .{ .deadline = elapsed }),
    );
}

test "preadAll reads exactly; a short read surfaces UnexpectedEof" {
    const io = Io{};
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try tmp.dir.createFile("rw.bin", .{ .read = true });
    defer file.close();
    try pwriteAll(file, io, &.{ 1, 2, 3, 4 }, 0);

    var buf: [4]u8 = undefined;
    try preadAll(file, io, &buf, 0);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &buf);
    try std.testing.expectError(error.UnexpectedEof, preadAll(file, io, &buf, 2));
}

test "directory barrier: reports platform capability without consuming the directory handle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const result = try syncDirectory(tmp.dir, .{});
    try std.testing.expectEqual(
        if (directory_sync_supported) DirectorySync.synced else DirectorySync.unsupported,
        result,
    );
    const file = try tmp.dir.createFile("still-open", .{});
    file.close();
}

test "directory barrier: accepts path-only directory handles" {
    const io = Io{};
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_only = try tmp.dir.openDir(".", .{ .iterate = false });
    defer path_only.close();
    const result = try syncDirectory(path_only, io);
    try std.testing.expectEqual(
        if (directory_sync_supported) DirectorySync.synced else DirectorySync.unsupported,
        result,
    );
    const file = try path_only.createFile("still-usable", .{});
    file.close();
}

test "directory barrier: accepts the process cwd pseudo-handle" {
    const result = try syncDirectory(std.fs.cwd(), .{});
    try std.testing.expectEqual(
        if (directory_sync_supported) DirectorySync.synced else DirectorySync.unsupported,
        result,
    );
}

test "fault contexts: handles, counters and one-shot failures stay isolated" {
    var left_faults: TestFaults = .{};
    var right_faults: TestFaults = .{};
    const left_io = Io{ .test_faults = &left_faults };
    const right_io = Io{ .test_faults = &right_faults };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile("shared", .{ .read = true });
    defer file.close();
    const other = try tmp.dir.createFile("other", .{});
    defer other.close();

    left_faults.write.arm(file.handle, 0);
    right_faults.write.arm(file.handle, 0);
    try pwriteAll(file, .{}, "plain", 0);
    try pwriteAll(other, right_io, "other", 0);
    try std.testing.expectEqual(@as(usize, 0), left_faults.write.callCount());
    try std.testing.expectEqual(@as(usize, 0), right_faults.write.callCount());

    try std.testing.expectError(error.InputOutput, pwriteAll(file, left_io, "left", 0));
    try std.testing.expectEqual(@as(usize, 0), right_faults.write.callCount());
    try std.testing.expectError(error.InputOutput, pwriteAll(file, right_io, "right", 0));
    try pwriteAll(file, left_io, "retry", 0);
    try std.testing.expectEqual(@as(usize, 2), left_faults.write.callCount());
    try std.testing.expectEqual(@as(usize, 1), right_faults.write.callCount());

    left_faults.write.disarm();
    try pwriteAll(file, left_io, "clean", 0);
    try std.testing.expectEqual(@as(usize, 2), left_faults.write.callCount());
}

test "fault contexts: copied Io values share synchronized counters across threads" {
    var faults: TestFaults = .{};
    const io = Io{ .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile("parallel", .{ .read = true });
    defer file.close();
    faults.write.arm(file.handle, std.math.maxInt(usize));

    const Writer = struct {
        io: Io,
        file: File,
        offset: u64,
        failure: ?std.fs.File.PWriteError = null,

        fn run(self: *@This()) void {
            for (0..64) |index| {
                pwriteAll(self.file, self.io, "x", self.offset + index) catch |err| {
                    self.failure = err;
                    return;
                };
            }
        }
    };
    var writers = [_]Writer{
        .{ .io = io, .file = file, .offset = 0 },
        .{ .io = io, .file = file, .offset = 64 },
    };
    {
        const first = try std.Thread.spawn(.{}, Writer.run, .{&writers[0]});
        defer first.join();
        const second = try std.Thread.spawn(.{}, Writer.run, .{&writers[1]});
        defer second.join();
    }

    for (writers) |writer| {
        if (writer.failure) |err| {
            return err;
        }
    }
    try std.testing.expectEqual(@as(usize, 128), faults.write.callCount());
    var bytes: [128]u8 = undefined;
    try preadAll(file, .{}, &bytes, 0);
    for (bytes) |byte| {
        try std.testing.expectEqual(@as(u8, 'x'), byte);
    }
}

test "cleanup: failures reach only the configured diagnostic callback and remain retryable" {
    const Probe = struct {
        calls: usize = 0,
        path_matches: bool = false,
        err: ?Io.dir.DeleteFileError = null,

        fn receive(raw: ?*anyopaque, failure: Io.CleanupFailure) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.calls += 1;
            self.path_matches = std.mem.eql(u8, failure.path, "retained");
            self.err = failure.err;
        }
    };
    var probe = Probe{};
    var faults: TestFaults = .{};
    const io = Io{
        .test_faults = &faults,
        .diagnostics = .{ .context = &probe, .on_cleanup_failure = Probe.receive },
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile("retained", .{});
    file.close();
    faults.unlink.arm(tmp.dir.fd, 0);

    removeFileBestEffort(tmp.dir, io, "retained");

    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expect(probe.path_matches);
    try std.testing.expectEqual(error.FileSystem, probe.err.?);
    try tmp.dir.access("retained", .{});

    removeFileBestEffort(tmp.dir, io, "retained");
    removeFileBestEffort(tmp.dir, io, "retained");

    try std.testing.expectError(error.FileNotFound, tmp.dir.access("retained", .{}));
    try std.testing.expectEqual(@as(usize, 1), probe.calls);

    const quiet_file = try tmp.dir.createFile("quiet", .{});
    quiet_file.close();
    faults.unlink.arm(tmp.dir.fd, 0);
    removeFileBestEffort(tmp.dir, .{ .test_faults = &faults }, "quiet");

    try tmp.dir.access("quiet", .{});
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try unlink(tmp.dir, io, "quiet");
}
