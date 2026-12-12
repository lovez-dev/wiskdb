//! Synchronous filesystem and thread primitives used by the database.

const std = @import("std");
const builtin = @import("builtin");

pub const Io = struct {
    /// Borrowed backend; its implementation must stay at a stable address until
    /// every database, worker, file and directory using this Io has stopped.
    /// Production callers must explicitly choose their I/O implementation.
    backend: std.Io,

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
        pub const Handle = File.Handle;
        pub const OpenError = File.OpenError;
        pub const ReadPositionalError = File.ReadPositionalError;
        pub const WritePositionalError = File.WritePositionalError;
        pub const SyncError = File.SyncError;
        pub const SetLengthError = File.SetLengthError;
    };

    pub const dir = struct {
        pub const Handle = Dir.Handle;
        pub const RenameError = Dir.RenameError;
        pub const DeleteFileError = Dir.DeleteFileError;
        pub const CreateFileAtomicError = Dir.CreateFileAtomicError;
    };

    pub const Mutex = struct {
        pub const State = enum(u8) { uncontended, contended };
        pub const init: Mutex = .{};

        inner: std.Io.Mutex = .init,
        state: std.atomic.Value(State) = .init(.uncontended),

        pub fn lockUncancelable(self: *Mutex, io: Io) void {
            if (self.inner.tryLock()) {
                return;
            }

            self.state.store(.contended, .release);
            self.inner.lockUncancelable(io.backend);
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

        pub fn unlock(self: *Mutex, io: Io) void {
            self.inner.unlock(io.backend);
            self.state.store(.uncontended, .release);
        }
    };

    pub const Duration = struct {
        clock: enum { awake } = .awake,
        raw: struct { nanoseconds: u64 },

        fn native(self: Duration) std.Io.Clock.Duration {
            return .{
                .clock = .awake,
                .raw = .fromNanoseconds(self.raw.nanoseconds),
            };
        }
    };

    pub const TimerError = error{TimerUnsupported};

    pub const Timestamp = struct {
        deadline: std.Io.Clock.Timestamp,
        delay_ns: u64,

        /// Create a deadline, returning TimerUnsupported when no clock is available.
        pub fn fromNow(io: Io, duration: Duration) TimerError!Timestamp {
            if (comptime builtin.is_test) {
                if (io.test_faults) |faults| {
                    if (faults.timer_unavailable.load(.acquire)) {
                        return error.TimerUnsupported;
                    }
                }
            }

            const resolution = std.Io.Clock.awake.resolution(io.backend) catch
                return error.TimerUnsupported;
            if (resolution.nanoseconds <= 0) {
                return error.TimerUnsupported;
            }
            return .{
                .deadline = .fromNow(io.backend, duration.native()),
                .delay_ns = duration.raw.nanoseconds,
            };
        }

        /// Restart the same duration without repeating clock availability checks.
        pub fn reset(self: *Timestamp, io: Io) void {
            const duration = Duration{ .raw = .{ .nanoseconds = self.delay_ns } };
            self.deadline = .fromNow(io.backend, duration.native());
        }

        pub fn untilNow(self: Timestamp, io: Io) struct { raw: struct { nanoseconds: i128 } } {
            const elapsed = self.deadline.untilNow(io.backend).raw.nanoseconds;
            return .{ .raw = .{ .nanoseconds = elapsed } };
        }
    };

    pub const WaitOptions = union(enum) {
        deadline: Timestamp,
        duration: Duration,

        fn toTimeout(self: WaitOptions, io: Io) error{Timeout}!std.Io.Timeout {
            return switch (self) {
                .deadline => |deadline| blk: {
                    if (deadline.untilNow(io).raw.nanoseconds >= 0) {
                        return error.Timeout;
                    }
                    break :blk .{ .deadline = deadline.deadline };
                },
                .duration => |duration| blk: {
                    if (duration.raw.nanoseconds == 0) {
                        return error.Timeout;
                    }
                    break :blk .{ .duration = duration.native() };
                },
            };
        }
    };

    pub const Condition = struct {
        pub const init: Condition = .{};
        inner: std.Io.Condition = .init,

        pub fn broadcast(self: *Condition, io: Io) void {
            self.inner.broadcast(io.backend);
        }

        pub fn waitUncancelable(self: *Condition, io: Io, mutex: *Mutex) void {
            self.inner.waitUncancelable(io.backend, &mutex.inner);
        }

        pub fn waitTimeout(
            self: *Condition,
            io: Io,
            mutex: *Mutex,
            options: WaitOptions,
        ) error{Timeout}!void {
            const timeout = try options.toTimeout(io);
            // The synchronous facade preserves uncancelable waits, including
            // mutex reacquisition, while the native timed wait is cancelable.
            const protection = io.backend.swapCancelProtection(.blocked);
            defer _ = io.backend.swapCancelProtection(protection);
            self.inner.waitTimeout(io.backend, &mutex.inner, timeout) catch |err| switch (err) {
                error.Canceled => unreachable,
                error.Timeout => return error.Timeout,
            };
        }
    };

    pub const Event = struct {
        inner: std.Io.Event = .unset,

        pub fn set(self: *Event, io: Io) void {
            self.inner.set(io.backend);
        }

        pub fn waitUncancelable(self: *Event, io: Io) void {
            self.inner.waitUncancelable(io.backend);
        }

        pub fn waitTimeout(self: *Event, io: Io, options: WaitOptions) error{Timeout}!void {
            const timeout = try options.toTimeout(io);
            const protection = io.backend.swapCancelProtection(.blocked);
            defer _ = io.backend.swapCancelProtection(protection);
            self.inner.waitTimeout(io.backend, timeout) catch |err| switch (err) {
                error.Canceled => unreachable,
                error.Timeout => return error.Timeout,
            };
        }
    };
};

pub const File = std.Io.File;
pub const Dir = std.Io.Dir;

/// Short read: EOF before `buffer.len` was filled. Callers map it to their
/// domain error: truncated log tail, torn edit, short block, or dangling file.
pub const ReadError = error{UnexpectedEof} || File.ReadPositionalError;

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

    const n = try file.readPositionalAll(io.backend, buffer, offset);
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
) File.WritePositionalError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.write.shouldFail(file.handle)) {
                return error.InputOutput;
            }
        }
    }
    try file.writePositionalAll(io.backend, bytes, offset);
}

/// Write at most eight borrowed slices completely, without copying their payloads.
/// Short writes advance across slice boundaries. Fault injection counts each
/// physical backend call; an error may leave a partial tail for caller rollback.
pub fn pwritevAll(
    file: File,
    io: Io,
    buffers: []const []const u8,
    offset: u64,
) File.WritePositionalError!void {
    std.debug.assert(buffers.len <= 8);
    var pending: [8][]const u8 = undefined;
    var count: usize = 0;
    var total: u64 = 0;
    for (buffers) |bytes| {
        total = std.math.add(u64, total, bytes.len) catch return error.FileTooBig;
        if (bytes.len == 0) continue;
        pending[count] = bytes;
        count += 1;
    }
    _ = std.math.add(u64, offset, total) catch return error.FileTooBig;

    var first: usize = 0;
    var position = offset;
    while (first < count) {
        if (comptime builtin.is_test) {
            if (io.test_faults) |faults| {
                if (faults.write.shouldFail(file.handle)) return error.InputOutput;
            }
        }
        const written = try file.writePositional(io.backend, pending[first..count], position);
        if (written == 0 or written > total) return error.InputOutput;
        total -= written;
        position += written;
        var consumed = written;
        while (first < count and consumed >= pending[first].len) {
            consumed -= pending[first].len;
            first += 1;
        }
        if (first < count) pending[first] = pending[first][consumed..];
    }
}

/// Synchronize file contents and metadata.
pub fn fsync(file: File, io: Io) File.SyncError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.sync.shouldFail(file.handle)) {
                return error.InputOutput;
            }
        }
    }
    try file.sync(io.backend);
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

        mutex: std.Io.Mutex = .init,
        enabled: bool = false,
        target: ?Handle = null,
        fail_at: usize = std.math.maxInt(usize),
        calls: usize = 0,

        /// Reset counting and fail the zero-based matching call.
        /// A null target matches every handle; maxInt(usize) only counts calls.
        pub fn arm(self: *Self, target: ?Handle, fail_at: usize) void {
            self.mutex.lockUncancelable(std.testing.io);
            defer self.mutex.unlock(std.testing.io);
            self.enabled = true;
            self.target = target;
            self.fail_at = fail_at;
            self.calls = 0;
        }

        pub fn disarm(self: *Self) void {
            self.mutex.lockUncancelable(std.testing.io);
            defer self.mutex.unlock(std.testing.io);
            self.enabled = false;
        }

        pub fn resetCalls(self: *Self) void {
            self.mutex.lockUncancelable(std.testing.io);
            defer self.mutex.unlock(std.testing.io);
            self.calls = 0;
        }

        pub fn callCount(self: *Self) usize {
            self.mutex.lockUncancelable(std.testing.io);
            defer self.mutex.unlock(std.testing.io);
            return self.calls;
        }

        fn shouldFail(self: *Self, handle: Handle) bool {
            self.mutex.lockUncancelable(std.testing.io);
            defer self.mutex.unlock(std.testing.io);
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
            if (faults.directory_sync.shouldFail(dir.handle)) {
                return error.InputOutput;
            }
        }
    }
    if (comptime !directory_sync_supported) {
        return .unsupported;
    }
    // Reopen instead of syncing a path-only handle or the cwd pseudo-handle.
    const file = try dir.openFile(io.backend, ".", .{ .allow_directory = true });
    defer file.close(io.backend);
    try fsync(file, io);
    return .synced;
}

/// Create a path and persist every ancestor directory entry on supported platforms.
/// Sync existing ancestors too: a prior attempt may have created them before a
/// barrier failed. Relative paths end at the supplied directory; absolute paths
/// end at their filesystem root. The database syncs its own contents separately.
pub fn createDirPathSynced(dir: Dir, io: Io, path: []const u8) !void {
    try dir.createDirPath(io.backend, path);
    if (comptime !directory_sync_supported) {
        return;
    }
    try syncPathParents(dir, io, path);
}

fn syncPathParents(dir: Dir, io: Io, path: []const u8) !void {
    var parent_path = std.fs.path.dirname(path);
    while (parent_path) |parent| {
        const ancestor = try dir.openDir(io.backend, parent, .{});
        defer ancestor.close(io.backend);
        _ = try syncDirectory(ancestor, io);
        parent_path = std.fs.path.dirname(parent);
    }
    if (!std.fs.path.isAbsolute(path)) {
        _ = try syncDirectory(dir, io);
    }
}

pub fn rename(
    from: Dir,
    from_path: []const u8,
    to: Dir,
    to_path: []const u8,
    io: Io,
) Dir.RenameError!void {
    try from.rename(from_path, to, to_path, io.backend);
}

pub fn unlink(dir: Dir, io: Io, path: []const u8) Dir.DeleteFileError!void {
    if (comptime builtin.is_test) {
        if (io.test_faults) |faults| {
            if (faults.unlink.shouldFail(dir.handle)) {
                return error.FileSystem;
            }
        }
    }
    try dir.deleteFile(io.backend, path);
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
    inner: File.Atomic,

    pub fn replace(self: *AtomicFile, io: Io) File.Atomic.ReplaceError!void {
        try self.inner.replace(io.backend);
    }

    pub fn deinit(self: *AtomicFile, io: Io) void {
        self.inner.deinit(io.backend);
    }
};

/// Create an atomic file whose destination name is borrowed until publication.
/// Pass replace=true before calling AtomicFile.replace. Always call deinit,
/// including after replacement; sync the file before replace and the directory
/// afterwards when durable publication is required.
pub fn createFileAtomic(
    io: Io,
    dir: Dir,
    destination_name: []const u8,
    options: struct { replace: bool },
) Io.dir.CreateFileAtomicError!AtomicFile {
    const inner = try dir.createFileAtomic(io.backend, destination_name, .{
        .replace = options.replace,
    });
    return .{ .file = inner.file, .inner = inner };
}

test "deadline: clock failures are recoverable and reset reuses the clock" {
    var faults: TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };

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
        .{ .backend = std.testing.io },
        .{ .raw = .{ .nanoseconds = std.time.ns_per_min } },
    );
    try std.testing.expect(future.untilNow(.{ .backend = std.testing.io }).raw.nanoseconds < 0);
    const elapsed = try Io.Timestamp.fromNow(
        .{ .backend = std.testing.io },
        .{ .raw = .{ .nanoseconds = 0 } },
    );
    try std.testing.expect(elapsed.untilNow(.{ .backend = std.testing.io }).raw.nanoseconds >= 0);
}

test "deadline: condition and event waits preserve deadline direction" {
    const io = Io{ .backend = std.testing.io };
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
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.testing.io, "rw.bin", .{ .read = true });
    defer file.close(std.testing.io);
    try pwriteAll(file, io, &.{ 1, 2, 3, 4 }, 0);

    var buf: [4]u8 = undefined;
    try preadAll(file, io, &buf, 0);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &buf);
    try std.testing.expectError(error.UnexpectedEof, preadAll(file, io, &buf, 2));
}

test "directory barrier: reports platform capability without consuming the directory handle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const result = try syncDirectory(tmp.dir, .{ .backend = std.testing.io });
    try std.testing.expectEqual(
        if (directory_sync_supported) DirectorySync.synced else DirectorySync.unsupported,
        result,
    );
    const file = try tmp.dir.createFile(std.testing.io, "still-open", .{});
    file.close(std.testing.io);
}

test "directory barrier: accepts path-only directory handles" {
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path_only = try tmp.dir.openDir(io.backend, ".", .{ .iterate = false });
    defer path_only.close(io.backend);
    const result = try syncDirectory(path_only, io);
    try std.testing.expectEqual(
        if (directory_sync_supported) DirectorySync.synced else DirectorySync.unsupported,
        result,
    );
    const file = try path_only.createFile(io.backend, "still-usable", .{});
    file.close(std.testing.io);
}

test "directory barrier: accepts the process cwd pseudo-handle" {
    const result = try syncDirectory(Dir.cwd(), .{ .backend = std.testing.io });
    try std.testing.expectEqual(
        if (directory_sync_supported) DirectorySync.synced else DirectorySync.unsupported,
        result,
    );
}

test "fault contexts: handles, counters and one-shot failures stay isolated" {
    var left_faults: TestFaults = .{};
    var right_faults: TestFaults = .{};
    const left_io = Io{ .backend = std.testing.io, .test_faults = &left_faults };
    const right_io = Io{ .backend = std.testing.io, .test_faults = &right_faults };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "shared", .{ .read = true });
    defer file.close(std.testing.io);
    const other = try tmp.dir.createFile(std.testing.io, "other", .{});
    defer other.close(std.testing.io);

    left_faults.write.arm(file.handle, 0);
    right_faults.write.arm(file.handle, 0);
    try pwriteAll(file, .{ .backend = std.testing.io }, "plain", 0);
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
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "parallel", .{ .read = true });
    defer file.close(std.testing.io);
    faults.write.arm(file.handle, std.math.maxInt(usize));

    const Writer = struct {
        io: Io,
        file: File,
        offset: u64,
        failure: ?File.WritePositionalError = null,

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
    try preadAll(file, .{ .backend = std.testing.io }, &bytes, 0);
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
        .backend = std.testing.io,
        .test_faults = &faults,
        .diagnostics = .{ .context = &probe, .on_cleanup_failure = Probe.receive },
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "retained", .{});
    file.close(std.testing.io);
    faults.unlink.arm(tmp.dir.handle, 0);

    removeFileBestEffort(tmp.dir, io, "retained");

    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expect(probe.path_matches);
    try std.testing.expectEqual(error.FileSystem, probe.err.?);
    try tmp.dir.access(std.testing.io, "retained", .{});

    removeFileBestEffort(tmp.dir, io, "retained");
    removeFileBestEffort(tmp.dir, io, "retained");

    try std.testing.expectError(
        error.FileNotFound,
        tmp.dir.access(std.testing.io, "retained", .{}),
    );
    try std.testing.expectEqual(@as(usize, 1), probe.calls);

    const quiet_file = try tmp.dir.createFile(std.testing.io, "quiet", .{});
    quiet_file.close(std.testing.io);
    faults.unlink.arm(tmp.dir.handle, 0);
    removeFileBestEffort(tmp.dir, .{ .backend = std.testing.io, .test_faults = &faults }, "quiet");

    try tmp.dir.access(std.testing.io, "quiet", .{});
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try unlink(tmp.dir, io, "quiet");
}

test "atomic file: replacement publishes synced contents and abandoned writes are removed" {
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    for ([_][]const u8{ "old", "replacement" }) |content| {
        var atomic = try createFileAtomic(io, tmp.dir, "CURRENT", .{ .replace = true });
        defer atomic.deinit(io);
        try pwriteAll(atomic.file, io, content, 0);
        try fsync(atomic.file, io);
        try atomic.replace(io);
        _ = try syncDirectory(tmp.dir, io);

        const published = try tmp.dir.openFile(io.backend, "CURRENT", .{});
        defer published.close(io.backend);
        try std.testing.expectEqual(content.len, try published.length(io.backend));
        var buffer: [16]u8 = undefined;
        try preadAll(published, io, buffer[0..content.len], 0);
        try std.testing.expectEqualSlices(u8, content, buffer[0..content.len]);
    }

    {
        var abandoned = try createFileAtomic(io, tmp.dir, "abandoned", .{ .replace = true });
        defer abandoned.deinit(io);
        try pwriteAll(abandoned.file, io, "discard", 0);
    }

    var iterator = tmp.dir.iterate();
    const entry = (try iterator.next(io.backend)).?;
    try std.testing.expectEqualStrings("CURRENT", entry.name);
    try std.testing.expectEqual(@as(?Dir.Entry, null), try iterator.next(io.backend));
}

test "deadline: unavailable backend clock returns TimerUnsupported" {
    const io = Io{ .backend = std.Io.failing };
    try std.testing.expectError(error.TimerUnsupported, Io.Timestamp.fromNow(
        io,
        .{ .raw = .{ .nanoseconds = std.time.ns_per_s } },
    ));
}

test "path creation: parent barriers cover nested paths and retry failed barriers" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = "first/second/database";
    try tmp.dir.createDirPath(std.testing.io, path);
    var faults: TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };

    // These barriers persist database in second, second in first, and first
    // in tmp. Fault selection works on every platform even when directory
    // synchronization itself is unsupported by the native backend.
    for (0..3) |fail_at| {
        faults.directory_sync.arm(null, fail_at);
        try std.testing.expectError(error.InputOutput, syncPathParents(tmp.dir, io, path));
        try std.testing.expectEqual(fail_at + 1, faults.directory_sync.callCount());
    }
    faults.directory_sync.arm(null, std.math.maxInt(usize));
    try syncPathParents(tmp.dir, io, path);
    try std.testing.expectEqual(@as(usize, 3), faults.directory_sync.callCount());

    // Repeating creation must retry barriers for paths left by a failed call.
    try createDirPathSynced(tmp.dir, io, path);
    try tmp.dir.access(std.testing.io, path, .{});
}

test "path creation: dot components and trailing separators retain parent barriers" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var faults: TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    // Windows resolves dot components before creating intermediate directories.
    try tmp.dir.createDirPath(std.testing.io, "first");
    const paths = [_][]const u8{ "database", "first/../database/", "./first/second/" };
    for (paths) |path| {
        try tmp.dir.createDirPath(std.testing.io, path);
        faults.directory_sync.arm(null, std.math.maxInt(usize));
        try syncPathParents(tmp.dir, io, path);
        try std.testing.expect(faults.directory_sync.callCount() > 0);
    }
}
