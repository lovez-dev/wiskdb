//! FIFO leaders borrow request inputs until completion; no payload allocation.

const std = @import("std");

const Io = @import("io/io.zig").Io;
const Db = @import("db.zig").Db;
const Op = @import("db.zig").Op;
const crc = @import("util/crc.zig");
const replay = @import("replay.zig");

pub const capacity = 64;
const Request = struct {
    ops: []const Op,
    checksum: ?u32 = null,
    next: ?*Request = null,
    ready: std.Io.Event = .unset,
    leader: bool = false,
    done: bool = false,
    failure: ?anyerror = null,
};

pub const Stats = struct {
    requests: u64 = 0,
    groups: u64 = 0,
    grouped_requests: u64 = 0,
    max_group_requests: usize = 0,
    drained_groups: u64 = 0,
    handoffs: u64 = 0,
};

pub const Queue = struct {
    mutex: Io.Mutex = Io.Mutex.init,
    head: ?*Request = null,
    tail: ?*Request = null,
    active: bool = false,
    stats: Stats = .{},

    fn removeFirst(self: *Queue) *Request {
        const request = self.head.?;
        self.head = request.next;
        if (self.head == null) {
            self.tail = null;
        }
        request.next = null;
        return request;
    }
};

fn groupBytes(op: Op) ?usize {
    const bytes = switch (op) {
        .put => |put| block: {
            if (put.key.len > std.math.maxInt(u32) or put.value.len > std.math.maxInt(u32)) {
                return null;
            }
            break :block std.math.add(usize, put.key.len, put.value.len) catch return null;
        },
        .del => |key| block: {
            if (key.len > std.math.maxInt(u32)) {
                return null;
            }
            break :block key.len;
        },
    };
    return std.math.add(usize, bytes, 28) catch null;
}

/// perform acquires the database write mutex and publishes one atomic batch.
/// Explicit multi-operation batches remain FIFO barriers rather than being
/// combined with unrelated requests. Invalid requests also execute alone.
/// max_requests=1 takes the original unqueued path for diagnostics or rollback.
/// One queue uses one callback and context; both outlive all active submissions.
pub fn submit(
    db: *Db,
    ops: []const Op,
    context: anytype,
    comptime perform: anytype,
) !void {
    if (db.options.write_group_max_requests == 1) {
        return perform(context, ops, null);
    }
    var request = Request{ .ops = ops };
    if (ops.len == 1 and groupBytes(ops[0]) != null) {
        request.checksum = switch (ops[0]) {
            .put => |put| crc.crc32(put.value),
            .del => null,
        };
    }
    const queue = &db.write_queue;
    queue.mutex.lockUncancelable(db.io);
    if (queue.tail) |tail| {
        tail.next = &request;
    } else {
        queue.head = &request;
    }
    queue.tail = &request;
    queue.stats.requests +|= 1;
    if (!queue.active) {
        queue.active = true;
        request.leader = true;
    }
    while (!request.leader and !request.done) {
        queue.mutex.unlock(db.io);
        request.ready.waitUncancelable(db.io.backend);
        queue.mutex.lockUncancelable(db.io);
    }
    if (request.done) {
        const failure = request.failure;
        queue.mutex.unlock(db.io);
        if (failure) |err| {
            return err;
        }
        return;
    }

    std.debug.assert(queue.head == &request);
    var requests: [capacity]*Request = undefined;
    var combined: [capacity]Op = undefined;
    var checksums: [capacity]u32 = undefined;
    var processed: usize = 0;
    var groups: usize = 0;
    var drain_start: ?std.Io.Timestamp = null;
    const byte_limit = @min(db.options.write_group_max_bytes, replay.replay_buf_len - 12);
    while (true) {
        const first = queue.head.?;
        const selected = first.ops;
        const eligible = selected.len == 1 and groupBytes(selected[0]) != null;
        const request_limit = db.options.write_group_max_requests - processed;
        const group_byte_limit = if (groups == 0) byte_limit else @min(byte_limit, 16 * 1024);
        var count: usize = 0;
        var bytes: usize = 0;
        if (eligible) {
            while (queue.head) |next| {
                if (count == request_limit or next.ops.len != 1) {
                    break;
                }
                const cost = groupBytes(next.ops[0]) orelse break;
                if (groups != 0 and cost > 4096) {
                    break;
                }
                if (count != 0 and (cost > group_byte_limit or bytes > group_byte_limit - cost)) {
                    break;
                }
                requests[count] = queue.removeFirst();
                combined[count] = next.ops[0];
                checksums[count] = next.checksum orelse 0;
                count += 1;
                bytes = std.math.add(usize, bytes, cost) catch std.math.maxInt(usize);
                if (bytes >= group_byte_limit) {
                    break;
                }
            }
        } else {
            requests[0] = queue.removeFirst();
            count = 1;
        }
        queue.stats.groups +|= 1;
        if (groups != 0) {
            queue.stats.drained_groups +|= 1;
        }
        if (count > 1) {
            queue.stats.grouped_requests +|= count;
        }
        queue.stats.max_group_requests = @max(queue.stats.max_group_requests, count);
        queue.mutex.unlock(db.io);

        const selected_ops = if (eligible) combined[0..count] else selected;
        const prepared: ?[]const u32 = if (eligible) checksums[0..count] else null;
        const write_result = perform(context, selected_ops, prepared);
        const failure: ?anyerror = if (write_result) |_| null else |err| err;

        queue.mutex.lockUncancelable(db.io);
        for (requests[0..count]) |completed| {
            completed.failure = failure;
            completed.done = true;
            // A waiter reacquires this mutex before releasing its stack request;
            // the notification must finish while that storage remains alive.
            if (completed != &request) {
                completed.ready.set(db.io.backend);
            }
        }
        groups += 1;
        processed += count;
        // Amortize handoffs only for small non-synchronous operations. Limit
        // extra work to three tiny groups, 16KiB each, and the configured
        // request budget. Start no new group after 50us; an already-started
        // group can take longer. Large heads, explicit batches
        // and failures keep immediate handoff.
        const small = eligible and bytes <= 16 * 1024 and db.options.durability != .sync;
        if (small and failure == null and groups < 4 and
            processed < db.options.write_group_max_requests)
        {
            if (queue.head) |next| {
                const next_bytes = if (next.ops.len == 1) groupBytes(next.ops[0]) else null;
                if (next_bytes != null and next_bytes.? <= 4096) {
                    if (groups == 1) {
                        // Query the clock only when another group can actually drain.
                        // An unavailable clock preserves immediate handoff.
                        const resolution = std.Io.Clock.awake.resolution(db.io.backend) catch
                            std.Io.Duration.zero;
                        if (resolution.nanoseconds > 0) {
                            drain_start = std.Io.Clock.awake.now(db.io.backend);
                        }
                    }
                    if (drain_start) |start| {
                        if (start.untilNow(db.io.backend, .awake).nanoseconds <
                            50 * std.time.ns_per_us)
                        {
                            continue;
                        }
                    }
                }
            }
        }
        if (queue.head) |next| {
            queue.stats.handoffs +|= 1;
            next.leader = true;
            next.ready.set(db.io.backend);
        } else {
            queue.active = false;
        }
        queue.mutex.unlock(db.io);
        // A later drained group can fail after this caller has committed. Its
        // error belongs to its own waiters, never to the successful first group.
        if (request.failure) |err| {
            return err;
        }
        return;
    }
}
