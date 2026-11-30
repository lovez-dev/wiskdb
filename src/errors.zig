//! Shared catalog of database, collection and common runtime errors.
//! Public APIs infer their error sets; platform operations and callbacks can
//! add errors beyond this catalog. Use each API return type for exhaustive handling.

const std = @import("std");

const disk = @import("io/io.zig");
const Io = disk.Io;

/// Common file and directory errors, including an incomplete positional read.
pub const IoErrors = Io.file.OpenError ||
    disk.ReadError ||
    Io.file.WritePositionalError ||
    Io.file.SyncError ||
    Io.file.SetLengthError ||
    Io.dir.RenameError ||
    Io.dir.DeleteFileError ||
    Io.dir.CreateFileAtomicError ||
    Io.TimerError;

/// Named domain errors plus common allocation, I/O and thread-start failures.
/// Existing names remain available even when no current operation emits them.
pub const Error = error{
    // Open
    DbLocked,
    RecoveryFlushFailed,
    UnsupportedDirectorySync,
    PublicationUncertain,
    InvalidOptions,
    UnsupportedFormatVersion,
    ManifestCorrupted,
    DbIdMismatch,
    // Read
    NotFound,
    BufferTooSmall,
    AliasedBuffer,
    BlockCorrupted,
    SSTableCorrupted,
    SSTableTooSmall,
    VLogCorrupted,
    FileClosing,
    DbClosed,
    InvalidInternalKey,
    // Write
    KeyTooLarge,
    ValueTooLarge,
    BatchTooLarge,
    WalCorrupted,
    WriteStalled,
    WriteFailed,
    WorkerStopped,
    // Collections
    InvalidPrefix,
    InvalidValue,
    ValueOverflow,
    InvalidScore,
    ScoreOverflow,
    IndexChanged,
    // Handles
    SnapshotBudgetExceeded,
    LeakedHandles,
    // Verification
    VerifyInProgress,
} || IoErrors || std.mem.Allocator.Error || std.Thread.SpawnError;

test "error catalog: collection failures match public operation results" {
    const Db = @import("db.zig").Db;
    const Collections = @import("collections.zig").Collections;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async },
    );
    defer db.deinit();
    var collections = Collections.init(&db, "errors");

    const value_overflow: Error = error.ValueOverflow;
    const score_overflow: Error = error.ScoreOverflow;
    const invalid_value: Error = error.InvalidValue;
    try std.testing.expectError(value_overflow, collections.hashIncr("hash", "count", -1));
    try std.testing.expectError(score_overflow, collections.zsetIncr("scores", "member", -1));

    try collections.hashSet("hash", "count", "invalid");
    try std.testing.expectError(invalid_value, collections.hashIncr("hash", "count", 1));
    try db.close();
}
