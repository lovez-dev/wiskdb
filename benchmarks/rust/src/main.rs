//! Persistent, single-process comparator for the Zig benchmark contract.
//! Every adapter returns owned read results; verification and reopen happen outside timings.

use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use std::error::Error;
use std::fs;
use std::hint::black_box;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use surrealkv::LSMIterator;

const CACHE_BYTES: usize = 64 * 1024 * 1024;
const PERMUTATION: usize = 2_654_435_761;
const BATCH_SIZE: usize = 256;
const SCAN_COUNT: usize = 128;
const SCAN_LENGTH: usize = 100;
const TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bench");

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Row = (Vec<u8>, Vec<u8>);

#[derive(Clone, Copy)]
enum Durability {
    Sync,
    Async,
}

impl Durability {
    fn is_sync(self) -> bool {
        matches!(self, Self::Sync)
    }
}

struct Config {
    engine: String,
    path: PathBuf,
    count: usize,
    value_size: usize,
    durability: Durability,
}

impl Config {
    fn parse() -> Result<Self> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.len() != 5 {
            return Err("usage: rust-kv-bench ENGINE PATH N VALUE_SIZE DURABILITY".into());
        }
        let engine = args[0].to_str().ok_or("ENGINE must be UTF-8")?;
        if !matches!(engine, "fjall" | "redb" | "sled" | "surrealkv") {
            return Err(format!("unknown engine: {engine}").into());
        }
        let count: usize = args[2].to_str().ok_or("invalid N")?.parse()?;
        if count < BATCH_SIZE || !count.is_power_of_two() {
            return Err("N must be a positive power of two >= 256".into());
        }
        let value_size: usize = args[3].to_str().ok_or("invalid VALUE_SIZE")?.parse()?;
        if value_size < 16 {
            return Err("VALUE_SIZE must be >= 16".into());
        }
        // Validate every size calculation before allocating or creating the database.
        count.checked_mul(2).ok_or("key count overflow")?;
        count
            .checked_mul(3)
            .and_then(|values| values.checked_mul(value_size))
            .ok_or("value allocation size overflow")?;
        count
            .checked_mul(2)
            .and_then(|keys| keys.checked_mul(16))
            .ok_or("key allocation size overflow")?;
        let durability = match args[4].to_str() {
            Some("sync") => Durability::Sync,
            Some("async") => Durability::Async,
            _ => return Err("DURABILITY must be sync or async".into()),
        };
        let path = PathBuf::from(&args[1]);
        match fs::symlink_metadata(&path) {
            Ok(_) => return Err(format!("PATH already exists: {}", path.display()).into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            engine: engine.to_owned(),
            path,
            count,
            value_size,
            durability,
        })
    }
}

/// Each call owns its snapshot and releases it before returning. Batches commit atomically.
trait Engine: Sized {
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()>;
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<Row>>;
    fn delete(&self, key: &[u8]) -> Result<()>;
    fn batch(&self, keys: &[[u8; 16]], values: &[Vec<u8>]) -> Result<()>;
    fn persist(&self) -> Result<()>;
    fn close(self) -> Result<()>;
}

struct Fjall {
    keyspace: fjall::Keyspace,
    db: fjall::Database,
    durability: Durability,
}

impl Fjall {
    fn open(config: &Config) -> Result<Self> {
        let db = fjall::Database::builder(&config.path)
            .cache_size(CACHE_BYTES as u64)
            .open()?;
        let keyspace = db.keyspace("bench", fjall::KeyspaceCreateOptions::default)?;
        Ok(Self {
            keyspace,
            db,
            durability: config.durability,
        })
    }

    fn sync_write(&self) -> Result<()> {
        if self.durability.is_sync() {
            self.persist()?;
        }
        Ok(())
    }
}

impl Engine for Fjall {
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.keyspace.insert(key, value)?;
        self.sync_write()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.keyspace.get(key)?.map(|value| value.to_vec()))
    }

    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<Row>> {
        let mut rows = Vec::new();
        for guard in self.keyspace.range(start..end) {
            let (key, value) = guard.into_inner()?;
            rows.push((key.to_vec(), value.to_vec()));
        }
        Ok(rows)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.keyspace.remove(key)?;
        self.sync_write()
    }

    fn batch(&self, keys: &[[u8; 16]], values: &[Vec<u8>]) -> Result<()> {
        let mode = if self.durability.is_sync() {
            fjall::PersistMode::SyncAll
        } else {
            fjall::PersistMode::Buffer
        };
        let mut batch = self.db.batch().durability(Some(mode));
        for (key, value) in keys.iter().zip(values) {
            batch.insert(&self.keyspace, key.as_slice(), value.as_slice());
        }
        batch.commit()?;
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        self.db.persist(fjall::PersistMode::SyncAll)?;
        Ok(())
    }

    fn close(self) -> Result<()> {
        // Keyspaces keep database resources alive, so release them before reopening.
        drop(self.keyspace);
        drop(self.db);
        Ok(())
    }
}

struct Redb {
    db: redb::Database,
    durability: Durability,
}

impl Redb {
    fn open(config: &Config, reopen: bool) -> Result<Self> {
        let mut builder = redb::Database::builder();
        builder.set_cache_size(CACHE_BYTES);
        let file = config.path.join("bench.redb");
        let db = if reopen {
            builder.open(file)?
        } else {
            builder.create(file)?
        };
        if !reopen {
            let mut tx = db.begin_write()?;
            tx.set_durability(redb::Durability::Immediate)?;
            drop(tx.open_table(TABLE)?);
            tx.commit()?;
        }
        Ok(Self {
            db,
            durability: config.durability,
        })
    }

    fn write_transaction(&self) -> Result<redb::WriteTransaction> {
        let mut tx = self.db.begin_write()?;
        let mode = if self.durability.is_sync() {
            redb::Durability::Immediate
        } else {
            redb::Durability::None
        };
        tx.set_durability(mode)?;
        Ok(tx)
    }
}

impl Engine for Redb {
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let tx = self.write_transaction()?;
        {
            let mut table = tx.open_table(TABLE)?;
            table.insert(key, value)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        // A fresh read transaction per get matches the other engines' point snapshots.
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE)?;
        let value = table.get(key)?.map(|guard| guard.value().to_vec());
        Ok(value)
    }

    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<Row>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE)?;
        let mut rows = Vec::new();
        for entry in table.range(start..end)? {
            let (key, value) = entry?;
            rows.push((key.value().to_vec(), value.value().to_vec()));
        }
        Ok(rows)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        let tx = self.write_transaction()?;
        {
            let mut table = tx.open_table(TABLE)?;
            table.remove(key)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn batch(&self, keys: &[[u8; 16]], values: &[Vec<u8>]) -> Result<()> {
        let tx = self.write_transaction()?;
        {
            let mut table = tx.open_table(TABLE)?;
            for (key, value) in keys.iter().zip(values) {
                table.insert(key.as_slice(), value.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        // An Immediate commit also persists preceding None commits. redb uses COW, not a WAL.
        let mut tx = self.db.begin_write()?;
        tx.set_durability(redb::Durability::Immediate)?;
        tx.commit()?;
        Ok(())
    }

    fn close(self) -> Result<()> {
        self.db.close()?;
        Ok(())
    }
}

// sled 0.34.7 config::try_lock wraps the OS error in Other and loses its kind.
// Match only its exact expected file and a complete WouldBlock debug representation.
fn sled_lock_is_transient(error: &io::Error, lock_path: &std::path::Path) -> bool {
    if error.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    if error.kind() != io::ErrorKind::Other {
        return false;
    }
    let message = error.to_string();
    let prefix = format!(
        "could not acquire lock on {:?}: ",
        lock_path.to_string_lossy()
    );
    let Some(cause) = message.strip_prefix(&prefix) else {
        return false;
    };
    if cause == format!("{:?}", io::Error::from(io::ErrorKind::WouldBlock)) {
        return true;
    }
    let Some(code) = cause
        .strip_prefix("Os { code: ")
        .and_then(|rest| rest.split_once(',').map(|(code, _)| code))
        .and_then(|code| code.parse::<i32>().ok())
    else {
        return false;
    };
    let original = io::Error::from_raw_os_error(code);
    original.kind() == io::ErrorKind::WouldBlock && cause == format!("{original:?}")
}

// A background owner may briefly retain sled's lock after Db::drop. Reopen and
// bounded waits stay outside measured operations, and the final error is unchanged.
fn retry_sled_open<T>(
    lock_path: &std::path::Path,
    retries: usize,
    mut open: impl FnMut() -> std::result::Result<T, sled::Error>,
    mut wait: impl FnMut(),
) -> std::result::Result<T, sled::Error> {
    for attempt in 0..=retries {
        match open() {
            Err(sled::Error::Io(error))
                if attempt < retries && sled_lock_is_transient(&error, lock_path) =>
            {
                wait();
            }
            result => return result,
        }
    }
    unreachable!("the final attempt returns its result")
}

struct Sled {
    db: sled::Db,
    durability: Durability,
}

impl Sled {
    fn open(config: &Config) -> Result<Self> {
        let options = sled::Config::new()
            .path(&config.path)
            .cache_capacity(CACHE_BYTES as u64)
            .flush_every_ms(None);
        let db = retry_sled_open(
            &config.path.join("db"),
            999,
            || options.clone().open(),
            || std::thread::sleep(std::time::Duration::from_millis(5)),
        )?;
        Ok(Self {
            db,
            durability: config.durability,
        })
    }

    fn sync_write(&self) -> Result<()> {
        if self.durability.is_sync() {
            self.persist()?;
        }
        Ok(())
    }
}

impl Engine for Sled {
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.db.insert(key, value)?;
        self.sync_write()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get(key)?.map(|value| value.to_vec()))
    }

    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<Row>> {
        let mut rows = Vec::new();
        for entry in self.db.range(start..end) {
            let (key, value) = entry?;
            rows.push((key.to_vec(), value.to_vec()));
        }
        Ok(rows)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.db.remove(key)?;
        self.sync_write()
    }

    fn batch(&self, keys: &[[u8; 16]], values: &[Vec<u8>]) -> Result<()> {
        let mut batch = sled::Batch::default();
        for (key, value) in keys.iter().zip(values) {
            batch.insert(key.as_slice(), value.as_slice());
        }
        self.db.apply_batch(batch)?;
        self.sync_write()
    }

    fn persist(&self) -> Result<()> {
        self.db.flush()?;
        Ok(())
    }

    fn close(self) -> Result<()> {
        drop(self.db);
        Ok(())
    }
}

struct SurrealKv {
    tree: surrealkv::Tree,
    runtime: Arc<tokio::runtime::Runtime>,
    durability: Durability,
}

impl SurrealKv {
    fn open(config: &Config, runtime: Arc<tokio::runtime::Runtime>) -> Result<Self> {
        let tree = {
            let _entered = runtime.enter();
            surrealkv::TreeBuilder::new()
                .with_path(config.path.clone())
                .with_block_cache_capacity(CACHE_BYTES as u64)
                .build()?
        };
        Ok(Self {
            tree,
            runtime,
            durability: config.durability,
        })
    }

    fn write_transaction(&self) -> Result<surrealkv::Transaction> {
        let mut tx = self.tree.begin_with_mode(surrealkv::Mode::WriteOnly)?;
        tx.set_durability(if self.durability.is_sync() {
            surrealkv::Durability::Immediate
        } else {
            surrealkv::Durability::Eventual
        });
        Ok(tx)
    }
}

impl Engine for SurrealKv {
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let mut tx = self.write_transaction()?;
        tx.set(key, value)?;
        self.runtime.block_on(tx.commit())?;
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tx = self.tree.begin_with_mode(surrealkv::Mode::ReadOnly)?;
        // This API already copies the result to an owned Vec; do not copy it a second time.
        Ok(tx.get(key)?)
    }

    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<Row>> {
        let tx = self.tree.begin_with_mode(surrealkv::Mode::ReadOnly)?;
        let mut iter = tx.range(start, end)?;
        let mut rows = Vec::new();
        iter.seek_first()?;
        while iter.valid() {
            rows.push((iter.key().user_key().to_vec(), iter.value()?));
            iter.next()?;
        }
        Ok(rows)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        let mut tx = self.write_transaction()?;
        tx.delete(key)?;
        self.runtime.block_on(tx.commit())?;
        Ok(())
    }

    fn batch(&self, keys: &[[u8; 16]], values: &[Vec<u8>]) -> Result<()> {
        // One transaction produces one native WAL batch, not 256 individual commits.
        let mut tx = self.write_transaction()?;
        for (key, value) in keys.iter().zip(values) {
            tx.set(key.as_slice(), value.as_slice())?;
        }
        self.runtime.block_on(tx.commit())?;
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        self.tree.flush_wal(true)?;
        Ok(())
    }

    fn close(self) -> Result<()> {
        self.runtime.block_on(self.tree.close())?;
        drop(self.tree);
        Ok(())
    }
}

struct Dataset {
    keys: Vec<[u8; 16]>,
    original: Vec<Vec<u8>>,
    updated: Vec<Vec<u8>>,
    deleted: Vec<bool>,
}

fn value_for(id: usize, size: usize, salt: u64) -> Result<Vec<u8>> {
    let mut value = Vec::new();
    value.try_reserve_exact(size)?;
    for j in 0..size {
        let word = (id as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add((j as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))
            .wrapping_add(salt);
        value.push((word >> ((j % 8) * 8)) as u8);
    }
    Ok(value)
}

impl Dataset {
    fn new(count: usize, value_size: usize) -> Result<Self> {
        let mut keys = Vec::new();
        let mut original = Vec::new();
        let mut updated = Vec::new();
        keys.try_reserve_exact(count * 2)?;
        original.try_reserve_exact(count * 2)?;
        updated.try_reserve_exact(count)?;
        for id in 0..count * 2 {
            let mut key = [0; 16];
            key[..8].copy_from_slice(&(id as u64).to_be_bytes());
            keys.push(key);
            original.push(value_for(id, value_size, 0)?);
            if id < count {
                updated.push(value_for(id, value_size, 17)?);
            }
        }
        let mut deleted = vec![false; count];
        for i in 0..count / 2 {
            deleted[permuted(i, count)] = true;
        }
        Ok(Self {
            keys,
            original,
            updated,
            deleted,
        })
    }
}

fn permuted(i: usize, count: usize) -> usize {
    i.wrapping_mul(PERMUTATION) & (count - 1)
}

fn sample_checksum(value: &[u8], expected: &[u8], id: usize) -> Result<u64> {
    if value.len() != expected.len()
        || value.first() != expected.first()
        || value.last() != expected.last()
    {
        return Err(format!("invalid value sample for key {id}").into());
    }
    Ok((value[0] as u64)
        .wrapping_add(value[value.len() - 1] as u64)
        .wrapping_add(value.len() as u64))
}

fn phase(
    engine: &str,
    workload: &str,
    operations: usize,
    action: impl FnOnce() -> Result<u64>,
) -> Result<()> {
    let start = Instant::now();
    let checksum = action()?;
    let elapsed_ns = start.elapsed().as_nanos();
    // Engine/workload are internal identifiers, never arbitrary JSON strings from the CLI.
    let stdout = io::stdout();
    let mut out = stdout.lock();
    writeln!(
        out,
        "{{\"engine\":\"{engine}\",\"workload\":\"{workload}\",\"operations\":{operations},\"elapsed_ns\":{elapsed_ns},\"checksum\":{checksum}}}"
    )?;
    out.flush()?;
    Ok(())
}

fn verify_original<E: Engine>(db: &E, dataset: &Dataset, count: usize) -> Result<()> {
    for id in 0..count {
        let actual = db.get(&dataset.keys[id])?;
        if actual.as_deref() != Some(dataset.original[id].as_slice()) {
            return Err(format!("full original value verification failed for key {id}").into());
        }
    }
    Ok(())
}

/// Check updates before deletion can hide a skipped write on a subsequently deleted key.
fn verify_updated<E: Engine>(db: &E, dataset: &Dataset, count: usize) -> Result<()> {
    for id in 0..count {
        if db.get(&dataset.keys[id])?.as_deref() != Some(dataset.updated[id].as_slice()) {
            return Err(format!("full updated value verification failed for key {id}").into());
        }
    }
    Ok(())
}

/// Point reads cannot validate a scan's value materialization, so recheck complete scan results.
fn verify_scans<E: Engine>(db: &E, dataset: &Dataset, count: usize) -> Result<()> {
    for scan_idx in 0..SCAN_COUNT {
        let start = (scan_idx * PERMUTATION) % (count - SCAN_LENGTH);
        let end = start + SCAN_LENGTH;
        let rows = db.scan(&dataset.keys[start], &dataset.keys[end])?;
        if rows.len() != SCAN_LENGTH {
            return Err(format!("full scan {scan_idx} returned {} rows", rows.len()).into());
        }
        for (offset, (key, value)) in rows.iter().enumerate() {
            let id = start + offset;
            if key.as_slice() != dataset.keys[id].as_slice()
                || value.as_slice() != dataset.original[id].as_slice()
            {
                return Err(
                    format!("full scan {scan_idx} verification failed for key {id}").into(),
                );
            }
        }
    }
    Ok(())
}

fn verify_final<E: Engine>(db: &E, dataset: &Dataset, count: usize) -> Result<()> {
    for id in 0..count * 2 {
        let expected = if id >= count {
            Some(dataset.original[id].as_slice())
        } else if dataset.deleted[id] {
            None
        } else {
            Some(dataset.updated[id].as_slice())
        };
        if db.get(&dataset.keys[id])?.as_deref() != expected {
            return Err(format!("final value verification failed for key {id}").into());
        }
    }
    Ok(())
}

fn run<E: Engine>(config: &Config, open: impl Fn(bool) -> Result<E>) -> Result<()> {
    let count = config.count;
    let dataset = Dataset::new(count, config.value_size)?;
    // create_dir atomically refuses an existing directory, file, or symlink, including races.
    fs::create_dir(&config.path)?;
    let db = open(false)?;

    phase(&config.engine, "fillseq", count, || {
        for id in 0..count {
            db.put(&dataset.keys[id], &dataset.original[id])?;
        }
        Ok(0)
    })?;
    db.persist()?;
    db.close()?;
    let db = open(true)?;

    phase(&config.engine, "readrandom", count, || {
        let mut checksum = 0u64;
        for i in 0..count {
            let id = permuted(i, count);
            let value = db
                .get(&dataset.keys[id])?
                .ok_or_else(|| format!("missing original key {id}"))?;
            checksum = checksum.wrapping_add(sample_checksum(&value, &dataset.original[id], id)?);
            black_box(&value);
            drop(value);
        }
        Ok(checksum)
    })?;
    verify_original(&db, &dataset, count)?;

    phase(&config.engine, "readmissing", count, || {
        for id in count..count * 2 {
            if db.get(&dataset.keys[id])?.is_some() {
                return Err(format!("unexpected missing-range key {id}").into());
            }
        }
        Ok(0)
    })?;

    phase(&config.engine, "scan100", SCAN_COUNT, || {
        let mut checksum = 0u64;
        for scan_idx in 0..SCAN_COUNT {
            let start = (scan_idx * PERMUTATION) % (count - SCAN_LENGTH);
            let end = start + SCAN_LENGTH;
            let rows = db.scan(&dataset.keys[start], &dataset.keys[end])?;
            if rows.len() != SCAN_LENGTH {
                return Err(format!("scan {scan_idx} returned {} rows", rows.len()).into());
            }
            for (offset, (key, value)) in rows.iter().enumerate() {
                let id = start + offset;
                if key.as_slice() != dataset.keys[id].as_slice() {
                    return Err(format!("scan {scan_idx} key order mismatch at {id}").into());
                }
                checksum =
                    checksum.wrapping_add(sample_checksum(value, &dataset.original[id], id)?);
            }
            black_box(&rows);
            drop(rows);
        }
        Ok(checksum)
    })?;
    verify_scans(&db, &dataset, count)?;

    phase(&config.engine, "update", count, || {
        for i in 0..count {
            let id = permuted(i, count);
            db.put(&dataset.keys[id], &dataset.updated[id])?;
        }
        Ok(0)
    })?;
    verify_updated(&db, &dataset, count)?;

    phase(&config.engine, "delete", count / 2, || {
        for i in 0..count / 2 {
            db.delete(&dataset.keys[permuted(i, count)])?;
        }
        Ok(0)
    })?;

    phase(&config.engine, "writebatch", count, || {
        for start in (count..count * 2).step_by(BATCH_SIZE) {
            let end = start + BATCH_SIZE;
            db.batch(&dataset.keys[start..end], &dataset.original[start..end])?;
        }
        Ok(0)
    })?;

    verify_final(&db, &dataset, count)?;
    db.persist()?;
    db.close()?;
    let db = open(true)?;
    verify_final(&db, &dataset, count)?;
    db.close()?;
    Ok(())
}

fn main() {
    if let Err(error) = main_result() {
        eprintln!("rust-kv-bench: {error}");
        std::process::exit(1);
    }
}

fn main_result() -> Result<()> {
    let config = Config::parse()?;
    match config.engine.as_str() {
        "fjall" => run(&config, |_| Fjall::open(&config)),
        "redb" => run(&config, |reopen| Redb::open(&config, reopen)),
        "sled" => run(&config, |_| Sled::open(&config)),
        "surrealkv" => {
            // Keep the runtime alive across every phase and reopen; create it outside timings.
            let runtime = Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?,
            );
            run(&config, |_| SurrealKv::open(&config, Arc::clone(&runtime)))
        }
        _ => unreachable!("engine validated by Config::parse"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FakeEngine {
        rows: RefCell<BTreeMap<Vec<u8>, Vec<u8>>>,
        skipped_update: Option<Vec<u8>>,
        corrupt_scan_middle: Cell<bool>,
        scans: Cell<usize>,
    }

    impl Engine for FakeEngine {
        fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
            let mut rows = self.rows.borrow_mut();
            if self.skipped_update.as_deref() != Some(key) || !rows.contains_key(key) {
                rows.insert(key.to_vec(), value.to_vec());
            }
            Ok(())
        }

        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.rows.borrow().get(key).cloned())
        }

        fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<Row>> {
            self.scans.set(self.scans.get() + 1);
            let mut rows: Vec<Row> = self
                .rows
                .borrow()
                .range(start.to_vec()..end.to_vec())
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            if self.corrupt_scan_middle.get() {
                for (_, value) in &mut rows {
                    let middle = value.len() / 2;
                    value[middle] ^= 1;
                }
            }
            Ok(rows)
        }

        fn delete(&self, key: &[u8]) -> Result<()> {
            self.rows.borrow_mut().remove(key);
            Ok(())
        }

        fn batch(&self, keys: &[[u8; 16]], values: &[Vec<u8>]) -> Result<()> {
            for (key, value) in keys.iter().zip(values) {
                self.put(key, value)?;
            }
            Ok(())
        }

        fn persist(&self) -> Result<()> {
            Ok(())
        }

        fn close(self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn skipped_update_fails_for_both_deleted_and_surviving_keys() -> Result<()> {
        let count = 256;
        let dataset = Dataset::new(count, 32)?;
        for deleted_later in [true, false] {
            let id = dataset
                .deleted
                .iter()
                .position(|deleted| *deleted == deleted_later)
                .expect("dataset contains deleted and surviving keys");
            let mut db = FakeEngine {
                skipped_update: Some(dataset.keys[id].to_vec()),
                ..FakeEngine::default()
            };
            for key_id in 0..count {
                db.put(&dataset.keys[key_id], &dataset.original[key_id])?;
            }
            for i in 0..count {
                let key_id = permuted(i, count);
                db.put(&dataset.keys[key_id], &dataset.updated[key_id])?;
            }

            let error = verify_updated(&db, &dataset, count)
                .expect_err("a skipped update must fail before deletion can hide it");
            assert_eq!(
                error.to_string(),
                format!("full updated value verification failed for key {id}"),
            );

            db.skipped_update = None;
            db.put(&dataset.keys[id], &dataset.updated[id])?;
            verify_updated(&db, &dataset, count)?;
        }
        Ok(())
    }

    #[test]
    fn scan_middle_corruption_fails_even_when_samples_and_point_reads_pass() -> Result<()> {
        let count = 256;
        let dataset = Dataset::new(count, 32)?;
        let db = FakeEngine::default();
        for id in 0..count {
            db.put(&dataset.keys[id], &dataset.original[id])?;
        }
        verify_scans(&db, &dataset, count)?;
        assert_eq!(db.scans.get(), SCAN_COUNT);

        db.corrupt_scan_middle.set(true);
        let rows = db.scan(&dataset.keys[0], &dataset.keys[SCAN_LENGTH])?;
        let corrupt = &rows[0].1;
        assert_ne!(corrupt, &dataset.original[0]);
        assert_eq!(
            sample_checksum(corrupt, &dataset.original[0], 0)?,
            sample_checksum(&dataset.original[0], &dataset.original[0], 0)?,
        );
        verify_original(&db, &dataset, count)?;

        let error = verify_scans(&db, &dataset, count)
            .expect_err("full scan verification must reject corrupt middle bytes");
        assert_eq!(
            error.to_string(),
            "full scan 0 verification failed for key 0"
        );
        Ok(())
    }

    #[test]
    fn sled_lock_retry_succeeds_after_transient_background_lock() {
        let mut attempts = 0;
        let mut waits = 0;
        let result = retry_sled_open(
            std::path::Path::new("fixture/db"),
            3,
            || {
                attempts += 1;
                if attempts <= 2 {
                    Err(sled::Error::Io(io::Error::from(io::ErrorKind::WouldBlock)))
                } else {
                    Ok(17)
                }
            },
            || waits += 1,
        );
        assert_eq!(result.unwrap(), 17);
        assert_eq!(attempts, 3);
        assert_eq!(waits, 2);
    }

    #[test]
    fn sled_lock_retry_is_bounded_and_preserves_the_final_error() {
        let mut attempts = 0;
        let mut waits = 0;
        let result: std::result::Result<(), sled::Error> = retry_sled_open(
            std::path::Path::new("fixture/db"),
            3,
            || {
                attempts += 1;
                Err(sled::Error::Io(io::Error::from(io::ErrorKind::WouldBlock)))
            },
            || waits += 1,
        );
        let sled::Error::Io(error) = result.unwrap_err() else {
            panic!("expected the original I/O error");
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(attempts, 4);
        assert_eq!(waits, 3);
    }

    #[test]
    fn sled_lock_retry_never_retries_other_errors() {
        let lock_path = std::path::Path::new("fixture/db");
        let cause = io::Error::from(io::ErrorKind::WouldBlock);
        let prefix = format!(
            "could not acquire lock on {:?}: ",
            lock_path.to_string_lossy()
        );
        let cases = [
            (
                io::ErrorKind::PermissionDenied,
                format!("{prefix}{cause:?}"),
            ),
            (io::ErrorKind::Other, "unrelated WouldBlock".to_owned()),
            (
                io::ErrorKind::Other,
                format!("could not acquire lock on {:?}: {cause:?}", "other/db"),
            ),
            (io::ErrorKind::Other, format!("{prefix}WouldBlock")),
            (io::ErrorKind::Other, format!("{prefix}{cause:?} trailing")),
            (
                io::ErrorKind::Other,
                format!(
                    "{prefix}{:?}",
                    io::Error::from(io::ErrorKind::PermissionDenied)
                ),
            ),
            (
                io::ErrorKind::Other,
                format!("{prefix}Os {{ code: 0, kind: WouldBlock, message: \"forged\" }}"),
            ),
        ];
        for (kind, message) in cases {
            let mut attempts = 0;
            let result: std::result::Result<(), sled::Error> = retry_sled_open(
                lock_path,
                3,
                || {
                    attempts += 1;
                    Err(sled::Error::Io(io::Error::new(kind, message.clone())))
                },
                || panic!("non-transient errors must not wait"),
            );
            let sled::Error::Io(error) = result.unwrap_err() else {
                panic!("expected the original I/O error");
            };
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), message);
            assert_eq!(attempts, 1);
        }
    }

    #[test]
    fn sled_wrapped_lock_retry_requires_the_exact_debug_path() {
        // The path includes quotes, matching sled's debug-rendered lossy string.
        let lock_path = std::path::Path::new("fixture/\"quoted\"/db");
        let message = format!(
            "could not acquire lock on {:?}: {:?}",
            lock_path.to_string_lossy(),
            io::Error::from(io::ErrorKind::WouldBlock),
        );
        let mut attempts = 0;
        let mut waits = 0;
        let value = retry_sled_open(
            lock_path,
            1,
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(sled::Error::Io(io::Error::other(message.clone())))
                } else {
                    Ok(29)
                }
            },
            || waits += 1,
        )
        .unwrap();
        assert_eq!(value, 29);
        assert_eq!(waits, 1);
    }

    // Linux fs2 uses EWOULDBLOCK for an exclusive lock held by another handle.
    // Other platforms may use a different OS kind, which must not broaden retries.
    #[cfg(target_os = "linux")]
    #[test]
    fn sled_real_wrapped_lock_is_bounded_and_reopens_after_owner_drop() -> Result<()> {
        struct TestDirectory(PathBuf);
        impl Drop for TestDirectory {
            fn drop(&mut self) {
                for attempt in 0..=999 {
                    match fs::remove_dir_all(&self.0) {
                        Ok(()) => return,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
                        Err(error) if attempt == 999 => panic!("test cleanup failed: {error}"),
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                    }
                }
            }
        }
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let directory = TestDirectory(std::env::temp_dir().join(format!(
            "wiskdb-sled-lock-{}-{unique}-{id}",
            std::process::id(),
        )));
        let options = sled::Config::new()
            .path(&directory.0)
            .cache_capacity(1024 * 1024)
            .flush_every_ms(None);
        let owner = options.clone().open()?;
        let value: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
        owner.insert(b"key", value.as_slice())?;
        owner.flush()?;

        let lock_path = directory.0.join("db");
        let initial = options.clone().open().unwrap_err();
        let sled::Error::Io(ref error) = initial else {
            panic!("expected sled's wrapped lock error");
        };
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.to_string().contains("kind: WouldBlock"));
        assert!(sled_lock_is_transient(error, &lock_path));

        let mut attempts = 0;
        let mut waits = 0;
        let mut last_error = String::new();
        let held = retry_sled_open(
            &lock_path,
            3,
            || {
                attempts += 1;
                let result = options.clone().open();
                last_error = result.as_ref().unwrap_err().to_string();
                result
            },
            || waits += 1,
        );
        assert_eq!(held.unwrap_err().to_string(), last_error);
        assert_eq!(attempts, 4);
        assert_eq!(waits, 3);

        let mut owner = Some(owner);
        let mut waits = 0;
        let reopened = retry_sled_open(
            &lock_path,
            999,
            || options.clone().open(),
            || {
                waits += 1;
                drop(owner.take());
                std::thread::sleep(std::time::Duration::from_millis(5));
            },
        )?;
        assert!(waits >= 1);
        assert!(owner.is_none());
        assert_eq!(reopened.get(b"key")?.unwrap().as_ref(), value.as_slice());
        reopened.flush()?;
        drop(reopened);
        Ok(())
    }
}
