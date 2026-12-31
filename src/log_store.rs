//! The daemon's own log database: an embedded Turso file, no remote service.
//!
//! One running daemon owns the file and is its only writer. Readers open it
//! read-only beside it. Nothing here repairs, resets or deletes an unknown file.
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use futures::executor::block_on;
use turso::{Connection, Value, params_from_iter};

/// "nmlg"
const APPLICATION_ID: i64 = 0x6e6d_6c67;
const SCHEMA_VERSION: i64 = 1;
const RETENTION_MS: i64 = 14 * 24 * 60 * 60 * 1000;
const MAX_ROWS: i64 = 200_000;
const PRUNE_INTERVAL_MS: i64 = 60 * 60 * 1000;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const FOLLOW_INTERVAL: Duration = Duration::from_secs(1);
const COLUMNS: &str = "timestamp_ms,run_ms,level,target,message,fields";

/// One log event. `fields` is a JSON object, so values stay queryable.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Record {
    pub(crate) timestamp_ms: i64,
    /// When the daemon that wrote this started: tells restarts apart.
    pub(crate) run_ms: i64,
    /// 1 error, 2 warn, 3 info, 4 debug, 5 trace.
    pub(crate) level: i64,
    pub(crate) target: String,
    pub(crate) message: String,
    pub(crate) fields: String,
}

#[derive(Clone, Debug)]
pub(crate) struct Query {
    pub(crate) since_ms: i64,
    pub(crate) max_level: i64,
    pub(crate) contains: Option<String>,
    pub(crate) limit: u32,
}

pub(crate) struct LogStore {
    connection: Connection,
    _database: turso::Database,
    path: PathBuf,
    last_prune_ms: Option<i64>,
    // Released after the connection above has been dropped.
    _ownership: File,
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Logs name networks and devices: owner-only, never through a link.
fn private_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.nlink() == 1,
        "unsafe log database file {}",
        path.display()
    );
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

async fn connect(path: &Path, read_only: bool) -> Result<(turso::Database, Connection)> {
    let database = turso::Builder::new_local(path.to_str().context("non-UTF-8 log database path")?)
        .with_io(turso::IoBackend::Syscall)
        .experimental_multiprocess_wal(true)
        .read_only(read_only)
        .build()
        .await?;
    let connection = database.connect()?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    Ok((database, connection))
}

async fn integer(connection: &Connection, sql: &str) -> Result<i64> {
    Ok(connection
        .query(sql, ())
        .await?
        .next()
        .await?
        .context("missing database scalar")?
        .get(0)?)
}

async fn check_identity(connection: &Connection) -> Result<()> {
    ensure!(
        integer(connection, "PRAGMA application_id").await? == APPLICATION_ID
            && integer(connection, "PRAGMA user_version").await? == SCHEMA_VERSION,
        "not a version {SCHEMA_VERSION} nm-daemon log database"
    );
    Ok(())
}

impl LogStore {
    pub(crate) async fn open(path: &Path) -> Result<Self> {
        crate::cache::create_private_dir_all(path.parent().context("log database directory")?)?;
        let ownership = private_file(&sidecar(path, ".lock"))?;
        ownership
            .try_lock()
            .context("another nm-daemon owns the log database")?;
        private_file(path)?;
        let (database, connection) = connect(path, false).await?;
        let store = Self {
            connection,
            _database: database,
            path: path.to_owned(),
            last_prune_ms: None,
            _ownership: ownership,
        };
        // Losing the last second of logs in a power cut is fine; fsync on every
        // batch is not worth the wakeups.
        store
            .connection
            .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA cache_size=-1024;")
            .await?;
        if integer(&store.connection, "SELECT COUNT(*) FROM sqlite_schema").await? == 0 {
            store
                .transaction(store.connection.execute_batch(format!(
                    "CREATE TABLE logs (\
                       id INTEGER PRIMARY KEY, timestamp_ms INTEGER NOT NULL, \
                       run_ms INTEGER NOT NULL, level INTEGER NOT NULL, \
                       target TEXT NOT NULL, message TEXT NOT NULL, fields TEXT NOT NULL) STRICT; \
                     CREATE INDEX logs_timestamp ON logs(timestamp_ms); \
                     PRAGMA application_id={APPLICATION_ID}; PRAGMA user_version={SCHEMA_VERSION};"
                )))
                .await?;
        }
        check_identity(&store.connection).await?;
        store.protect_sidecars()?;
        Ok(store)
    }

    async fn transaction<T, E: Into<anyhow::Error>>(
        &self,
        body: impl Future<Output = std::result::Result<T, E>>,
    ) -> Result<T> {
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = match body.await {
            Ok(value) => self
                .connection
                .execute("COMMIT", ())
                .await
                .map(|_| value)
                .map_err(Into::into),
            Err(error) => Err(error.into()),
        };
        if result.is_err() {
            let _ = self.connection.execute("ROLLBACK", ()).await;
        }
        result
    }

    /// Store a batch atomically, and drop expired rows about once an hour.
    pub(crate) async fn append(&mut self, records: &[Record], now_ms: i64) -> Result<()> {
        let prune = self
            .last_prune_ms
            .is_none_or(|last| now_ms < last || now_ms - last >= PRUNE_INTERVAL_MS);
        self.transaction(async {
            for record in records {
                self.connection
                    .execute(
                        format!("INSERT INTO logs({COLUMNS}) VALUES (?,?,?,?,?,?)"),
                        params_from_iter([
                            Value::Integer(record.timestamp_ms),
                            Value::Integer(record.run_ms),
                            Value::Integer(record.level),
                            Value::Text(record.target.clone()),
                            Value::Text(record.message.clone()),
                            Value::Text(record.fields.clone()),
                        ]),
                    )
                    .await?;
            }
            if prune {
                self.connection
                    .execute(
                        "DELETE FROM logs WHERE timestamp_ms < ?",
                        [now_ms - RETENTION_MS],
                    )
                    .await?;
                self.connection
                    .execute(
                        "DELETE FROM logs WHERE id <= (SELECT MAX(id) FROM logs) - ?",
                        [MAX_ROWS],
                    )
                    .await?;
            }
            Ok::<_, turso::Error>(())
        })
        .await?;
        if prune {
            self.last_prune_ms = Some(now_ms);
        }
        self.protect_sidecars()
    }

    /// Fold the WAL into the database on a clean exit.
    pub(crate) async fn checkpoint(&self) -> Result<()> {
        let mut rows = self
            .connection
            .query("PRAGMA wal_checkpoint(TRUNCATE)", ())
            .await?;
        while rows.next().await?.is_some() {}
        Ok(())
    }

    fn protect_sidecars(&self) -> Result<()> {
        for suffix in ["-wal", "-shm", "-tshm"] {
            let path = sidecar(&self.path, suffix);
            if path.symlink_metadata().is_ok() {
                private_file(&path)?;
            }
        }
        Ok(())
    }
}

/// Reads beside a running daemon, or after it has gone.
pub(crate) struct LogReader {
    connection: Connection,
    _database: turso::Database,
}

impl LogReader {
    pub(crate) async fn open(path: &Path) -> Result<Self> {
        ensure!(
            path.is_file(),
            "no log database at {}; the daemon creates it when it starts",
            path.display()
        );
        let (database, connection) = connect(path, true).await?;
        check_identity(&connection).await?;
        Ok(Self {
            connection,
            _database: database,
        })
    }

    /// The newest matching records after row `after`, oldest first, with their rows.
    pub(crate) async fn read(&self, query: &Query, after: i64) -> Result<Vec<(i64, Record)>> {
        // instr() takes the text literally: no wildcard surprises.
        let mut rows = self
            .connection
            .query(
                format!(
                    "SELECT id,{COLUMNS} FROM logs \
                     WHERE id > ?1 AND timestamp_ms >= ?2 AND level <= ?3 \
                       AND (?4 = '' OR instr(lower(target || ' ' || message || ' ' || fields), ?4) > 0) \
                     ORDER BY id DESC LIMIT ?5"
                ),
                params_from_iter([
                    Value::Integer(after),
                    Value::Integer(query.since_ms),
                    Value::Integer(query.max_level),
                    Value::Text(query.contains.as_deref().unwrap_or("").to_lowercase()),
                    Value::Integer(query.limit.into()),
                ]),
            )
            .await?;
        let mut records = Vec::new();
        while let Some(row) = rows.next().await? {
            records.push((
                row.get(0)?,
                Record {
                    timestamp_ms: row.get(1)?,
                    run_ms: row.get(2)?,
                    level: row.get(3)?,
                    target: row.get(4)?,
                    message: row.get(5)?,
                    fields: row.get(6)?,
                },
            ));
        }
        records.reverse();
        Ok(records)
    }
}

/// `debug logs`
pub(crate) fn print(options: &crate::cli::LogsOptions) -> Result<()> {
    let since_ms = options.since.map_or(0, |minutes| {
        i64::try_from(crate::cache::now_ms()).unwrap_or(i64::MAX) - i64::from(minutes) * 60_000
    });
    let mut query = Query {
        since_ms,
        max_level: options.level as i64,
        contains: options.grep.clone(),
        limit: options.limit,
    };
    let reader = block_on(LogReader::open(&crate::cache::log_database_path()))?;
    let mut last = 0;
    loop {
        let records = block_on(reader.read(&query, last))?;
        if let Some((id, _)) = records.last() {
            last = *id;
        }
        match write_records(&records, options.json) {
            // The other end of the pipe, such as `head`, has seen enough.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
            result => result?,
        }
        if !options.follow {
            return Ok(());
        }
        query.limit = u32::MAX;
        std::thread::sleep(FOLLOW_INTERVAL);
    }
}

fn write_records(records: &[(i64, Record)], json: bool) -> std::io::Result<()> {
    let mut output = std::io::stdout().lock();
    for (_, record) in records {
        if json {
            let mut value = serde_json::json!(record);
            if let Ok(fields) = serde_json::from_str(&record.fields) {
                value["fields"] = fields;
            }
            writeln!(output, "{value}")?;
        } else {
            writeln!(output, "{}", crate::logging::format_record(record))?;
        }
    }
    output.flush()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{LogReader, LogStore, MAX_ROWS, Query, RETENTION_MS, Record, sidecar};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    pub(crate) struct Directory(pub(crate) PathBuf);
    impl Directory {
        pub(crate) fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "nm-daemon-logs-{}",
                crate::random::random_uuid_v4().unwrap()
            )))
        }
        pub(crate) fn database(&self) -> PathBuf {
            self.0.join("logs.db")
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn record(timestamp_ms: i64, level: i64, message: &str) -> Record {
        Record {
            timestamp_ms,
            run_ms: 1,
            level,
            target: "nm_daemon::portal".into(),
            message: message.into(),
            fields: r#"{"reason":"Manual"}"#.into(),
        }
    }

    pub(crate) fn everything() -> Query {
        Query {
            since_ms: 0,
            max_level: 5,
            contains: None,
            limit: 1000,
        }
    }

    async fn messages(reader: &LogReader, query: &Query) -> Vec<String> {
        let records = reader.read(query, 0).await.unwrap();
        records.into_iter().map(|(_, r)| r.message).collect()
    }

    #[tokio::test]
    async fn a_reader_follows_the_owner_and_filters_what_it_wrote() {
        let directory = Directory::new();
        let path = directory.database();
        assert!(LogReader::open(&path).await.is_err());
        let mut store = LogStore::open(&path).await.unwrap();
        assert!(LogStore::open(&path).await.is_err(), "one owner at a time");
        let first = record(1000, 3, "first");
        store
            .append(std::slice::from_ref(&first), 1000)
            .await
            .unwrap();

        let reader = LogReader::open(&path).await.unwrap();
        let seen = reader.read(&everything(), 0).await.unwrap();
        assert_eq!(seen, [(seen[0].0, first)]);
        store
            .append(
                &[record(2000, 2, "100% sure"), record(3000, 4, "last")],
                3000,
            )
            .await
            .unwrap();
        let new = reader.read(&everything(), seen[0].0).await.unwrap();
        assert_eq!(new.len(), 2, "rows written after the reader opened");

        for (query, expected) in [
            (
                Query {
                    since_ms: 2000,
                    ..everything()
                },
                vec!["100% sure", "last"],
            ),
            (
                Query {
                    max_level: 2,
                    ..everything()
                },
                vec!["100% sure"],
            ),
            (
                Query {
                    limit: 1,
                    ..everything()
                },
                vec!["last"],
            ),
            (
                Query {
                    contains: Some("0% S".into()),
                    ..everything()
                },
                vec!["100% sure"],
            ),
            (
                Query {
                    contains: Some("manual".into()),
                    limit: 2,
                    ..everything()
                },
                vec!["100% sure", "last"],
            ),
            (
                Query {
                    contains: Some("%".repeat(2)),
                    ..everything()
                },
                vec![],
            ),
        ] {
            assert_eq!(messages(&reader, &query).await, expected, "{query:?}");
        }
        for file in [
            path.clone(),
            sidecar(&path, ".lock"),
            sidecar(&path, "-wal"),
        ] {
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }
    }

    #[tokio::test]
    async fn logs_survive_a_restart_until_they_expire() {
        let directory = Directory::new();
        let path = directory.database();
        let now = RETENTION_MS + 10_000;
        let mut store = LogStore::open(&path).await.unwrap();
        store
            .append(&[record(1, 3, "old"), record(now, 3, "new")], 1)
            .await
            .unwrap();
        store.checkpoint().await.unwrap();
        drop(store);

        let mut store = LogStore::open(&path).await.unwrap();
        let reader = LogReader::open(&path).await.unwrap();
        assert_eq!(messages(&reader, &everything()).await, ["old", "new"]);
        store.append(&[], now).await.unwrap();
        assert_eq!(messages(&reader, &everything()).await, ["new"]);

        // The row cap holds whatever the timestamps say.
        store
            .connection
            .execute("UPDATE logs SET id = id + ?", [MAX_ROWS])
            .await
            .unwrap();
        store
            .connection
            .execute("INSERT INTO logs VALUES (1,?,1,3,'t','capped','{}')", [now])
            .await
            .unwrap();
        store.last_prune_ms = None;
        store.append(&[], now).await.unwrap();
        assert_eq!(messages(&reader, &everything()).await, ["new"]);
    }

    #[tokio::test]
    async fn a_file_that_is_not_ours_is_refused_and_left_alone() {
        let directory = Directory::new();
        let path = directory.database();
        std::fs::create_dir_all(&directory.0).unwrap();
        std::fs::write(&path, b"somebody else's notes").unwrap();
        assert!(LogStore::open(&path).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"somebody else's notes");

        let link = directory.0.join("link.db");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(LogStore::open(&link).await.is_err());
    }
}
