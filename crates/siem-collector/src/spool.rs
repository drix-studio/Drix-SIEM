//! The on-disk buffer for when ClickHouse is unavailable.
//!
//! One file per batch, holding exactly the bytes that would have been sent.
//! Files are named after the batch's UUIDv7, so sorting by name is sorting by
//! time, and the name doubles as the deduplication token on replay.
//!
//! Batches ClickHouse rejects as invalid move to `dead/`. Once the cause is fixed,
//! move them back up one level and restart the collector to retry them.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use bytes::Bytes;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Batch {
    pub id: Uuid,
    pub rows: usize,
    pub body: Bytes,
}

#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    #[error("spool is full ({used} of {max} bytes used)")]
    Full { used: u64, max: u64 },
    #[error("spool I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone)]
pub struct Spool(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    max_bytes: u64,
    /// Includes `dead/`, so rejected batches cannot fill the disk either.
    used: AtomicU64,
}

const EXTENSION: &str = "ndjson";

impl Spool {
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        let dead = dir.join("dead");
        fs::create_dir_all(&dead)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Logs contain names and addresses: no access for other local users.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let mut used = 0;
        for folder in [dir, &dead] {
            for entry in fs::read_dir(folder)? {
                let entry = entry?;
                if entry.path().extension().is_some_and(|e| e == "tmp") {
                    // Interrupted write. Never acknowledged, so safe to delete.
                    fs::remove_file(entry.path())?;
                } else if entry.file_type()?.is_file() {
                    used += entry.metadata()?.len();
                }
            }
        }
        Ok(Spool(Arc::new(Inner { dir: dir.to_owned(), max_bytes, used: AtomicU64::new(used) })))
    }

    /// Writes a batch so that it survives a crash or power cut.
    pub async fn store(&self, batch: &Batch) -> Result<(), SpoolError> {
        let size = batch.body.len() as u64;
        let used = self.0.used.load(SeqCst);
        if used + size > self.0.max_bytes {
            return Err(SpoolError::Full { used, max: self.0.max_bytes });
        }
        let (inner, batch) = (Arc::clone(&self.0), batch.clone());
        blocking(move || {
            let path = inner.path(batch.id);
            let tmp = path.with_extension("tmp");
            // Write aside, flush, then rename. A rename is atomic, so a file with the
            // final name is always complete. Flushing the directory makes the rename
            // itself durable.
            let result = (|| {
                let mut file = File::create(&tmp)?;
                file.write_all(&batch.body)?;
                file.sync_all()?;
                fs::rename(&tmp, &path)?;
                File::open(&inner.dir)?.sync_all()
            })();
            match result {
                Ok(()) => {
                    inner.used.fetch_add(size, SeqCst);
                    Ok(())
                }
                Err(error) => {
                    let _ = fs::remove_file(&tmp);
                    let _ = fs::remove_file(&path);
                    Err(error)
                }
            }
        })
        .await?;
        Ok(())
    }

    /// The batch that has waited longest, if any.
    pub async fn oldest(&self) -> io::Result<Option<Batch>> {
        let inner = Arc::clone(&self.0);
        blocking(move || {
            let mut oldest: Option<Uuid> = None;
            for entry in fs::read_dir(&inner.dir)? {
                let path = entry?.path();
                if path.extension().is_none_or(|e| e != EXTENSION) {
                    continue;
                }
                let id = path.file_stem().and_then(|s| s.to_str()).and_then(|s| Uuid::parse_str(s).ok());
                if let Some(id) = id
                    && oldest.is_none_or(|o| id < o)
                {
                    oldest = Some(id);
                }
            }
            let Some(id) = oldest else { return Ok(None) };
            let body = Bytes::from(fs::read(inner.path(id))?);
            let rows = body.iter().filter(|b| **b == b'\n').count();
            Ok(Some(Batch { id, rows, body }))
        })
        .await
    }

    /// The batch is safely in ClickHouse.
    pub async fn remove(&self, batch: &Batch) -> io::Result<()> {
        let (inner, id, size) = (Arc::clone(&self.0), batch.id, batch.body.len() as u64);
        blocking(move || {
            fs::remove_file(inner.path(id))?;
            inner.used.fetch_sub(size, SeqCst);
            Ok(())
        })
        .await
    }

    /// Sets a rejected batch aside so it stops blocking the ones behind it.
    pub async fn bury(&self, batch: &Batch) -> io::Result<()> {
        let (inner, id) = (Arc::clone(&self.0), batch.id);
        blocking(move || fs::rename(inner.path(id), inner.dir.join("dead").join(file_name(id)))).await
    }
}

impl Inner {
    fn path(&self, id: Uuid) -> PathBuf {
        self.dir.join(file_name(id))
    }
}

fn file_name(id: Uuid) -> String {
    format!("{id}.{EXTENSION}")
}

/// File I/O blocks, so it runs outside the async worker threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(io::Error::other)?
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn batch(text: &'static str) -> Batch {
        Batch { id: Uuid::now_v7(), rows: 1, body: Bytes::from_static(text.as_bytes()) }
    }

    #[tokio::test]
    async fn returns_batches_oldest_first_and_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(dir.path(), 1000).unwrap();
        let (a, b) = (batch("a\n"), batch("b\n"));
        spool.store(&b).await.unwrap();
        spool.store(&a).await.unwrap();

        let spool = Spool::open(dir.path(), 1000).unwrap();
        let first = spool.oldest().await.unwrap().unwrap();
        assert_eq!((first.id, first.rows, first.body.as_ref()), (a.id, 1, b"a\n".as_ref()));
        spool.remove(&first).await.unwrap();
        assert_eq!(spool.oldest().await.unwrap().unwrap().id, b.id);
    }

    #[tokio::test]
    async fn enforces_the_size_limit_including_dead_batches() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(dir.path(), 5).unwrap();
        let first = batch("1234\n");
        spool.store(&first).await.unwrap();
        assert!(matches!(spool.store(&batch("x")).await, Err(SpoolError::Full { .. })));
        spool.bury(&first).await.unwrap();
        assert!(spool.oldest().await.unwrap().is_none());
        let spool = Spool::open(dir.path(), 5).unwrap();
        assert!(matches!(spool.store(&batch("x")).await, Err(SpoolError::Full { .. })));
    }

    #[tokio::test]
    async fn half_written_files_are_discarded() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("x.tmp"), "junk").unwrap();
        let spool = Spool::open(dir.path(), 100).unwrap();
        assert!(spool.oldest().await.unwrap().is_none());
        assert!(!dir.path().join("x.tmp").exists());
    }
}
