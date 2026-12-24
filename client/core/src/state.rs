//! Client secrets (IdP tokens). Behind a trait so platforms can keep them in
//! their own vault (DPAPI, Keychain, Android Keystore); the default is a 0600
//! JSON file written atomically.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{Error, Kind, Result};

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct State {
    pub user: String,
    pub id_token: String,
    #[serde(default)]
    pub token_type: String,
    pub id_exp: u64,
    pub refresh_token: String,
    pub refresh_exp: u64,
}

pub trait SecretStore: Send + Sync {
    fn load(&self) -> Result<Option<State>>;
    fn save(&self, s: &State) -> Result<()>;
    fn clear(&self) -> Result<()>;
}

pub struct FileStore {
    pub path: PathBuf,
}

fn io(e: std::io::Error, what: &str) -> Error {
    Error::new(Kind::Io, format!("{what}: {e}"))
}

impl SecretStore for FileStore {
    fn load(&self) -> Result<Option<State>> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Error::new(Kind::Io, format!("{}: {e}", self.path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e, &self.path.display().to_string())),
        }
    }

    fn save(&self, s: &State) -> Result<()> {
        write_private_atomic(
            &self.path,
            &serde_json::to_vec_pretty(s).map_err(|e| Error::new(Kind::Io, e.to_string()))?,
        )
    }

    fn clear(&self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e, "remove")),
        }
    }
}

/// Write `body` to `path` readable by the owner only, replacing it atomically.
pub fn write_private_atomic(path: &std::path::Path, body: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    create_private_dir(&dir)?;
    use std::io::Write;
    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|e| Error::new(Kind::Io, format!("temporary file name: {e}")))?;
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".portti-{name}.tmp"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .open(&tmp)
        .map_err(|e| io(e, "create temporary file"))?;
    let result = (|| {
        f.write_all(body)
            .and_then(|_| f.sync_all())
            .map_err(|e| io(e, "write"))?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(|e| io(e, "rename"))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.exists() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io(e, &dir.display().to_string()))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| io(e, &dir.display().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_atomic_writes_keep_whole_bodies() {
        let dir = std::env::temp_dir().join(format!("portti-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let writers: Vec<_> = (0..8)
            .map(|i| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let body = vec![b'a' + i; 65536];
                    barrier.wait();
                    for _ in 0..10 {
                        write_private_atomic(&path, &body).unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let body = std::fs::read(path).unwrap();
        assert_eq!(body.len(), 65536);
        assert!(body.iter().all(|b| *b == body[0]));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
