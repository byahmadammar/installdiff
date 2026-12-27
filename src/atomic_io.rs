use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::error::{InstallDiffError, Result};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn open_sibling_temp(path: &Path) -> Result<(std::path::PathBuf, fs::File)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| InstallDiffError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let base_name = path.file_name().map_or_else(
        || "installdiff".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let pid = std::process::id();
    loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{base_name}.{pid}.{seq}.tmp"));
        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        match open_opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(InstallDiffError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
}

fn restrict_owner_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn replace_file_atomically(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    match fs::rename(tmp_path, dest) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err) if dest.exists() => {
            fs::remove_file(dest)?;
            fs::rename(tmp_path, dest).map_err(|_| err)
        }
        Err(err) => Err(err),
    }
}

fn finish_atomic_write(tmp_path: &Path, dest: &Path) -> Result<()> {
    if let Err(source) = replace_file_atomically(tmp_path, dest) {
        let _ = fs::remove_file(tmp_path);
        return Err(InstallDiffError::Io {
            path: dest.to_path_buf(),
            source,
        });
    }
    restrict_owner_only(dest).map_err(|source| InstallDiffError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Atomically writes raw bytes to `path` via sibling temp file, `sync_all`, and rename.
/// On Unix the resulting file is owner-only (`0600`).
pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let (tmp_path, mut file) = open_sibling_temp(path)?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallDiffError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    finish_atomic_write(&tmp_path, path)
}

/// Atomically streams pretty-printed JSON to `path` via buffered sibling temp file,
/// `sync_all`, and rename without materializing an intermediate full-file `String`.
/// On Unix the resulting file is owner-only (`0600`).
pub(crate) fn write_json_pretty_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let (tmp_path, file) = open_sibling_temp(path)?;
    let write_res: Result<()> = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, value)?;
        writer.flush().map_err(|source| InstallDiffError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let inner = writer.into_inner().map_err(|e| InstallDiffError::Io {
            path: path.to_path_buf(),
            source: e.into_error(),
        })?;
        inner.sync_all().map_err(|source| InstallDiffError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    finish_atomic_write(&tmp_path, path)
}
