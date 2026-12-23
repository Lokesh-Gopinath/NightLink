//! File transfer module for NightLink v2.2.0.
//!
//! Provides peer-to-peer encrypted file sharing over existing chat sessions.
//! Files are chunked (64 KiB chunks), transferred through the existing
//! E2E-encrypted session (X25519 + ChaCha20-Poly1305), and verified with SHA-256.
//!
//! Wire protocol: all file frames are sent as text commands inside encrypted
//! MSG frames, consistent with the existing CONNECT/ACCEPT/REJECT framing.
//!
//! Frames:
//!   FILEOFFER <transfer_id> <file_name> <size_bytes> <sha256> <chunk_size>
//!   FILEACCEPT <transfer_id>
//!   FILEREJECT <transfer_id>
//!   FILECHUNK <transfer_id> <index> <hex_data>
//!   FILECOMPLETE <transfer_id>
//!   FILECANCEL <transfer_id> <reason>

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use dirs::download_dir as os_download_dir;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs as tokio_fs;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

/// Maximum file size for transfers (100 MB).
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Chunk size for file transfers (64 KiB).
pub const CHUNK_SIZE: usize = 64 * 1024;

/// Timeout for file offer acceptance (60 seconds).
pub const OFFER_TIMEOUT: Duration = Duration::from_secs(60);

/// A unique transfer identifier.
pub type TransferId = Uuid;

/// Wire protocol frame types for file transfers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileFrame {
    /// Sender initiates a file transfer.
    FileOffer {
        transfer_id: String,
        file_name: String,
        size_bytes: u64,
        sha256: String,
        chunk_size: usize,
    },
    /// Receiver accepts the transfer.
    FileAccept { transfer_id: String },
    /// Receiver rejects the transfer.
    FileReject { transfer_id: String },
    /// A chunk of file data (hex-encoded).
    FileChunk {
        transfer_id: String,
        index: u64,
        data: String,
    },
    /// Sender signals transfer completion.
    FileComplete { transfer_id: String },
    /// Either side cancels the transfer.
    FileCancel { transfer_id: String, reason: String },
}

/// State of an active transfer.
#[derive(Debug, Clone, PartialEq)]
pub enum TransferState {
    Offered,
    Accepted,
    Transferring { bytes_transferred: u64 },
    Completed,
    Cancelled { reason: String },
    Failed { error: String },
}

/// Active transfer being tracked by the application.
#[derive(Debug, Clone)]
pub struct ActiveTransfer {
    pub transfer_id: TransferId,
    pub peer_nl_id: String,
    pub peer_alias: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub chunk_size: usize,
    pub state: TransferState,
    pub is_sender: bool,
    pub started_at: Instant,
    pub bytes_transferred: u64,
    pub next_chunk_index: u64,
    pub partial_path: Option<PathBuf>,
    pub final_path: Option<PathBuf>,
}

/// A pending file offer waiting for user accept/reject.
#[derive(Debug, Clone)]
pub struct PendingFileOffer {
    pub transfer_id: TransferId,
    pub peer_nl_id: String,
    pub peer_alias: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub offered_at: Instant,
}

/// Compute SHA-256 hash of a file.
pub fn sha256_of(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let result = hasher.finalize();
    Ok(format!("{:x}", result))
}

/// Sanitize a filename for safe storage.
/// Strips directory components, refuses forbidden characters, empty names, and "..".
pub fn sanitize_filename(name: &str) -> Result<String> {
    let name = Path::new(name)
        .file_name()
        .ok_or_else(|| anyhow!("Invalid filename: no file name component"))?
        .to_string_lossy()
        .to_string();

    if name.is_empty() {
        return Err(anyhow!("Filename cannot be empty"));
    }

    if name == ".." {
        return Err(anyhow!("Filename '..' is not allowed"));
    }

    let forbidden = ['\\', '/', ':', '*', '?', '"', '<', '>', '|'];
    if name.chars().any(|c| forbidden.contains(&c)) {
        return Err(anyhow!(
            "Filename contains forbidden characters: {:?}",
            forbidden
        ));
    }

    if name.chars().any(|c| c.is_control()) {
        return Err(anyhow!("Filename contains control characters"));
    }

    Ok(name)
}

/// Resolve the default OS Downloads folder via the `dirs` crate.
pub fn default_download_dir() -> Option<PathBuf> {
    os_download_dir()
}

/// Resolve the effective download directory from config override or default.
pub fn resolve_download_dir(download_dir: &Option<PathBuf>) -> PathBuf {
    match download_dir {
        Some(d) => d.clone(),
        None => default_download_dir().unwrap_or_else(|| std::env::temp_dir()),
    }
}

/// Generate a unique path in the download directory to avoid collisions.
/// e.g. report.pdf -> report (1).pdf -> report (2).pdf
pub fn unique_download_path(dir: &Path, name: &str) -> PathBuf {
    let base = Path::new(name);
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = base.extension().and_then(|e| e.to_str()).unwrap_or("");

    let mut candidate = dir.join(name);
    let mut counter = 1u32;

    while candidate.exists() {
        let new_name = if ext.is_empty() {
            format!("{} ({})", stem, counter)
        } else {
            format!("{} ({}).{}", stem, counter, ext)
        };
        candidate = dir.join(new_name);
        counter += 1;
        if counter > 9999 {
            break;
        }
    }

    candidate
}

/// Serialize a FileFrame to a text string for transmission over an encrypted MSG frame.
pub fn serialize_frame(frame: &FileFrame) -> String {
    match frame {
        FileFrame::FileOffer {
            transfer_id,
            file_name,
            size_bytes,
            sha256,
            chunk_size,
        } => format!(
            "FILEOFFER {} {} {} {} {}",
            transfer_id, file_name, size_bytes, sha256, chunk_size
        ),
        FileFrame::FileAccept { transfer_id } => {
            format!("FILEACCEPT {}", transfer_id)
        }
        FileFrame::FileReject { transfer_id } => {
            format!("FILEREJECT {}", transfer_id)
        }
        FileFrame::FileChunk {
            transfer_id,
            index,
            data,
        } => format!("FILECHUNK {} {} {}", transfer_id, index, data),
        FileFrame::FileComplete { transfer_id } => {
            format!("FILECOMPLETE {}", transfer_id)
        }
        FileFrame::FileCancel {
            transfer_id,
            reason,
        } => format!("FILECANCEL {} {}", transfer_id, reason),
    }
}

/// Deserialize a text string into a FileFrame.
pub fn deserialize_frame(text: &str) -> Option<FileFrame> {
    let mut parts = text.splitn(2, char::is_whitespace);
    let cmd = parts.next()?;
    let rest = parts.next().unwrap_or("").trim();

    match cmd {
        "FILEOFFER" => {
            let mut fields = rest.splitn(5, char::is_whitespace);
            let transfer_id = Uuid::parse_str(fields.next()?).ok()?;
            let file_name = fields.next()?.to_string();
            let size_bytes = fields.next()?.parse().ok()?;
            let sha256 = fields.next()?.to_string();
            let chunk_size = fields.next()?.parse().ok()?;
            Some(FileFrame::FileOffer {
                transfer_id: transfer_id.to_string(),
                file_name,
                size_bytes,
                sha256,
                chunk_size,
            })
        }
        "FILEACCEPT" => {
            let transfer_id = Uuid::parse_str(rest).ok()?;
            Some(FileFrame::FileAccept {
                transfer_id: transfer_id.to_string(),
            })
        }
        "FILEREJECT" => {
            let transfer_id = Uuid::parse_str(rest).ok()?;
            Some(FileFrame::FileReject {
                transfer_id: transfer_id.to_string(),
            })
        }
        "FILECHUNK" => {
            let mut fields = rest.splitn(3, char::is_whitespace);
            let transfer_id = Uuid::parse_str(fields.next()?).ok()?;
            let index = fields.next()?.parse().ok()?;
            let data = fields.next()?.to_string();
            Some(FileFrame::FileChunk {
                transfer_id: transfer_id.to_string(),
                index,
                data,
            })
        }
        "FILECOMPLETE" => {
            let transfer_id = Uuid::parse_str(rest).ok()?;
            Some(FileFrame::FileComplete {
                transfer_id: transfer_id.to_string(),
            })
        }
        "FILECANCEL" => {
            let mut fields = rest.splitn(2, char::is_whitespace);
            let transfer_id = Uuid::parse_str(fields.next()?).ok()?;
            let reason = fields.next()?.to_string();
            Some(FileFrame::FileCancel {
                transfer_id: transfer_id.to_string(),
                reason,
            })
        }
        _ => None,
    }
}

/// Render a progress bar line for display.
pub fn render_progress(file_name: &str, bytes_transferred: u64, total_bytes: u64) -> String {
    let percent = if total_bytes > 0 {
        (bytes_transferred as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };
    let bar_width: usize = 20;
    let filled = ((percent / 100.0) * bar_width as f64) as usize;
    let bar: String = std::iter::repeat('█')
        .take(filled)
        .chain(std::iter::repeat('░').take(bar_width.saturating_sub(filled)))
        .collect();

    let mb_transferred = bytes_transferred as f64 / (1024.0 * 1024.0);
    let mb_total = total_bytes as f64 / (1024.0 * 1024.0);

    format!(
        "[nite] {} ▓{}░ {:.1}% ({:.1}/{:.1} MB)",
        file_name, bar, percent, mb_transferred, mb_total
    )
}

/// Read a file from disk and split it into 64 KiB chunks.
pub async fn read_file_chunks(path: &Path) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut chunks = Vec::new();
    let mut file = tokio_fs::File::open(path).await?;
    let mut index: u64 = 0;
    let mut buf = vec![0u8; CHUNK_SIZE];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        chunks.push((index, buf[..n].to_vec()));
        index += 1;
    }

    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sanitize_filename_strips_path() {
        assert_eq!(sanitize_filename("folder/report.pdf").unwrap(), "report.pdf");
        assert_eq!(
            sanitize_filename("C:\\Windows\\evil.txt").unwrap(),
            "evil.txt"
        );
        assert_eq!(sanitize_filename("./../secret.txt").unwrap(), "secret.txt");
    }

    #[test]
    fn sanitize_filename_refuses_forbidden_chars() {
        assert!(sanitize_filename("evil?.txt").is_err());
        assert!(sanitize_filename("evil<>.txt").is_err());
        assert!(sanitize_filename("evil|.txt").is_err());
        assert!(sanitize_filename("evil:\"txt").is_err());
        assert!(sanitize_filename("evil*.txt").is_err());
    }

    #[test]
    fn sanitize_filename_refuses_dotdot() {
        assert!(sanitize_filename("..").is_err());
    }

    #[test]
    fn unique_download_path_avoids_collisions() {
        let dir = std::env::temp_dir();
        let name = "test_file.txt";
        let path1 = unique_download_path(&dir, name);
        {
            let mut f = File::create(&path1).unwrap();
            writeln!(f, "test").unwrap();
        }
        let path2 = unique_download_path(&dir, name);
        assert_ne!(path1, path2);
        let name2 = path2.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name2.contains("test_file (1).txt"));
        let _ = std::fs::remove_file(&path1);
        let _ = std::fs::remove_file(&path2);
    }

    #[test]
    fn serialize_deserialize_file_offer() {
        let offer = FileFrame::FileOffer {
            transfer_id: Uuid::new_v4().to_string(),
            file_name: "report.pdf".to_string(),
            size_bytes: 1024,
            sha256: "abc123def456".to_string(),
            chunk_size: 65536,
        };
        let text = serialize_frame(&offer);
        let deserialized = deserialize_frame(&text).unwrap();
        assert!(matches!(deserialized, FileFrame::FileOffer { .. }));
        if let FileFrame::FileOffer { file_name, size_bytes, .. } = deserialized {
            assert_eq!(file_name, "report.pdf");
            assert_eq!(size_bytes, 1024);
        }
    }

    #[test]
    fn serialize_deserialize_file_chunk() {
        let chunk = FileFrame::FileChunk {
            transfer_id: Uuid::new_v4().to_string(),
            index: 3,
            data: "deadbeef".to_string(),
        };
        let text = serialize_frame(&chunk);
        let deserialized = deserialize_frame(&text).unwrap();
        assert!(matches!(deserialized, FileFrame::FileChunk { .. }));
        if let FileFrame::FileChunk { index, data, .. } = deserialized {
            assert_eq!(index, 3);
            assert_eq!(data, "deadbeef");
        }
    }

    #[test]
    fn serialize_deserialize_file_cancel() {
        let cancel = FileFrame::FileCancel {
            transfer_id: Uuid::new_v4().to_string(),
            reason: "User cancelled".to_string(),
        };
        let text = serialize_frame(&cancel);
        let deserialized = deserialize_frame(&text).unwrap();
        assert!(matches!(deserialized, FileFrame::FileCancel { .. }));
    }

    #[test]
    fn render_progress_shows_percentage() {
        let progress = render_progress("test.txt", 1024, 4096);
        assert!(progress.contains("25.0%"));
        assert!(progress.contains("test.txt"));
    }

    #[test]
    fn deserialize_rejects_unknown_command() {
        assert!(deserialize_frame("UNKNOWN something").is_none());
        assert!(deserialize_frame("").is_none());
    }

    #[test]
    fn deserialize_rejects_malformed_offer() {
        assert!(deserialize_frame("FILEOFFER abc").is_none());
        assert!(deserialize_frame("FILEOFFER not-a-uuid file.txt 100 hash 65536").is_none());
    }
}