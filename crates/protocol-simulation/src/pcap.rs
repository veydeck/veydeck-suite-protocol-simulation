//! 实例抓包的时长约束、限量写入和受管文件清理。
use anyhow::{Context, bail};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

pub const DEFAULT_DURATION: i64 = 300;
const MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const BUFFER_BYTES: usize = 128 * 1024;
pub const AGENT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// 开始取证仅接受与 Agent 一致的预设值。
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaptureOptions {
    #[serde(default = "default_duration")]
    pub duration_seconds: i64,
}

/// 未传入时长时使用五分钟。
fn default_duration() -> i64 {
    DEFAULT_DURATION
}

/// 对齐表单七档时长，其他输入不做隐式取整或截断。
pub fn valid_duration(seconds: i64) -> bool {
    matches!(seconds, 30 | 60 | 180 | 300 | 600 | 900 | 1800)
}

/// 只有完整落盘的有效文件才能转为就绪。空包不创建文件。
pub async fn save_capture(
    data_dir: &Path,
    file_name: &str,
    mut response: reqwest::Response,
) -> anyhow::Result<bool> {
    let path = capture_file_path(data_dir, file_name)?;
    let expected = response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .context("missing PCAP length")?
        .to_str()?
        .parse::<u64>()?;
    if expected > MAX_BYTES {
        bail!("PCAP exceeds 512 MiB limit");
    }
    if expected <= 24 {
        return Ok(false);
    }
    tokio::fs::create_dir_all(data_dir.join("pcap")).await?;
    let mut file =
        tokio::io::BufWriter::with_capacity(BUFFER_BYTES, tokio::fs::File::create(&path).await?);
    let result: anyhow::Result<()> = async {
        let mut written = 0;
        // 只限制等待下一块数据的时间，持续有进度的慢速传输可以超过一分钟。
        while let Some(chunk) = tokio::time::timeout(AGENT_IDLE_TIMEOUT, response.chunk())
            .await
            .context("timed out waiting for PCAP data")??
        {
            written += chunk.len() as u64;
            if written > expected {
                bail!("invalid PCAP response length");
            }
            file.write_all(&chunk).await?;
        }
        if written != expected {
            bail!("incomplete PCAP response");
        }
        file.flush().await?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        drop(file);
        let _ = tokio::fs::remove_file(path).await;
        return Err(error);
    }
    Ok(true)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct OrphanCleanupReport {
    pub removed: usize,
    pub failures: Vec<(String, String)>,
}

pub fn capture_file_name(instance_id: &str) -> String {
    format!("pcap_{instance_id}.pcap")
}

pub async fn remove_capture_file(data_dir: &Path, file_name: Option<&str>) -> anyhow::Result<bool> {
    let Some(file_name) = file_name else {
        return Ok(false);
    };
    let path = capture_file_path(data_dir, file_name)?;
    match tokio::fs::remove_file(&path).await {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(error).with_context(|| format!("failed to remove pcap file {}", path.display()))
        }
    }
}

pub async fn cleanup_orphaned_capture_files(
    data_dir: &Path,
    referenced_files: &HashSet<String>,
) -> anyhow::Result<OrphanCleanupReport> {
    let pcap_dir = data_dir.join("pcap");
    let mut entries = match tokio::fs::read_dir(&pcap_dir).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(OrphanCleanupReport::default());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read pcap directory {}", pcap_dir.display()));
        }
    };
    let mut report = OrphanCleanupReport::default();
    while let Some(entry) = entries.next_entry().await? {
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if referenced_files.contains(file_name)
            || !is_managed_capture_file(file_name)
            || !entry.file_type().await?.is_file()
        {
            continue;
        }
        match tokio::fs::remove_file(entry.path()).await {
            Ok(()) => report.removed += 1,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => report
                .failures
                .push((file_name.to_string(), error.to_string())),
        }
    }
    Ok(report)
}

pub fn capture_file_path(data_dir: &Path, file_name: &str) -> anyhow::Result<PathBuf> {
    if !is_managed_capture_file(file_name)
        || Path::new(file_name)
            .file_name()
            .and_then(|name| name.to_str())
            != Some(file_name)
    {
        bail!("invalid managed pcap file name");
    }
    Ok(data_dir.join("pcap").join(file_name))
}

fn is_managed_capture_file(file_name: &str) -> bool {
    file_name
        .strip_prefix("pcap_")
        .and_then(|value| value.strip_suffix(".pcap"))
        .is_some_and(|value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::{capture_file_name, cleanup_orphaned_capture_files, remove_capture_file};
    use std::collections::HashSet;

    /// 套件入口仅允许七档预设，并保留五分钟默认值。
    #[test]
    fn validates_capture_presets() {
        let options: super::CaptureOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(options.duration_seconds, 300);
        for seconds in [30, 60, 180, 300, 600, 900, 1800] {
            assert!(super::valid_duration(seconds));
        }
        for seconds in [-1, 0, 29, 31, 1801] {
            assert!(!super::valid_duration(seconds));
        }
        assert!(
            serde_json::from_str::<super::CaptureOptions>(r#"{"durationSeconds": 1.5}"#).is_err()
        );
    }

    /// 空包、超限和截断的响应不能留下可下载的成品。
    #[tokio::test]
    async fn save_rejects_invalid_lengths_without_leaving_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        let name = "pcap_test.pcap";
        assert_eq!(super::MAX_BYTES, 536_870_912);
        for (len, actual) in [(24, 24), (45, 44), (43, 44), (536_870_913, 24)] {
            let response = axum::http::Response::builder()
                .header("content-length", len)
                .body(vec![0u8; actual])
                .unwrap();
            let result = super::save_capture(dir.path(), name, response.into()).await;
            if len == 24 {
                assert!(!result.unwrap());
            } else {
                assert!(result.is_err());
            }
            assert!(!dir.path().join("pcap").join(name).exists());
        }
    }

    /// 模拟 Agent 发出首块后一直停滞，确认超时会删除已经创建的文件。
    #[tokio::test(start_paused = true)]
    async fn stalled_capture_removes_partial_file() {
        use tokio::io::AsyncWriteExt;
        let dir = tempfile::tempdir().unwrap();
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&[42; 32]).await.unwrap();
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(reader));
        let response = axum::http::Response::builder()
            .header("content-length", 64)
            .body(body)
            .unwrap();
        let name = "pcap_stalled.pcap";
        let error = super::save_capture(dir.path(), name, response.into())
            .await
            .unwrap_err();
        assert!(error.is::<tokio::time::error::Elapsed>());
        assert!(!dir.path().join("pcap").join(name).exists());
    }

    #[tokio::test]
    async fn orphan_cleanup_only_removes_unreferenced_managed_files() {
        let data_dir = tempfile::tempdir().unwrap();
        let pcap_dir = data_dir.path().join("pcap");
        tokio::fs::create_dir_all(&pcap_dir).await.unwrap();
        tokio::fs::write(pcap_dir.join("pcap_instance-live.pcap"), b"live")
            .await
            .unwrap();
        tokio::fs::write(pcap_dir.join("pcap_instance-orphan.pcap"), b"orphan")
            .await
            .unwrap();
        tokio::fs::write(pcap_dir.join("notes.txt"), b"keep")
            .await
            .unwrap();
        tokio::fs::create_dir(pcap_dir.join("pcap_instance-directory.pcap"))
            .await
            .unwrap();
        let referenced = HashSet::from(["pcap_instance-live.pcap".to_string()]);

        let report = cleanup_orphaned_capture_files(data_dir.path(), &referenced)
            .await
            .unwrap();

        assert_eq!(report.removed, 1);
        assert!(report.failures.is_empty());
        assert!(pcap_dir.join("pcap_instance-live.pcap").exists());
        assert!(!pcap_dir.join("pcap_instance-orphan.pcap").exists());
        assert!(pcap_dir.join("notes.txt").exists());
        assert!(pcap_dir.join("pcap_instance-directory.pcap").exists());
    }

    #[tokio::test]
    async fn capture_file_removal_is_idempotent_and_rejects_unmanaged_paths() {
        let data_dir = tempfile::tempdir().unwrap();
        let pcap_dir = data_dir.path().join("pcap");
        tokio::fs::create_dir_all(&pcap_dir).await.unwrap();
        let file_name = capture_file_name("sim-019ff3b6-bb91-7f40-bee8-fb4689a0e599");
        tokio::fs::write(pcap_dir.join(&file_name), b"pcap")
            .await
            .unwrap();

        assert!(
            remove_capture_file(data_dir.path(), Some(&file_name))
                .await
                .unwrap()
        );
        assert!(
            !remove_capture_file(data_dir.path(), Some(&file_name))
                .await
                .unwrap()
        );
        assert!(
            remove_capture_file(data_dir.path(), Some("../escape.pcap"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn capture_file_removal_reports_filesystem_failures() {
        let data_dir = tempfile::tempdir().unwrap();
        let path = data_dir.path().join("pcap/pcap_instance-directory.pcap");
        tokio::fs::create_dir_all(&path).await.unwrap();

        let error = remove_capture_file(data_dir.path(), Some("pcap_instance-directory.pcap"))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("failed to remove pcap file"));
        assert!(path.exists());
    }
}
