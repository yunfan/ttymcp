use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct CastRecorder {
    path: PathBuf,
    start: Instant,
    writer: Mutex<BufWriter<File>>,
}

#[derive(Debug, Deserialize, Serialize)]
struct CastHeader {
    version: u8,
    width: u16,
    height: u16,
    #[serde(default)]
    timestamp: Option<u64>,
    #[serde(default)]
    title: Option<String>,
}

impl CastRecorder {
    pub fn create(
        path: PathBuf,
        cols: u16,
        rows: u16,
        shell: &str,
        title: &str,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("create record dir '{}': {e}", parent.display()))?;
        }

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("open record file '{}': {e}", path.display()))?;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let header = json!({
            "version": 2,
            "width": cols,
            "height": rows,
            "timestamp": ts,
            "title": title,
            "env": {
                "SHELL": shell,
                "TERM": "xterm-256color"
            }
        });

        let mut bw = BufWriter::new(file);
        serde_json::to_writer(&mut bw, &header).map_err(|e| format!("write cast header: {e}"))?;
        bw.write_all(b"\n")
            .and_then(|_| bw.flush())
            .map_err(|e| format!("flush cast header: {e}"))?;

        Ok(Self {
            path,
            start: Instant::now(),
            writer: Mutex::new(bw),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record_output(&self, text: &str) {
        self.write_event("o", text);
    }

    pub fn record_input(&self, text: &str) {
        self.write_event("i", text);
    }

    pub fn record_marker(&self, label: &str) {
        self.write_event("m", label);
    }

    pub fn record_resize(&self, cols: u16, rows: u16) {
        self.write_event("r", &format!("{cols}x{rows}"));
    }

    fn write_event(&self, code: &str, data: &str) {
        let elapsed = (self.start.elapsed().as_secs_f64() * 1_000_000.0).round() / 1_000_000.0;
        let row = json!([elapsed, code, data]);
        if let Ok(mut w) = self.writer.lock() {
            let _ = serde_json::to_writer(&mut *w, &row);
            let _ = w.write_all(b"\n");
            let _ = w.flush();
        }
    }
}

pub fn default_records_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("ttymcp").join("records");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("ttymcp")
            .join("records");
    }
    PathBuf::from("./.ttymcp-records")
}

pub fn make_default_record_path(records_dir: &Path, short_id: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    records_dir.join(format!("{ts}-{short_id}.cast"))
}

pub fn cmd_list_records(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        println!("暂无本地录制记录（目录 {} 尚未创建）", dir.display());
        return Ok(());
    }

    let mut entries: Vec<(u64, PathBuf, u64)> = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("read dir '{}': {e}", dir.display()))?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("cast") {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entries.push((mtime, p, meta.len()));
    }

    entries.sort_by(|a, b| b.0.cmp(&a.0));

    if entries.is_empty() {
        println!("暂无本地录制记录（目录: {}）", dir.display());
        return Ok(());
    }

    println!("录制目录: {}", dir.display());
    println!(
        "{:<34}  {:>9}  {:>9}  {}",
        "文件名", "时长", "大小", "会话标题"
    );
    println!("{}", "-".repeat(86));

    for (_, path, size) in entries {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.cast");
        let (title, duration) = inspect_cast_summary(&path);
        println!(
            "{:<34}  {:>8.1}s  {:>8}B  {}",
            fname,
            duration,
            size,
            title.unwrap_or_else(|| "-".into())
        );
    }
    Ok(())
}

fn inspect_cast_summary(path: &Path) -> (Option<String>, f64) {
    let Ok(f) = File::open(path) else {
        return (None, 0.0);
    };
    let reader = BufReader::new(f);
    let mut lines = reader.lines();
    let title = lines
        .next()
        .and_then(|r| r.ok())
        .and_then(|l| serde_json::from_str::<CastHeader>(&l).ok())
        .and_then(|h| h.title);

    let mut last_ts = 0.0f64;
    for l in lines.flatten() {
        if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&l)
            && let Some(ts) = arr.first().and_then(Value::as_f64)
        {
            last_ts = ts;
        }
    }
    (title, last_ts)
}

pub fn resolve_record_target(dir: &Path, target: &str) -> Result<PathBuf, String> {
    let direct = PathBuf::from(target);
    if direct.is_file() {
        return Ok(direct);
    }
    if target == "latest" || target == "last" {
        return find_matching_cast(dir, None);
    }
    find_matching_cast(dir, Some(target))
}

fn find_matching_cast(dir: &Path, needle: Option<&str>) -> Result<PathBuf, String> {
    let rd = fs::read_dir(dir)
        .map_err(|_| format!("录制文件 '{}' 不存在（且无法读取 {}）", needle.unwrap_or("latest"), dir.display()))?;
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("cast") {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if let Some(n) = needle
            && !fname.contains(n)
        {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if best.as_ref().is_none_or(|(b_ts, _)| mtime >= *b_ts) {
            best = Some((mtime, p));
        }
    }
    best.map(|(_, p)| p)
        .ok_or_else(|| format!("未找到匹配的录制文件: '{}'", needle.unwrap_or("latest")))
}

pub fn cmd_replay(
    path: &Path,
    speed: f64,
    max_idle: f64,
    cat_only: bool,
    show_markers: bool,
) -> Result<(), String> {
    let file = File::open(path).map_err(|e| format!("无法打开 '{}': {e}", path.display()))?;
    let mut lines = BufReader::new(file).lines();

    let Some(Ok(first_line)) = lines.next() else {
        return Err("空的录制文件".into());
    };
    let header: CastHeader =
        serde_json::from_str(&first_line).map_err(|e| format!("无效的 asciicast 头: {e}"))?;

    if !cat_only {
        eprintln!(
            "[ttymcp replay] {} ({}x{}, speed={}x, max_idle={}s) {}",
            path.display(),
            header.width,
            header.height,
            speed,
            max_idle,
            header.title.as_deref().unwrap_or("")
        );
    }

    let mut prev_ts = 0.0f64;
    let mut stdout = io::stdout();
    let eff_speed = if speed <= 0.0 { 1.0 } else { speed };

    for line_res in lines {
        let Ok(line) = line_res else { continue };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if arr.len() < 3 {
            continue;
        }
        let ts = arr[0].as_f64().unwrap_or(prev_ts);
        let kind = arr[1].as_str().unwrap_or("");
        let payload = arr[2].as_str().unwrap_or("");

        if !cat_only && ts > prev_ts {
            let mut delta = ts - prev_ts;
            if max_idle > 0.0 && delta > max_idle {
                delta = max_idle;
            }
            let sleep_sec = delta / eff_speed;
            if sleep_sec > 0.0005 {
                std::thread::sleep(Duration::from_secs_f64(sleep_sec));
            }
        }
        prev_ts = ts;

        match kind {
            "o" => {
                let _ = stdout.write_all(payload.as_bytes());
                let _ = stdout.flush();
            }
            "m" if show_markers => {
                let _ = writeln!(
                    stdout,
                    "\r\n\x1b[36m[ttymcp @{ts:.2}s MCP: {payload}]\x1b[0m"
                );
                let _ = stdout.flush();
            }
            _ => {}
        }
    }

    if !cat_only {
        eprintln!("\r\n[ttymcp replay] 回放结束 ({prev_ts:.1}s)");
    }
    Ok(())
}
