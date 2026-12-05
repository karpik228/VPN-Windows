// BrokeSec Desktop (Portable): оболочка Tauri вокруг ядра Hiddify sing-box.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};

const CLASH_BASE: &str = "http://127.0.0.1:19090";
const USER_AGENT: &str = "BrokeSec-Desktop/1.0";
const TASK_NAME: &str = "BrokeSec Autostart";
const UPDATE_REPO: &str = "karpik228/VPN-Windows";
const UPDATE_PUBKEY_HEX: &str = "e526278a8b1a8b55fdae95fa5966bef7d2a634b5fcd99be98a2dd530d1bf9b75";

const BUNDLED_SINGBOX: &[u8] = include_bytes!("../bin/sing-box.exe");
const BUNDLED_WINTUN: &[u8] = include_bytes!("../bin/wintun.dll");

static DATA_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();
static CORE_EXTRACT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct CoreState {
    child: Mutex<Option<Child>>,
}

struct Flags {
    close_to_tray: AtomicBool,
    tray_ok: AtomicBool,
    autostart_launch: bool,
}

// ---------- общие помощники и пути portable ----------

fn plain_path(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").map(|x| x.to_string()).unwrap_or(s)
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn is_dir_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".probe_{}", unique_suffix()));
    match std::fs::write(&probe, b"ok") {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn programdata_dir() -> Option<PathBuf> {
    std::env::var("ProgramData")
        .ok()
        .map(|p| PathBuf::from(p).join("BrokeSec"))
}

fn resolve_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let portable = exe_dir.join("BrokeSec-data");
            if is_dir_writable(&portable) {
                return Ok(portable);
            }
        }
    }
    if let Some(pd) = programdata_dir().map(|d| d.join("data")) {
        if std::fs::create_dir_all(&pd).is_ok() {
            return Ok(pd);
        }
    }
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    if let Some(cached) = DATA_DIR_CACHE.get() {
        return Ok(cached.clone());
    }
    let resolved = resolve_data_dir(app)?;
    let _ = DATA_DIR_CACHE.set(resolved.clone());
    Ok(resolved)
}

fn rules_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = data_dir(app)?.join("rules");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn bin_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = data_dir(app)?.join("bin");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn ensure_bundled_core(app: &AppHandle) -> Result<PathBuf, String> {
    let _guard = CORE_EXTRACT_LOCK.lock().map_err(|e| e.to_string())?;

    let dir = bin_dir(app)?;
    let exe_path = dir.join("sing-box.exe");
    let dll_path = dir.join("wintun.dll");
    let stamp_path = dir.join(".core_stamp");
    let expected_stamp = format!(
        "{}:{:016x}:{}:{:016x}",
        BUNDLED_SINGBOX.len(),
        fnv1a_64(BUNDLED_SINGBOX),
        BUNDLED_WINTUN.len(),
        fnv1a_64(BUNDLED_WINTUN)
    );
    let current_stamp = std::fs::read_to_string(&stamp_path).unwrap_or_default();
    let needs_extract = current_stamp.trim() != expected_stamp
        || !exe_path.exists()
        || !dll_path.exists()
        || std::fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0) != BUNDLED_SINGBOX.len() as u64;

    if needs_extract {
        let exe_tmp = dir.join(format!("sing-box.exe.{}.tmp", unique_suffix()));
        std::fs::write(&exe_tmp, BUNDLED_SINGBOX).map_err(|e| format!("Не удалось распаковать ядро: {e}"))?;
        replace_file_with_retry(&exe_tmp, &exe_path).map_err(|e| format!("Не удалось обновить sing-box.exe: {e}"))?;

        let dll_tmp = dir.join(format!("wintun.dll.{}.tmp", unique_suffix()));
        std::fs::write(&dll_tmp, BUNDLED_WINTUN).map_err(|e| format!("Не удалось распаковать wintun.dll: {e}"))?;
        replace_file_with_retry(&dll_tmp, &dll_path).map_err(|e| format!("Не удалось обновить wintun.dll: {e}"))?;

        let _ = std::fs::write(&stamp_path, expected_stamp);

        if let Ok(dd) = data_dir(app) {
            for name in ["cache.db", "cache.db-wal", "cache.db-shm"] {
                let _ = std::fs::remove_file(dd.join(name));
            }
        }
    }
    Ok(exe_path)
}

fn replace_file_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..8 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(60 * attempt));
        }
        match std::fs::rename(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                if dst.exists() && std::fs::copy(src, dst).is_ok() {
                    let _ = std::fs::remove_file(src);
                    return Ok(());
                }
            }
        }
    }
    let _ = std::fs::remove_file(src);
    Err(last_err)
}

fn hidden_cmd(program: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c
}

fn unique_suffix() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

fn secure_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::var("ProgramData")
        .map(PathBuf::from)
        .map_err(|_| "Не найден каталог ProgramData".to_string())?;
    let dir = base.join(format!("{prefix}-{}", unique_suffix()));
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        let ok = hidden_cmd("icacls")
            .arg(&dir)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::remove_dir_all(&dir);
            return Err("Не удалось закрыть папку для обычных пользователей".into());
        }
    }
    Ok(dir)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())
}

fn cleanup_update_dirs() {
    if let Ok(base) = std::env::var("ProgramData") {
        if let Ok(rd) = std::fs::read_dir(base) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("BrokeSec-upd-") {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.is_ascii() || s.len() % 2 != 0 {
        return Err("некорректный hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') || authority.contains(':') || authority.is_empty() {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

fn token_allowed(url: &str) -> bool {
    matches!(
        host_of(url).as_deref(),
        Some("api.github.com") | Some("raw.githubusercontent.com")
    )
}

fn http_client(timeout_s: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(timeout_s))
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() < 5 && a.url().scheme() == "https" && a.url().port().is_none() {
                a.follow()
            } else {
                a.stop()
            }
        }))
        .build()
        .map_err(|e| e.to_string())
}

fn with_auth(
    req: reqwest::RequestBuilder,
    url: &str,
    token: &Option<String>,
    accept: &Option<String>,
) -> reqwest::RequestBuilder {
    let mut req = req;
    if let Some(t) = token {
        if !t.trim().is_empty() && token_allowed(url) {
            req = req.header("Authorization", format!("Bearer {}", t.trim()));
        }
    }
    if let Some(a) = accept {
        req = req.header("Accept", a.as_str());
    }
    req
}

// ---------- файлы и отказоустойчивое хранилище ----------

#[tauri::command]
fn paths(app: AppHandle) -> Result<serde_json::Value, String> {
    let data = data_dir(&app)?;
    let rules = rules_dir(&app)?;
    Ok(serde_json::json!({
        "data": plain_path(&data),
        "rules": plain_path(&rules),
    }))
}

fn read_valid_json_file(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
        Some(raw)
    } else {
        None
    }
}

fn write_atomic_json(dir: &Path, filename: &str, json: &str) -> Result<(), String> {
    let target = dir.join(filename);
    let bak = dir.join(format!("{filename}.bak"));
    let tmp = dir.join(format!("{filename}.{}.tmp", unique_suffix()));
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    if target.exists() {
        if let Some(valid_old) = read_valid_json_file(&target) {
            let _ = std::fs::write(&bak, valid_old);
        }
    }
    replace_file_with_retry(&tmp, &target)
}

#[tauri::command]
fn store_read(app: AppHandle) -> Result<String, String> {
    let dir = data_dir(&app)?;
    let primary = dir.join("store.json");
    let bak = dir.join("store.json.bak");

    if let Some(ok) = read_valid_json_file(&primary) {
        return Ok(ok);
    }
    if let Some(ok) = read_valid_json_file(&bak) {
        let _ = write_atomic_json(&dir, "store.json", &ok);
        return Ok(ok);
    }

    let mut legacy_candidates: Vec<PathBuf> = Vec::new();
    if let Some(pd) = programdata_dir() {
        legacy_candidates.push(pd.join("store.backup.json"));
        legacy_candidates.push(pd.join("data").join("store.json"));
    }
    if let Ok(app_data) = app.path().app_data_dir() {
        legacy_candidates.push(app_data.join("store.json"));
        legacy_candidates.push(app_data.join("store.json.bak"));
    }
    for cand in legacy_candidates {
        if let Some(ok) = read_valid_json_file(&cand) {
            let _ = write_atomic_json(&dir, "store.json", &ok);
            return Ok(ok);
        }
    }
    Ok(String::new())
}

#[tauri::command]
fn store_write(app: AppHandle, json: String) -> Result<(), String> {
    if json.len() > 20 * 1024 * 1024 {
        return Err("Слишком большой файл настроек".into());
    }
    serde_json::from_str::<serde_json::Value>(&json).map_err(|e| format!("Некорректный JSON настроек: {e}"))?;
    let dir = data_dir(&app)?;
    write_atomic_json(&dir, "store.json", &json)?;
    if let Some(pd) = programdata_dir() {
        if std::fs::create_dir_all(&pd).is_ok() {
            let _ = write_atomic_json(&pd, "store.backup.json", &json);
        }
    }
    Ok(())
}

#[tauri::command]
fn nodes_cache_read(app: AppHandle) -> Result<String, String> {
    let dir = data_dir(&app)?;
    if let Some(ok) = read_valid_json_file(&dir.join("nodes_cache.json")) {
        return Ok(ok);
    }
    Ok(String::new())
}

#[tauri::command]
fn nodes_cache_write(app: AppHandle, json: String) -> Result<(), String> {
    if json.len() > 30 * 1024 * 1024 {
        return Err("Слишком большой кэш узлов".into());
    }
    let dir = data_dir(&app)?;
    write_atomic_json(&dir, "nodes_cache.json", &json)
}

#[tauri::command]
fn reset_store(app: AppHandle) -> Result<(), String> {
    let dir = data_dir(&app)?;
    for f in ["store.json", "store.json.bak", "nodes_cache.json", "nodes_cache.json.bak", "config.json"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    if let Some(pd) = programdata_dir() {
        let _ = std::fs::remove_file(pd.join("store.backup.json"));
        let _ = std::fs::remove_file(pd.join("store.backup.json.bak"));
    }
    if let Ok(app_data) = app.path().app_data_dir() {
        let _ = std::fs::remove_file(app_data.join("store.json"));
        let _ = std::fs::remove_file(app_data.join("store.json.bak"));
    }
    Ok(())
}

// ---------- сеть ----------

#[tauri::command]
async fn http_get(
    url: String,
    token: Option<String>,
    accept: Option<String>,
) -> Result<String, String> {
    if host_of(&url).is_none() {
        return Err("Разрешены только https-ссылки без порта и логина".into());
    }
    let resp = with_auth(http_client(25)?.get(&url), &url, &token, &accept)
        .send()
        .await
        .map_err(|e| format!("{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    if resp.content_length().map(|l| l > 40 * 1024 * 1024).unwrap_or(false) {
        return Err("Ответ слишком большой".into());
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > 40 * 1024 * 1024 {
        return Err("Ответ слишком большой".into());
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

#[tauri::command]
async fn resolve_ipv4(host: String) -> String {
    let clean = host.trim().to_string();
    if clean.is_empty() {
        return String::new();
    }
    if clean.parse::<std::net::Ipv4Addr>().is_ok() {
        return clean;
    }
    tokio::task::spawn_blocking(move || {
        if let Ok(addrs) = (clean.as_str(), 443).to_socket_addrs() {
            for a in addrs {
                if let std::net::IpAddr::V4(v4) = a.ip() {
                    return v4.to_string();
                }
            }
        }
        String::new()
    })
    .await
    .unwrap_or_default()
}

// ---------- статус клиента для панели ----------

const TELEMETRY_URL: &str = "https://oskolkikbg.ru/kbg-ctrl-94a7/client-status";

#[tauri::command]
async fn send_telemetry(payload: String) -> Result<(), String> {
    if payload.len() > 4096 {
        return Err("Слишком большой статус".into());
    }
    let v: serde_json::Value = serde_json::from_str(&payload).map_err(|e| e.to_string())?;
    if !v.is_object() {
        return Err("Ожидался объект".into());
    }
    let resp = http_client(6)?
        .post(TELEMETRY_URL)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(payload)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status().as_u16()))
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn classify_media(raw: &str) -> &'static str {
    let t = raw.to_lowercase();
    let word = |w: &str| t.split(|c: char| !c.is_alphanumeric()).any(|x| x == w);
    if t.contains("wireless wan") || t.contains("wwan") || t.contains("cellular") || t.contains("mobile broadband") || word("lte") || word("4g") || word("5g") {
        "cellular"
    } else if t.contains("802.11") || t.contains("wi-fi") || t.contains("wifi") || t.contains("wlan") || t.contains("wireless") {
        "wifi"
    } else if t.trim().is_empty() {
        "unknown"
    } else {
        "ethernet"
    }
}

#[tauri::command]
async fn net_type() -> String {
    #[cfg(windows)]
    {
        let r = tokio::task::spawn_blocking(|| {
            let script = "$a = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $m = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric; [pscustomobject]@{ t = [string]$_.PhysicalMediaType; d = [string]$_.InterfaceDescription; m = [int]$m } } | Sort-Object m | Select-Object -First 1; if ($a) { $a.t + '|' + $a.d }";
            let mut child = hidden_cmd("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok()?;
            for _ in 0..40 {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => std::thread::sleep(Duration::from_millis(150)),
                    Err(_) => break,
                }
            }
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                return None;
            }
            let mut out = String::new();
            use std::io::Read;
            child.stdout.take()?.read_to_string(&mut out).ok()?;
            Some(out)
        })
        .await;
        return match r {
            Ok(Some(o)) => classify_media(o.trim()).to_string(),
            _ => "unknown".to_string(),
        };
    }
    #[cfg(not(windows))]
    {
        "unknown".to_string()
    }
}

async fn download_to(url: &str, target: &Path) -> Result<(), String> {
    let resp = http_client(25)?
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    if resp.content_length().map(|l| l > 20 * 1024 * 1024).unwrap_or(false) {
        return Err("Файл слишком большой".into());
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() < 32 || bytes.len() > 20 * 1024 * 1024 {
        return Err("Файл слишком маленький".into());
    }
    let tmp = target.with_extension("part");
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    replace_file_with_retry(&tmp, target)
}

#[tauri::command]
async fn ensure_rules(app: AppHandle, force: bool) -> Result<Vec<String>, String> {
    let dir = rules_dir(&app)?;
    let items: [(&str, [&str; 2]); 3] = [
        (
            "geosite-ru.srs",
            [
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geosite-ru.srs",
            ],
        ),
        (
            "geoip-ru.srs",
            [
                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geoip-ru.srs",
            ],
        ),
        (
            "geosite-ads.srs",
            [
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-category-ads-all.srs",
            ],
        ),
    ];

    let mut present = Vec::new();
    for (name, urls) in items.iter() {
        let target = dir.join(name);
        let exists = target.exists() && target.metadata().map(|m| m.len() > 32).unwrap_or(false);
        if exists && !force {
            present.push(name.to_string());
            continue;
        }
        let mut ok = false;
        for url in urls.iter() {
            if download_to(url, &target).await.is_ok() {
                ok = true;
                break;
            }
        }
        if ok || exists {
            present.push(name.to_string());
        }
    }
    Ok(present)
}

#[tauri::command]
async fn clash(
    secret: String,
    method: String,
    path: String,
    body: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<(u16, String), String> {
    if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') || path.contains("..") {
        return Err("Недопустимый путь".into());
    }
    let m = match method.as_str() {
        "GET" => reqwest::Method::GET,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        _ => return Err("Недопустимый метод".into()),
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms.unwrap_or(8000).min(30_000)))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .request(m, format!("{CLASH_BASE}{path}"))
        .header("Authorization", format!("Bearer {secret}"));
    if let Some(b) = body {
        req = req.header("Content-Type", "application/json").body(b);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    Ok((status, text))
}

// ---------- ядро sing-box ----------

fn spawn_log_reader<R>(app: AppHandle, stream: R)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tauri::async_runtime::spawn(async move {
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(mut line)) = lines.next_line().await {
            if line.len() > 2000 {
                line.truncate(2000);
            }
            let _ = app.emit("core-log", line);
        }
    });
}

async fn kill_core(state: &CoreState) {
    let child = state.child.lock().ok().and_then(|mut g| g.take());
    if let Some(mut c) = child {
        let _ = tokio::time::timeout(Duration::from_secs(5), c.kill()).await;
    }
}

fn remove_config(app: &AppHandle) {
    if let Ok(dir) = data_dir(app) {
        let _ = std::fs::remove_file(dir.join("config.json"));
    }
}

fn core_exe(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(bin_dir(app)?.join(if cfg!(windows) { "sing-box.exe" } else { "sing-box" }))
}

#[tauri::command]
async fn core_start(
    app: AppHandle,
    state: State<'_, CoreState>,
    config: String,
) -> Result<(), String> {
    kill_core(&state).await;
    serde_json::from_str::<serde_json::Value>(&config).map_err(|e| format!("Конфиг повреждён: {e}"))?;

    let app_clone = app.clone();
    let exe = tokio::task::spawn_blocking(move || ensure_bundled_core(&app_clone))
        .await
        .map_err(|e| e.to_string())??;
    let data = data_dir(&app)?;
    let exe_dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();

    let cfg_path = data.join("config.json");
    let cfg_tmp = data.join(format!("config.json.{}.tmp", unique_suffix()));
    std::fs::write(&cfg_tmp, config).map_err(|e| e.to_string())?;
    replace_file_with_retry(&cfg_tmp, &cfg_path)?;

    let mut cmd = Command::new(&exe);
    cmd.arg("run")
        .arg("-c")
        .arg(plain_path(&cfg_path))
        .arg("-D")
        .arg(plain_path(&data))
        .current_dir(&exe_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd.spawn().map_err(|e| format!("Не удалось запустить ядро: {e}"))?;
    if let Some(out) = child.stdout.take() {
        spawn_log_reader(app.clone(), out);
    }
    if let Some(err) = child.stderr.take() {
        spawn_log_reader(app.clone(), err);
    }
    let pid = child.id();
    {
        let mut guard = state.child.lock().map_err(|e| e.to_string())?;
        *guard = Some(child);
    }

    let watcher_app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let state = watcher_app.state::<CoreState>();
            let exited = {
                let mut guard = match state.child.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                match guard.as_mut() {
                    None => return,
                    Some(child) => {
                        if child.id() != pid {
                            return;
                        }
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                *guard = None;
                                Some(status.code().unwrap_or(-1))
                            }
                            Ok(None) => None,
                            Err(_) => {
                                *guard = None;
                                Some(-1)
                            }
                        }
                    }
                }
            };
            if let Some(code) = exited {
                remove_config(&watcher_app);
                let _ = watcher_app.emit("core-exit", code);
                return;
            }
        }
    });

    Ok(())
}

#[tauri::command]
fn core_forget_config(app: AppHandle) {
    remove_config(&app);
}

#[tauri::command]
async fn core_stop(app: AppHandle, state: State<'_, CoreState>) -> Result<(), String> {
    kill_core(&state).await;
    remove_config(&app);
    Ok(())
}

#[tauri::command]
fn core_running(state: State<'_, CoreState>) -> bool {
    state.child.lock().map(|g| g.is_some()).unwrap_or(false)
}

fn kill_orphan_core(app: &AppHandle) {
    remove_config(app);
    #[cfg(windows)]
    if let Ok(exe) = core_exe(app) {
        if !exe.exists() {
            return;
        }
        let p = plain_path(&exe).replace('\'', "''");
        let script = format!(
            "Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" | Where-Object {{ $_.ExecutablePath -eq '{p}' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
        );
        if let Ok(mut child) = hidden_cmd("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .spawn()
        {
            for _ in 0..40 {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => std::thread::sleep(Duration::from_millis(150)),
                    Err(_) => break,
                }
            }
            let _ = child.kill();
        }
    }
}

// ---------- обновления (Portable самозамена exe) ----------

fn verify_signature(data: &[u8], sig_hex: &str) -> Result<(), String> {
    let key_bytes: [u8; 32] = hex_decode(UPDATE_PUBKEY_HEX)?
        .try_into()
        .map_err(|_| "ключ обновлений повреждён".to_string())?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|e| e.to_string())?;
    let sig_bytes = hex_decode(sig_hex)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "подпись повреждена".to_string())?;
    key.verify(data, &sig)
        .map_err(|_| "подпись не совпала: файл подменён или повреждён".to_string())
}

fn is_release_asset_url(url: &str) -> bool {
    let prefix = format!("https://api.github.com/repos/{UPDATE_REPO}/releases/assets/");
    match url.strip_prefix(&prefix) {
        Some(id) => !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

async fn fetch_asset(url: &str, token: &Option<String>, max: usize) -> Result<Vec<u8>, String> {
    let accept = Some("application/octet-stream".to_string());
    let resp = with_auth(http_client(300)?.get(url), url, token, &accept)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    if resp.content_length().map(|l| l as usize > max).unwrap_or(false) {
        return Err("Файл слишком большой".into());
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > max {
        return Err("Файл слишком большой".into());
    }
    Ok(bytes.to_vec())
}

fn encode_ps_base64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 3) << 4) | (b1 >> 4)] as char);
        out.push(if chunk.len() > 1 { TABLE[((b1 & 0xf) << 2) | (b2 >> 6)] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[b2 & 0x3f] as char } else { '=' });
    }
    out
}

#[tauri::command]
async fn install_update(
    app: AppHandle,
    state: State<'_, CoreState>,
    url: String,
    sig_url: String,
    token: Option<String>,
) -> Result<(), String> {
    if !is_release_asset_url(&url) || !is_release_asset_url(&sig_url) {
        return Err("Адрес обновления не из официального репозитория".into());
    }
    let sig = fetch_asset(&sig_url, &token, 4096).await?;
    let sig_hex = String::from_utf8(sig).map_err(|_| "подпись повреждена".to_string())?;
    let bytes = fetch_asset(&url, &token, 300 * 1024 * 1024).await?;
    if bytes.len() < 1_000_000 {
        return Err("Файл обновления выглядит повреждённым".into());
    }
    verify_signature(&bytes, &sig_hex)?;

    let dir = secure_dir("BrokeSec-upd")?;
    let new_exe = dir.join("BrokeSec-Portable.exe");
    write_new(&new_exe, &bytes)?;
    let again = std::fs::read(&new_exe).map_err(|e| e.to_string())?;
    verify_signature(&again, &sig_hex)?;

    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let pid = std::process::id();

    kill_core(&state).await;
    remove_config(&app);

    let src_str = plain_path(&new_exe).replace('\'', "''");
    let dst_str = plain_path(&current_exe).replace('\'', "''");
    let dir_str = plain_path(&dir).replace('\'', "''");
    let ps = format!(
        "Wait-Process -Id {pid} -Timeout 15 -ErrorAction SilentlyContinue; \
         for ($i=0; $i -lt 20; $i++) {{ try {{ Copy-Item -LiteralPath '{src_str}' -Destination '{dst_str}' -Force -ErrorAction Stop; break }} catch {{ Start-Sleep -Milliseconds 250 }} }}; \
         Start-Process -FilePath '{dst_str}'; \
         Remove-Item -LiteralPath '{dir_str}' -Recurse -Force -ErrorAction SilentlyContinue"
    );
    let encoded = encode_ps_base64(&ps);
    hidden_cmd("powershell")
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .spawn()
        .map_err(|e| format!("Не удалось запустить обновление: {e}"))?;

    app.exit(0);
    Ok(())
}

// ---------- автозапуск ----------

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn task_xml(exe: &str, user: &str) -> String {
    let exe = xml_escape(exe);
    let user = xml_escape(user);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>BrokeSec: запуск при входе в Windows</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId><Delay>PT10S</Delay></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{exe}</Command><Arguments>--autostart</Arguments></Exec>
  </Actions>
</Task>"#
    )
}

#[tauri::command]
fn get_autostart() -> bool {
    hidden_cmd("schtasks")
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[tauri::command]
fn set_autostart(enable: bool) -> Result<(), String> {
    if !enable {
        let _ = hidden_cmd("schtasks").args(["/Delete", "/TN", TASK_NAME, "/F"]).output();
        return if get_autostart() { Err("Не удалось удалить задание автозапуска".into()) } else { Ok(()) };
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    let xml = task_xml(&plain_path(&exe), &user);
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let sdir = secure_dir("BrokeSec-task")?;
    let file = sdir.join("task.xml");
    write_new(&file, &bytes)?;
    let out = hidden_cmd("schtasks")
        .args(["/Create", "/TN", TASK_NAME, "/XML", &plain_path(&file), "/F"])
        .output();
    let _ = std::fs::remove_dir_all(&sdir);
    let out = out.map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Планировщик отказал: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[tauri::command]
fn launched_by_autostart(flags: State<'_, Flags>) -> bool {
    flags.autostart_launch
}

// ---------- окно и трей ----------

#[tauri::command]
fn set_close_to_tray(flags: State<'_, Flags>, enable: bool) {
    flags.close_to_tray.store(enable, Ordering::Relaxed);
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn quit_app(app: &AppHandle) {
    let state = app.state::<CoreState>();
    tauri::async_runtime::block_on(kill_core(&state));
    remove_config(app);
    app.exit(0);
}

fn build_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let show = MenuItem::with_id(app, "show", "Открыть BrokeSec", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Выход (отключить VPN)", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("BrokeSec")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "quit" => quit_app(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn main() {
    let autostart_launch = std::env::args().any(|a| a == "--autostart");

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .manage(CoreState::default())
        .manage(Flags {
            close_to_tray: AtomicBool::new(true),
            tray_ok: AtomicBool::new(false),
            autostart_launch,
        })
        .invoke_handler(tauri::generate_handler![
            paths,
            store_read,
            store_write,
            nodes_cache_read,
            nodes_cache_write,
            reset_store,
            http_get,
            resolve_ipv4,
            send_telemetry,
            net_type,
            install_update,
            ensure_rules,
            core_start,
            core_stop,
            core_forget_config,
            core_running,
            clash,
            get_autostart,
            set_autostart,
            launched_by_autostart,
            set_close_to_tray
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let flags = app.state::<Flags>();
            match build_tray(app) {
                Ok(()) => flags.tray_ok.store(true, Ordering::Relaxed),
                Err(_) => flags.tray_ok.store(false, Ordering::Relaxed),
            }
            let hide = autostart_launch && flags.tray_ok.load(Ordering::Relaxed);
            if hide {
                if let Some(w) = handle.get_webview_window("main") {
                    let _ = w.hide();
                }
            } else {
                show_main(&handle);
            }

            // Фоновая подготовка ядра (не тормозит открытие окна)
            let bg = handle.clone();
            tauri::async_runtime::spawn_blocking(move || {
                kill_orphan_core(&bg);
                let _ = ensure_bundled_core(&bg);
                cleanup_update_dirs();
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let flags = window.app_handle().state::<Flags>();
                if flags.close_to_tray.load(Ordering::Relaxed) && flags.tray_ok.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("ошибка запуска BrokeSec");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<CoreState>();
            tauri::async_runtime::block_on(kill_core(&state));
            remove_config(app_handle);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_classification() {
        assert_eq!(classify_media("Native 802.11|Intel Wi-Fi 6"), "wifi");
        assert_eq!(classify_media("802.3|Realtek PCIe GbE"), "ethernet");
        assert_eq!(classify_media("Wireless WAN|Quectel LTE"), "cellular");
        assert_eq!(classify_media(""), "unknown");
    }

    #[test]
    fn signature_roundtrip() {
        let sig = "d543e94ecdcc648768bb02161a742d1c29c8c7742923b641253fe71f99c86f922a2da821844b3bb0a9a6eb64b07d081a9ee112206daf8e4f744adb74a0d8f40f";
        assert!(verify_signature(b"brokesec-test", sig).is_ok());
        assert!(verify_signature(b"brokesec-tesT", sig).is_err());
        assert!(verify_signature(b"brokesec-test", "00").is_err());
    }

    #[test]
    fn asset_url_allowlist() {
        let ok = format!("https://api.github.com/repos/{UPDATE_REPO}/releases/assets/12345");
        assert!(is_release_asset_url(&ok));
        assert!(!is_release_asset_url("https://api.github.com/repos/evil/x/releases/assets/1"));
        assert!(!is_release_asset_url(&format!("{ok}/../x")));
        assert!(!is_release_asset_url("https://evil.com/repos/karpik228/VPN-Windows/releases/assets/1"));
    }

    #[test]
    fn host_parsing() {
        assert_eq!(host_of("https://raw.githubusercontent.com/a/b").as_deref(), Some("raw.githubusercontent.com"));
        assert!(host_of("http://x.com/").is_none());
        assert!(host_of("https://user@evil.com/").is_none());
        assert!(host_of("https://evil.com:444/").is_none());
        assert!(token_allowed("https://api.github.com/repos/x"));
        assert!(!token_allowed("https://cdn.jsdelivr.net/gh/x"));
    }
}
