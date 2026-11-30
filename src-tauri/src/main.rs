// BrokeSec Desktop: оболочка Tauri вокруг ядра sing-box.
// Вся логика интерфейса, парсинг ключей и сборка конфига живут во фронтенде (src/app.js);
// Rust отвечает за процесс ядра, файлы, сеть и запросы к Clash API.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager, State};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};

const CLASH_BASE: &str = "http://127.0.0.1:19090";
const USER_AGENT: &str = "BrokeSec-Desktop/0.1";

#[derive(Default)]
struct CoreState {
    child: Mutex<Option<Child>>,
}

fn data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn rules_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = data_dir(app)?.join("rules");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn plain_path(p: &std::path::Path) -> String {
    // Убираем префикс \\?\ который Windows добавляет к длинным путям
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").map(|x| x.to_string()).unwrap_or(s)
}

#[tauri::command]
fn paths(app: AppHandle) -> Result<serde_json::Value, String> {
    let data = data_dir(&app)?;
    let rules = rules_dir(&app)?;
    Ok(serde_json::json!({
        "data": plain_path(&data),
        "rules": plain_path(&rules),
    }))
}

#[tauri::command]
fn store_read(app: AppHandle) -> Result<String, String> {
    let file = data_dir(&app)?.join("store.json");
    if !file.exists() {
        return Ok(String::new());
    }
    std::fs::read_to_string(file).map_err(|e| e.to_string())
}

#[tauri::command]
fn store_write(app: AppHandle, json: String) -> Result<(), String> {
    let dir = data_dir(&app)?;
    let tmp = dir.join("store.json.tmp");
    let target = dir.join("store.json");
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &target).map_err(|e| e.to_string())
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| e.to_string())
}

fn with_auth(
    req: reqwest::RequestBuilder,
    token: &Option<String>,
    accept: &Option<String>,
) -> reqwest::RequestBuilder {
    let mut req = req;
    if let Some(t) = token {
        if !t.trim().is_empty() {
            req = req.header("Authorization", format!("Bearer {}", t.trim()));
        }
    }
    if let Some(a) = accept {
        req = req.header("Accept", a.as_str());
    }
    req
}

#[tauri::command]
async fn http_get(
    url: String,
    token: Option<String>,
    accept: Option<String>,
) -> Result<String, String> {
    let resp = with_auth(http_client()?.get(&url), &token, &accept)
        .send()
        .await
        .map_err(|e| format!("{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    // Ограничиваем размер ответа, чтобы огромная подписка не съела память
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > 40 * 1024 * 1024 {
        return Err("Ответ слишком большой".into());
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Скачивает установщик новой версии, останавливает ядро, запускает установщик и закрывает приложение.
#[tauri::command]
async fn install_update(
    app: AppHandle,
    state: State<'_, CoreState>,
    url: String,
    token: Option<String>,
) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;
    let accept = Some("application/octet-stream".to_string());
    let resp = with_auth(client.get(&url), &token, &accept)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() < 1_000_000 || bytes.len() > 300 * 1024 * 1024 {
        return Err("Файл обновления выглядит повреждённым".into());
    }
    let path = std::env::temp_dir().join("BrokeSec-update-setup.exe");
    std::fs::write(&path, &bytes).map_err(|e| e.to_string())?;
    kill_core(&state);
    std::process::Command::new(&path)
        .spawn()
        .map_err(|e| format!("Не удалось запустить установщик: {e}"))?;
    app.exit(0);
    Ok(())
}

async fn download_to(url: &str, target: &std::path::Path) -> Result<(), String> {
    let resp = http_client()?
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() < 32 {
        return Err("Файл слишком маленький".into());
    }
    let tmp = target.with_extension("part");
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, target).map_err(|e| e.to_string())
}

/// Скачивает базы маршрутизации РФ, если их ещё нет (или force = true).
/// Возвращает список имён файлов, которые есть после операции.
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

fn spawn_log_reader<R>(app: AppHandle, stream: R)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tauri::async_runtime::spawn(async move {
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let _ = app.emit("core-log", line);
        }
    });
}

fn kill_core(state: &CoreState) {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.start_kill();
        }
        *guard = None;
    }
}

#[tauri::command]
async fn core_start(
    app: AppHandle,
    state: State<'_, CoreState>,
    config: String,
) -> Result<(), String> {
    kill_core(&state);

    let data = data_dir(&app)?;
    let cfg_path = data.join("config.json");
    std::fs::write(&cfg_path, config).map_err(|e| e.to_string())?;

    let bin_dir = app
        .path()
        .resource_dir()
        .map_err(|e| e.to_string())?
        .join("bin");
    let exe_name = if cfg!(windows) { "sing-box.exe" } else { "sing-box" };
    let exe = bin_dir.join(exe_name);
    if !exe.exists() {
        return Err(format!("Не найдено ядро: {}", plain_path(&exe)));
    }

    let mut cmd = Command::new(&exe);
    cmd.arg("run")
        .arg("-c")
        .arg(plain_path(&cfg_path))
        .arg("-D")
        .arg(plain_path(&data))
        .current_dir(&bin_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd.spawn().map_err(|e| format!("Не удалось запустить ядро: {e}"))?;
    if let Some(out) = child.stdout.take() {
        spawn_log_reader(app.clone(), out);
    }
    if let Some(err) = child.stderr.take() {
        spawn_log_reader(app.clone(), err);
    }
    {
        let mut guard = state.child.lock().map_err(|e| e.to_string())?;
        *guard = Some(child);
    }

    // Следим за процессом: если ядро упало, сообщаем интерфейсу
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
                    Some(child) => match child.try_wait() {
                        Ok(Some(status)) => {
                            *guard = None;
                            Some(status.code().unwrap_or(-1))
                        }
                        Ok(None) => None,
                        Err(_) => {
                            *guard = None;
                            Some(-1)
                        }
                    },
                }
            };
            if let Some(code) = exited {
                let _ = watcher_app.emit("core-exit", code);
                return;
            }
        }
    });

    Ok(())
}

#[tauri::command]
fn core_stop(state: State<'_, CoreState>) {
    kill_core(&state);
}

#[tauri::command]
fn core_running(state: State<'_, CoreState>) -> bool {
    state.child.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Запросы к Clash API ядра. Идут напрямую и без системного прокси.
#[tauri::command]
async fn clash(
    secret: String,
    method: String,
    path: String,
    body: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<(u16, String), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(timeout_ms.unwrap_or(8000)))
        .build()
        .map_err(|e| e.to_string())?;
    let m = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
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

fn main() {
    tauri::Builder::default()
        .manage(CoreState::default())
        .invoke_handler(tauri::generate_handler![
            paths,
            store_read,
            store_write,
            http_get,
            install_update,
            ensure_rules,
            core_start,
            core_stop,
            core_running,
            clash
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                let state = window.app_handle().state::<CoreState>();
                kill_core(&state);
            }
        })
        .run(tauri::generate_context!())
        .expect("ошибка запуска BrokeSec");
}
