use crate::wine;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct InjectionConfig {
    pub pid: u32,
    pub dll_path: PathBuf,
    pub method: InjectionMethod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectionMethod {
    Standard,
    LoadLibrary,
    ManualMap,
}

impl InjectionMethod {
    pub fn label(&self) -> &'static str {
        match self {
            InjectionMethod::Standard => "Standard Inject",
            InjectionMethod::LoadLibrary => "LoadLibrary (CreateRemoteThread)",
            InjectionMethod::ManualMap => "Manual Map (native stub)",
        }
    }
    pub fn short(&self) -> &'static str {
        match self {
            InjectionMethod::Standard => "Standard",
            InjectionMethod::LoadLibrary => "LoadLibrary",
            InjectionMethod::ManualMap => "Manual Map",
        }
    }
    pub const ALL: [InjectionMethod; 3] = [
        InjectionMethod::Standard,
        InjectionMethod::LoadLibrary,
        InjectionMethod::ManualMap,
    ];
}

#[derive(Clone, Debug)]
pub struct InjectionResult {
    pub ok: bool,
    pub message: String,
    pub log: String,
}

pub fn inject(cfg: &InjectionConfig) -> InjectionResult {
    let mut log = String::new();
    log.push_str(&format!("[*] Target PID: {}\n", cfg.pid));
    log.push_str(&format!("[*] DLL: {}\n", cfg.dll_path.display()));
    log.push_str(&format!("[*] Method: {}\n", cfg.method.label()));

    if !cfg.dll_path.exists() {
        return fail(log, "DLL file does not exist");
    }
    if !cfg.dll_path.is_file() {
        return fail(log, "DLL path is not a file");
    }

    let ext = cfg.dll_path.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
    if ext != "dll" {
        log.push_str("[!] Warning: file does not have .dll extension, continuing anyway\n");
    }

    let ctx = match wine::detect_context(cfg.pid) {
        Some(c) => c,
        None => return fail(log, "Could not detect Wine/Proton prefix for this process. Is it a Wine/Proton process?"),
    };

    log.push_str(&format!("[*] {}\n", ctx.display));
    log.push_str(&format!("[*] Wine binary: {}\n", ctx.wine_bin));
    log.push_str(&format!("[*] WINEPREFIX: {}\n", ctx.prefix));

    let helper = match ensure_helper() {
        Ok(p) => p,
        Err(e) => return fail(log, &format!("Failed to prepare helper: {}", e)),
    };
    log.push_str(&format!("[*] Helper: {}\n", helper.display()));

    let win_dll = wine::to_windows_path(&cfg.dll_path);
    log.push_str(&format!("[*] Windows path: {}\n", win_dll));

    // Build command
    let mut cmd = Command::new(&ctx.wine_bin);
    // clear env to avoid leaking our own, then re-add the process env we captured + essentials
    cmd.env_clear();
    // keep a few safe basics from our own env
    for k in ["HOME", "USER", "LOGNAME", "LANG", "PATH", "TMPDIR", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Ok(v) = std::env::var(k) { cmd.env(k, v); }
    }
    // overlay captured wine/proton env (takes precedence)
    for (k, v) in &ctx.env {
        cmd.env(k, v);
    }
    // force the right prefix
    cmd.env("WINEPREFIX", &ctx.prefix);

    let method_flag = match cfg.method {
        InjectionMethod::Standard => "standard",
        InjectionMethod::LoadLibrary => "loadlib",
        InjectionMethod::ManualMap => "manualmap",
    };

    // wine <helper.exe> <pid> <method> <dll_path>
    cmd.arg(helper.as_os_str());
    cmd.arg(cfg.pid.to_string());
    cmd.arg(method_flag);
    cmd.arg(&win_dll);

    log.push_str(&format!("[*] Running: {:?} <helper> {} {} {}\n", ctx.wine_bin, cfg.pid, method_flag, win_dll));

    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => return fail(log, &format!("Failed to launch helper via wine: {}", e)),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !stdout.trim().is_empty() {
        log.push_str("\n--- helper stdout ---\n");
        log.push_str(&stdout);
        if !stdout.ends_with('\n') { log.push('\n'); }
    }
    if !stderr.trim().is_empty() {
        log.push_str("\n--- helper stderr ---\n");
        log.push_str(&stderr);
        if !stderr.ends_with('\n') { log.push('\n'); }
    }

    let code = output.status.code().unwrap_or(-1);
    log.push_str(&format!("[*] Helper exit code: {}\n", code));

    if output.status.success() {
        log.push_str("[+] Injection reported success.\n");
        InjectionResult { ok: true, message: "DLL injected successfully.".to_string(), log }
    } else {
        let msg = extract_error(&stdout, &stderr).unwrap_or_else(|| format!("Helper failed (exit code {})", code));
        InjectionResult { ok: false, message: msg, log }
    }
}

fn fail(mut log: String, msg: &str) -> InjectionResult {
    log.push_str(&format!("[-] {}\n", msg));
    InjectionResult { ok: false, message: msg.to_string(), log }
}

fn extract_error(stdout: &str, stderr: &str) -> Option<String> {
    for line in stdout.lines().chain(stderr.lines()) {
        let l = line.trim();
        if l.starts_with("ERROR:") || l.starts_with("[-]") {
            return Some(l.trim_start_matches("ERROR:").trim_start_matches("[-]").trim().to_string());
        }
    }
    None
}

fn ensure_helper() -> io::Result<PathBuf> {
    // Allow override for custom/32-bit helper
    if let Ok(p) = std::env::var("VINJECT_HELPER") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("VINJECT_HELPER points to missing file: {}", pb.display())));
    }

    // The helper binary is embedded at compile time.
    static HELPER_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vinject-helper.exe"));
    let dir = cache_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join("vinject-helper.exe");

    // Write if missing or size differs
    let needs_write = match fs::metadata(&path) {
        Ok(m) => m.len() != HELPER_BYTES.len() as u64,
        Err(_) => true,
    };
    if needs_write {
        let tmp = dir.join(format!("vinject-helper.exe.tmp.{}", std::process::id()));
        fs::write(&tmp, HELPER_BYTES)?;
        fs::rename(&tmp, &path)?;
    }
    Ok(path)
}

fn cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        return PathBuf::from(xdg).join("vinject");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".cache").join("vinject");
    }
    PathBuf::from("/tmp/vinject")
}

pub fn log_dir() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| cache_dir());
    base.join("vinject").join("logs")
}

pub fn write_log(content: &str) -> Option<PathBuf> {
    let dir = log_dir();
    if fs::create_dir_all(&dir).is_err() { return None; }
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let path = dir.join(format!("inject-{}.log", ts));
    fs::write(&path, content).ok()?;
    Some(path)
}
