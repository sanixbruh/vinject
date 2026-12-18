use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct WineContext {
    pub wine_bin: String,
    pub prefix: String,
    pub env: Vec<(String, String)>,
    pub is_proton: bool,
    pub display: String,
}

pub fn detect_context(pid: u32) -> Option<WineContext> {
    let environ = read_environ(pid)?;
    let prefix = environ
        .get("WINEPREFIX")
        .cloned()
        .or_else(|| environ.get("STEAM_COMPAT_DATA_PATH").map(|p| format!("{}/pfx", p)))?;

    let is_proton = environ.contains_key("STEAM_COMPAT_DATA_PATH")
        || environ.get("WINELOADER").map(|v| v.to_lowercase().contains("proton")).unwrap_or(false)
        || environ.values().any(|v| v.to_lowercase().contains("/proton"));

    let wine_bin = resolve_wine_bin(pid, &environ, is_proton);

    // collect useful env vars to preserve
    let keep = vec![
        "WINEPREFIX", "WINEESYNC", "WINEFSYNC", "WINEDEBUG",
        "WINEDLLOVERRIDES", "STEAM_COMPAT_DATA_PATH", "STEAM_COMPAT_CLIENT_INSTALL_PATH",
        "PROTON_EAC_RUNTIME", "PROTON_BATTLEYE_RUNTIME", "PROTON_NO_ESYNC", "PROTON_NO_FSYNC",
        "LD_LIBRARY_PATH", "PATH", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
        "DXVK_HUD", "VK_ICD_FILENAMES", "PRESSURE_VESSEL_RUNTIME",
    ];
    // Also keep any WINE* / PROTON* / STEAM_* vars
    let mut env: Vec<(String, String)> = Vec::new();
    for (k, v) in &environ {
        if keep.iter().any(|x| x == &k.as_str())
            || k.starts_with("WINE")
            || k.starts_with("PROTON")
            || k.starts_with("STEAM_")
            || k.starts_with("DXVK")
        {
            env.push((k.clone(), v.clone()));
        }
    }
    // dedupe
    env.sort_by(|a, b| a.0.cmp(&b.0));
    env.dedup_by(|a, b| a.0 == b.0);

    // ensure WINEPREFIX is set
    if !env.iter().any(|(k, _)| k == "WINEPREFIX") {
        env.push(("WINEPREFIX".into(), prefix.clone()));
    }

    let display = if is_proton {
        format!("Proton prefix: {}", shorten_home(&prefix))
    } else {
        format!("Wine prefix: {}", shorten_home(&prefix))
    };

    Some(WineContext {
        wine_bin,
        prefix,
        env,
        is_proton,
        display,
    })
}

fn read_environ(pid: u32) -> Option<HashMap<String, String>> {
    let data = fs::read(format!("/proc/{}/environ", pid)).ok()?;
    let mut map = HashMap::new();
    for entry in data.split(|b| *b == 0) {
        if entry.is_empty() { continue; }
        let s = String::from_utf8_lossy(entry);
        if let Some((k, v)) = s.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    Some(map)
}

fn resolve_wine_bin(_pid: u32, environ: &HashMap<String, String>, is_proton: bool) -> String {
    // Prefer the actual wine loader used by this session
    if let Some(loader) = environ.get("WINELOADER") {
        if Path::new(loader).exists() {
            return loader.clone();
        }
    }

    // Proton: try to find wine binary inside the compat tool
    if is_proton {
        // STEAM_COMPAT_DATA_PATH is usually <...>/compatdata/<appid>
        // The tool is nearby in steamapps/common/Proton*/files/bin/wine
        if let Some(compat) = environ.get("STEAM_COMPAT_DATA_PATH") {
            // Walk up to find steam root and look for the proton install referenced by env
            // Also check STEAM_COMPAT_TOOL_PATHS
            if let Some(tool_paths) = environ.get("STEAM_COMPAT_TOOL_PATHS") {
                for p in tool_paths.split(':') {
                    let candidate = format!("{}/dist/bin/wine", p);
                    if Path::new(&candidate).exists() { return candidate; }
                    let candidate = format!("{}/files/bin/wine", p);
                    if Path::new(&candidate).exists() { return candidate; }
                }
            }
            // fallback: search common proton locations
            let steam_roots = [
                dirs_home().map(|h| format!("{}/.steam/steam/steamapps/common", h)),
                dirs_home().map(|h| format!("{}/.local/share/Steam/steamapps/common", h)),
            ];
            for root in steam_roots.into_iter().flatten() {
                if let Ok(entries) = fs::read_dir(&root) {
                    let mut candidates: Vec<_> = entries.flatten()
                        .filter(|e| e.file_name().to_string_lossy().to_lowercase().contains("proton"))
                        .collect();
                    candidates.sort_by_key(|e| e.file_name());
                    for e in candidates.into_iter().rev() {
                        let p = e.path();
                        let c1 = p.join("dist/bin/wine");
                        if c1.exists() { return c1.to_string_lossy().to_string(); }
                        let c2 = p.join("files/bin/wine");
                        if c2.exists() { return c2.to_string_lossy().to_string(); }
                    }
                }
            }
            let _ = compat;
        }
    }

    // System wine
    for candidate in ["wine64", "wine"] {
        if let Ok(out) = std::process::Command::new("which").arg(candidate).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() { return s; }
            }
        }
    }

    "wine".to_string()
}

fn dirs_home() -> Option<String> {
    std::env::var("HOME").ok()
}

fn shorten_home(p: &str) -> String {
    if let Some(home) = dirs_home() {
        if let Some(rest) = p.strip_prefix(&home) {
            return format!("~{}", rest);
        }
    }
    p.to_string()
}

pub fn to_windows_path(linux_path: &Path) -> String {
    // Wine maps / to Z:\, so /home/foo/bar.dll -> Z:\home\foo\bar.dll
    let s = linux_path.to_string_lossy();
    format!("Z:{}", s.replace('/', "\\"))
}
