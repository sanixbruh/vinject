use std::fs;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub is_wine: bool,
}

pub fn list_processes() -> Vec<ProcessInfo> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let base = PathBuf::from("/proc").join(pid.to_string());

        let cmdline = fs::read(base.join("cmdline"))
            .unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline)
            .replace('\0', " ")
            .trim()
            .to_string();

        let exe = fs::read_link(base.join("exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let comm = fs::read_to_string(base.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();

        // Determine display name & whether it's a wine process
        let is_wine = is_wine_process(&exe, &cmdline, &comm);
        let name = friendly_name(&exe, &cmdline, &comm);

        if name.is_empty() {
            continue;
        }

        out.push(ProcessInfo {
            pid,
            name,
            exe,
            cmdline,
            is_wine,
        });
    }

    // Wine processes first, then by name
    out.sort_by(|a, b| {
        b.is_wine
            .cmp(&a.is_wine)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

fn is_wine_process(exe: &str, cmdline: &str, comm: &str) -> bool {
    let exe_l = exe.to_lowercase();
    let cmd_l = cmdline.to_lowercase();
    let comm_l = comm.to_lowercase();

    // Direct wine binaries
    if exe_l.contains("/wine") || exe_l.contains("wine64") || exe_l.contains("wine-preloader") {
        return true;
    }
    if comm_l == "wineserver" || comm_l.starts_with("wine") {
        // wineserver itself is not a target, but mark as wine-related; filtered later by .exe
        return true;
    }
    // Windows exe running under wine/proton: cmdline usually contains .exe path
    // and the exe is a wine-preloader or the mapped binary looks like windows
    if cmd_l.ends_with(".exe") || cmd_l.contains(".exe ") {
        // verify it's actually under wine by checking exe path or env
        if exe_l.contains("wine") || exe_l.contains("proton") || exe_l.contains("pressure-vessel") {
            return true;
        }
        // Heuristic: if comm ends with .exe it's a wine-mapped process
        if comm_l.ends_with(".exe") {
            return true;
        }
    }
    // Proton helper processes
    if exe_l.contains("proton") || exe_l.contains("pressure-vessel") {
        return true;
    }
    false
}

fn friendly_name(exe: &str, cmdline: &str, comm: &str) -> String {
    // Prefer the windows exe name from cmdline
    let cmd = cmdline.trim();
    if !cmd.is_empty() {
        // take first token
        let first = cmd.split_whitespace().next().unwrap_or(cmd);
        // if it's a windows path or ends with .exe, extract basename
        let normalized = first.replace('\\', "/");
        let base = normalized.rsplit('/').next().unwrap_or(&normalized);
        if base.to_lowercase().ends_with(".exe") {
            return base.to_string();
        }
        // sometimes cmdline is like "C:\game\game.exe -arg"
        if let Some(pos) = cmd.to_lowercase().find(".exe") {
            let upto = &cmd[..pos + 4];
            let normalized = upto.replace('\\', "/");
            let base = normalized.rsplit('/').next().unwrap_or(&normalized).trim();
            // trim possible leading quote
            let base = base.trim_start_matches('"').trim_start_matches('\'');
            if !base.is_empty() {
                return base.to_string();
            }
        }
    }

    // Fallback to comm
    if !comm.is_empty() && comm != "?" {
        return comm.to_string();
    }

    // Fallback to exe basename
    if !exe.is_empty() {
        return exe.rsplit('/').next().unwrap_or(exe).to_string();
    }

    String::new()
}

pub fn is_windows_target(p: &ProcessInfo) -> bool {
    // filter out wineserver/services we usually don't want to inject into
    let n = p.name.to_lowercase();
    if n == "wineserver" || n == "services.exe" || n == "plugplay.exe"
        || n == "svchost.exe" || n == "rpcss.exe" || n == "explorer.exe"
        || n == "conhost.exe" || n == "winedevice.exe" || n == "tabtip.exe"
        || n == "start.exe" || n == "wineboot.exe" {
        return false;
    }
    // must look like a windows process
    n.ends_with(".exe") || p.cmdline.to_lowercase().contains(".exe")
}
