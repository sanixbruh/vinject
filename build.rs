use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=helper/main.c");
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let out_exe = out_dir.join("vinject-helper.exe");
    let src = PathBuf::from("helper/main.c");

    // Try to compile a 64-bit helper. Most Proton/Wine games today are 64-bit.
    // We also try to build a 32-bit helper if the toolchain exists and embed the 64-bit one as default.
    // The runtime picks the same helper; for 32-bit targets the user should run a 32-bit build (see README).
    let compiler = find_compiler(&["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-cc"]);
    if let Some(cc) = compiler {
        let status = Command::new(&cc)
            .args([
                "-O2",
                "-s",
                "-municode",
                "-DUNICODE",
                "-D_UNICODE",
                "-static",
                "-o",
            ])
            .arg(&out_exe)
            .arg(&src)
            .status();

        match status {
            Ok(s) if s.success() => {
                eprintln!("vinject: built helper with {} -> {}", cc, out_exe.display());
                // also build 32-bit helper alongside for convenience (not embedded, but shipped in assets by packagers)
                build_32bit(&out_dir, &src);
                return;
            }
            Ok(s) => {
                eprintln!("vinject: {} failed with status {}", cc, s);
            }
            Err(e) => {
                eprintln!("vinject: failed to run {}: {}", cc, e);
            }
        }
    } else {
        eprintln!("vinject: no mingw-w64 compiler found, will use prebuilt helper if present");
    }

    // Fallback: look for a prebuilt helper in helper/prebuilt/
    let prebuilt = PathBuf::from("helper/prebuilt/vinject-helper64.exe");
    if prebuilt.exists() {
        fs::copy(&prebuilt, &out_exe).expect("failed to copy prebuilt helper");
        eprintln!("vinject: using prebuilt helper {}", prebuilt.display());
        return;
    }

    // Last resort: create a tiny placeholder so include_bytes! compiles, but runtime will fail clearly.
    // Better to fail the build with a clear message.
    panic!(
        "Could not build the Windows helper.\n\
         Install mingw-w64 (e.g. `sudo pacman -S mingw-w64-gcc` or `sudo apt install mingw-w64`)\n\
         or place a prebuilt helper at helper/prebuilt/vinject-helper64.exe"
    );
}

fn find_compiler(candidates: &[&str]) -> Option<String> {
    for c in candidates {
        if Command::new(c).arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
            return Some(c.to_string());
        }
    }
    None
}

fn build_32bit(out_dir: &PathBuf, src: &PathBuf) {
    let Some(cc) = find_compiler(&["i686-w64-mingw32-gcc", "i686-w64-mingw32-cc"]) else {
        eprintln!("vinject: no 32-bit mingw compiler found, skipping 32-bit helper");
        return;
    };
    let out = out_dir.join("vinject-helper32.exe");
    let status = Command::new(&cc)
        .args(["-O2", "-s", "-municode", "-DUNICODE", "-D_UNICODE", "-static", "-o"])
        .arg(&out)
        .arg(src)
        .status();
    match status {
        Ok(s) if s.success() => eprintln!("vinject: built 32-bit helper -> {}", out.display()),
        Ok(s) => eprintln!("vinject: 32-bit helper build failed: {}", s),
        Err(e) => eprintln!("vinject: failed to run {}: {}", cc, e),
    }
}
