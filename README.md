# vinject

A clean, native Linux GUI for injecting DLLs into Windows processes running under **Wine** or **Proton** (Steam).

Inspired by the workflow of Extreme Injector, but built for Linux/Wine: no Windows injector EXE required on the host side except a tiny bundled helper that runs *inside* the same Wine prefix as the target.

![vinject](assets/screenshot-placeholder.png)

## Features

- **Process picker** — lists running Wine/Proton `.exe` processes, with filter and auto-refresh.
- **Injection methods**
  - **Standard Inject** — recommended default: tries LdrLoadDll first, then falls back to LoadLibraryW.
  - **LoadLibrary (CreateRemoteThread + LoadLibraryW)** — classic, most compatible.
  - **Manual Map (LdrLoadDll / NT loader path)** — uses `LdrLoadDll` inside the target; falls back to LoadLibrary. More resilient against simple LoadLibrary hooks.
- **Multi-DLL queue** — add several DLLs and inject them in order.
- **Wine/Proton aware** — auto-detects `WINEPREFIX`, Proton compat data, and the right `wine` binary from the target process environment.
- **Logging** — in-app log + saved logs under `~/.local/share/vinject/logs/`.
- **No root required** — run as the same user that runs the game.
- **Native UI** — Rust + egui, dark polished interface.

## How it works

1. Reads `/proc/<pid>/environ` of the target to discover `WINEPREFIX` / Proton variables.
2. Resolves the matching `wine` binary (Proton's bundled wine when applicable).
3. Runs a small Windows helper (`vinject-helper.exe`) inside that Wine prefix.
4. The helper opens the target process and calls `LoadLibraryW` (or `LdrLoadDll`) via `CreateRemoteThread`.

Because the helper runs inside the *same* Wine prefix, Windows-side APIs see the correct process list and paths.

## Requirements

- Linux x86_64
- A running Wine/Proton target process (same user)
- For building from source: Rust toolchain + `mingw-w64-gcc` (to compile the Windows helper)

### Arch Linux (build deps)
```bash
sudo pacman -S rust mingw-w64-gcc
```

### Debian/Ubuntu (build deps)
```bash
sudo apt install cargo rustc mingw-w64
```

## Build from source

```bash
git clone <this-repo>
cd vinject
cargo build --release
./target/release/vinject
```

The Windows helper is compiled automatically by `build.rs` (cross-compiled with mingw-w64) and embedded into the binary.

## Usage

1. Start your Windows game/app under Wine or Proton.
2. Launch `vinject`.
3. Click **Refresh** and select the target `.exe`.
4. Click **+ Add DLL** and pick your DLL(s).
5. Choose a method and press **Inject**.

### 32-bit targets

The embedded helper is 64-bit. For a 32-bit Wine prefix/process, build a 32-bit helper and place it where vinject can use it:

```bash
i686-w64-mingw32-gcc -O2 -s -municode -static -o vinject-helper32.exe helper/main.c
```

Then run vinject with `VINJECT_HELPER=/path/to/vinject-helper32.exe` (see below).

### Environment overrides

- `VINJECT_HELPER` — path to a custom helper `.exe` to use instead of the embedded one.
- `WINE` / `WINEPREFIX` — not required; vinject auto-detects from the target process. Overrides are respected by Wine itself if you set them.

## Packaging

Scripts are provided under `packaging/`:

```bash
./packaging/build-deb.sh      # builds .deb (requires dpkg-deb)
./packaging/build-rpm.sh      # builds .rpm (requires rpmbuild)
./packaging/build-appimage.sh # builds .AppImage (requires appimagetool)
./packaging/build-all.sh      # builds everything available
```

Artifacts are placed in `dist/`.

## Notes & limitations

- **Architecture must match**: inject a 64-bit DLL into a 64-bit process, 32-bit into 32-bit.
- **Anti-cheat**: games with EAC/BattlEye/etc. may block injection or ban accounts. Use at your own risk.
- **"Manual Map"** in vinject uses the NT loader (`LdrLoadDll`) rather than a full PE manual-mapper. A true manual map is fragile across Wine versions; LdrLoadDll is the pragmatic, reliable choice for Wine/Proton.
- **Proton**: works with Steam Proton/Proton-GE. vinject detects the compat data path and uses the Proton wine binary.

## License

MIT
