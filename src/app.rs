use crate::injector::{self, InjectionMethod};
use crate::process::{self, ProcessInfo};
use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, Vec2};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Serialize, Deserialize, Default)]
struct PersistedState {
    recent_dlls: Vec<String>,
    last_method: Option<String>,
    auto_refresh: bool,
}

pub struct VinjectApp {
    processes: Vec<ProcessInfo>,
    filtered: Vec<usize>,
    process_filter: String,
    show_only_windows: bool,
    selected_pid: Option<u32>,
    selected_dlls: Vec<PathBuf>,
    dll_input: String,
    method: InjectionMethod,
    log: String,
    status: Status,
    last_refresh: Instant,
    auto_refresh: bool,
    busy: Arc<Mutex<bool>>,
    inject_result: Arc<Mutex<Option<injector::InjectionResult>>>,
    show_about: bool,
    confirm_inject: bool,
}

#[derive(Clone)]
enum Status {
    Idle,
    Working(String),
    Ok(String),
    Err(String),
}

impl Default for Status {
    fn default() -> Self { Status::Idle }
}

impl VinjectApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);

        let persisted = load_state();
        let method = match persisted.last_method.as_deref() {
            Some("manualmap") => InjectionMethod::ManualMap,
            Some("loadlib") | Some("loadlibrary") => InjectionMethod::LoadLibrary,
            _ => InjectionMethod::Standard,
        };
        let recent_dlls: Vec<PathBuf> = persisted
            .recent_dlls
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .take(10)
            .collect();

        let mut app = Self {
            processes: Vec::new(),
            filtered: Vec::new(),
            process_filter: String::new(),
            show_only_windows: true,
            selected_pid: None,
            selected_dlls: recent_dlls,
            dll_input: String::new(),
            method,
            log: welcome_log(),
            status: Status::Idle,
            last_refresh: Instant::now() - Duration::from_secs(10),
            auto_refresh: persisted.auto_refresh,
            busy: Arc::new(Mutex::new(false)),
            inject_result: Arc::new(Mutex::new(None)),
            show_about: false,
            confirm_inject: false,
        };
        app.refresh_processes();
        app
    }

    fn refresh_processes(&mut self) {
        self.processes = process::list_processes();
        self.apply_filter();
        self.last_refresh = Instant::now();
    }

    fn apply_filter(&mut self) {
        let q = self.process_filter.to_lowercase();
        self.filtered = self
            .processes
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                if self.show_only_windows && !process::is_windows_target(p) {
                    // But also keep things that look like wine targets
                    if !p.is_wine { return false; }
                    // hide obvious system wine helpers
                    let n = p.name.to_lowercase();
                    if n == "wineserver" || n == "services.exe" || n == "plugplay.exe"
                        || n == "winedevice.exe" || n == "explorer.exe" || n == "rpcss.exe"
                        || n == "svchost.exe" || n == "conhost.exe" || n == "tabtip.exe"
                        || n == "start.exe" || n == "wineboot.exe" || n == "wine64-preloader"
                        || n == "wine-preloader" {
                        return false;
                    }
                    // keep .exe
                    if !n.ends_with(".exe") { return false; }
                }
                if q.is_empty() { return true; }
                p.name.to_lowercase().contains(&q)
                    || p.pid.to_string().contains(&q)
                    || p.cmdline.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        // Drop selection if it disappeared
        if let Some(pid) = self.selected_pid {
            if !self.processes.iter().any(|p| p.pid == pid) {
                self.selected_pid = None;
            }
        }
    }

    fn selected_process(&self) -> Option<&ProcessInfo> {
        let pid = self.selected_pid?;
        self.processes.iter().find(|p| p.pid == pid)
    }

    fn push_log(&mut self, line: &str) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.log.push_str(&format!("[{}] {}\n", ts, line));
    }

    fn persist(&self) {
        let state = PersistedState {
            recent_dlls: self.selected_dlls.iter().map(|p| p.to_string_lossy().to_string()).collect(),
            last_method: Some(match self.method {
                InjectionMethod::Standard => "standard".to_string(),
                InjectionMethod::LoadLibrary => "loadlib".to_string(),
                InjectionMethod::ManualMap => "manualmap".to_string(),
            }),
            auto_refresh: self.auto_refresh,
        };
        save_state(&state);
    }

    fn start_injection(&mut self) {
        if *self.busy.lock().unwrap() {
            return;
        }
        let Some(pid) = self.selected_pid else {
            self.status = Status::Err("No target process selected.".into());
            return;
        };
        if self.selected_dlls.is_empty() {
            self.status = Status::Err("No DLL selected.".into());
            return;
        }

        let dlls = self.selected_dlls.clone();
        let method = self.method;
        let proc_name = self.selected_process().map(|p| p.name.clone()).unwrap_or_else(|| pid.to_string());

        self.push_log(&format!("Starting injection into {} (PID {}) — {} DLL(s), method: {}", proc_name, pid, dlls.len(), method.label()));
        self.status = Status::Working("Injecting…".into());
        *self.busy.lock().unwrap() = true;
        let busy = self.busy.clone();
        let result_slot = self.inject_result.clone();

        thread::spawn(move || {
            let mut combined_log = String::new();
            let mut all_ok = true;
            let mut messages = Vec::new();
            for (i, dll) in dlls.iter().enumerate() {
                combined_log.push_str(&format!("===== DLL {}/{}: {} =====\n", i + 1, dlls.len(), dll.display()));
                let cfg = injector::InjectionConfig {
                    pid,
                    dll_path: dll.clone(),
                    method,
                };
                let r = injector::inject(&cfg);
                combined_log.push_str(&r.log);
                combined_log.push('\n');
                if r.ok {
                    messages.push(format!("OK: {}", dll.file_name().unwrap_or_default().to_string_lossy()));
                } else {
                    all_ok = false;
                    messages.push(format!("FAIL: {} — {}", dll.file_name().unwrap_or_default().to_string_lossy(), r.message));
                }
            }
            let _ = injector::write_log(&combined_log);
            let summary = if all_ok {
                format!("Injected {}/{} DLL(s) successfully.", dlls.len(), dlls.len())
            } else {
                format!("Finished with errors. {}", messages.join(" | "))
            };
            *result_slot.lock().unwrap() = Some(injector::InjectionResult {
                ok: all_ok,
                message: summary,
                log: combined_log,
            });
            *busy.lock().unwrap() = false;
        });

        self.persist();
    }

    fn poll_result(&mut self) {
        let result = self.inject_result.lock().unwrap().take();
        if let Some(r) = result {
            self.log.push_str("\n");
            self.log.push_str(&r.log);
            if r.ok {
                self.status = Status::Ok(r.message.clone());
                self.push_log(&format!("SUCCESS: {}", r.message));
            } else {
                self.status = Status::Err(r.message.clone());
                self.push_log(&format!("FAILED: {}", r.message));
            }
        }
    }
}

impl eframe::App for VinjectApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_result();

        // Auto-refresh
        if self.auto_refresh && self.last_refresh.elapsed() > Duration::from_secs(3) {
            self.refresh_processes();
        }
        // Repaint while busy so we pick up result
        if *self.busy.lock().unwrap() {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else if self.auto_refresh {
            ctx.request_repaint_after(Duration::from_secs(3));
        }

        egui::TopBottomPanel::top("top_bar").show_separator_line(false).frame(
            egui::Frame::none().fill(Color32::from_rgb(18, 20, 26)).inner_margin(Margin::symmetric(16.0, 10.0))
        ).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("vinject").size(26.0).strong().color(Color32::from_rgb(140, 220, 180)));
                ui.label(RichText::new("DLL injector for Wine / Proton").size(13.0).color(Color32::from_rgb(150, 155, 170)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(egui::Button::new(RichText::new("About").color(Color32::from_rgb(180, 185, 200))).frame(false)).clicked() {
                        self.show_about = !self.show_about;
                    }
                    ui.label(RichText::new("v0.1.0").size(12.0).color(Color32::from_rgb(100, 105, 120)));
                });
            });
        });

        egui::TopBottomPanel::bottom("bottom_bar").show_separator_line(false).frame(
            egui::Frame::none().fill(Color32::from_rgb(18, 20, 26)).inner_margin(Margin::symmetric(16.0, 8.0))
        ).show(ctx, |ui| {
            ui.horizontal(|ui| {
                match &self.status {
                    Status::Idle => { ui.label(RichText::new("● Ready").color(Color32::from_rgb(130, 140, 160))); }
                    Status::Working(m) => { ui.spinner(); ui.label(RichText::new(m).color(Color32::from_rgb(230, 200, 120))); }
                    Status::Ok(m) => { ui.label(RichText::new(format!("● {}", m)).color(Color32::from_rgb(120, 220, 150))); }
                    Status::Err(m) => { ui.label(RichText::new(format!("● {}", m)).color(Color32::from_rgb(240, 120, 120))); }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let busy = *self.busy.lock().unwrap();
                    let can_inject = !busy && self.selected_pid.is_some() && !self.selected_dlls.is_empty();
                    let inject_btn = egui::Button::new(
                        RichText::new("  Inject  ").size(16.0).strong().color(Color32::WHITE)
                    )
                    .min_size(Vec2::new(140.0, 36.0))
                    .fill(if can_inject { Color32::from_rgb(70, 160, 110) } else { Color32::from_rgb(50, 60, 70) })
                    .rounding(Rounding::same(8.0));
                    if ui.add_enabled(can_inject, inject_btn).clicked() {
                        self.confirm_inject = true;
                    }
                    if busy {
                        ui.label(RichText::new("Working…").color(Color32::from_rgb(180, 180, 140)));
                    }
                });
            });
        });

        egui::CentralPanel::default().frame(
            egui::Frame::none().fill(Color32::from_rgb(24, 27, 34)).inner_margin(Margin::same(14.0))
        ).show(ctx, |ui| {
            ui.columns(2, |cols| {
                // LEFT: process list
                cols[0].vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Target process").size(15.0).strong().color(Color32::from_rgb(220, 225, 235)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("↻ Refresh").clicked() {
                                self.refresh_processes();
                            }
                            ui.checkbox(&mut self.auto_refresh, RichText::new("Auto").size(12.0));
                        });
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Filter:").color(Color32::from_rgb(160, 165, 175)));
                        let resp = ui.add(egui::TextEdit::singleline(&mut self.process_filter)
                            .hint_text("name, pid, or path...")
                            .desired_width(220.0));
                        if resp.changed() { self.apply_filter(); }
                        let mut only_win = self.show_only_windows;
                        if ui.checkbox(&mut only_win, RichText::new("Windows .exe only").size(12.0)).changed() {
                            self.show_only_windows = only_win;
                            self.apply_filter();
                        }
                    });
                    ui.add_space(6.0);

                    let frame = egui::Frame::none()
                        .fill(Color32::from_rgb(16, 18, 24))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(45, 50, 62)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(6.0));

                    frame.show(ui, |ui| {
                        egui::ScrollArea::vertical().id_source("proc_scroll").auto_shrink([false, false]).max_height(ui.available_height() - 8.0).show(ui, |ui| {
                            if self.filtered.is_empty() {
                                ui.add_space(20.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(RichText::new("No matching processes.").color(Color32::from_rgb(130, 135, 150)));
                                    ui.label(RichText::new("Start a game/app in Wine or Proton, then refresh.").size(12.0).color(Color32::from_rgb(100, 105, 120)));
                                });
                            } else {
                                let mut clicked: Option<u32> = None;
                                for &idx in &self.filtered {
                                    let p = &self.processes[idx];
                                    let selected = self.selected_pid == Some(p.pid);
                                    let label = format!("{:<7}  {}", p.pid, p.name);
                                    let mut text = RichText::new(label).monospace().size(13.0);
                                    if selected {
                                        text = text.color(Color32::from_rgb(170, 240, 200)).strong();
                                    } else if p.is_wine {
                                        text = text.color(Color32::from_rgb(210, 215, 225));
                                    } else {
                                        text = text.color(Color32::from_rgb(150, 155, 165));
                                    }

                                    let row = egui::Frame::none()
                                        .fill(if selected { Color32::from_rgb(40, 70, 58) } else { Color32::TRANSPARENT })
                                        .rounding(Rounding::same(4.0))
                                        .inner_margin(Margin::symmetric(6.0, 3.0))
                                        .show(ui, |ui| {
                                            let resp = ui.add(egui::Label::new(text).sense(egui::Sense::click()));
                                            resp.on_hover_text(format!("PID: {}\nExe: {}\nCmd: {}", p.pid, p.exe, p.cmdline))
                                        }).inner;
                                    if row.clicked() { clicked = Some(p.pid); }
                                }
                                if let Some(pid) = clicked { self.selected_pid = Some(pid); }
                            }
                        });
                    });
                });

                // RIGHT: dlls + settings + log
                cols[1].vertical(|ui| {
                    ui.label(RichText::new("DLLs to inject").size(15.0).strong().color(Color32::from_rgb(220, 225, 235)));
                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        let add_btn = egui::Button::new(RichText::new("+ Add DLL").color(Color32::WHITE))
                            .fill(Color32::from_rgb(65, 100, 170)).rounding(Rounding::same(6.0));
                        if ui.add(add_btn).clicked() {
                            if let Some(files) = rfd::FileDialog::new()
                                .add_filter("DLL", &["dll"])
                                .add_filter("All files", &["*"])
                                .set_title("Select DLL(s) to inject")
                                .pick_files() {
                                for f in files {
                                    if !self.selected_dlls.iter().any(|x| x == &f) {
                                        self.selected_dlls.push(f);
                                    }
                                }
                                self.persist();
                            }
                        }
                        if ui.add(egui::Button::new("Remove selected").rounding(Rounding::same(6.0))).clicked() {
                            // remove last as simple UX (no multi-select complexity)
                            self.selected_dlls.pop();
                            self.persist();
                        }
                        if ui.add(egui::Button::new("Clear").rounding(Rounding::same(6.0))).clicked() {
                            self.selected_dlls.clear();
                            self.persist();
                        }
                    });
                    ui.add_space(4.0);

                    let frame = egui::Frame::none()
                        .fill(Color32::from_rgb(16, 18, 24))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(45, 50, 62)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(6.0));
                    frame.show(ui, |ui| {
                        egui::ScrollArea::vertical().id_source("dll_scroll").max_height(120.0).auto_shrink([false, false]).show(ui, |ui| {
                            if self.selected_dlls.is_empty() {
                                ui.label(RichText::new("No DLLs added. Click \"+ Add DLL\".").color(Color32::from_rgb(120, 125, 140)));
                            } else {
                                let mut remove: Option<usize> = None;
                                for (i, p) in self.selected_dlls.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
                                        ui.label(RichText::new(format!("{}. ", i+1)).color(Color32::from_rgb(120, 130, 150)));
                                        ui.label(RichText::new(&name).color(Color32::from_rgb(210, 220, 235)));
                                        ui.label(RichText::new(p.to_string_lossy()).size(11.0).color(Color32::from_rgb(100, 105, 120)));
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("✕").on_hover_text("Remove").clicked() { remove = Some(i); }
                                        });
                                    });
                                }
                                if let Some(i) = remove { self.selected_dlls.remove(i); self.persist(); }
                            }
                        });
                    });

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Injection method").size(15.0).strong().color(Color32::from_rgb(220, 225, 235)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let is_standard = self.method == InjectionMethod::Standard;
                            let std_text = if is_standard { "Standard Inject: ON" } else { "Standard Inject" };
                            let std_btn = egui::Button::new(
                                RichText::new(std_text).color(if is_standard { Color32::WHITE } else { Color32::from_rgb(200, 210, 225) }).strong()
                            )
                            .fill(if is_standard { Color32::from_rgb(70, 160, 110) } else { Color32::from_rgb(55, 62, 78) })
                            .rounding(Rounding::same(6.0));
                            if ui.add(std_btn).on_hover_text("Switch to the standard (most compatible) injection mode").clicked() {
                                self.method = InjectionMethod::Standard;
                                self.persist();
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        for m in InjectionMethod::ALL {
                            let selected = self.method == m;
                            let text = RichText::new(m.label()).color(if selected { Color32::WHITE } else { Color32::from_rgb(180, 185, 195) });
                            let btn = egui::Button::new(text)
                                .fill(if selected { Color32::from_rgb(70, 120, 170) } else { Color32::from_rgb(45, 50, 60) })
                                .rounding(Rounding::same(6.0));
                            if ui.add(btn).clicked() { self.method = m; self.persist(); }
                        }
                    });
                    ui.add_space(4.0);
                    let method_hint = match self.method {
                        InjectionMethod::Standard => "Standard mode: tries LdrLoadDll first, then safely falls back to LoadLibraryW. Recommended default for most Wine/Proton games.",
                        InjectionMethod::LoadLibrary => "Classic CreateRemoteThread + LoadLibraryW. Most compatible, works for most mods/cheats.",
                        InjectionMethod::ManualMap => "Loads via the NT loader (LdrLoadDll) with LoadLibrary fallback. Can bypass simple LoadLibrary hooks.",
                    };
                    ui.label(RichText::new(method_hint).size(11.5).color(Color32::from_rgb(130, 135, 150)).italics());

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Log").size(15.0).strong().color(Color32::from_rgb(220, 225, 235)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Copy").clicked() {
                                ui.output_mut(|o| o.copied_text = self.log.clone());
                                self.status = Status::Ok("Log copied to clipboard.".into());
                            }
                            if ui.small_button("Clear").clicked() { self.log.clear(); }
                        });
                    });
                    ui.add_space(4.0);
                    let frame = egui::Frame::none()
                        .fill(Color32::from_rgb(12, 14, 18))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(45, 50, 62)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(6.0));
                    frame.show(ui, |ui| {
                        egui::ScrollArea::vertical().id_source("log_scroll").stick_to_bottom(true).auto_shrink([false, false]).max_height(ui.available_height() - 8.0).show(ui, |ui| {
                            ui.add(egui::TextEdit::multiline(&mut self.log.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(10)
                                .frame(false));
                        });
                    });
                });
            });
        });

        // Confirm dialog
        if self.confirm_inject {
            egui::Window::new("Confirm injection")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    let proc_name = self.selected_process().map(|p| format!("{} (PID {})", p.name, p.pid)).unwrap_or_else(|| "unknown".into());
                    ui.label(format!("Inject {} DLL(s) into:", self.selected_dlls.len()));
                    ui.label(RichText::new(proc_name).strong());
                    ui.add_space(6.0);
                    ui.label(RichText::new("Injecting DLLs into a process can crash it or trigger anti-cheat.").color(Color32::from_rgb(240, 190, 120)).size(12.0));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("Inject").color(Color32::WHITE)).fill(Color32::from_rgb(70, 160, 110))).clicked() {
                            self.confirm_inject = false;
                            self.start_injection();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_inject = false;
                        }
                    });
                });
        }

        // About dialog
        if self.show_about {
            egui::Window::new("About vinject")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(RichText::new("vinject 0.1.0").strong().size(16.0));
                    ui.label("A clean DLL injector for Windows games/apps running under Wine or Proton.");
                    ui.add_space(6.0);
                    ui.label(RichText::new("How it works:").strong());
                    ui.label("• Detects the target's WINEPREFIX/Proton environment from /proc");
                    ui.label("• Runs a small Windows helper inside the same Wine context");
                    ui.label("• The helper calls LoadLibraryW / LdrLoadDll in the target process");
                    ui.add_space(6.0);
                    ui.label(RichText::new("Notes:").strong());
                    ui.label("• The target must be a Windows process running under Wine/Proton.");
                    ui.label("• DLL architecture must match the target (x86 vs x64).");
                    ui.label("• Manual Map here uses LdrLoadDll (native NT loader) with LoadLibrary fallback.");
                    ui.label("• Anti-cheat protected games may block or ban for injection.");
                    ui.add_space(8.0);
                    if ui.button("Close").clicked() { self.show_about = false; }
                });
        }
    }
}

fn setup_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 6.0);
    style.visuals.window_rounding = Rounding::same(10.0);
    style.visuals.widgets.noninteractive.rounding = Rounding::same(6.0);
    style.visuals.widgets.inactive.rounding = Rounding::same(6.0);
    style.visuals.widgets.hovered.rounding = Rounding::same(6.0);
    style.visuals.widgets.active.rounding = Rounding::same(6.0);
    style.visuals.extreme_bg_color = Color32::from_rgb(12, 14, 18);
    ctx.set_style(style);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(24, 27, 34);
    visuals.window_fill = Color32::from_rgb(28, 32, 40);
    ctx.set_visuals(visuals);
}

fn welcome_log() -> String {
    let mut s = String::new();
    s.push_str("vinject ready.\n");
    s.push_str("1. Start your Windows game/app under Wine or Proton.\n");
    s.push_str("2. Click Refresh and select the target .exe process.\n");
    s.push_str("3. Add one or more DLLs and press Inject.\n");
    s.push_str("\nNote: run this app as the same user that runs Wine/Proton. Root is not required.\n");
    s
}

fn config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|p| p.join("vinject").join("state.json"))
}

fn load_state() -> PersistedState {
    let Some(path) = config_path() else { return PersistedState::default(); };
    let Ok(data) = std::fs::read_to_string(path) else { return PersistedState::default(); };
    serde_json::from_str(&data).unwrap_or_default()
}

fn save_state(state: &PersistedState) {
    let Some(path) = config_path() else { return; };
    if let Some(parent) = path.parent() { let _ = std::fs::create_dir_all(parent); }
    if let Ok(data) = serde_json::to_string_pretty(state) {
        let _ = std::fs::write(path, data);
    }
}
