mod app;
mod injector;
mod process;
mod wine;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 640.0])
            .with_min_inner_size([860.0, 560.0])
            .with_title("vinject — DLL Injector for Wine/Proton"),
        ..Default::default()
    };

    eframe::run_native(
        "vinject",
        options,
        Box::new(|cc| Box::new(app::VinjectApp::new(cc))),
    )
}
