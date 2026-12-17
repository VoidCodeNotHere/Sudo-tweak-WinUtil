#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod benchmark;
mod extras;
mod process_mgr;
mod registry_tweaks;
mod services_mgr;
mod shield;
mod ui;
mod win_update;
mod workspace;

use eframe::egui;

const ICON_BYTES: &[u8] = include_bytes!("../assets/logo.png");

fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(ICON_BYTES).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1140.0, 740.0])
        .with_min_inner_size([960.0, 620.0]);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "sudo tweak",
        options,
        Box::new(|cc| Ok(Box::new(ui::SudoTweakApp::new(cc)))),
    )
}