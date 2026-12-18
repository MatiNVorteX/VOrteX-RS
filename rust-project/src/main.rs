#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chaining;
mod config;
mod exit_proto;
mod logo;
mod scanner;
mod tunnel;
mod ui;
mod warp;
mod wg_netstack;
mod windivert_drv;
mod wintun_drv;

use eframe::egui;
use std::sync::Arc;

fn main() -> eframe::Result<()> {
    let icon = Arc::new(logo::build_window_icon());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Vortex-RS")
            .with_icon(icon)
            .with_inner_size([1020.0, 700.0])
            .with_min_inner_size([840.0, 580.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Vortex-RS",
        options,
        Box::new(|cc| Ok(Box::new(ui::WireSockApp::new(cc)))),
    )
}
