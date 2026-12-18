use eframe::egui::{self, Color32, Pos2, Rounding, Sense, Stroke, Vec2};

/// Clean vector SVG source for the Vortex-RS emblem (can be exported or used for desktop shortcuts/icons).
#[allow(dead_code)]
pub const VORTEX_LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <defs>
    <linearGradient id="vortex-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#111C2D"/>
      <stop offset="100%" stop-color="#090F1A"/>
    </linearGradient>
    <linearGradient id="vortex-blade-a" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#2DD4BF"/>
      <stop offset="100%" stop-color="#10B981"/>
    </linearGradient>
    <linearGradient id="vortex-blade-b" x1="1" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="100%" stop-color="#0EA5E9"/>
    </linearGradient>
  </defs>
  <rect x="2" y="2" width="60" height="60" rx="15" fill="url(#vortex-bg)" stroke="#1E344F" stroke-width="2"/>
  <circle cx="32" cy="32" r="21" fill="none" stroke="#1E3A54" stroke-width="1.2" stroke-dasharray="4 4"/>
  <!-- Outer twin spiral vortex blades forming a stylized V -->
  <path d="M 14 19 C 22 14, 34 14, 41 21 C 46 26, 46 35, 39 40 C 35 43, 30 43, 27 40"
        fill="none" stroke="url(#vortex-blade-a)" stroke-width="4.2" stroke-linecap="round"/>
  <path d="M 50 45 C 42 50, 30 50, 23 43 C 18 38, 18 29, 25 24 C 29 21, 34 21, 37 24"
        fill="none" stroke="url(#vortex-blade-b)" stroke-width="4.2" stroke-linecap="round"/>
  <!-- Crisp geometric V core -->
  <path d="M 24.5 26 L 32 41.5 L 39.5 26"
        fill="none" stroke="#F0FDF4" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="32" cy="31.5" r="2.6" fill="#2DD4BF"/>
</svg>"##;

/// Paints the minimalist Vortex-RS vector logo directly with `egui::Painter` at any logical pixel size.
pub fn paint_vortex_logo(ui: &mut egui::Ui, size: f32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter_at(rect);
    let c = rect.center();
    let s = size / 64.0_f32;

    let bg = Color32::from_rgb(13, 22, 36);
    let border = Color32::from_rgb(30, 56, 84);
    let emerald = Color32::from_rgb(16, 185, 129);
    let teal = Color32::from_rgb(45, 212, 191);
    let sky = Color32::from_rgb(56, 189, 248);
    let core_white = Color32::from_rgb(240, 253, 244);

    // Rounded obsidian badge
    painter.rect(
        rect.shrink(1.0_f32 * s),
        Rounding::same(15.0_f32 * s),
        bg,
        Stroke::new((1.8_f32 * s).max(1.0_f32), border),
    );

    // Subtle luminous inner halo
    painter.circle_filled(c, 19.0_f32 * s, Color32::from_rgba_unmultiplied(16, 185, 129, 20));
    painter.circle_stroke(
        c,
        21.0_f32 * s,
        Stroke::new((1.1_f32 * s).max(0.8_f32), Color32::from_rgba_unmultiplied(56, 189, 248, 55)),
    );

    // Upper-right emerald/teal vortex arc (spiral blade A)
    let arc_a = sample_spiral_arc(c, 21.5_f32 * s, 10.5_f32 * s, -2.45_f32, 1.35_f32, 22);
    for seg in arc_a.windows(2) {
        painter.line_segment(
            [seg[0], seg[1]],
            Stroke::new((3.8_f32 * s).max(1.6_f32), emerald),
        );
    }

    // Lower-left sky-cyan vortex arc (spiral blade B, 180-deg symmetric)
    let arc_b = sample_spiral_arc(
        c,
        21.5_f32 * s,
        10.5_f32 * s,
        -2.45_f32 + std::f32::consts::PI,
        1.35_f32 + std::f32::consts::PI,
        22,
    );
    for seg in arc_b.windows(2) {
        painter.line_segment(
            [seg[0], seg[1]],
            Stroke::new((3.8_f32 * s).max(1.6_f32), sky),
        );
    }

    // Crisp geometric "V" core
    let v_left = Pos2::new(c.x - 8.2_f32 * s, c.y - 6.8_f32 * s);
    let v_tip = Pos2::new(c.x, c.y + 9.2_f32 * s);
    let v_right = Pos2::new(c.x + 8.2_f32 * s, c.y - 6.8_f32 * s);
    let v_stroke = Stroke::new((3.1_f32 * s).max(1.5_f32), core_white);
    painter.line_segment([v_left, v_tip], v_stroke);
    painter.line_segment([v_tip, v_right], v_stroke);

    // Glowing teal core accent
    painter.circle_filled(Pos2::new(c.x, c.y - 1.5_f32 * s), (2.7_f32 * s).max(1.2_f32), teal);

    response
}

fn sample_spiral_arc(
    center: Pos2,
    r_start: f32,
    r_end: f32,
    angle_start: f32,
    angle_end: f32,
    steps: usize,
) -> Vec<Pos2> {
    let mut pts = Vec::with_capacity(steps + 1);
    let denom = steps.max(1) as f32;
    for i in 0..=steps {
        let t = i as f32 / denom;
        let angle = angle_start + (angle_end - angle_start) * t;
        let radius = r_start + (r_end - r_start) * t;
        pts.push(Pos2::new(
            center.x + radius * angle.cos(),
            center.y + radius * angle.sin(),
        ));
    }
    pts
}

/// Generates a crisp 64x64 anti-aliased RGBA `egui::IconData` for the native Windows taskbar & titlebar icon
/// with zero external image-decoding crate dependencies.
pub fn build_window_icon() -> egui::IconData {
    const DIM: usize = 64;
    let mut rgba = vec![0u8; DIM * DIM * 4];

    // Pre-sample twin vortex arcs in normalized [0..64] coordinate space
    let center = (32.0_f32, 32.0_f32);
    let arc_a = sample_spiral_pts(center, 21.5_f32, 10.5_f32, -2.45_f32, 1.35_f32, 48);
    let arc_b = sample_spiral_pts(
        center,
        21.5_f32,
        10.5_f32,
        -2.45_f32 + std::f32::consts::PI,
        1.35_f32 + std::f32::consts::PI,
        48,
    );
    let v_left = (23.8_f32, 25.2_f32);
    let v_tip = (32.0_f32, 41.2_f32);
    let v_right = (40.2_f32, 25.2_f32);

    // 2x2 supersampling for crisp edges
    const SUB: [f32; 2] = [0.25_f32, 0.75_f32];

    for y in 0..DIM {
        for x in 0..DIM {
            let mut acc_r = 0.0_f32;
            let mut acc_g = 0.0_f32;
            let mut acc_b = 0.0_f32;
            let mut acc_a = 0.0_f32;

            for &sy in &SUB {
                for &sx in &SUB {
                    let px = x as f32 + sx;
                    let py = y as f32 + sy;
                    let (r, g, b, a) =
                        sample_icon_pixel(px, py, &arc_a, &arc_b, v_left, v_tip, v_right);
                    acc_r += r * a;
                    acc_g += g * a;
                    acc_b += b * a;
                    acc_a += a;
                }
            }

            let idx = (y * DIM + x) * 4;
            let a_avg = acc_a * 0.25_f32;
            if a_avg > 0.001_f32 {
                let inv = 1.0_f32 / acc_a;
                rgba[idx] = (acc_r * inv * 255.0_f32).clamp(0.0_f32, 255.0_f32) as u8;
                rgba[idx + 1] = (acc_g * inv * 255.0_f32).clamp(0.0_f32, 255.0_f32) as u8;
                rgba[idx + 2] = (acc_b * inv * 255.0_f32).clamp(0.0_f32, 255.0_f32) as u8;
                rgba[idx + 3] = (a_avg * 255.0_f32).clamp(0.0_f32, 255.0_f32) as u8;
            }
        }
    }

    egui::IconData {
        rgba,
        width: DIM as u32,
        height: DIM as u32,
    }
}

fn sample_spiral_pts(
    center: (f32, f32),
    r_start: f32,
    r_end: f32,
    angle_start: f32,
    angle_end: f32,
    steps: usize,
) -> Vec<(f32, f32)> {
    let mut pts = Vec::with_capacity(steps + 1);
    let denom = steps.max(1) as f32;
    for i in 0..=steps {
        let t = i as f32 / denom;
        let angle = angle_start + (angle_end - angle_start) * t;
        let radius = r_start + (r_end - r_start) * t;
        pts.push((
            center.0 + radius * angle.cos(),
            center.1 + radius * angle.sin(),
        ));
    }
    pts
}

fn dist_point_to_segment(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let abx = b.0 - a.0;
    let aby = b.1 - a.1;
    let apx = px - a.0;
    let apy = py - a.1;
    let len_sq = abx * abx + aby * aby;
    let t = if len_sq > 1e-6_f32 {
        ((apx * abx + apy * aby) / len_sq).clamp(0.0_f32, 1.0_f32)
    } else {
        0.0_f32
    };
    let cx = a.0 + abx * t;
    let cy = a.1 + aby * t;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

fn min_dist_polyline(px: f32, py: f32, pts: &[(f32, f32)]) -> (f32, f32) {
    let mut best_d = f32::MAX;
    let mut best_t = 0.0_f32;
    let n = pts.len().saturating_sub(1).max(1) as f32;
    for (i, w) in pts.windows(2).enumerate() {
        let d = dist_point_to_segment(px, py, w[0], w[1]);
        if d < best_d {
            best_d = d;
            best_t = i as f32 / n;
        }
    }
    (best_d, best_t)
}

fn sdf_rounded_box(px: f32, py: f32, cx: f32, cy: f32, half: f32, radius: f32) -> f32 {
    let qx = (px - cx).abs() - (half - radius);
    let qy = (py - cy).abs() - (half - radius);
    let out_d = (qx.max(0.0_f32).powi(2) + qy.max(0.0_f32).powi(2)).sqrt();
    let in_d = qx.max(qy).min(0.0_f32);
    out_d + in_d - radius
}

fn blend(dst: (f32, f32, f32), src: (f32, f32, f32), alpha: f32) -> (f32, f32, f32) {
    let a = alpha.clamp(0.0_f32, 1.0_f32);
    (
        dst.0 * (1.0_f32 - a) + src.0 * a,
        dst.1 * (1.0_f32 - a) + src.1 * a,
        dst.2 * (1.0_f32 - a) + src.2 * a,
    )
}

fn sample_icon_pixel(
    px: f32,
    py: f32,
    arc_a: &[(f32, f32)],
    arc_b: &[(f32, f32)],
    v_left: (f32, f32),
    v_tip: (f32, f32),
    v_right: (f32, f32),
) -> (f32, f32, f32, f32) {
    let box_sdf = sdf_rounded_box(px, py, 32.0_f32, 32.0_f32, 30.0_f32, 15.0_f32);
    if box_sdf > 1.0_f32 {
        return (0.0_f32, 0.0_f32, 0.0_f32, 0.0_f32);
    }
    let badge_alpha = (0.5_f32 - box_sdf).clamp(0.0_f32, 1.0_f32);

    // Subtle obsidian diagonal gradient background
    let grad = ((px + py) / 128.0_f32).clamp(0.0_f32, 1.0_f32);
    let mut col = (
        (17.0_f32 * (1.0_f32 - grad) + 9.0_f32 * grad) / 255.0_f32,
        (28.0_f32 * (1.0_f32 - grad) + 15.0_f32 * grad) / 255.0_f32,
        (45.0_f32 * (1.0_f32 - grad) + 26.0_f32 * grad) / 255.0_f32,
    );

    // Subtle radial emerald core glow
    let r_center = ((px - 32.0_f32).powi(2) + (py - 32.0_f32).powi(2)).sqrt();
    if r_center < 24.0_f32 {
        let glow = (1.0_f32 - r_center / 24.0_f32).powi(2) * 0.16_f32;
        col = blend(col, (16.0_f32 / 255.0_f32, 185.0_f32 / 255.0_f32, 129.0_f32 / 255.0_f32), glow);
    }

    // Badge subtle rim border
    if box_sdf.abs() < 1.8_f32 {
        let rim = (1.0_f32 - (box_sdf.abs() / 1.8_f32)).clamp(0.0_f32, 1.0_f32) * 0.75_f32;
        col = blend(col, (34.0_f32 / 255.0_f32, 64.0_f32 / 255.0_f32, 96.0_f32 / 255.0_f32), rim);
    }

    // Twin vortex blades
    let (da, ta) = min_dist_polyline(px, py, arc_a);
    if da < 3.0_f32 {
        let alpha = (2.2_f32 - da).clamp(0.0_f32, 1.0_f32);
        let blade_a = (
            (45.0_f32 * (1.0_f32 - ta) + 16.0_f32 * ta) / 255.0_f32,
            (212.0_f32 * (1.0_f32 - ta) + 185.0_f32 * ta) / 255.0_f32,
            (191.0_f32 * (1.0_f32 - ta) + 129.0_f32 * ta) / 255.0_f32,
        );
        col = blend(col, blade_a, alpha);
    }

    let (db, tb) = min_dist_polyline(px, py, arc_b);
    if db < 3.0_f32 {
        let alpha = (2.2_f32 - db).clamp(0.0_f32, 1.0_f32);
        let blade_b = (
            (56.0_f32 * (1.0_f32 - tb) + 14.0_f32 * tb) / 255.0_f32,
            (189.0_f32 * (1.0_f32 - tb) + 165.0_f32 * tb) / 255.0_f32,
            (248.0_f32 * (1.0_f32 - tb) + 233.0_f32 * tb) / 255.0_f32,
        );
        col = blend(col, blade_b, alpha);
    }

    // Crisp geometric V mark in the center
    let dv = dist_point_to_segment(px, py, v_left, v_tip)
        .min(dist_point_to_segment(px, py, v_tip, v_right));
    if dv < 2.6_f32 {
        let alpha = (1.9_f32 - dv).clamp(0.0_f32, 1.0_f32);
        col = blend(col, (240.0_f32 / 255.0_f32, 253.0_f32 / 255.0_f32, 244.0_f32 / 255.0_f32), alpha);
    }

    // Bright cyan-teal center dot
    let dc = ((px - 32.0_f32).powi(2) + (py - 30.5_f32).powi(2)).sqrt();
    if dc < 3.2_f32 {
        let alpha = (2.6_f32 - dc).clamp(0.0_f32, 1.0_f32);
        col = blend(col, (45.0_f32 / 255.0_f32, 212.0_f32 / 255.0_f32, 191.0_f32 / 255.0_f32), alpha);
    }

    (col.0, col.1, col.2, badge_alpha)
}
