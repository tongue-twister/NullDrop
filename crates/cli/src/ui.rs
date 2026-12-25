//! Terminal progress bar and Unicode half-block QR renderer (stderr only).

use std::cell::Cell;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use qrcodegen::{QrCode, QrCodeEcc};

const PROGRESS_REDRAW_INTERVAL: Duration = Duration::from_millis(100);

pub struct ProgressBar {
    enabled: bool,
    total: u64,
    started: Instant,
    last_draw: Cell<Option<Instant>>,
    label: &'static str,
}

impl ProgressBar {
    pub fn new(label: &'static str, total: u64, json_mode: bool) -> Self {
        let enabled = !json_mode && io::stderr().is_terminal();
        Self {
            enabled,
            total,
            started: Instant::now(),
            last_draw: Cell::new(None),
            label,
        }
    }

    pub fn update(&self, current: u64) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        if current < self.total {
            if let Some(prev) = self.last_draw.get() {
                if now.duration_since(prev) < PROGRESS_REDRAW_INTERVAL {
                    return;
                }
            }
        }
        self.last_draw.set(Some(now));
        let pct = if self.total == 0 {
            100.0
        } else {
            ((current as f64 / self.total as f64) * 100.0).min(100.0)
        };
        let elapsed = self.started.elapsed().as_secs_f64().max(0.001);
        let rate_mb = (current as f64 / (1024.0 * 1024.0)) / elapsed;
        let _ = write!(
            io::stderr(),
            "\r{}: {} / {} ({:.1}%, {:.2} MiB/s)   ",
            self.label,
            format_human_bytes(current),
            format_human_bytes(self.total),
            pct,
            rate_mb
        );
        let _ = io::stderr().flush();
    }

    pub fn finish(&self) {
        if self.enabled {
            let _ = writeln!(io::stderr());
        }
    }
}

fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b < KIB {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.2} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

/// Renders a QR code using compact Unicode half-blocks (`▀`, `▄`, `█`, ` `)
/// with a 2-module quiet zone.
pub fn render_qr_unicode(text: &str) -> Option<String> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let border: i32 = 2;
    let size = qr.size();
    let total = size + border * 2;
    let mut out = String::new();

    let mut y = 0;
    while y < total {
        for x in 0..total {
            let top = qr.get_module(x - border, y - border);
            let bottom = if y + 1 < total {
                qr.get_module(x - border, y + 1 - border)
            } else {
                false
            };
            let ch = match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
}
