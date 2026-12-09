use gpui::{rgba, Hsla, WindowAppearance};
use macaudit::model::{ScannerId, Severity};

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub is_dark: bool,
    pub bg: Hsla,
    pub sidebar_bg: Hsla,
    pub surface: Hsla,
    pub surface_alt: Hsla,
    pub surface_hover: Hsla,
    pub surface_selected: Hsla,
    pub border: Hsla,
    pub border_subtle: Hsla,
    pub text: Hsla,
    pub text_muted: Hsla,
    pub text_dim: Hsla,
    pub accent: Hsla,
    pub accent_bg: Hsla,
    pub reclaimable: Hsla,
    pub reclaimable_bg: Hsla,
    pub warning: Hsla,
    pub warning_bg: Hsla,
    pub attention: Hsla,
    pub attention_bg: Hsla,
    pub ok: Hsla,
    pub ok_bg: Hsla,
    pub overlay_scrim: Hsla,
}

impl Theme {
    pub fn from_appearance(appearance: WindowAppearance) -> Self {
        match appearance {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::dark(),
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::light(),
        }
    }

    pub fn dark() -> Self {
        Self {
            is_dark: true,
            bg: hex(0x131519ff),
            sidebar_bg: hex(0x181b21ff),
            surface: hex(0x1d2128ff),
            surface_alt: hex(0x232832ff),
            surface_hover: hex(0x282e3aff),
            surface_selected: hex(0x223656ff),
            border: hex(0x2f3644ff),
            border_subtle: hex(0x242a35ff),
            text: hex(0xedf0f5ff),
            text_muted: hex(0x9ea8b8ff),
            text_dim: hex(0x6c7689ff),
            accent: hex(0x5aa2ffff),
            accent_bg: hex(0x1f3452ff),
            reclaimable: hex(0xf59e0bff),
            reclaimable_bg: hex(0x3a2b14ff),
            warning: hex(0xf87171ff),
            warning_bg: hex(0x3f1d21ff),
            attention: hex(0x60a5faff),
            attention_bg: hex(0x1c2f4aff),
            ok: hex(0x34d399ff),
            ok_bg: hex(0x16342bff),
            overlay_scrim: hex(0x00000099),
        }
    }

    pub fn light() -> Self {
        Self {
            is_dark: false,
            bg: hex(0xf6f7f9ff),
            sidebar_bg: hex(0xedeff3ff),
            surface: hex(0xffffffff),
            surface_alt: hex(0xf2f4f8ff),
            surface_hover: hex(0xe8ecf3ff),
            surface_selected: hex(0xdbeafeff),
            border: hex(0xd5dbe5ff),
            border_subtle: hex(0xe6eaf0ff),
            text: hex(0x15181eff),
            text_muted: hex(0x525d70ff),
            text_dim: hex(0x7c8799ff),
            accent: hex(0x1d6fe8ff),
            accent_bg: hex(0xe2eefeff),
            reclaimable: hex(0xc26a00ff),
            reclaimable_bg: hex(0xfef3c7ff),
            warning: hex(0xdc2626ff),
            warning_bg: hex(0xfee2e2ff),
            attention: hex(0x2563ebff),
            attention_bg: hex(0xdbeafeff),
            ok: hex(0x059669ff),
            ok_bg: hex(0xd1fae5ff),
            overlay_scrim: hex(0x00000055),
        }
    }

    pub fn severity_fg(&self, severity: Severity) -> Hsla {
        match severity {
            Severity::Info => self.text_muted,
            Severity::Attention => self.attention,
            Severity::Reclaimable => self.reclaimable,
            Severity::Warning => self.warning,
        }
    }

    pub fn severity_bg(&self, severity: Severity) -> Hsla {
        match severity {
            Severity::Info => self.surface_alt,
            Severity::Attention => self.attention_bg,
            Severity::Reclaimable => self.reclaimable_bg,
            Severity::Warning => self.warning_bg,
        }
    }

    pub fn palette(&self, index: usize) -> Hsla {
        const DARK_PALETTE: [u32; 12] = [
            0x3b82f6ff, // blue
            0x10b981ff, // emerald
            0xf59e0bff, // amber
            0x8b5cf6ff, // violet
            0x06b6d4ff, // cyan
            0xec4899ff, // pink
            0x6366f1ff, // indigo
            0x14b8a6ff, // teal
            0xf97316ff, // orange
            0x84cc16ff, // lime
            0xeab308ff, // yellow
            0xef4444ff, // red
        ];
        const LIGHT_PALETTE: [u32; 12] = [
            0x2563ebff, 0x059669ff, 0xd97706ff, 0x7c3aedff, 0x0891b2ff, 0xdb2777ff, 0x4f46e5ff,
            0x0d9488ff, 0xea580cff, 0x65a30dff, 0xca8a04ff, 0xdc2626ff,
        ];
        let table = if self.is_dark {
            &DARK_PALETTE
        } else {
            &LIGHT_PALETTE
        };
        hex(table[index % table.len()])
    }

    pub fn section_color(&self, section: ScannerId) -> Hsla {
        let idx = match section {
            ScannerId::System => 4,
            ScannerId::Apps => 0,
            ScannerId::Brew => 2,
            ScannerId::Tools => 3,
            ScannerId::Fs => 1,
            ScannerId::Projects => 6,
            ScannerId::AppStorage => 5,
            ScannerId::Launchd => 7,
            ScannerId::ShellEnv => 9,
            ScannerId::Runtimes => 8,
            ScannerId::Docker => 4,
            ScannerId::Ports => 10,
            ScannerId::Git => 8,
            ScannerId::Simulator => 3,
            ScannerId::Ios => 5,
            ScannerId::SshKeys => 11,
            ScannerId::TimeMachine => 7,
        };
        self.palette(idx)
    }

    pub fn treemap_fill(&self, color_index: usize, is_residual: bool, hovered: bool) -> Hsla {
        if is_residual {
            let mut c = if self.is_dark {
                hex(0x303642ff)
            } else {
                hex(0xd6dce6ff)
            };
            if hovered {
                c.l = (c.l + if self.is_dark { 0.06 } else { -0.05 }).clamp(0.0, 1.0);
            }
            return c;
        }
        let mut c = self.palette(color_index);
        if self.is_dark {
            c.s = (c.s * 0.72).clamp(0.0, 1.0);
            c.l = if hovered { 0.42 } else { 0.34 };
        } else {
            c.s = (c.s * 0.75).clamp(0.0, 1.0);
            c.l = if hovered { 0.56 } else { 0.64 };
        }
        c
    }
}

pub fn hex(val: u32) -> Hsla {
    rgba(val).into()
}
