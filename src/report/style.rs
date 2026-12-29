//! Minimal zero-dependency Aegis Native ANSI terminal palette.
//!
//! Uses restrained standard SGR semantics so output stays calm, scannable, and legible
//! across both dark and light terminals while emitting zero escape bytes when disabled.

/// Restrained terminal styling helper respecting `--no-color`, `NO_COLOR`, and TTY detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub color: bool,
}

impl Palette {
    pub const fn new(color: bool) -> Self {
        Self { color }
    }

    pub fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    pub fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    /// Muted slate metadata, labels, and hairline rules.
    pub fn muted(self, text: &str) -> String {
        self.wrap("90", text)
    }

    /// Restrained emerald for additions (`+`).
    pub fn added(self, text: &str) -> String {
        self.wrap("32", text)
    }

    /// Restrained amber for modifications (`~`) and non-fatal notices.
    pub fn modified(self, text: &str) -> String {
        self.wrap("33", text)
    }

    /// Restrained crimson for removals (`-`) and errors.
    pub fn removed(self, text: &str) -> String {
        self.wrap("31", text)
    }

    /// Calm steel-blue brand/section accent.
    pub fn accent(self, text: &str) -> String {
        self.wrap("34", text)
    }

    /// Subtle bold section heading.
    pub fn section(self, text: &str) -> String {
        self.wrap("1", text)
    }

    /// Backward-compatible green helper (maps to restrained emerald).
    pub fn green(self, text: &str) -> String {
        self.added(text)
    }

    /// Backward-compatible red helper (maps to restrained crimson).
    pub fn red(self, text: &str) -> String {
        self.removed(text)
    }

    /// Backward-compatible yellow helper (maps to restrained amber).
    pub fn yellow(self, text: &str) -> String {
        self.modified(text)
    }

    /// Backward-compatible cyan helper (maps to calm steel-blue accent).
    pub fn cyan(self, text: &str) -> String {
        self.accent(text)
    }

    /// Backward-compatible title header helper.
    pub fn header(self, text: &str) -> String {
        self.bold(text)
    }

    /// Horizontal hairline divider rendered in muted slate.
    pub fn rule(self, width: usize) -> String {
        let line = "─".repeat(width);
        self.muted(&line)
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}
