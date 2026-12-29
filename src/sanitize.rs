//! Untrusted text sanitization for terminal, Markdown, HTML, and `.reg` comment outputs.
//!
//! Strips 7-bit and 8-bit ANSI/ECMA-48 escape sequences (CSI, OSC, DCS, SOS, PM, APC, and
//! 2-byte/nF `ESC` sequences), `BiDi` Trojan-Source overrides/isolates/marks, C0/C1/DEL/NUL
//! control characters, carriage returns, and Unicode line/paragraph separators while preserving
//! legitimate Unicode text (including Arabic, CJK, Latin diacritics, and emoji).

use std::iter::Peekable;
use std::str::Chars;

/// Returns `true` if `ch` is a Unicode bidirectional control character used in Trojan-Source
/// display spoofing (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`).
#[inline]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'..='\u{200F}'
            | '\u{061C}'
    )
}

/// Returns `true` if `ch` is a zero-width / format-obfuscation character commonly abused
/// to smuggle secret identifiers past pattern checks.
#[inline]
pub const fn is_invisible_format_char(ch: char) -> bool {
    is_bidi_control(ch)
        || matches!(
            ch,
            '\u{200B}'..='\u{200D}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}'
        )
}

/// Sanitizes arbitrary untrusted text for single-line rendering in terminal reports, Markdown,
/// HTML, CLI diagnostics, and `.reg` comment lines.
///
/// Guarantees:
/// - Strips 7-bit (`ESC [` / `ESC ]` / `ESC P` / `ESC X` / `ESC ^` / `ESC _` / `ESC <op>`) and
///   8-bit C1 (`U+009B` CSI, `U+009D` OSC, `U+0090` DCS, `U+0098` SOS, `U+009E` PM, `U+009F` APC)
///   escape sequences, including unterminated sequences (bounded linearly in `O(n)`).
/// - Strips `BiDi` Trojan-Source overrides, isolates, and directional marks.
/// - Flattens `CRLF`, `LF`, `TAB`, `U+2028`, and `U+2029` to single ASCII spaces so untrusted
///   values cannot forge extra lines or overwrite preceding output.
/// - Strips standalone `\r`, NUL (`\0`), remaining C0 controls (`U+0000..=U+001F`), DEL
///   (`U+007F`), and remaining C1 controls (`U+0080..=U+009F`).
/// - Operates strictly on Unicode scalar values (`char`), never panicking on any valid UTF-8.
pub fn sanitize_untrusted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // 7-bit ESC sequence introducer
            '\x1b' => consume_esc_sequence(&mut chars),

            // 8-bit C1 CSI (`U+009B`)
            '\u{009B}' => consume_csi_body(&mut chars),

            // 8-bit C1 string sequences: DCS, SOS, OSC, PM, APC
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                consume_st_terminated(&mut chars);
            }

            // CRLF flattens to a single space; standalone CR is stripped to block log/line spoofing.
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    out.push(' ');
                }
            }

            // Line/tab/Unicode line separators flatten to a single ASCII space.
            '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),

            // Strip remaining C0, DEL, C1, and BiDi Trojan-Source controls.
            '\x00'..='\x1F' | '\x7F' | '\u{0080}'..='\u{009F}' => {}
            c if is_bidi_control(c) => {}

            other => out.push(other),
        }
    }

    out
}

/// Consumes the body of a 7-bit `ESC` sequence after the initial `\x1b` has been consumed.
fn consume_esc_sequence(chars: &mut Peekable<Chars<'_>>) {
    let Some(&next) = chars.peek() else {
        return;
    };

    match next {
        // CSI: `ESC [`
        '[' => {
            chars.next();
            consume_csi_body(chars);
        }
        // OSC (`]`), DCS (`P`), SOS (`X`), PM (`^`), APC (`_`)
        ']' | 'P' | 'X' | '^' | '_' => {
            chars.next();
            consume_st_terminated(chars);
        }
        // nF escape sequence: intermediate bytes `0x20..=0x2F` followed by final byte `0x30..=0x7E`
        '\x20'..='\x2F' => {
            while let Some(&c) = chars.peek() {
                if ('\x20'..='\x2F').contains(&c) {
                    chars.next();
                } else {
                    break;
                }
            }
            if let Some(&final_ch) = chars.peek()
                && ('\x30'..='\x7E').contains(&final_ch)
            {
                chars.next();
            }
        }
        // 2-byte Fe/Fp/Fs escape sequence (e.g., `ESC c`, `ESC 7`, `ESC 8`, `ESC M`)
        '\x30'..='\x7E' => {
            chars.next();
        }
        // Standalone ESC before control/non-ASCII: leave the following char to the main loop.
        _ => {}
    }
}

/// Consumes ECMA-48 CSI parameter (`0x30..=0x3F`), intermediate (`0x20..=0x2F`), and final
/// (`0x40..=0x7E`) bytes.
fn consume_csi_body(chars: &mut Peekable<Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if ('\x30'..='\x3F').contains(&c) {
            chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if ('\x20'..='\x2F').contains(&c) {
            chars.next();
        } else {
            break;
        }
    }
    if let Some(&final_ch) = chars.peek()
        && ('\x40'..='\x7E').contains(&final_ch)
    {
        chars.next();
    }
}

/// Consumes OSC/DCS/SOS/PM/APC payload until BEL (`\x07`), 7-bit ST (`ESC \`), 8-bit ST
/// (`U+009C`), or end-of-input (unterminated sequences consume safely to EOF without looping).
fn consume_st_terminated(chars: &mut Peekable<Chars<'_>>) {
    while let Some(c) = chars.next() {
        match c {
            '\x07' | '\u{009C}' => return,
            '\x1b' if chars.peek() == Some(&'\\') => {
                chars.next();
                return;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_7bit_and_8bit_ansi_osc_dcs_apc_and_bidi_controls() {
        let payload = concat!(
            "\x1b]52;c;cHduZWQ=\x07",
            "\x1b]8;;https://evil.example\x1b\\Click\x1b]8;;\x1b\\",
            "\x1b]0;Spoofed Title\x07",
            "\x1b[31;1mRed\x1b[0m",
            "\x1bP1$r0m\x1b\\",
            "\x1b_Gpayload\x1b\\",
            "\x1b^pm-data\x1b\\",
            "\x1bXsos-data\x1b\\",
            "\u{009B}2J",
            "\u{009D}52;c;YWJj\u{009C}",
            "\u{0090}dcs8\u{009C}",
            "\u{009F}apc8\u{009C}",
            "Safe\u{202E}txt.exe\u{202C}\u{2066}iso\u{2069}\u{200E}\u{200F}\u{061C}",
            "\r\nNext\rSpoof\x00\x01\x7f\u{0085}"
        );
        let cleaned = sanitize_untrusted(payload);
        assert_eq!(cleaned, "ClickRedSafetxt.exeiso NextSpoof");
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains('\0'));
        assert!(!cleaned.chars().any(is_bidi_control));
        assert!(!cleaned.chars().any(char::is_control));
    }

    #[test]
    fn preserves_arabic_cjk_diacritics_and_emoji() {
        let text = r"C:\Users\أحمد\تطبيقات\日本語\café\🚀\app.exe";
        assert_eq!(sanitize_untrusted(text), text);
    }

    #[test]
    fn handles_unterminated_escape_sequences_without_panicking() {
        assert_eq!(sanitize_untrusted("ok\x1b]52;c;unterminated"), "ok");
        assert_eq!(sanitize_untrusted("ok\x1b[31;1"), "ok");
        assert_eq!(sanitize_untrusted("ok\x1b"), "ok");
        assert_eq!(sanitize_untrusted("ok\u{009D}unterminated"), "ok");
        assert_eq!(sanitize_untrusted("ok\u{009B}31"), "ok");
    }
}
