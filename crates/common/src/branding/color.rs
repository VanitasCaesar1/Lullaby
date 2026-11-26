//! Colour arithmetic for the brand: `#rrggbb` parsing, WCAG 2 contrast, the label colour on a
//! fill, and the dark-mode variant of a primary colour that would be too dark on a dark page.

/// The label colour on a light fill (the hosted pages' ink).
pub const DARK_INK: &str = "#1a1a22";
/// The label colour on a dark fill.
pub const WHITE: &str = "#ffffff";
/// The raised surface of the dark theme (the card), which a dark-mode primary must stand out on.
pub const DARK_SURFACE: &str = "#1c1c22";
/// The raised surface of the light theme.
pub const LIGHT_SURFACE: &str = "#ffffff";

/// A colour as three 0–255 channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    /// `#rgb` or `#rrggbb` (any case, surrounding space ignored); `None` for anything else.
    pub fn parse(raw: &str) -> Option<Self> {
        let hex = raw.trim().strip_prefix('#')?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let digit = |i: usize| -> Option<u8> {
            let s = hex.get(i..i + 1)?;
            u8::from_str_radix(s, 16).ok()
        };
        match hex.len() {
            3 => Some(Rgb(digit(0)? * 17, digit(1)? * 17, digit(2)? * 17)),
            6 => {
                let pair = |i: usize| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
                Some(Rgb(pair(0)?, pair(2)?, pair(4)?))
            }
            _ => None,
        }
    }

    /// `#rrggbb`, lower case.
    pub fn hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }

    /// WCAG 2 relative luminance.
    pub fn luminance(self) -> f64 {
        fn channel(c: u8) -> f64 {
            let c = f64::from(c) / 255.0;
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(self.0) + 0.7152 * channel(self.1) + 0.0722 * channel(self.2)
    }

    /// `self` mixed with `other`: `amount` 0 is `self`, 1 is `other`.
    pub fn mix(self, other: Rgb, amount: f64) -> Rgb {
        let a = amount.clamp(0.0, 1.0);
        let m = |x: u8, y: u8| -> u8 {
            let v = f64::from(x) + (f64::from(y) - f64::from(x)) * a;
            // Clamped to 0–255 first, so the conversion cannot truncate.
            v.round().clamp(0.0, 255.0) as u8
        };
        Rgb(m(self.0, other.0), m(self.1, other.1), m(self.2, other.2))
    }
}

/// `#rgb` or `#rrggbb` normalised to lower-case `#rrggbb`; `None` for anything else.
pub fn normalize_hex(raw: &str) -> Option<String> {
    Rgb::parse(raw).map(Rgb::hex)
}

/// The WCAG 2 contrast ratio of two colours (1 to 21).
pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (a.luminance(), b.luminance());
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn rgb(hex: &str) -> Rgb {
    Rgb::parse(hex).unwrap_or(Rgb(0, 0, 0))
}

/// The label colour on `fill`: white unless dark ink reads better (a light brand colour).
pub fn on_color(fill: Rgb) -> &'static str {
    if contrast(fill, rgb(WHITE)) >= contrast(fill, rgb(DARK_INK)) {
        WHITE
    } else {
        DARK_INK
    }
}

/// The contrast of `fill` with the label [`on_color`] picks for it.
pub fn label_contrast(fill: Rgb) -> f64 {
    contrast(fill, rgb(on_color(fill)))
}

/// The primary colour for the dark theme when none is set: `primary` itself when it stands out on
/// the dark card (3:1, the WCAG minimum for controls), else `primary` lightened towards white
/// until it does and its button label reads (4.5:1).
pub fn dark_variant(primary: Rgb) -> Rgb {
    let surface = rgb(DARK_SURFACE);
    let white = rgb(WHITE);
    if contrast(primary, surface) >= 3.0 {
        return primary;
    }
    let mut step = 0u8;
    let mut colour = primary;
    while (contrast(colour, surface) < 3.0 || label_contrast(colour) < 4.5) && step < 11 {
        step += 1;
        colour = primary.mix(white, f64::from(step) * 0.08);
    }
    colour
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_parses_short_and_long_forms_and_refuses_the_rest() {
        assert_eq!(normalize_hex("#ABC").as_deref(), Some("#aabbcc"));
        assert_eq!(normalize_hex(" #0F766E ").as_deref(), Some("#0f766e"));
        for bad in [
            "", "#", "0f766e", "#12345", "#gggggg", "red", "#1234567", "#12 456",
        ] {
            assert_eq!(normalize_hex(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn contrast_matches_wcag_reference_values() {
        let black = Rgb(0, 0, 0);
        let white = Rgb(255, 255, 255);
        assert!((contrast(black, white) - 21.0).abs() < 0.01);
        assert!((contrast(white, white) - 1.0).abs() < 0.01);
        // #767676 on white is the classic 4.54:1.
        assert!((contrast(Rgb(0x76, 0x76, 0x76), white) - 4.54).abs() < 0.02);
    }

    #[test]
    fn labels_are_white_on_dark_fills_and_ink_on_light_ones() {
        assert_eq!(on_color(Rgb::parse("#1e3a8a").unwrap()), WHITE);
        assert_eq!(on_color(Rgb::parse("#facc15").unwrap()), DARK_INK);
        assert!(label_contrast(Rgb::parse("#1e3a8a").unwrap()) > 7.0);
    }

    #[test]
    fn a_navy_primary_is_lightened_for_the_dark_theme_and_a_bright_one_is_kept() {
        let navy = Rgb::parse("#0b1f4d").unwrap();
        let dark = dark_variant(navy);
        assert_ne!(dark, navy);
        assert!(contrast(dark, Rgb::parse(DARK_SURFACE).unwrap()) >= 3.0);
        let bright = Rgb::parse("#22c55e").unwrap();
        assert_eq!(dark_variant(bright), bright);
    }
}
