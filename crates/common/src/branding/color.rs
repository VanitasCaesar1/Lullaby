//! Colour arithmetic for the brand: `#rrggbb` parsing, WCAG 2 contrast, the label colour on a
//! fill, and the dark-mode variant of a primary colour that would be too dark on a dark page.

/// The label colour on a light fill (the hosted pages' ink).
pub const DARK_INK: &str = "#1a1a22";
/// The label colour on a dark fill.
pub const WHITE: &str = "#ffffff";
/// The raised surface of the dark theme (the card), which a dark-mode primary must stand out on.
pub const DARK_SURFACE: &str = "#10163a";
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

// ── OKLab and OKLCH ──────────────────────────────────────────────────────────────────────────────
// Björn Ottosson's OKLab, in f64. The scales are built in OKLCH because equal steps of its lightness look equal,
// which sRGB mixing does not.

/// A colour in OKLCH: perceptual lightness 0–1, chroma (0 is grey), hue in radians.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Oklch {
    l: f64,
    c: f64,
    h: f64,
}

fn srgb_to_linear(c: u8) -> f64 {
    let c = f64::from(c) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn linear_to_srgb(c: f64) -> f64 {
    if c <= 0.003_130_8 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

impl Oklch {
    fn of(colour: Rgb) -> Self {
        let (r, g, b) = (
            srgb_to_linear(colour.0),
            srgb_to_linear(colour.1),
            srgb_to_linear(colour.2),
        );
        let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
        let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
        let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
        let lightness = 0.210_454_255_3 * l + 0.793_617_785 * m - 0.004_072_046_8 * s;
        let a = 1.977_998_495_1 * l - 2.428_592_205 * m + 0.450_593_709_9 * s;
        let bb = 0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766 * s;
        Oklch {
            l: lightness,
            c: a.hypot(bb),
            h: bb.atan2(a),
        }
    }

    /// The colour as linear sRGB channels, which may fall outside 0–1 (out of gamut).
    fn linear(self) -> [f64; 3] {
        let (a, b) = (self.c * self.h.cos(), self.c * self.h.sin());
        let l = (self.l + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
        let m = (self.l - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
        let s = (self.l - 0.089_484_177_5 * a - 1.291_485_548 * b).powi(3);
        [
            4.076_741_662_1 * l - 3.307_711_591_3 * m + 0.230_969_929_2 * s,
            -1.268_438_004_6 * l + 2.609_757_401_1 * m - 0.341_319_396_5 * s,
            -0.004_196_086_3 * l - 0.703_418_614_7 * m + 1.707_614_701 * s,
        ]
    }

    fn in_gamut(self) -> bool {
        self.linear()
            .iter()
            .all(|&c| (-1e-4..=1.0 + 1e-4).contains(&c))
    }

    /// The nearest sRGB colour: lightness clamped to 0–1, then chroma reduced (hue and lightness kept) until the
    /// colour fits, then rounded to 8-bit channels.
    fn to_rgb(self) -> Rgb {
        let mut colour = Oklch {
            l: self.l.clamp(0.0, 1.0),
            c: self.c.max(0.0),
            h: self.h,
        };
        if !colour.in_gamut() {
            let (mut lo, mut hi) = (0.0, colour.c);
            for _ in 0..32 {
                let mid = (lo + hi) / 2.0;
                if (Oklch { c: mid, ..colour }).in_gamut() {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            colour.c = lo;
        }
        let [r, g, b] = colour.linear();
        // Clamped to 0–255 first, so the conversion cannot truncate.
        let byte = |c: f64| {
            (linear_to_srgb(c.clamp(0.0, 1.0)) * 255.0)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Rgb(byte(r), byte(g), byte(b))
    }
}

/// The OKLCH colour with lightness `l`, chroma `c` and hue `h`, mapped into sRGB.
fn lch(l: f64, c: f64, h: f64) -> Rgb {
    Oklch { l, c, h }.to_rgb()
}

// ── 12-step scales ───────────────────────────────────────────────────────────────────────────────
// The Radix model: 1 page background, 2 subtle background, 3/4/5 component background at rest/hover/pressed,
// 6 border, 7 interactive border, 8 strong border and focus ring, 9 solid fill (the brand colour itself), 10 solid
// hover, 11 low-contrast text, 12 high-contrast text.

/// Light or dark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Light,
    Dark,
}

/// One hue's 12 steps as `#rrggbb`, and their alpha twins as `#rrggbbaa` (the alpha colour that, laid over the
/// scheme's page step 1, gives the solid step).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Scale {
    pub solid: Vec<String>,
    pub alpha: Vec<String>,
}

/// A brand's generated colours for one scheme.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SchemeScales {
    pub accent: Scale,
    pub gray: Scale,
    /// The label on accent step 9: WHITE or DARK_INK, whichever reaches 4.5:1 (the better one).
    pub on_solid: String,
    /// When step 9 had to be moved so a label reaches 4.5:1: the colour the operator gave (step 9 is the moved one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adjusted_from: Option<String>,
}

/// Both schemes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BrandScales {
    pub light: SchemeScales,
    pub dark: SchemeScales,
}

/// Accent lightness for steps 1–12 (step 9 is the input, step 10 is derived from it; both entries are unused).
const ACCENT_L_LIGHT: [f64; 12] = [
    0.985, 0.968, 0.940, 0.912, 0.880, 0.840, 0.780, 0.640, 0.0, 0.0, 0.470, 0.300,
];
const ACCENT_L_DARK: [f64; 12] = [
    0.17, 0.20, 0.26, 0.30, 0.34, 0.39, 0.45, 0.58, 0.0, 0.0, 0.83, 0.95,
];
/// Accent chroma for steps 1–12, as a fraction of step 9's chroma.
const ACCENT_C_LIGHT: [f64; 12] = [
    0.03, 0.07, 0.16, 0.26, 0.36, 0.46, 0.6, 0.85, 1.0, 0.95, 0.85, 0.5,
];
const ACCENT_C_DARK: [f64; 12] = [
    0.12, 0.16, 0.35, 0.45, 0.5, 0.55, 0.6, 0.75, 1.0, 0.95, 0.6, 0.25,
];
/// Grey lightness for steps 1–12, after Radix's grey.
const GRAY_L_LIGHT: [f64; 12] = [
    0.985, 0.970, 0.945, 0.921, 0.898, 0.874, 0.840, 0.785, 0.645, 0.613, 0.510, 0.250,
];
const GRAY_L_DARK: [f64; 12] = [
    0.16, 0.195, 0.235, 0.27, 0.30, 0.335, 0.39, 0.48, 0.535, 0.58, 0.77, 0.94,
];
/// The grey's chroma: a hint of the hue, a little more in dark, where a faint tint reads as flat.
const GRAY_C_LIGHT: f64 = 0.009;
const GRAY_C_DARK: f64 = 0.02;
/// Below this chroma a colour has no hue worth keeping (white, black, a neutral grey), so its grey stays neutral.
const ACHROMATIC: f64 = 0.002;
/// How far a derived step's lightness moves at a time when it is nudged to reach a contrast.
const NUDGE: f64 = 0.005;

impl Scheme {
    /// The direction that adds contrast against the scheme's page: darker in light, lighter in dark.
    fn away_from_page(self) -> f64 {
        match self {
            Scheme::Light => -1.0,
            Scheme::Dark => 1.0,
        }
    }
}

/// Moves `l` by [`NUDGE`] in `direction` until the colour at (`l`, `c`, `h`) satisfies `ok`, or lightness runs out.
/// Returns the colour and the lightness it ended at.
fn nudge(mut l: f64, c: f64, h: f64, direction: f64, ok: impl Fn(Rgb) -> bool) -> (Rgb, f64) {
    loop {
        let colour = lch(l, c, h);
        let at_end = (direction < 0.0 && l <= 0.0) || (direction > 0.0 && l >= 1.0);
        if ok(colour) || at_end {
            return (colour, l);
        }
        l = (l + direction * NUDGE).clamp(0.0, 1.0);
    }
}

/// Step 10 from step 9: a little further from the page (darker in light, lighter in dark), or the other way when
/// step 9 is already at the end of the range. Either way the rounded colour must differ visibly from step 9 (at
/// least 0.03 lightness), so the distance grows until it does: near black, 8-bit rounding swallows small moves.
fn hover_step(scheme: Scheme, nine: Rgb) -> Rgb {
    let solid = Oklch::of(nine);
    let shift = match scheme {
        Scheme::Light => -0.05,
        Scheme::Dark => 0.045,
    };
    let c = solid.c * 0.95;
    // OKLab calls #010101 visibly lighter than black; a screen does not, so a channel must move too.
    let visible = |colour: Rgb| {
        let channels = nine
            .0
            .abs_diff(colour.0)
            .max(nine.1.abs_diff(colour.1))
            .max(nine.2.abs_diff(colour.2));
        (Oklch::of(colour).l - solid.l).abs() >= 0.03 && channels >= 6
    };
    let mut fallback = lch(solid.l + shift, c, solid.h);
    for k in 0..60 {
        let distance = shift.abs() + f64::from(k) * NUDGE;
        for direction in [shift.signum(), -shift.signum()] {
            let colour = lch(solid.l + direction * distance, c, solid.h);
            if visible(colour) {
                return colour;
            }
            fallback = colour;
        }
    }
    fallback
}

/// The input colour moved the least distance in OKLCH lightness until one of the two labels reaches 4.5:1, or the
/// input itself when a label already does. Ties go darker in light and lighter in dark.
fn solid_step(scheme: Scheme, input: Rgb) -> Rgb {
    if label_contrast(input) >= 4.5 {
        return input;
    }
    let base = Oklch::of(input);
    let darker = |k: f64| lch(base.l - k * NUDGE, base.c, base.h);
    let lighter = |k: f64| lch(base.l + k * NUDGE, base.c, base.h);
    for k in 1..=(1.0 / NUDGE) as u32 + 1 {
        let k = f64::from(k);
        let (first, second) = match scheme {
            Scheme::Light => (darker(k), lighter(k)),
            Scheme::Dark => (lighter(k), darker(k)),
        };
        if label_contrast(first) >= 4.5 {
            return first;
        }
        if label_contrast(second) >= 4.5 {
            return second;
        }
    }
    // Unreachable in practice: black takes a white label at 21:1.
    Rgb(0, 0, 0)
}

/// The colour plus alpha that, laid over `page`, reproduces `solid`: the lowest alpha at which every channel still
/// fits in 0–255 (Radix's method), as `#rrggbbaa`.
fn alpha_over(solid: Rgb, page: Rgb) -> String {
    let pairs = [(solid.0, page.0), (solid.1, page.1), (solid.2, page.2)];
    let needed = pairs
        .iter()
        .map(|&(s, b)| {
            let (s, b) = (f64::from(s), f64::from(b));
            if s > b {
                (s - b) / (255.0 - b)
            } else if s < b {
                (b - s) / b
            } else {
                0.0
            }
        })
        .fold(0.0_f64, f64::max);
    // Clamped to 0–255 first, so the conversion cannot truncate.
    let alpha = (needed * 255.0 - 1e-9).ceil().clamp(0.0, 255.0) as u8;
    if alpha == 0 {
        return format!("{}00", solid.hex());
    }
    let a = f64::from(alpha) / 255.0;
    let channel = |s: u8, b: u8| -> u8 {
        let (s, b) = (f64::from(s), f64::from(b));
        (b + (s - b) / a).round().clamp(0.0, 255.0) as u8
    };
    format!(
        "{}{:02x}",
        Rgb(
            channel(solid.0, page.0),
            channel(solid.1, page.1),
            channel(solid.2, page.2)
        )
        .hex(),
        alpha
    )
}

/// A scale from its 12 solid steps, with alpha twins over `page`.
fn scale(steps: &[Rgb; 12], page: Rgb) -> Scale {
    Scale {
        solid: steps.iter().map(|s| s.hex()).collect(),
        alpha: steps.iter().map(|&s| alpha_over(s, page)).collect(),
    }
}

/// The grey's 12 steps: the hue of `source` at a very low chroma (none when `source` is itself neutral). Step 8 (a
/// bordered input's edge) is nudged until it reaches 3:1 on step 1 in light (a white card is lighter than step 1, so
/// it passes there too) and on step 3 in dark (the lightest ground a night card made from these greys uses). Step 11
/// is nudged until it reaches 4.5:1 on step 2, and step 12 until it reaches 7:1 on step 1.
fn gray_steps(scheme: Scheme, source: Rgb) -> [Rgb; 12] {
    let hue = Oklch::of(source);
    let (curve, chroma) = match scheme {
        Scheme::Light => (GRAY_L_LIGHT, GRAY_C_LIGHT),
        Scheme::Dark => (GRAY_L_DARK, GRAY_C_DARK),
    };
    let c = if hue.c < ACHROMATIC { 0.0 } else { chroma };
    let mut steps = curve.map(|l| lch(l, c, hue.h));
    let away = scheme.away_from_page();
    let (step1, step2) = (steps[0], steps[1]);
    let ground = match scheme {
        Scheme::Light => steps[0],
        Scheme::Dark => steps[2],
    };
    steps[7] = nudge(curve[7], c, hue.h, away, |s| contrast(s, ground) >= 3.0).0;
    let (step11, l11) = nudge(curve[10], c, hue.h, away, |s| contrast(s, step2) >= 4.5);
    steps[10] = step11;
    // Step 12 stays clearly beyond step 11.
    let l12 = match scheme {
        Scheme::Light => curve[11].min(l11 - 0.1),
        Scheme::Dark => curve[11].max(l11 + 0.08),
    };
    steps[11] = nudge(l12, c, hue.h, away, |s| contrast(s, step1) >= 7.0).0;
    steps
}

/// The accent's 12 steps around `solid` (step 9, already moved for its label if it had to be). The other steps
/// take `input`'s hue and a share of its chroma at fixed lightness; step 11 is nudged until it reaches 4.5:1 on
/// step 2, and step 8 until it reaches 3:1 on step 1.
fn accent_steps(scheme: Scheme, input: Rgb, solid: Rgb) -> [Rgb; 12] {
    let base = Oklch::of(input);
    let (curve, chroma) = match scheme {
        Scheme::Light => (ACCENT_L_LIGHT, ACCENT_C_LIGHT),
        Scheme::Dark => (ACCENT_L_DARK, ACCENT_C_DARK),
    };
    let step = |i: usize| lch(curve[i], base.c * chroma[i], base.h);
    let mut steps: [Rgb; 12] = std::array::from_fn(step);
    let away = scheme.away_from_page();
    let (step1, step2) = (steps[0], steps[1]);
    steps[7] = nudge(curve[7], base.c * chroma[7], base.h, away, |s| {
        contrast(s, step1) >= 3.0
    })
    .0;
    steps[8] = solid;
    steps[9] = hover_step(scheme, solid);
    let (step11, l11) = nudge(curve[10], base.c * chroma[10], base.h, away, |s| {
        contrast(s, step2) >= 4.5
    });
    steps[10] = step11;
    let l12 = match scheme {
        Scheme::Light => curve[11].min(l11 - 0.1),
        Scheme::Dark => curve[11].max(l11 + 0.08),
    };
    steps[11] = lch(l12, base.c * chroma[11], base.h);
    steps
}

/// Generate one scheme from the accent (becomes step 9) and an optional grey tint (else the grey takes the accent's
/// hue at a very low chroma).
pub fn generate(scheme: Scheme, accent: Rgb, gray_tint: Option<Rgb>) -> SchemeScales {
    let gray = gray_steps(scheme, gray_tint.unwrap_or(accent));
    let page = gray[0];
    let solid = solid_step(scheme, accent);
    let steps = accent_steps(scheme, accent, solid);
    SchemeScales {
        accent: scale(&steps, page),
        gray: scale(&gray, page),
        on_solid: on_color(solid).to_string(),
        adjusted_from: (solid != accent).then(|| accent.hex()),
    }
}

/// Lullaby's hand-tuned default for both schemes. The solids are the `scales` table in `web/scripts/gen-tokens.mjs`
/// (keys `accent` and `gray`; a test keeps the two equal); the alpha twins are computed as for a generated brand. Night's
/// grey steps 6, 7, 10, 11 and 12 are the website's: its hairline and strong rule, muted and body text, and cream.
pub fn default_scales() -> BrandScales {
    fn scheme(accent: [&str; 12], gray: [&str; 12], on_solid: &str) -> SchemeScales {
        let accent = accent.map(rgb);
        let gray = gray.map(rgb);
        SchemeScales {
            accent: scale(&accent, gray[0]),
            gray: scale(&gray, gray[0]),
            on_solid: on_solid.to_string(),
            adjusted_from: None,
        }
    }
    BrandScales {
        light: scheme(
            [
                "#f8faff", "#f1f4fe", "#e3ebfe", "#d6e2fe", "#c8d7fe", "#b6c9fe", "#9ab4ff",
                "#5e81fc", "#2b3fd0", "#2230b9", "#324bc2", "#182664",
            ],
            [
                "#f8f6f1", "#f0ede5", "#edeae2", "#e8e4da", "#e3dfd4", "#ebe7dd", "#dcd7cb",
                "#8f8a7e", "#827e72", "#757165", "#4a5075", "#0c1240",
            ],
            WHITE,
        ),
        dark: scheme(
            [
                "#0d0f17", "#131520", "#1d223b", "#242b4c", "#2d355b", "#39416d", "#475183",
                "#6775b7", "#8fa2ff", "#a2b3fe", "#b6c4fd", "#e9eefe",
            ],
            [
                "#070b24", "#0b1030", "#171e4a", "#1d2556", "#222b5e", "#202542", "#383f61",
                "#6571b4", "#7682c4", "#949fd4", "#b9c3ef", "#fbf3e0",
            ],
            DARK_INK,
        ),
    }
}

// ── The save-time contrast gate ──────────────────────────────────────────────────────────────────

/// One failed pair of the save-time gate.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct GateFailure {
    pub scheme: Scheme,
    /// Which pair: "link_on_page" (accent 11 on the page), "ring_on_page" (accent 8 on the page),
    /// "link_on_surface" (accent 11 on the card surface).
    pub pair: &'static str,
    pub ratio: f64,
    pub required: f64,
    /// The nearest page colour (same hue, moved in OKLCH lightness) that passes, `#rrggbb`. For "link_on_surface" it
    /// is the nearest surface colour that passes, found the same way.
    pub suggestion: String,
}

/// The nearest colour to `background`, moved in OKLCH lightness away from the accent (lighter in light, darker in
/// dark), against which every pair in `needs` reaches its ratio; `fallback` when no lightness does.
fn nearest_passing(
    scheme: Scheme,
    background: Rgb,
    needs: &[(Rgb, f64)],
    fallback: &str,
) -> String {
    let base = Oklch::of(background);
    let passes = |b: Rgb| {
        needs
            .iter()
            .all(|&(fg, required)| contrast(fg, b) >= required)
    };
    let (colour, _) = nudge(base.l, base.c, base.h, -scheme.away_from_page(), passes);
    if passes(colour) {
        colour.hex()
    } else {
        fallback.to_string()
    }
}

/// The gate a brand must pass on save, for one scheme: accent 11 on the page background at 4.5:1 and on the card
/// `surface` at 4.5:1, accent 8 on the page at 3:1. `page` is the operator's background colour for that scheme, or
/// the scale's gray step 1 when none is set. When a page pair fails and no page lightness passes, the suggestion is
/// the scale's gray step 1.
pub fn gate(
    scheme: Scheme,
    scales: &SchemeScales,
    page: Option<Rgb>,
    surface: Rgb,
) -> Vec<GateFailure> {
    let step = |s: &Scale, i: usize| s.solid.get(i).map(|h| rgb(h)).unwrap_or(Rgb(0, 0, 0));
    let gray1 = scales.gray.solid.first().cloned().unwrap_or_default();
    let page = page.unwrap_or_else(|| rgb(&gray1));
    let (link, ring) = (step(&scales.accent, 10), step(&scales.accent, 7));
    let page_needs = [(link, 4.5), (ring, 3.0)];
    let checks: [(&'static str, Rgb, Rgb, f64); 3] = [
        ("link_on_page", link, page, 4.5),
        ("ring_on_page", ring, page, 3.0),
        ("link_on_surface", link, surface, 4.5),
    ];
    let mut page_suggestion = None;
    checks
        .iter()
        .filter_map(|&(pair, fg, bg, required)| {
            let ratio = contrast(fg, bg);
            if ratio >= required {
                return None;
            }
            let suggestion = if pair == "link_on_surface" {
                nearest_passing(scheme, surface, &[(link, 4.5)], &surface.hex())
            } else {
                page_suggestion
                    .get_or_insert_with(|| nearest_passing(scheme, page, &page_needs, &gray1))
                    .clone()
            };
            Some(GateFailure {
                scheme,
                pair,
                ratio,
                required,
                suggestion,
            })
        })
        .collect()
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

    const AWKWARD: [&str; 11] = [
        "#f6e27a", "#111114", "#39ff14", "#ffffff", "#000000", "#808080", "#2b3fd0", "#8fa2ff",
        "#ff0000", "#0000ff", "#00ffff",
    ];
    const SCHEMES: [Scheme; 2] = [Scheme::Light, Scheme::Dark];

    fn hex(s: &str) -> Rgb {
        Rgb::parse(s).unwrap()
    }

    fn lightness(s: &str) -> f64 {
        Oklch::of(hex(s)).l
    }

    #[test]
    fn oklab_round_trips_srgb_and_knows_its_reference_points() {
        assert!((Oklch::of(Rgb(255, 255, 255)).l - 1.0).abs() < 1e-3);
        assert!(Oklch::of(Rgb(0, 0, 0)).l.abs() < 1e-6);
        assert!(Oklch::of(Rgb(128, 128, 128)).c < 1e-3);
        // Pure red is L 0.628, C 0.258, h 29.2° in OKLCH.
        let red = Oklch::of(Rgb(255, 0, 0));
        assert!((red.l - 0.628).abs() < 0.002 && (red.c - 0.258).abs() < 0.002);
        assert!((red.h.to_degrees() - 29.2).abs() < 0.3);
        for raw in AWKWARD {
            assert_eq!(Oklch::of(hex(raw)).to_rgb(), hex(raw), "{raw}");
        }
        // Far out of gamut: chroma gives way, lightness stays.
        let mapped = lch(0.7, 0.5, 2.5);
        assert!((Oklch::of(mapped).l - 0.7).abs() < 0.01);
    }

    #[test]
    fn steps_keep_their_roles_in_both_schemes() {
        for raw in AWKWARD {
            for scheme in SCHEMES {
                let scales = generate(scheme, hex(raw), None);
                for scale in [&scales.accent, &scales.gray] {
                    assert_eq!(scale.solid.len(), 12);
                    assert_eq!(scale.alpha.len(), 12);
                    // Steps 1 to 8 move steadily away from the page.
                    for i in 1..8 {
                        let (prev, next) =
                            (lightness(&scale.solid[i - 1]), lightness(&scale.solid[i]));
                        match scheme {
                            Scheme::Light => {
                                assert!(next < prev + 0.005, "{raw} {scheme:?} {i}: {scale:?}")
                            }
                            Scheme::Dark => {
                                assert!(next > prev - 0.005, "{raw} {scheme:?} {i}: {scale:?}")
                            }
                        }
                    }
                    // Step 12 is further from the page than step 11.
                    let (l11, l12) = (lightness(&scale.solid[10]), lightness(&scale.solid[11]));
                    match scheme {
                        Scheme::Light => assert!(l12 < l11, "{raw} {scheme:?}"),
                        Scheme::Dark => assert!(l12 > l11, "{raw} {scheme:?}"),
                    }
                }
                // Step 9 is the input unless it was moved for its label, and step 10 differs from it visibly.
                match &scales.adjusted_from {
                    None => assert_eq!(scales.accent.solid[8], hex(raw).hex(), "{raw} {scheme:?}"),
                    Some(from) => assert_eq!(from, &hex(raw).hex()),
                }
                let (l9, l10) = (
                    lightness(&scales.accent.solid[8]),
                    lightness(&scales.accent.solid[9]),
                );
                assert!(
                    (l9 - l10).abs() >= 0.03,
                    "{raw} {scheme:?}: 9 {l9} 10 {l10}"
                );
                assert_ne!(
                    scales.accent.solid[8], scales.accent.solid[9],
                    "{raw} {scheme:?}"
                );
            }
        }
    }

    #[test]
    fn every_contrast_guarantee_holds_for_awkward_inputs() {
        for raw in AWKWARD {
            for scheme in SCHEMES {
                for tint in [None, Some(hex("#f0ede5")), Some(hex(raw))] {
                    let s = generate(scheme, hex(raw), tint);
                    let a = |i: usize| hex(&s.accent.solid[i - 1]);
                    let g = |i: usize| hex(&s.gray.solid[i - 1]);
                    let ctx = format!("{raw} {scheme:?} tint {tint:?}");
                    assert!(
                        contrast(a(11), a(2)) >= 4.5,
                        "accent 11 on 2, {ctx}: {:?}",
                        s.accent
                    );
                    assert!(
                        contrast(a(8), a(1)) >= 3.0,
                        "accent 8 on 1, {ctx}: {:?}",
                        s.accent
                    );
                    assert!(
                        contrast(g(11), g(2)) >= 4.5,
                        "gray 11 on 2, {ctx}: {:?}",
                        s.gray
                    );
                    assert!(
                        contrast(g(12), g(1)) >= 7.0,
                        "gray 12 on 1, {ctx}: {:?}",
                        s.gray
                    );
                }
            }
        }
    }

    #[test]
    fn the_label_on_step_9_reaches_4_5_and_step_9_moves_only_when_it_must() {
        for raw in AWKWARD {
            for scheme in SCHEMES {
                let s = generate(scheme, hex(raw), None);
                let solid = hex(&s.accent.solid[8]);
                assert!(s.on_solid == WHITE || s.on_solid == DARK_INK);
                assert_eq!(s.on_solid, on_color(solid));
                assert!(contrast(solid, hex(&s.on_solid)) >= 4.5, "{raw} {scheme:?}");
                let input_reads = label_contrast(hex(raw)) >= 4.5;
                assert_eq!(s.adjusted_from.is_none(), input_reads, "{raw} {scheme:?}");
            }
        }
        // Mid grey reads with neither label (3.95:1 and 4.36:1), so it moves, but only a little.
        let grey = generate(Scheme::Light, hex("#808080"), None);
        assert_eq!(grey.adjusted_from.as_deref(), Some("#808080"));
        assert!((lightness(&grey.accent.solid[8]) - lightness("#808080")).abs() < 0.08);
    }

    #[test]
    fn a_pale_yellow_takes_the_dark_label() {
        let s = generate(Scheme::Light, hex("#f6e27a"), None);
        assert_eq!(s.on_solid, DARK_INK);
        assert_eq!(s.adjusted_from, None);
        assert_eq!(s.accent.solid[8], "#f6e27a");
    }

    #[test]
    fn the_grey_takes_the_tint_or_the_accent_hue_and_stays_neutral_for_a_neutral() {
        let hue = |s: &str| Oklch::of(hex(s)).h.to_degrees();
        let blue = generate(Scheme::Light, hex("#2b3fd0"), None);
        assert!((hue(&blue.gray.solid[10]) - hue("#2b3fd0")).abs() < 15.0);
        let warm = generate(Scheme::Light, hex("#2b3fd0"), Some(hex("#c08040")));
        assert!((hue(&warm.gray.solid[10]) - hue("#c08040")).abs() < 15.0);
        for step in &generate(Scheme::Dark, hex("#808080"), None).gray.solid {
            let c = hex(step);
            assert!(c.0.abs_diff(c.1) <= 1 && c.1.abs_diff(c.2) <= 1, "{step}");
        }
    }

    fn composite(alpha: &str, page: Rgb) -> Rgb {
        let fg = hex(&alpha[..7]);
        let a = f64::from(u8::from_str_radix(&alpha[7..9], 16).unwrap()) / 255.0;
        let mix = |f: u8, b: u8| (f64::from(f) * a + f64::from(b) * (1.0 - a)).round() as u8;
        Rgb(mix(fg.0, page.0), mix(fg.1, page.1), mix(fg.2, page.2))
    }

    fn assert_alpha_twins(s: &SchemeScales, ctx: &str) {
        let page = hex(&s.gray.solid[0]);
        for scale in [&s.accent, &s.gray] {
            for (solid, alpha) in scale.solid.iter().zip(&scale.alpha) {
                assert_eq!(alpha.len(), 9, "{alpha}");
                let (got, want) = (composite(alpha, page), hex(solid));
                let close = got.0.abs_diff(want.0) <= 2
                    && got.1.abs_diff(want.1) <= 2
                    && got.2.abs_diff(want.2) <= 2;
                assert!(
                    close,
                    "{ctx}: {alpha} over {} gives {} not {solid}",
                    page.hex(),
                    got.hex()
                );
            }
        }
    }

    #[test]
    fn alpha_twins_composite_back_to_their_solids() {
        for raw in AWKWARD {
            for scheme in SCHEMES {
                assert_alpha_twins(
                    &generate(scheme, hex(raw), None),
                    &format!("{raw} {scheme:?}"),
                );
            }
        }
        let defaults = default_scales();
        assert_alpha_twins(&defaults.light, "default light");
        assert_alpha_twins(&defaults.dark, "default dark");
        // Step 1 over itself needs no alpha at all.
        assert!(defaults.light.gray.alpha[0].ends_with("00"));
    }

    #[test]
    fn default_scales_match_the_web_token_table() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../web/scripts/gen-tokens.mjs"
        );
        let source = std::fs::read_to_string(path).expect("web/scripts/gen-tokens.mjs");
        // The `light: [...]` or `dark: [...]` array inside the `<key>: {` block.
        let array = |key: &str, scheme: &str| -> Vec<String> {
            let block = &source[source.find(&format!("{key}: {{")).expect(key)..];
            let block = &block[..block.find('}').expect("block end")];
            let start = block.find(&format!("{scheme}: [")).expect(scheme);
            let list = &block[start..];
            let list = &list[list.find('[').unwrap() + 1..list.find(']').unwrap()];
            list.split(',')
                .map(|item| item.trim().trim_matches('\'').trim_matches('"').to_string())
                .filter(|item| !item.is_empty())
                .collect()
        };
        let defaults = default_scales();
        assert_eq!(array("accent", "light"), defaults.light.accent.solid);
        assert_eq!(array("accent", "dark"), defaults.dark.accent.solid);
        assert_eq!(array("gray", "light"), defaults.light.gray.solid);
        assert_eq!(array("gray", "dark"), defaults.dark.gray.solid);
        // The faces: the table names them once, as one-line string constants, and Font's stacks agree.
        let constant = |name: &str| -> String {
            let line = source
                .lines()
                .find(|l| l.starts_with(&format!("const {name} = ")))
                .unwrap_or_else(|| panic!("const {name}"));
            let value = line.split_once(" = ").expect("a constant").1.trim();
            value[1..value.len() - 1].to_string()
        };
        assert_eq!(constant("fontSans"), super::super::Font::Default.stack());
        assert_eq!(
            constant("fontDisplay"),
            super::super::Font::Default.display_stack()
        );
        // The primary is navy (paper) and cream (night) with cream and ink labels: grey steps 12 and 1 of the two schemes.
        assert_eq!(constant("primaryPaper"), defaults.light.gray.solid[11]);
        assert_eq!(constant("primaryNight"), defaults.dark.gray.solid[11]);
        assert_eq!(constant("onPrimaryPaper"), defaults.dark.gray.solid[11]);
        assert_eq!(constant("onPrimaryNight"), defaults.dark.gray.solid[0]);
        // Emails carry the same pairs: the button is the primary, its label the primary's label, and the card is the
        // table's surface in paper (the `[paper, night]` pair on the `surface:` line).
        use crate::email::{self, neutral};
        assert_eq!(constant("primaryPaper"), email::DEFAULT_BUTTON);
        assert_eq!(constant("onPrimaryPaper"), email::DEFAULT_ON_BUTTON);
        assert_eq!(constant("primaryNight"), email::DEFAULT_BUTTON_DARK);
        assert_eq!(constant("onPrimaryNight"), email::DEFAULT_ON_BUTTON_DARK);
        let surface = source
            .lines()
            .find(|l| l.trim_start().starts_with("surface: ["))
            .expect("the surface token");
        let pair: Vec<&str> = surface
            .split(['[', ']'])
            .nth(1)
            .expect("a pair")
            .split(',')
            .map(|v| v.trim().trim_matches('\''))
            .collect();
        assert_eq!(pair[0], neutral::CARD);
        assert_eq!(pair[1], neutral::CARD_DARK);
        assert_eq!(constant("litPaper"), "#8a5a12");
        assert_eq!(constant("litNight"), "#efcf92");
        assert_eq!(
            on_color(hex(&defaults.light.accent.solid[8])),
            defaults.light.on_solid
        );
        assert_eq!(
            on_color(hex(&defaults.dark.accent.solid[8])),
            defaults.dark.on_solid
        );
    }

    #[test]
    fn the_defaults_pass_the_gate() {
        let defaults = default_scales();
        let light = gate(
            Scheme::Light,
            &defaults.light,
            Some(hex("#f8f6f1")),
            hex("#ffffff"),
        );
        assert!(light.is_empty(), "{light:?}");
        let dark = gate(
            Scheme::Dark,
            &defaults.dark,
            Some(hex("#070b24")),
            hex("#10163a"),
        );
        assert!(dark.is_empty(), "{dark:?}");
        // With no page set, the scale's own grey step 1 is the page.
        assert!(gate(Scheme::Light, &defaults.light, None, hex(LIGHT_SURFACE)).is_empty());
        assert!(gate(Scheme::Dark, &defaults.dark, None, hex(DARK_SURFACE)).is_empty());
    }

    #[test]
    fn a_failing_page_gets_the_nearest_page_that_passes() {
        let scales = generate(Scheme::Light, hex("#8fa2ff"), None);
        let page = hex("#9aa0b0");
        let failures = gate(Scheme::Light, &scales, Some(page), hex("#ffffff"));
        assert!(!failures.is_empty());
        assert!(failures.iter().any(|f| f.pair == "link_on_page"));
        for failure in &failures {
            assert_eq!(failure.scheme, Scheme::Light);
            assert!(failure.ratio < failure.required);
        }
        // The suggestion is lighter than the page, keeps its hue, and passes every page pair.
        let suggestion = hex(&failures[0].suggestion);
        assert!(lightness(&failures[0].suggestion) > Oklch::of(page).l);
        assert!((Oklch::of(suggestion).h - Oklch::of(page).h).abs() < 0.3);
        let retry = gate(Scheme::Light, &scales, Some(suggestion), hex("#ffffff"));
        assert!(retry.is_empty(), "{retry:?}");

        // In dark, a pale page moves darker.
        let dark = generate(Scheme::Dark, hex("#2b3fd0"), None);
        let failures = gate(Scheme::Dark, &dark, Some(hex("#6a70a0")), hex(DARK_SURFACE));
        assert!(!failures.is_empty());
        let retry = gate(
            Scheme::Dark,
            &dark,
            Some(hex(&failures[0].suggestion)),
            hex(DARK_SURFACE),
        );
        assert!(retry.is_empty(), "{retry:?}");
        assert!(lightness(&failures[0].suggestion) < lightness("#6a70a0"));
    }

    #[test]
    fn scheme_scales_serialise_with_lowercase_schemes_and_no_empty_adjustment() {
        let json = serde_json::to_value(default_scales()).unwrap();
        assert!(json["light"].get("adjusted_from").is_none());
        assert_eq!(json["dark"]["on_solid"], DARK_INK);
        assert_eq!(serde_json::to_value(Scheme::Dark).unwrap(), "dark");
        let back: BrandScales = serde_json::from_value(json).unwrap();
        assert_eq!(back, default_scales());
    }

    /// What the generator made before step 8 was nudged, for a sample of inputs: every grey step but 8 and every
    /// accent step must still come out the same (`gray_steps`' nudge moves step 8 and nothing else). Each row is the
    /// accent input, the grey tint, the scheme, the grey steps without step 8, and the accent steps.
    #[test]
    fn the_step_8_nudge_leaves_every_other_generated_step_alone() {
        let pins: [(&str, Option<&str>, Scheme, &str, &str); 12] = [
        (
            "#0f766e",
            None,
            Scheme::Light,
            "#f4fcfb #eff7f6 #e7efee #dfe7e6 #d7dfde #cfd7d6 #c4cccb #888f8e #7e8685 #616867 #1d2322",
            "#f8fbfa #f0f6f5 #e2eeec #d2e7e4 #c2dfdb #afd3ce #92c3bc #539b93 #0f766e #00675f #1b6861 #0f3531",
        ),
        (
            "#0f766e",
            None,
            Scheme::Dark,
            "#04100f #0a1816 #13211f #1b2a28 #22312f #2b3a38 #394947 #61716f #6e7e7c #a7b9b6 #ddf0ed",
            "#0a1110 #0f1817 #112926 #143431 #1a3f3b #244d49 #315f5a #4a8780 #0f766e #2d837b #a2d3cc #dff3f1",
        ),
        (
            "#0f766e",
            Some("#c08040"),
            Scheme::Light,
            "#fff9f4 #faf4ef #f1ece7 #e9e4df #e2dcd7 #dad4d0 #cfc9c5 #928d88 #88837f #6a6561 #25211d",
            "#f8fbfa #f0f6f5 #e2eeec #d2e7e4 #c2dfdb #afd3ce #92c3bc #539b93 #0f766e #00675f #1b6861 #0f3531",
        ),
        (
            "#0f766e",
            Some("#c08040"),
            Scheme::Dark,
            "#130b05 #1b130b #251c14 #2e241c #352c23 #3e352c #4d433a #766b62 #83786e #beb2a7 #f5e9de",
            "#0a1110 #0f1817 #112926 #143431 #1a3f3b #244d49 #315f5a #4a8780 #0f766e #2d837b #a2d3cc #dff3f1",
        ),
        (
            "#e11d48",
            None,
            Scheme::Light,
            "#fff8f8 #fbf3f3 #f3eaea #ebe3e3 #e3dbdb #dbd3d3 #d0c8c8 #938c8b #898282 #6b6464 #262020",
            "#fff8f8 #fff1f0 #ffe4e4 #ffd7d7 #ffc7c8 #ffb4b5 #ff9499 #e84e60 #e11d48 #cb0a3d #ab0031 #590818",
        ),
        (
            "#e11d48",
            None,
            Scheme::Dark,
            "#150a0a #1d1112 #271a1b #302323 #372a2a #403333 #4f4141 #796969 #867676 #c1afaf #f8e6e6",
            "#1a0a0b #240f10 #420f16 #55101a #651622 #79202c #902d39 #c94655 #e11d48 #ed3d58 #ffaeb1 #ffe8e8",
        ),
        (
            "#e11d48",
            Some("#c08040"),
            Scheme::Light,
            "#fff9f4 #faf4ef #f1ece7 #e9e4df #e2dcd7 #dad4d0 #cfc9c5 #928d88 #88837f #6a6561 #25211d",
            "#fff8f8 #fff1f0 #ffe4e4 #ffd7d7 #ffc7c8 #ffb4b5 #ff9499 #e84e60 #e11d48 #cb0a3d #ab0031 #590818",
        ),
        (
            "#e11d48",
            Some("#c08040"),
            Scheme::Dark,
            "#130b05 #1b130b #251c14 #2e241c #352c23 #3e352c #4d433a #766b62 #83786e #beb2a7 #f5e9de",
            "#1a0a0b #240f10 #420f16 #55101a #651622 #79202c #902d39 #c94655 #e11d48 #ed3d58 #ffaeb1 #ffe8e8",
        ),
        (
            "#f6e27a",
            None,
            Scheme::Light,
            "#fbfaf4 #f6f5ef #eeede6 #e6e5de #dfddd7 #d7d6cf #cccbc4 #8f8e88 #85847e #676660 #23221d",
            "#fbfaf7 #f6f5ee #eeecdd #e7e3ca #dfd9b7 #d4cca0 #c3b980 #9d8d36 #f6e27a #e4d270 #695b00 #362e00",
        ),
        (
            "#f6e27a",
            None,
            Scheme::Dark,
            "#0f0d04 #17150a #201e13 #29271b #302e23 #39372b #484539 #706e61 #7d7b6d #b7b5a6 #eeecdd",
            "#111008 #18160b #292408 #352e05 #40380a #4f4512 #60561e #897b31 #f6e27a #fff1a8 #d4c98f #f4efd7",
        ),
        (
            "#f6e27a",
            Some("#c08040"),
            Scheme::Light,
            "#fff9f4 #faf4ef #f1ece7 #e9e4df #e2dcd7 #dad4d0 #cfc9c5 #928d88 #88837f #6a6561 #25211d",
            "#fbfaf7 #f6f5ee #eeecdd #e7e3ca #dfd9b7 #d4cca0 #c3b980 #9d8d36 #f6e27a #e4d270 #695b00 #362e00",
        ),
        (
            "#f6e27a",
            Some("#c08040"),
            Scheme::Dark,
            "#130b05 #1b130b #251c14 #2e241c #352c23 #3e352c #4d433a #766b62 #83786e #beb2a7 #f5e9de",
            "#111008 #18160b #292408 #352e05 #40380a #4f4512 #60561e #897b31 #f6e27a #fff1a8 #d4c98f #f4efd7",
        ),
        ];
        for (raw, tint, scheme, gray, accent) in pins {
            let s = generate(scheme, hex(raw), tint.map(hex));
            let ctx = format!("{raw} {tint:?} {scheme:?}");
            let kept: Vec<&str> = s
                .gray
                .solid
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != 7)
                .map(|(_, h)| h.as_str())
                .collect();
            assert_eq!(kept.join(" "), gray, "grey steps, {ctx}");
            assert_eq!(s.accent.solid.join(" "), accent, "accent steps, {ctx}");
        }
    }

    /// Bordered inputs draw grey step 8: it reaches 3:1 on the card (step 1 in light, which a white card is lighter than;
    /// step 3 in dark, the lightest ground a night card made from the greys uses) for any accent and tint.
    #[test]
    fn grey_step_8_reaches_3_to_1_for_a_spread_of_accents_and_tints() {
        let tints = [
            None,
            Some(hex("#f0ede5")),
            Some(hex("#c08040")),
            Some(hex("#0f766e")),
            Some(hex("#e11d48")),
            Some(hex("#ffffff")),
            Some(hex("#000000")),
        ];
        for raw in AWKWARD.into_iter().chain(["#0f766e", "#e11d48", "#c08040"]) {
            for tint in tints {
                let light = generate(Scheme::Light, hex(raw), tint);
                let g = |i: usize| hex(&light.gray.solid[i - 1]);
                let ctx = format!("{raw} tint {tint:?}");
                assert!(contrast(g(8), g(1)) >= 3.0, "light step 8 on 1, {ctx}");
                assert!(
                    contrast(g(8), hex("#ffffff")) >= 3.0,
                    "light step 8 on white, {ctx}"
                );
                let dark = generate(Scheme::Dark, hex(raw), tint);
                let g = |i: usize| hex(&dark.gray.solid[i - 1]);
                assert!(contrast(g(8), g(3)) >= 3.0, "dark step 8 on 3, {ctx}");
                assert!(contrast(g(8), g(1)) >= 3.0, "dark step 8 on 1, {ctx}");
            }
        }
    }

    /// The measured pairs of docs/designs/night-design-system.md ("Colour: night and paper"), both themes, each at its
    /// minimum (4.5 for text, 3 for a mark, a border or a ring). `web/src/styles/tokens.contrast.test.ts` checks the same
    /// pairs from the generated tokens.css.
    #[test]
    fn the_measured_pairs_meet_their_minimums() {
        let defaults = default_scales();
        // (name, foreground, background, minimum, the ratio the design records)
        let pairs: Vec<(&str, Rgb, Rgb, f64, f64)> = {
            let l = |i: usize| hex(&defaults.light.gray.solid[i - 1]);
            let d = |i: usize| hex(&defaults.dark.gray.solid[i - 1]);
            let (la, da) = (
                |i: usize| hex(&defaults.light.accent.solid[i - 1]),
                |i: usize| hex(&defaults.dark.accent.solid[i - 1]),
            );
            let (paper_card, night_card) = (hex("#fffdf7"), hex(DARK_SURFACE));
            vec![
                ("paper fg on ground", l(12), l(1), 4.5, 16.53),
                ("night fg on ground", d(12), d(1), 4.5, 17.55),
                ("paper fg on card", l(12), paper_card, 4.5, 17.55),
                ("night fg on card", d(12), night_card, 4.5, 15.86),
                ("paper fg-muted on card", l(11), paper_card, 4.5, 7.66),
                ("night fg-muted on card", d(11), night_card, 4.5, 10.11),
                ("paper fg-subtle on card", l(10), paper_card, 4.5, 4.79),
                ("night fg-subtle on card", d(10), night_card, 4.5, 6.82),
                ("paper lit on ground", hex("#8a5a12"), l(1), 3.0, 5.47),
                ("night lit on ground", hex("#efcf92"), d(1), 3.0, 12.94),
                ("paper lit on card", hex("#8a5a12"), paper_card, 3.0, 5.81),
                ("night lit on card", hex("#efcf92"), night_card, 3.0, 11.70),
                ("paper ring on ground", la(8), l(1), 3.0, 3.23),
                ("night ring on ground", da(8), d(1), 3.0, 4.44),
                ("paper ring on card", la(8), paper_card, 3.0, 3.43),
                ("night ring on card", da(8), night_card, 3.0, 4.01),
                ("paper border-strong on card", l(8), paper_card, 3.0, 3.38),
                ("night border-strong on card", d(8), night_card, 3.0, 3.82),
                (
                    "paper primary label",
                    hex("#fbf3e0"),
                    hex("#0c1240"),
                    4.5,
                    16.15,
                ),
                (
                    "night primary label",
                    hex("#070b24"),
                    hex("#fbf3e0"),
                    4.5,
                    17.55,
                ),
                (
                    "paper primary hover label",
                    hex("#fbf3e0"),
                    hex("#1b2463"),
                    4.5,
                    12.84,
                ),
                (
                    "night primary hover label",
                    hex("#070b24"),
                    hex("#e8dbb8"),
                    4.5,
                    14.09,
                ),
                (
                    "paper danger-fg on card",
                    hex("#c62a2f"),
                    paper_card,
                    4.5,
                    5.47,
                ),
                (
                    "night danger-fg on card",
                    hex("#ff6369"),
                    night_card,
                    4.5,
                    6.04,
                ),
                (
                    "paper warning-fg on card",
                    hex("#8a5300"),
                    paper_card,
                    4.5,
                    6.22,
                ),
                (
                    "night warning-fg on card",
                    hex("#f5c04a"),
                    night_card,
                    4.5,
                    10.45,
                ),
            ]
        };
        for (name, fg, bg, minimum, recorded) in pairs {
            let ratio = contrast(fg, bg);
            assert!(ratio >= minimum, "{name}: {ratio:.2} is under {minimum}");
            assert!(
                (ratio - recorded).abs() < 0.02,
                "{name}: measured {ratio:.2}, the design records {recorded}"
            );
        }
    }
}
