//! The brand: what the service calls itself and how its hosted pages and emails look.
//!
//! Three layers, each filling what the one above leaves unset:
//!
//! 1. an app's own branding (`client_branding`, edited in the console under the app), then the
//!    app's registration metadata (`oauth_clients`: logo, privacy and terms links, and the older
//!    colour columns);
//! 2. the deployment's branding (`branding_settings`, the console's Branding page);
//! 3. `[branding]` in config.toml and the environment (`PRODUCT_NAME`, ...), so a fresh deployment
//!    is branded without touching the database; then Lullaby's defaults.
//!
//! An empty string in a layer means "none here, do not inherit" (an app that wants no login
//! message although the deployment has one). [`ResolvedBrand::resolve`] merges the layers; the
//! result is what the server injects into the hosted pages (title, icon, colours before first
//! paint), what `GET /branding` answers, and what emails, SMS, the TOTP issuer and the passkey
//! prompt use for the product name.

pub mod color;
pub mod css;
pub mod texts;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use self::color::Rgb;

/// The product name when `[branding]` sets none.
pub const DEFAULT_PRODUCT_NAME: &str = "Lullaby";

/// The longest product name accepted, in characters.
pub const PRODUCT_NAME_MAX_CHARS: usize = 64;
/// The longest login message, in characters.
pub const LOGIN_MESSAGE_MAX_CHARS: usize = 280;
/// The longest address accepted for a link or an image.
pub const URL_MAX_CHARS: usize = 2048;

/// The primary colour of the default look (tokens.css), light and dark.
pub const DEFAULT_PRIMARY: &str = "#2b3fd0";
pub const DEFAULT_PRIMARY_DARK: &str = "#8fa2ff";

/// File extensions of uploaded assets, by the type sniffed from their bytes.
pub const ASSET_EXTENSIONS: &[&str] = &["png", "jpg", "gif", "webp", "ico", "svg", "woff2", "woff"];

/// How the sign-in page is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// One card in the middle of the page.
    #[default]
    Centered,
    /// The card on one side, a panel with the background image (or the brand colour) on the other.
    Split,
    /// The background image fills the page behind the card.
    FullBleed,
}

/// How round corners are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Corners {
    Square,
    Subtle,
    #[default]
    Rounded,
    Pill,
}

/// The typeface. Every choice but `custom` is either the bundled Manrope or a stack of fonts the
/// visitor's system already has: no font is fetched from a third party.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Font {
    /// Manrope, bundled with Lullaby.
    #[default]
    Default,
    /// The platform's UI font (San Francisco, Segoe UI, Roboto...).
    System,
    Humanist,
    Geometric,
    Serif,
    Rounded,
    Mono,
    /// A WOFF or WOFF2 file uploaded as a brand asset (`custom_font_url`).
    Custom,
}

impl Font {
    /// The CSS `font-family` value.
    pub fn stack(self) -> &'static str {
        match self {
            Font::Default => "'Manrope Variable', ui-sans-serif, system-ui, sans-serif",
            Font::System => {
                "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
            }
            Font::Humanist => {
                "Seravek, 'Gill Sans Nova', Ubuntu, Calibri, 'DejaVu Sans', source-sans-pro, sans-serif"
            }
            Font::Geometric => {
                "Avenir, Montserrat, Corbel, 'URW Gothic', source-sans-pro, sans-serif"
            }
            Font::Serif => "Charter, 'Bitstream Charter', 'Sitka Text', Cambria, Georgia, serif",
            Font::Rounded => {
                "ui-rounded, 'Hiragino Maru Gothic ProN', Quicksand, Comfortaa, Manjari, 'Arial Rounded MT', 'Arial Rounded MT Bold', Calibri, source-sans-pro, sans-serif"
            }
            Font::Mono => {
                "ui-monospace, 'Cascadia Code', 'Source Code Pro', Menlo, Consolas, 'DejaVu Sans Mono', monospace"
            }
            Font::Custom => "'Brand Font', 'Manrope Variable', ui-sans-serif, system-ui, sans-serif",
        }
    }
}

/// How the primary button looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ButtonStyle {
    #[default]
    Solid,
    /// A tint of the primary colour with the primary colour's text.
    Soft,
    Outline,
}

/// Light, dark, or the visitor's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ColorScheme {
    #[default]
    Auto,
    Light,
    Dark,
}

/// The look of a brand layer. Every field is optional: unset inherits from the layer below; an
/// empty string clears it (no value, not inherited).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BrandLook {
    /// The logo above the card (light theme): an https URL or an uploaded asset's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    /// The logo on the dark theme. Unset: the light logo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_dark_url: Option<String>,
    /// The square icon: the browser tab's icon and the mark in the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    /// `#rrggbb`: buttons, links, focus rings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    /// The primary colour on the dark theme. Unset: derived from the light one so it stands out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color_dark: Option<String>,
    /// The page behind the card, light theme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color: Option<String>,
    /// The page behind the card, dark theme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color_dark: Option<String>,
    /// The soft glow behind the card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    /// The split layout's panel, or the full-bleed page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_image_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub layout: Option<Layout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub corners: Option<Corners>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub font: Option<Font>,
    /// The uploaded WOFF or WOFF2 file of `font = "custom"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_font_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub button_style: Option<ButtonStyle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub color_scheme: Option<ColorScheme>,
    /// One line above the card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    /// "Powered by Lullaby" under the card. Default off: the pages carry only the brand unless the operator turns it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_powered_by: Option<bool>,
    /// A stylesheet for the hosted sign-in pages (checked by [`css::check_css`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_css: Option<String>,
}

/// The names of [`BrandLook`]'s fields, for refusing an unknown key in an API body.
pub const LOOK_FIELDS: &[&str] = &[
    "logo_url",
    "logo_dark_url",
    "icon_url",
    "primary_color",
    "primary_color_dark",
    "background_color",
    "background_color_dark",
    "accent_color",
    "background_image_url",
    "layout",
    "corners",
    "font",
    "custom_font_url",
    "button_style",
    "color_scheme",
    "login_message",
    "privacy_url",
    "terms_url",
    "support_url",
    "show_powered_by",
    "custom_css",
];

/// One stored layer (the deployment's or an app's): a name and a look.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BrandSettings {
    /// What the service calls itself (the deployment), or the name the app's pages show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(flatten)]
    pub look: BrandLook,
}

/// `[branding]` in config.toml: the product name and the defaults of the deployment's look.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BrandingConfig {
    /// The name people see (`PRODUCT_NAME` overrides). Default `Lullaby`.
    #[serde(default = "default_product_name")]
    pub product_name: String,
    /// The language of the hosted pages and emails when the request asks for none Lullaby has
    /// (`DEFAULT_LOCALE` overrides): one of [`crate::i18n::SUPPORTED`]. Default `en`.
    #[serde(default = "default_locale")]
    pub default_locale: String,
    /// Any [`BrandLook`] field (`primary_color`, `logo_url`, `layout`, ...).
    #[serde(flatten)]
    pub look: BrandLook,
}

fn default_product_name() -> String {
    DEFAULT_PRODUCT_NAME.to_string()
}

pub(crate) fn default_locale() -> String {
    crate::i18n::FALLBACK.to_string()
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            product_name: default_product_name(),
            default_locale: default_locale(),
            look: BrandLook::default(),
        }
    }
}

/// Environment variables that set a `[branding]` field.
const ENV_FIELDS: &[(&str, &str)] = &[
    ("BRAND_LOGO_URL", "logo_url"),
    ("BRAND_LOGO_DARK_URL", "logo_dark_url"),
    ("BRAND_ICON_URL", "icon_url"),
    ("BRAND_PRIMARY_COLOR", "primary_color"),
    ("BRAND_PRIMARY_COLOR_DARK", "primary_color_dark"),
    ("BRAND_BACKGROUND_COLOR", "background_color"),
    ("BRAND_PRIVACY_URL", "privacy_url"),
    ("BRAND_TERMS_URL", "terms_url"),
    ("BRAND_SUPPORT_URL", "support_url"),
];

impl BrandingConfig {
    /// Apply `PRODUCT_NAME` and the `BRAND_*` variables (surrounding space removed; a blank value
    /// is ignored).
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        if let Some(v) = env("PRODUCT_NAME").filter(|v| !v.trim().is_empty()) {
            self.product_name = v.trim().to_string();
        }
        if let Some(v) = env("DEFAULT_LOCALE").filter(|v| !v.trim().is_empty()) {
            self.default_locale = v.trim().to_ascii_lowercase();
        }
        for (var, field) in ENV_FIELDS {
            let Some(v) = env(var).filter(|v| !v.trim().is_empty()) else {
                continue;
            };
            let v = Some(v.trim().to_string());
            match *field {
                "logo_url" => self.look.logo_url = v,
                "logo_dark_url" => self.look.logo_dark_url = v,
                "icon_url" => self.look.icon_url = v,
                "primary_color" => self.look.primary_color = v,
                "primary_color_dark" => self.look.primary_color_dark = v,
                "background_color" => self.look.background_color = v,
                "privacy_url" => self.look.privacy_url = v,
                "terms_url" => self.look.terms_url = v,
                "support_url" => self.look.support_url = v,
                _ => {}
            }
        }
    }

    /// The name must be printable and short, and must not contain `:` (see
    /// [`check_product_name`]); the look must pass [`BrandLook::problems`].
    pub fn validate(&self) -> Result<(), String> {
        check_product_name(&self.product_name)
            .map_err(|why| format!("branding.product_name {why}"))?;
        if let Some(p) = self.look.problems().first() {
            return Err(format!("branding.{}: {}", p.field, p.message));
        }
        if !crate::i18n::SUPPORTED.contains(&self.default_locale.as_str()) {
            return Err(format!(
                "branding.default_locale must be one of {}",
                crate::i18n::SUPPORTED.join(", ")
            ));
        }
        Ok(())
    }
}

/// Why `name` cannot be the product name, if it cannot: empty, longer than 64 characters, or
/// holding a colon or a control character. An `otpauth://` URI uses the issuer as the label prefix
/// before a colon, so a colon in it would break every authenticator app enrolment.
pub fn check_product_name(name: &str) -> Result<(), &'static str> {
    let name = name.trim();
    if name.is_empty() {
        return Err("is empty");
    }
    if name.chars().count() > PRODUCT_NAME_MAX_CHARS {
        return Err("is longer than 64 characters");
    }
    if name.chars().any(|c| c.is_control() || c == ':') {
        return Err("must not contain a colon or control characters");
    }
    Ok(())
}

/// A problem with one field, for the console to show beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrandProblem {
    pub field: String,
    pub message: String,
}

fn problem(field: &str, message: impl Into<String>) -> BrandProblem {
    BrandProblem {
        field: field.to_string(),
        message: message.into(),
    }
}

/// Whether `raw` is an https URL with a host and no credentials, spaces or control characters
/// ([`crate::html::is_safe_url`] with no own origin to allow).
pub fn is_https_url(raw: &str) -> bool {
    crate::html::is_safe_url(raw, "")
}

/// The origin (`https://host[:port]`) of an https URL, for the page's Content-Security-Policy.
pub fn https_origin(raw: &str) -> Option<String> {
    if !is_https_url(raw) {
        return None;
    }
    let u = url::Url::parse(raw).ok()?;
    Some(u.origin().ascii_serialization())
}

/// What an image field may hold: an uploaded asset's address or an https URL.
fn image_problem(field: &str, value: &str, fonts: bool) -> Option<BrandProblem> {
    if value.is_empty() {
        return None;
    }
    if css::is_asset_path(value) {
        let is_font = value.ends_with(".woff2") || value.ends_with(".woff");
        return match (fonts, is_font) {
            (true, false) => Some(problem(field, "Upload a WOFF or WOFF2 font file")),
            (false, true) => Some(problem(field, "A font file is not an image")),
            _ => None,
        };
    }
    if fonts {
        return Some(problem(
            field,
            "Upload the font; a font is served by Lullaby only",
        ));
    }
    (!is_https_url(value)).then(|| {
        problem(
            field,
            "Upload an image, or give an https address (https://...)",
        )
    })
}

fn link_problem(field: &str, value: &str) -> Option<BrandProblem> {
    (!value.is_empty() && !is_https_url(value))
        .then(|| problem(field, "Give an https address (https://...)"))
}

fn color_problem(field: &str, value: &str) -> Option<BrandProblem> {
    (!value.is_empty() && color::normalize_hex(value).is_none())
        .then(|| problem(field, "Give a colour as #rrggbb"))
}

impl BrandLook {
    /// Every problem with the look, field by field. Colours must be hex, images uploaded assets
    /// or https URLs, links https, the custom font an uploaded font, the login message short
    /// plain text and the custom CSS must pass [`css::check_css`].
    pub fn problems(&self) -> Vec<BrandProblem> {
        let mut out = Vec::new();
        let images = [
            ("logo_url", &self.logo_url),
            ("logo_dark_url", &self.logo_dark_url),
            ("icon_url", &self.icon_url),
            ("background_image_url", &self.background_image_url),
        ];
        for (field, value) in images {
            if let Some(v) = value {
                out.extend(image_problem(field, v, false));
            }
        }
        if let Some(v) = &self.custom_font_url {
            out.extend(image_problem("custom_font_url", v, true));
        }
        let colors = [
            ("primary_color", &self.primary_color),
            ("primary_color_dark", &self.primary_color_dark),
            ("background_color", &self.background_color),
            ("background_color_dark", &self.background_color_dark),
            ("accent_color", &self.accent_color),
        ];
        for (field, value) in colors {
            if let Some(v) = value {
                out.extend(color_problem(field, v));
            }
        }
        let links = [
            ("privacy_url", &self.privacy_url),
            ("terms_url", &self.terms_url),
            ("support_url", &self.support_url),
        ];
        for (field, value) in links {
            if let Some(v) = value {
                out.extend(link_problem(field, v));
            }
        }
        if let Some(m) = &self.login_message {
            if m.chars().count() > LOGIN_MESSAGE_MAX_CHARS {
                out.push(problem(
                    "login_message",
                    format!("At most {LOGIN_MESSAGE_MAX_CHARS} characters"),
                ));
            } else if m.chars().any(char::is_control) || m.contains(['<', '>']) {
                out.push(problem(
                    "login_message",
                    "One line of plain text, no markup",
                ));
            }
        }
        if self.font == Some(Font::Custom)
            && self.custom_font_url.as_deref().is_none_or(str::is_empty)
        {
            out.push(problem("custom_font_url", "Upload the font file to use"));
        }
        if let Some(c) = &self.custom_css {
            if let Err(css::CssProblem(why)) = css::check_css(c) {
                out.push(problem("custom_css", why));
            }
        }
        out
    }

    /// The same look with colours normalised (`#ABC` to `#aabbcc`) and text trimmed.
    pub fn normalized(&self) -> BrandLook {
        let trim = |v: &Option<String>| v.as_ref().map(|s| s.trim().to_string());
        let hex = |v: &Option<String>| {
            v.as_ref().map(|s| {
                let s = s.trim();
                if s.is_empty() {
                    String::new()
                } else {
                    color::normalize_hex(s).unwrap_or_else(|| s.to_string())
                }
            })
        };
        BrandLook {
            logo_url: trim(&self.logo_url),
            logo_dark_url: trim(&self.logo_dark_url),
            icon_url: trim(&self.icon_url),
            primary_color: hex(&self.primary_color),
            primary_color_dark: hex(&self.primary_color_dark),
            background_color: hex(&self.background_color),
            background_color_dark: hex(&self.background_color_dark),
            accent_color: hex(&self.accent_color),
            background_image_url: trim(&self.background_image_url),
            layout: self.layout,
            corners: self.corners,
            font: self.font,
            custom_font_url: trim(&self.custom_font_url),
            button_style: self.button_style,
            color_scheme: self.color_scheme,
            login_message: trim(&self.login_message),
            privacy_url: trim(&self.privacy_url),
            terms_url: trim(&self.terms_url),
            support_url: trim(&self.support_url),
            show_powered_by: self.show_powered_by,
            custom_css: self.custom_css.clone(),
        }
    }

    /// Every uploaded asset this look names.
    pub fn asset_paths(&self) -> Vec<String> {
        let mut out: Vec<String> = [
            &self.logo_url,
            &self.logo_dark_url,
            &self.icon_url,
            &self.background_image_url,
            &self.custom_font_url,
        ]
        .into_iter()
        .flatten()
        .filter(|v| css::is_asset_path(v))
        .cloned()
        .collect();
        if let Some(c) = &self.custom_css {
            let mut rest = c.as_str();
            while let Some(at) = rest.find("/branding/assets/") {
                let tail = &rest[at..];
                let end = tail
                    .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '/' || ch == '.'))
                    .unwrap_or(tail.len());
                if css::is_asset_path(&tail[..end]) {
                    out.push(tail[..end].to_string());
                }
                rest = &tail[end.max(1)..];
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The names of the fields that differ between `self` and `other` (for the audit log).
    pub fn changed_fields(&self, other: &BrandLook) -> Vec<&'static str> {
        let a = serde_json::to_value(self).unwrap_or_default();
        let b = serde_json::to_value(other).unwrap_or_default();
        LOOK_FIELDS
            .iter()
            .copied()
            .filter(|f| a.get(*f) != b.get(*f))
            .collect()
    }
}

/// `upper` over `lower`, field by field: a field `upper` sets (even to "") wins.
fn layer(upper: &BrandLook, lower: &BrandLook) -> BrandLook {
    fn pick<T: Clone>(a: &Option<T>, b: &Option<T>) -> Option<T> {
        a.clone().or_else(|| b.clone())
    }
    BrandLook {
        logo_url: pick(&upper.logo_url, &lower.logo_url),
        logo_dark_url: pick(&upper.logo_dark_url, &lower.logo_dark_url),
        icon_url: pick(&upper.icon_url, &lower.icon_url),
        primary_color: pick(&upper.primary_color, &lower.primary_color),
        primary_color_dark: pick(&upper.primary_color_dark, &lower.primary_color_dark),
        background_color: pick(&upper.background_color, &lower.background_color),
        background_color_dark: pick(&upper.background_color_dark, &lower.background_color_dark),
        accent_color: pick(&upper.accent_color, &lower.accent_color),
        background_image_url: pick(&upper.background_image_url, &lower.background_image_url),
        layout: pick(&upper.layout, &lower.layout),
        corners: pick(&upper.corners, &lower.corners),
        font: pick(&upper.font, &lower.font),
        custom_font_url: pick(&upper.custom_font_url, &lower.custom_font_url),
        button_style: pick(&upper.button_style, &lower.button_style),
        color_scheme: pick(&upper.color_scheme, &lower.color_scheme),
        login_message: pick(&upper.login_message, &lower.login_message),
        privacy_url: pick(&upper.privacy_url, &lower.privacy_url),
        terms_url: pick(&upper.terms_url, &lower.terms_url),
        support_url: pick(&upper.support_url, &lower.support_url),
        show_powered_by: pick(&upper.show_powered_by, &lower.show_powered_by),
        // Custom CSS does not inherit: the deployment's and the app's are both served, in that
        // order (see `ResolvedBrand::custom_css`).
        custom_css: upper.custom_css.clone(),
    }
}

/// What the app's registration (`oauth_clients`) says about its look: its logo, links and the
/// older colour columns, as the bottom of the app's layer.
#[derive(Debug, Clone, Default)]
pub struct AppMetadata {
    pub client_id: String,
    pub name: String,
    pub look: BrandLook,
    /// An https stylesheet the app's registration names (`custom_css_url`).
    pub custom_css_url: Option<String>,
}

/// The app part of a resolution: its registration and its own branding row, if any.
#[derive(Debug, Clone, Default)]
pub struct AppLayer {
    pub metadata: AppMetadata,
    pub settings: Option<BrandSettings>,
}

/// The fields an organization's branding may set: its logos and icon, its colours, the line above
/// the card and its support link. Never stylesheets, fonts, layout, the legal links or texts:
/// an organization's admins are not the deployment's, so they cannot restyle or reword the pages.
pub const ORG_LOOK_FIELDS: &[&str] = &[
    "logo_url",
    "logo_dark_url",
    "icon_url",
    "primary_color",
    "primary_color_dark",
    "background_color",
    "background_color_dark",
    "accent_color",
    "login_message",
    "support_url",
];

impl BrandLook {
    /// Only the fields an organization may set ([`ORG_LOOK_FIELDS`]).
    pub fn organization_part(&self) -> BrandLook {
        BrandLook {
            logo_url: self.logo_url.clone(),
            logo_dark_url: self.logo_dark_url.clone(),
            icon_url: self.icon_url.clone(),
            primary_color: self.primary_color.clone(),
            primary_color_dark: self.primary_color_dark.clone(),
            background_color: self.background_color.clone(),
            background_color_dark: self.background_color_dark.clone(),
            accent_color: self.accent_color.clone(),
            login_message: self.login_message.clone(),
            support_url: self.support_url.clone(),
            ..BrandLook::default()
        }
    }
}

/// The organization part of a resolution: an organization-scoped sign-in (the `organization`
/// parameter, an invitation, the organization's SSO) shows the organization's brand over the
/// app's and the deployment's.
#[derive(Debug, Clone, Default)]
pub struct OrgLayer {
    pub organization_id: String,
    pub slug: String,
    pub name: String,
    /// `organizations.branding`; only [`ORG_LOOK_FIELDS`] and `product_name` (the name to show)
    /// are used.
    pub settings: BrandSettings,
}

/// The colours a page uses, every one filled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BrandColors {
    pub primary: String,
    pub on_primary: String,
    pub primary_dark: String,
    pub on_primary_dark: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_dark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
}

/// The brand a page or a message uses: every layer merged, every colour filled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ResolvedBrand {
    /// The deployment's product name.
    pub product_name: String,
    /// The name the page shows: the app's branded name, else the product name.
    pub display_name: String,
    /// The app the page is for, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The organization whose brand is on top, for an organization-scoped sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_slug: Option<String>,
    /// The organization's name as its branding shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_dark_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_image_url: Option<String>,
    pub colors: BrandColors,
    #[schema(value_type = String)]
    pub layout: Layout,
    #[schema(value_type = String)]
    pub corners: Corners,
    #[schema(value_type = String)]
    pub font: Font,
    /// The CSS `font-family` of `font`.
    pub font_stack: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_font_url: Option<String>,
    #[schema(value_type = String)]
    pub button_style: ButtonStyle,
    #[schema(value_type = String)]
    pub color_scheme: ColorScheme,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    pub show_powered_by: bool,
    /// The stylesheets of the hosted sign-in pages, in order: the deployment's, the app's, and an
    /// https stylesheet named by the app's registration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_css_urls: Vec<String>,
    /// The changed words, by key (see [`texts`]), for [`Self::locale`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub texts: BTreeMap<String, String>,
    /// The language of the page: the first of `ui_locales` and `Accept-Language` that Lullaby
    /// has a catalogue for, else the deployment's `default_locale` ([`crate::i18n`]).
    #[serde(default = "crate::branding::default_locale")]
    pub locale: String,
}

/// A short digest of `css`, for a stylesheet address that changes when the sheet does.
pub fn css_version(css: &str) -> String {
    crate::crypto::sha256_hex(css).chars().take(16).collect()
}

/// `Some(v)` when `v` is set and not empty.
fn set(v: &Option<String>) -> Option<String> {
    v.as_ref().filter(|s| !s.trim().is_empty()).cloned()
}

impl ResolvedBrand {
    /// Merge the layers: the app's branding, the app's registration, the deployment's branding,
    /// `[branding]`, then the defaults. `texts` are the overrides already chosen for the
    /// visitor's language.
    pub fn resolve(
        config: &BrandingConfig,
        deployment: Option<&BrandSettings>,
        app: Option<&AppLayer>,
        texts: BTreeMap<String, String>,
    ) -> ResolvedBrand {
        Self::resolve_layers(config, deployment, app, None, texts)
    }

    /// [`Self::resolve`] with an organization's layer on top: deployment, then the app, then
    /// the organization (only [`ORG_LOOK_FIELDS`]). The page shows the app's name when there is
    /// an app, else the organization's.
    pub fn resolve_layers(
        config: &BrandingConfig,
        deployment: Option<&BrandSettings>,
        app: Option<&AppLayer>,
        org: Option<&OrgLayer>,
        texts: BTreeMap<String, String>,
    ) -> ResolvedBrand {
        let deployment_look = deployment.map(|d| d.look.clone()).unwrap_or_default();
        let base = layer(&deployment_look, &config.look);
        let product_name = deployment
            .and_then(|d| set(&d.product_name))
            .filter(|n| check_product_name(n).is_ok())
            .unwrap_or_else(|| config.product_name.trim().to_string());

        let (look, app_name, client_id) = match app {
            Some(a) => {
                let own = a
                    .settings
                    .as_ref()
                    .map(|s| s.look.clone())
                    .unwrap_or_default();
                let app_look = layer(&own, &a.metadata.look);
                let mut merged = layer(&app_look, &base);
                // The app's own CSS is served after the deployment's, not instead of it.
                merged.custom_css = own.custom_css;
                let branded_name = a.settings.as_ref().and_then(|s| set(&s.product_name));
                (
                    merged,
                    Some(branded_name.unwrap_or_else(|| a.metadata.name.clone())),
                    Some(a.metadata.client_id.clone()),
                )
            }
            None => (base, None, None),
        };
        let look = match org {
            Some(o) => layer(&o.settings.look.organization_part(), &look),
            None => look,
        };
        let organization_name = org.map(|o| {
            set(&o.settings.product_name)
                .filter(|n| check_product_name(n).is_ok())
                .unwrap_or_else(|| o.name.clone())
        });

        let primary = look.primary_color.as_deref().and_then(Rgb::parse);
        let primary_dark = look
            .primary_color_dark
            .as_deref()
            .and_then(Rgb::parse)
            .or_else(|| primary.map(color::dark_variant));
        let primary =
            primary.unwrap_or_else(|| Rgb::parse(DEFAULT_PRIMARY).unwrap_or(Rgb(43, 63, 208)));
        let primary_dark = primary_dark
            .unwrap_or_else(|| Rgb::parse(DEFAULT_PRIMARY_DARK).unwrap_or(Rgb(143, 162, 255)));
        let hex = |v: &Option<String>| set(v).and_then(|s| color::normalize_hex(&s));
        let colors = BrandColors {
            primary: primary.hex(),
            on_primary: color::on_color(primary).to_string(),
            primary_dark: primary_dark.hex(),
            on_primary_dark: color::on_color(primary_dark).to_string(),
            background: hex(&look.background_color),
            background_dark: hex(&look.background_color_dark),
            accent: hex(&look.accent_color),
        };

        let mut custom_css_urls = Vec::new();
        if let Some(css) = deployment.and_then(|d| set(&d.look.custom_css)) {
            custom_css_urls.push(format!("/branding/custom.css?v={}", css_version(&css)));
        }
        if let Some(a) = app {
            if let Some(css) = a.settings.as_ref().and_then(|s| set(&s.look.custom_css)) {
                custom_css_urls.push(format!(
                    "/branding/apps/{}/custom.css?v={}",
                    urlencode(&a.metadata.client_id),
                    css_version(&css)
                ));
            }
            if let Some(url) = a
                .metadata
                .custom_css_url
                .as_deref()
                .filter(|u| is_https_url(u))
            {
                custom_css_urls.push(url.to_string());
            }
        }

        let font = look.font.unwrap_or_default();
        let custom_font_url = set(&look.custom_font_url).filter(|u| css::is_asset_path(u));
        let font = if font == Font::Custom && custom_font_url.is_none() {
            Font::Default
        } else {
            font
        };
        let display_name = app_name
            .clone()
            .or_else(|| organization_name.clone())
            .unwrap_or_else(|| product_name.clone());
        ResolvedBrand {
            product_name,
            display_name,
            client_id,
            organization_id: org.map(|o| o.organization_id.clone()),
            organization_slug: org.map(|o| o.slug.clone()),
            organization_name,
            app_name,
            logo_url: set(&look.logo_url),
            logo_dark_url: set(&look.logo_dark_url),
            icon_url: set(&look.icon_url),
            background_image_url: set(&look.background_image_url),
            colors,
            layout: look.layout.unwrap_or_default(),
            corners: look.corners.unwrap_or_default(),
            font,
            font_stack: font.stack().to_string(),
            custom_font_url: if font == Font::Custom {
                custom_font_url
            } else {
                None
            },
            button_style: look.button_style.unwrap_or_default(),
            color_scheme: look.color_scheme.unwrap_or_default(),
            login_message: set(&look.login_message),
            privacy_url: set(&look.privacy_url),
            terms_url: set(&look.terms_url),
            support_url: set(&look.support_url),
            show_powered_by: look.show_powered_by.unwrap_or(false),
            custom_css_urls,
            texts,
            locale: config.default_locale.clone(),
        }
    }

    /// Drop every link or image address `keep` refuses (logos, icon, background, font, the
    /// privacy, terms and support links, the stylesheets) and name the fields dropped. Values are
    /// checked when saved; this keeps a row saved before that check, or written around the API,
    /// from reaching a page.
    pub fn retain_urls(&mut self, keep: impl Fn(&str) -> bool) -> Vec<&'static str> {
        let mut dropped = Vec::new();
        for (field, value) in [
            ("logo_url", &mut self.logo_url),
            ("logo_dark_url", &mut self.logo_dark_url),
            ("icon_url", &mut self.icon_url),
            ("background_image_url", &mut self.background_image_url),
            ("custom_font_url", &mut self.custom_font_url),
            ("privacy_url", &mut self.privacy_url),
            ("terms_url", &mut self.terms_url),
            ("support_url", &mut self.support_url),
        ] {
            if value.as_deref().is_some_and(|v| !keep(v)) {
                *value = None;
                dropped.push(field);
            }
        }
        // The deployment's and the app's own sheets are served here (`/branding/...`).
        let before = self.custom_css_urls.len();
        self.custom_css_urls
            .retain(|u| (u.starts_with("/branding/") && !u.contains("..")) || keep(u));
        if self.custom_css_urls.len() != before {
            dropped.push("custom_css_urls");
        }
        dropped
    }

    /// The text for `key` with its placeholders filled, or `default` when it is not changed.
    pub fn text(&self, key: &str, default: &str) -> String {
        let raw = self.texts.get(key).map(String::as_str).unwrap_or(default);
        raw.replace("{product}", &self.product_name).replace(
            "{app}",
            self.app_name.as_deref().unwrap_or(&self.product_name),
        )
    }

    /// Every external origin the brand's images come from, for the page's `img-src`.
    pub fn image_origins(&self) -> Vec<String> {
        let mut out: Vec<String> = [
            &self.logo_url,
            &self.logo_dark_url,
            &self.icon_url,
            &self.background_image_url,
        ]
        .into_iter()
        .flatten()
        .filter_map(|u| https_origin(u))
        .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Every external origin the brand's stylesheets come from, for the page's `style-src`.
    pub fn style_origins(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .custom_css_urls
            .iter()
            .filter_map(|u| https_origin(u))
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// Percent-encode a path segment (client ids are URL-safe in practice; this keeps any other byte
/// from changing the path).
fn urlencode(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A contrast warning for the console: a colour pair that may be hard to read.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContrastWarning {
    pub field: &'static str,
    pub message: String,
    pub ratio: f64,
}

/// Contrast warnings for a resolved brand: a button label under 4.5:1, a primary colour under
/// 3:1 against the card or the page, light or dark.
pub fn contrast_warnings(b: &ResolvedBrand) -> Vec<ContrastWarning> {
    let mut out = Vec::new();
    let rgb = |s: &str| Rgb::parse(s).unwrap_or(Rgb(0, 0, 0));
    let round = |r: f64| (r * 10.0).round() / 10.0;
    for (field, fill, page, surface) in [
        (
            "primary_color",
            &b.colors.primary,
            b.colors.background.as_deref().unwrap_or("#f8f6f1"),
            color::LIGHT_SURFACE,
        ),
        (
            "primary_color_dark",
            &b.colors.primary_dark,
            b.colors.background_dark.as_deref().unwrap_or("#070b24"),
            color::DARK_SURFACE,
        ),
    ] {
        let fill = rgb(fill);
        let label = color::label_contrast(fill);
        if label < 4.5 {
            out.push(ContrastWarning {
                field,
                message: format!(
                    "Button labels on this colour have a contrast of {}:1; 4.5:1 is the minimum for text",
                    round(label)
                ),
                ratio: round(label),
            });
        }
        let on_card = color::contrast(fill, rgb(surface));
        if on_card < 3.0 {
            out.push(ContrastWarning {
                field,
                message: format!(
                    "This colour has a contrast of {}:1 with the card; buttons and focus rings need 3:1 to stand out",
                    round(on_card)
                ),
                ratio: round(on_card),
            });
        }
        let on_page = color::contrast(fill, rgb(page));
        if on_page < 1.5 {
            out.push(ContrastWarning {
                field,
                message: "This colour is almost the same as the page background".to_string(),
                ratio: round(on_page),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str =
        "/branding/assets/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.png";

    #[test]
    fn the_default_is_lullaby_and_the_env_overrides_it() {
        let mut b = BrandingConfig::default();
        assert_eq!(b.product_name, "Lullaby");
        b.apply_env(&|k| match k {
            "PRODUCT_NAME" => Some("  Acme ID ".to_string()),
            "BRAND_PRIMARY_COLOR" => Some("#0B1F4D".to_string()),
            _ => None,
        });
        assert_eq!(b.product_name, "Acme ID");
        assert_eq!(b.look.primary_color.as_deref(), Some("#0B1F4D"));
        b.apply_env(&|_| Some("   ".to_string()));
        assert_eq!(b.product_name, "Acme ID", "a blank value is ignored");
    }

    #[test]
    fn a_name_an_authenticator_cannot_show_is_refused() {
        for bad in ["", "  ", "Acme: ID", "Acme\nID", &"x".repeat(65)] {
            let b = BrandingConfig {
                product_name: bad.to_string(),
                default_locale: "en".into(),
                look: BrandLook::default(),
            };
            assert!(b.validate().is_err(), "{bad:?}");
        }
        assert!(BrandingConfig::default().validate().is_ok());
    }

    #[test]
    fn the_config_reads_look_fields_flat_under_branding() {
        let c: BrandingConfig = toml::from_str(
            "product_name = \"Acme\"\nprimary_color = \"#0b1f4d\"\nlayout = \"split\"\nshow_powered_by = false\n",
        )
        .unwrap();
        assert_eq!(c.look.layout, Some(Layout::Split));
        assert_eq!(c.look.show_powered_by, Some(false));
        let bad: BrandingConfig = toml::from_str("primary_color = \"navy\"\n").unwrap();
        assert!(bad.validate().unwrap_err().contains("primary_color"));
    }

    #[test]
    fn retain_urls_drops_only_the_refused_addresses() {
        let deployment = BrandSettings {
            product_name: None,
            look: BrandLook {
                logo_url: Some("javascript:alert(1)".into()),
                icon_url: Some(ASSET.into()),
                privacy_url: Some("https://acme.example/privacy".into()),
                terms_url: Some("data:text/html,<script>alert(1)</script>".into()),
                support_url: Some("//evil.example/help".into()),
                custom_css: Some("a { color: red }".into()),
                ..BrandLook::default()
            },
        };
        let mut brand = ResolvedBrand::resolve(
            &BrandingConfig::default(),
            Some(&deployment),
            None,
            BTreeMap::new(),
        );
        let keep = |u: &str| crate::html::is_safe_display_page_url(u, "https://id.example", false);
        let dropped = brand.retain_urls(keep);
        assert_eq!(dropped, vec!["logo_url", "terms_url", "support_url"]);
        assert_eq!(brand.logo_url, None);
        assert_eq!(brand.icon_url.as_deref(), Some(ASSET));
        assert_eq!(
            brand.privacy_url.as_deref(),
            Some("https://acme.example/privacy")
        );
        assert_eq!(brand.terms_url, None);
        assert_eq!(brand.support_url, None);
        assert_eq!(brand.custom_css_urls.len(), 1, "the own stylesheet stays");
        brand.custom_css_urls.push("javascript:alert(1)".into());
        assert_eq!(brand.retain_urls(keep), vec!["custom_css_urls"]);
        assert_eq!(brand.custom_css_urls.len(), 1);
    }

    #[test]
    fn problems_name_each_bad_field() {
        let look = BrandLook {
            logo_url: Some("http://insecure.example/logo.png".into()),
            icon_url: Some(ASSET.into()),
            primary_color: Some("blue".into()),
            privacy_url: Some("javascript:alert(1)".into()),
            custom_font_url: Some(ASSET.into()),
            font: Some(Font::Custom),
            login_message: Some("<b>hi</b>".into()),
            custom_css: Some("@import 'x';".into()),
            ..BrandLook::default()
        };
        let fields: Vec<String> = look.problems().into_iter().map(|p| p.field).collect();
        assert_eq!(
            fields,
            vec![
                "logo_url",
                "custom_font_url",
                "primary_color",
                "privacy_url",
                "login_message",
                "custom_css"
            ]
        );
        let empty_clears = BrandLook {
            logo_url: Some(String::new()),
            primary_color: Some(String::new()),
            ..BrandLook::default()
        };
        assert!(empty_clears.problems().is_empty());
    }

    fn app(name: &str, settings: Option<BrandSettings>) -> AppLayer {
        AppLayer {
            metadata: AppMetadata {
                client_id: "notes".into(),
                name: name.into(),
                look: BrandLook {
                    logo_url: Some("https://notes.example/logo.svg".into()),
                    terms_url: Some("https://notes.example/terms".into()),
                    ..BrandLook::default()
                },
                custom_css_url: None,
            },
            settings,
        }
    }

    #[test]
    fn an_organization_goes_over_the_app_and_sets_only_its_own_fields() {
        let config = BrandingConfig {
            product_name: "Acme".into(),
            default_locale: "en".into(),
            look: BrandLook {
                primary_color: Some("#0b1f4d".into()),
                layout: Some(Layout::Split),
                ..BrandLook::default()
            },
        };
        let app = AppLayer {
            metadata: AppMetadata {
                client_id: "notes".into(),
                name: "Notes".into(),
                look: BrandLook {
                    primary_color: Some("#0f766e".into()),
                    accent_color: Some("#111111".into()),
                    ..BrandLook::default()
                },
                custom_css_url: None,
            },
            settings: None,
        };
        let org = OrgLayer {
            organization_id: "o1".into(),
            slug: "globex".into(),
            name: "Globex Inc".into(),
            settings: BrandSettings {
                product_name: Some("Globex".into()),
                look: BrandLook {
                    primary_color: Some("#7c2d12".into()),
                    // Not an organization's to set: ignored.
                    layout: Some(Layout::FullBleed),
                    custom_css: Some("body{display:none}".into()),
                    privacy_url: Some("https://globex.example/privacy".into()),
                    ..BrandLook::default()
                },
            },
        };
        let b =
            ResolvedBrand::resolve_layers(&config, None, Some(&app), Some(&org), BTreeMap::new());
        assert_eq!(b.colors.primary, "#7c2d12");
        assert_eq!(
            b.colors.accent.as_deref(),
            Some("#111111"),
            "the app's shows through"
        );
        assert_eq!(b.layout, Layout::Split, "the deployment's layout stays");
        assert!(b.privacy_url.is_none());
        assert!(b.custom_css_urls.is_empty());
        assert_eq!(b.display_name, "Notes", "an app's sign-in names the app");
        assert_eq!(b.organization_name.as_deref(), Some("Globex"));
        assert_eq!(b.organization_slug.as_deref(), Some("globex"));

        let alone = ResolvedBrand::resolve_layers(&config, None, None, Some(&org), BTreeMap::new());
        assert_eq!(
            alone.display_name, "Globex",
            "no app: the organization's name"
        );
        let unnamed = OrgLayer {
            settings: BrandSettings::default(),
            ..org
        };
        let b = ResolvedBrand::resolve_layers(&config, None, None, Some(&unnamed), BTreeMap::new());
        assert_eq!(b.display_name, "Globex Inc");
        assert_eq!(b.colors.primary, "#0b1f4d");
    }

    #[test]
    fn layers_resolve_app_then_registration_then_deployment_then_config() {
        let config = BrandingConfig {
            product_name: "Acme".into(),
            default_locale: "en".into(),
            look: BrandLook {
                primary_color: Some("#0b1f4d".into()),
                privacy_url: Some("https://acme.example/privacy".into()),
                login_message: Some("Welcome to Acme".into()),
                ..BrandLook::default()
            },
        };
        let deployment = BrandSettings {
            product_name: Some("Acme ID".into()),
            look: BrandLook {
                layout: Some(Layout::Split),
                custom_css: Some(".sf{}".into()),
                ..BrandLook::default()
            },
        };
        let plain = ResolvedBrand::resolve(&config, Some(&deployment), None, BTreeMap::new());
        assert_eq!(plain.product_name, "Acme ID");
        assert_eq!(plain.display_name, "Acme ID");
        assert_eq!(plain.colors.primary, "#0b1f4d");
        assert_eq!(plain.colors.on_primary, "#ffffff");
        assert_ne!(
            plain.colors.primary_dark, "#0b1f4d",
            "navy is lightened for dark"
        );
        assert_eq!(plain.layout, Layout::Split);
        assert_eq!(plain.custom_css_urls.len(), 1);
        assert!(!plain.show_powered_by, "off unless turned on");

        let own = BrandSettings {
            product_name: Some("Notes".into()),
            look: BrandLook {
                primary_color: Some("#0f766e".into()),
                login_message: Some(String::new()),
                custom_css: Some(".sf__card{}".into()),
                ..BrandLook::default()
            },
        };
        let notes = ResolvedBrand::resolve(
            &config,
            Some(&deployment),
            Some(&app("Acme Notes", Some(own))),
            BTreeMap::new(),
        );
        assert_eq!(
            notes.product_name, "Acme ID",
            "the deployment's name is kept"
        );
        assert_eq!(notes.display_name, "Notes");
        assert_eq!(notes.colors.primary, "#0f766e");
        assert_eq!(
            notes.logo_url.as_deref(),
            Some("https://notes.example/logo.svg")
        );
        assert_eq!(
            notes.terms_url.as_deref(),
            Some("https://notes.example/terms")
        );
        assert_eq!(
            notes.privacy_url.as_deref(),
            Some("https://acme.example/privacy")
        );
        assert_eq!(
            notes.login_message, None,
            "an empty string clears, not inherits"
        );
        assert_eq!(notes.layout, Layout::Split);
        assert_eq!(
            notes.custom_css_urls.len(),
            2,
            "deployment CSS then the app's"
        );
        assert!(notes.custom_css_urls[1].starts_with("/branding/apps/notes/custom.css?v="));

        let bare = ResolvedBrand::resolve(
            &config,
            None,
            Some(&app("Acme Notes", None)),
            BTreeMap::new(),
        );
        assert_eq!(bare.display_name, "Acme Notes");
        assert_eq!(bare.product_name, "Acme");
    }

    #[test]
    fn the_defaults_are_lullabys_look() {
        let b = ResolvedBrand::resolve(&BrandingConfig::default(), None, None, BTreeMap::new());
        assert_eq!(b.product_name, "Lullaby");
        assert_eq!(b.colors.primary, DEFAULT_PRIMARY);
        assert_eq!(b.colors.primary_dark, DEFAULT_PRIMARY_DARK);
        assert_eq!(b.layout, Layout::Centered);
        assert!(b.custom_css_urls.is_empty());
        assert!(b.image_origins().is_empty());
    }

    #[test]
    fn texts_fill_their_placeholders() {
        let mut texts = BTreeMap::new();
        texts.insert(
            "sign_in.title".to_string(),
            "Sign in to {product}".to_string(),
        );
        let b = ResolvedBrand::resolve(
            &BrandingConfig::default(),
            None,
            Some(&app("Notes", None)),
            texts,
        );
        assert_eq!(b.text("sign_in.title", "Sign in"), "Sign in to Lullaby");
        assert_eq!(
            b.text("sign_in.subtitle_app", "to continue to {app}"),
            "to continue to Notes"
        );
    }

    #[test]
    fn origins_are_collected_for_the_csp() {
        let b = ResolvedBrand::resolve(
            &BrandingConfig::default(),
            None,
            Some(&app("Notes", None)),
            BTreeMap::new(),
        );
        assert_eq!(b.image_origins(), vec!["https://notes.example"]);
        assert_eq!(
            https_origin("https://cdn.example:8443/a.png").as_deref(),
            Some("https://cdn.example:8443")
        );
        assert_eq!(https_origin("http://cdn.example/a.png"), None);
    }

    #[test]
    fn asset_paths_include_those_in_the_css() {
        let look = BrandLook {
            logo_url: Some(ASSET.into()),
            custom_css: Some(format!(
                ".a {{ background: url({}) }}",
                ASSET.replace(".png", ".svg")
            )),
            ..BrandLook::default()
        };
        assert_eq!(look.asset_paths().len(), 2);
    }

    #[test]
    fn a_pale_primary_gets_contrast_warnings() {
        let config = BrandingConfig {
            product_name: "Acme".into(),
            default_locale: "en".into(),
            look: BrandLook {
                primary_color: Some("#f5f5f5".into()),
                ..BrandLook::default()
            },
        };
        let b = ResolvedBrand::resolve(&config, None, None, BTreeMap::new());
        let w = contrast_warnings(&b);
        assert!(w.iter().any(|w| w.field == "primary_color"), "{w:?}");
        let navy = ResolvedBrand::resolve(
            &BrandingConfig {
                product_name: "Acme".into(),
                default_locale: "en".into(),
                look: BrandLook {
                    primary_color: Some("#0b1f4d".into()),
                    ..BrandLook::default()
                },
            },
            None,
            None,
            BTreeMap::new(),
        );
        assert!(
            contrast_warnings(&navy).is_empty(),
            "{:?}",
            contrast_warnings(&navy)
        );
    }
}
