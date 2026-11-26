//! Uploaded brand files: what they may be and how big.
//!
//! The type is read from the bytes, never from the name or the `Content-Type` the browser sent:
//! PNG, JPEG, GIF, WebP and ICO images, SVG, and WOFF/WOFF2 fonts. Images are at most 512 KB,
//! fonts 1 MB. An SVG is parsed and refused unless every element, attribute and namespace is one
//! that only draws: no script, no event handler, no foreign content, no external reference, no
//! DTD. It is also served with a CSP that forbids script and with `sandbox`, so an SVG opened on
//! its own address cannot run anything even if a check were ever missed.

use lullaby_common::branding::css::check_css;
use quick_xml::events::Event;
use quick_xml::Reader;

/// The largest image accepted.
pub const MAX_IMAGE_BYTES: usize = 512 * 1024;
/// The largest font accepted.
pub const MAX_FONT_BYTES: usize = 1024 * 1024;
/// The most files a deployment may hold.
pub const MAX_ASSETS: i64 = 200;

/// A file's type, from its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub content_type: &'static str,
    pub extension: &'static str,
    pub font: bool,
}

const fn kind(content_type: &'static str, extension: &'static str, font: bool) -> Kind {
    Kind {
        content_type,
        extension,
        font,
    }
}

/// Why a file was refused, in words the console shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

fn refused(why: impl Into<String>) -> Refused {
    Refused(why.into())
}

/// The type of `bytes`, by their signature; `None` for anything not accepted.
pub fn sniff(bytes: &[u8]) -> Option<Kind> {
    let starts = |sig: &[u8]| bytes.starts_with(sig);
    if starts(b"\x89PNG\r\n\x1a\n") {
        return Some(kind("image/png", "png", false));
    }
    if starts(b"\xff\xd8\xff") {
        return Some(kind("image/jpeg", "jpg", false));
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return Some(kind("image/gif", "gif", false));
    }
    if bytes.len() >= 12 && starts(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        return Some(kind("image/webp", "webp", false));
    }
    if starts(b"\x00\x00\x01\x00") {
        return Some(kind("image/x-icon", "ico", false));
    }
    if starts(b"wOF2") {
        return Some(kind("font/woff2", "woff2", true));
    }
    if starts(b"wOFF") {
        return Some(kind("font/woff", "woff", true));
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let head = text.trim_start_matches('\u{feff}').trim_start();
    let looks_svg =
        (head.starts_with("<?xml") || head.starts_with("<svg") || head.starts_with("<!--"))
            && text.contains("<svg");
    looks_svg.then_some(kind("image/svg+xml", "svg", false))
}

/// SVG elements that only draw.
const SVG_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "textPath",
    "defs",
    "symbol",
    "use",
    "title",
    "desc",
    "metadata",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
    "mask",
    "pattern",
    "marker",
    "style",
    "filter",
    "feBlend",
    "feColorMatrix",
    "feComponentTransfer",
    "feComposite",
    "feDropShadow",
    "feFlood",
    "feFuncA",
    "feFuncB",
    "feFuncG",
    "feFuncR",
    "feGaussianBlur",
    "feMerge",
    "feMergeNode",
    "feMorphology",
    "feOffset",
    "feTurbulence",
    "feDisplacementMap",
    "feSpecularLighting",
    "feDiffuseLighting",
    "fePointLight",
    "feDistantLight",
    "feSpotLight",
    "feTile",
];

/// The namespace prefixes an SVG may declare, each bound to the one namespace it must name:
/// XLink, and the inert editor metadata Inkscape, Sodipodi and RDF write. The default namespace
/// must be SVG's.
const PREFIXES: &[(&str, &str)] = &[
    ("xlink", "http://www.w3.org/1999/xlink"),
    ("inkscape", "http://www.inkscape.org/namespaces/inkscape"),
    (
        "sodipodi",
        "http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd",
    ),
    ("rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#"),
    ("cc", "http://creativecommons.org/ns#"),
    ("dc", "http://purl.org/dc/elements/1.1/"),
];
const SVG_NS: &str = "http://www.w3.org/2000/svg";

/// Prefixes whose elements are editor metadata (only when bound as [`PREFIXES`] says, which
/// [`check_start`] enforces on every declaration).
const METADATA_PREFIXES: &[&str] = &["inkscape", "sodipodi", "rdf", "cc", "dc"];

fn check_start(e: &quick_xml::events::BytesStart<'_>) -> Result<bool, Refused> {
    let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
    let (prefix, local) = match name.split_once(':') {
        Some((p, l)) => (Some(p.to_string()), l.to_string()),
        None => (None, name.clone()),
    };
    match &prefix {
        Some(p) if METADATA_PREFIXES.contains(&p.as_str()) => {}
        Some(_) => return Err(refused(format!("The SVG element <{name}> is not allowed"))),
        None if SVG_ELEMENTS.contains(&local.as_str()) => {}
        None => return Err(refused(format!("The SVG element <{name}> is not allowed"))),
    }
    for attr in e.attributes().with_checks(false) {
        let attr = attr.map_err(|_| refused("The SVG has a malformed attribute"))?;
        let key = String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
        let value = String::from_utf8_lossy(&attr.value).to_string();
        let lower = value.to_ascii_lowercase();
        if key.starts_with("on") {
            return Err(refused(format!(
                "The SVG attribute {key} (an event handler) is not allowed"
            )));
        }
        if key == "xmlns" {
            if value != SVG_NS {
                return Err(refused(format!("The SVG namespace {value} is not allowed")));
            }
            continue;
        }
        if let Some(p) = key.strip_prefix("xmlns:") {
            if !PREFIXES
                .iter()
                .any(|(prefix, ns)| *prefix == p && *ns == value)
            {
                return Err(refused(format!(
                    "The SVG namespace declaration xmlns:{p}=\"{value}\" is not allowed"
                )));
            }
            continue;
        }
        if lower.contains("&#") || lower.contains("javascript:") || lower.contains("data:") {
            return Err(refused(format!(
                "The SVG attribute {key} has a value that is not allowed"
            )));
        }
        if (key == "href" || key == "xlink:href") && !value.starts_with('#') {
            return Err(refused(
                "The SVG links outside itself; only #fragment links are allowed",
            ));
        }
        if lower.contains("url(") {
            let mut rest = lower.as_str();
            while let Some(at) = rest.find("url(") {
                let inner = rest[at + 4..].trim_start_matches(['\'', '"', ' ']);
                if !inner.starts_with('#') {
                    return Err(refused("The SVG loads something from outside itself"));
                }
                rest = &rest[at + 4..];
            }
        }
        if key == "style" {
            check_css(&format!("a{{{value}}}"))
                .map_err(|p| refused(format!("SVG style: {}", p.0)))?;
        }
    }
    Ok(local == "style" && prefix.is_none())
}

/// Check an SVG: only drawing elements and attributes, no script, no external reference.
pub fn check_svg(text: &str) -> Result<(), Refused> {
    let mut reader = Reader::from_str(text);
    let mut in_style = 0usize;
    let mut saw_svg = false;
    let mut depth = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if depth == 0 && e.name().as_ref() != b"svg" {
                    return Err(refused("The file's root element is not <svg>"));
                }
                saw_svg = true;
                depth += 1;
                if depth > 64 {
                    return Err(refused("The SVG is nested too deeply"));
                }
                if check_start(&e)? {
                    in_style += 1;
                }
            }
            Ok(Event::Empty(e)) => {
                if depth == 0 && e.name().as_ref() != b"svg" {
                    return Err(refused("The file's root element is not <svg>"));
                }
                saw_svg = true;
                check_start(&e)?;
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                if e.name().as_ref() == b"style" {
                    in_style = in_style.saturating_sub(1);
                }
            }
            Ok(Event::Text(t)) => {
                if in_style > 0 {
                    let css = String::from_utf8_lossy(t.as_ref()).to_string();
                    check_css(&css).map_err(|p| refused(format!("SVG style: {}", p.0)))?;
                }
            }
            Ok(Event::CData(c)) => {
                if in_style == 0 {
                    return Err(refused("CDATA is allowed only inside <style>"));
                }
                let css = String::from_utf8_lossy(c.as_ref()).to_string();
                check_css(&css).map_err(|p| refused(format!("SVG style: {}", p.0)))?;
            }
            Ok(Event::DocType(_)) => return Err(refused("A DOCTYPE is not allowed in an SVG")),
            Ok(Event::PI(_)) => return Err(refused("Processing instructions are not allowed")),
            Ok(Event::Decl(_) | Event::Comment(_) | Event::GeneralRef(_)) => {}
            Ok(Event::Eof) => {
                if depth != 0 {
                    return Err(refused("The SVG is not well-formed XML"));
                }
                break;
            }
            Err(_) => return Err(refused("The SVG is not well-formed XML")),
        }
    }
    if !saw_svg {
        return Err(refused("The file has no <svg> element"));
    }
    Ok(())
}

/// Check an upload: its type, its size, and an SVG's content. `Ok` holds its type.
pub fn check_upload(bytes: &[u8]) -> Result<Kind, Refused> {
    if bytes.is_empty() {
        return Err(refused("The file is empty"));
    }
    let Some(kind) = sniff(bytes) else {
        return Err(refused(
            "Upload a PNG, JPEG, GIF, WebP, ICO or SVG image, or a WOFF or WOFF2 font",
        ));
    };
    let limit = if kind.font {
        MAX_FONT_BYTES
    } else {
        MAX_IMAGE_BYTES
    };
    if bytes.len() > limit {
        return Err(refused(format!(
            "The file is larger than {} KB",
            limit / 1024
        )));
    }
    if kind.extension == "svg" {
        let text = std::str::from_utf8(bytes).map_err(|_| refused("The SVG is not UTF-8"))?;
        check_svg(text)?;
    }
    Ok(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGO: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 24 24">
  <title>Acme</title>
  <defs><linearGradient id="g"><stop offset="0" stop-color="#0b1f4d"/></linearGradient></defs>
  <style>.a { fill: url(#g); }</style>
  <circle class="a" cx="12" cy="12" r="10" fill="url(#g)"/>
  <use xlink:href="#g"/>
  <text x="2" y="20">A &amp; B</text>
</svg>"##;

    #[test]
    fn images_and_fonts_are_known_by_their_bytes() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest").unwrap().extension, "png");
        assert_eq!(sniff(b"\xff\xd8\xff\xe0").unwrap().extension, "jpg");
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 ").unwrap().extension, "webp");
        assert_eq!(sniff(b"wOF2\0\x01").unwrap().content_type, "font/woff2");
        assert!(sniff(b"wOF2").unwrap().font);
        assert_eq!(sniff(LOGO.as_bytes()).unwrap().extension, "svg");
        assert_eq!(sniff(b"<html><script>alert(1)</script></html>"), None);
        assert_eq!(sniff(b"%PDF-1.7"), None);
        assert_eq!(sniff(b"MZ\x90\0"), None);
    }

    #[test]
    fn a_plain_logo_passes() {
        assert_eq!(check_svg(LOGO), Ok(()));
        assert!(check_upload(LOGO.as_bytes()).is_ok());
    }

    #[test]
    fn an_inkscape_file_passes() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd" inkscape:version="1.3"><sodipodi:namedview id="n" inkscape:zoom="1"/><rect width="1" height="1"/></svg>"#;
        assert_eq!(check_svg(svg), Ok(()));
    }

    #[test]
    fn script_and_external_references_are_refused() {
        for bad in [
            r#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><rect OnClick="alert(1)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div/></foreignObject></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><rect/></a></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="https://evil.example/x.svg#a"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.example/t.png"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(https://evil.example/x)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><style>@import url(https://evil.example/x.css);</style></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><rect style="background:url(https://evil.example/a)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml"><h:script>alert(1)</h:script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.w3.org/1999/xhtml"><inkscape:script>alert(1)</inkscape:script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.w3.org/2000/svg"><inkscape:script>alert(1)</inkscape:script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></svg>"#,
            r#"<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY a "aaaa">]><svg xmlns="http://www.w3.org/2000/svg">&a;</svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><a href="&#106;avascript:alert(1)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><rect/>"#,
            r#"<html><svg/></html>"#,
        ] {
            assert!(check_svg(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sizes_are_limited_by_kind() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.resize(MAX_IMAGE_BYTES + 1, 0);
        assert!(check_upload(&png).unwrap_err().0.contains("512 KB"));
        png.truncate(MAX_IMAGE_BYTES);
        assert!(check_upload(&png).is_ok());
        let mut font = b"wOF2".to_vec();
        font.resize(MAX_IMAGE_BYTES + 1, 0);
        assert!(check_upload(&font).is_ok(), "a font may be up to 1 MB");
        font.resize(MAX_FONT_BYTES + 1, 0);
        assert!(check_upload(&font).is_err());
        assert!(check_upload(b"").is_err());
    }
}
