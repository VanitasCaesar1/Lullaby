//! The check custom CSS passes before it is saved.
//!
//! Custom CSS is served by Lullaby as a stylesheet of its own origin (`/branding/custom.css`) and
//! only on the hosted sign-in pages, never on the console or the account pages. CSS cannot run
//! script in any browser Lullaby supports; what it can do is load things and leak what the page
//! holds (an attribute selector on a field's value paired with a background URL is a key logger).
//! So the stylesheet may load nothing from anywhere but Lullaby's own uploaded assets:
//!
//! - `url(...)` may name only an uploaded asset (`/branding/assets/<sha256>.<ext>`) or a fragment
//!   (`#id`, an SVG filter); `@import`, `image-set()`, `image()`, `cross-fade()` and `element()`
//!   are refused (they take bare strings as addresses);
//! - backslash escapes and comments cannot hide any of that: escapes are refused outright and
//!   comments are removed before the scan;
//! - `expression(`, `javascript:`, `vbscript:`, `behavior:` and `-moz-binding` (script in CSS in old
//!   engines) are refused, as are `<` (so the text can never close a `<style>` element) and
//!   `@charset`/`@namespace`;
//! - the page's Content-Security-Policy is the second wall: its `img-src` and `font-src` name only
//!   Lullaby and the origins of the brand's own image addresses.
//!
//! The check refuses rather than rewrites: what is saved is exactly what the operator typed.

/// The longest custom stylesheet accepted, in bytes.
pub const MAX_CSS_BYTES: usize = 32 * 1024;

/// Why a stylesheet was refused, in words the console shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssProblem(pub String);

const BANNED: &[(&str, &str)] = &[
    (
        "@import",
        "@import is not allowed: upload the file and use url() with its address",
    ),
    ("@charset", "@charset is not allowed"),
    ("@namespace", "@namespace is not allowed"),
    ("expression(", "expression() is not allowed"),
    ("javascript:", "javascript: addresses are not allowed"),
    ("vbscript:", "vbscript: addresses are not allowed"),
    ("behavior:", "behavior is not allowed"),
    ("behaviour:", "behavior is not allowed"),
    ("-moz-binding", "-moz-binding is not allowed"),
    (
        "image-set(",
        "image-set() is not allowed: use url() with an uploaded asset",
    ),
    (
        "image(",
        "image() is not allowed: use url() with an uploaded asset",
    ),
    ("cross-fade(", "cross-fade() is not allowed"),
    ("element(", "element() is not allowed"),
];

/// Whether `path` names an uploaded brand asset: `/branding/assets/<64 hex>.<ext>`.
pub fn is_asset_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/branding/assets/") else {
        return false;
    };
    let Some((hash, ext)) = rest.split_once('.') else {
        return false;
    };
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && super::ASSET_EXTENSIONS.contains(&ext)
}

/// `css` without its `/* ... */` comments. An unclosed comment is a problem.
fn strip_comments(css: &str) -> Result<String, CssProblem> {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("*/") else {
            return Err(CssProblem("A comment is not closed".to_string()));
        };
        out.push(' ');
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Check a custom stylesheet. `Ok` holds it unchanged.
pub fn check_css(css: &str) -> Result<(), CssProblem> {
    if css.len() > MAX_CSS_BYTES {
        return Err(CssProblem(format!(
            "Custom CSS is longer than {} KB",
            MAX_CSS_BYTES / 1024
        )));
    }
    if css.contains('\\') {
        return Err(CssProblem(
            "Backslash escapes are not allowed; type the character itself".to_string(),
        ));
    }
    if css.contains('<') {
        return Err(CssProblem("The character < is not allowed".to_string()));
    }
    if css
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(CssProblem("Control characters are not allowed".to_string()));
    }
    let plain = strip_comments(css)?;
    scan_loads(&plain)?;
    // The plain strip above treats every `/*` as a comment, but a browser does not inside a string or an
    // unquoted url(): `content: "/*"` ... `content: "*/"` would hide everything between them from the
    // scan while the browser applies it. So the text is scanned a second time read as a browser reads it.
    scan_loads(&blank_comments(css).0)
}

/// The keyword and url() scan of [`check_css`] over a stylesheet whose comments are already removed.
fn scan_loads(plain: &str) -> Result<(), CssProblem> {
    // Whitespace is removed for the keyword scan, so `url (` or `@ import` cannot slip by.
    let squashed: String = plain
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    for (needle, why) in BANNED {
        if squashed.contains(needle) {
            return Err(CssProblem((*why).to_string()));
        }
    }
    let mut rest = squashed.as_str();
    while let Some(at) = rest.find("url(") {
        let inner = &rest[at + 4..];
        let Some(end) = inner.find(')') else {
            return Err(CssProblem("A url( is not closed".to_string()));
        };
        let target = inner[..end].trim_matches(|c| c == '"' || c == '\'');
        if !(is_asset_path(target) || (target.starts_with('#') && target.len() > 1)) {
            return Err(CssProblem(
                "url() may only name an uploaded asset (/branding/assets/...) or a #fragment"
                    .to_string(),
            ));
        }
        rest = &inner[end + 1..];
    }
    Ok(())
}

/// `css` with every comment replaced by a space, read the way a browser's tokenizer reads it: `/*`
/// inside a string or an unquoted `url(...)` does not start a comment. Newlines inside a comment are
/// kept, so line numbers still hold. The flag is false when a comment is not closed (the rest of the
/// text is then the comment).
fn blank_comments(css: &str) -> (String, bool) {
    let b = css.as_bytes();
    let mut out = String::with_capacity(css.len());
    let (mut i, mut copied) = (0, 0);
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'*') => {
                out.push_str(&css[copied..i]);
                out.push(' ');
                let body = i + 2;
                let (body_end, next, closed) = match css[body..].find("*/") {
                    Some(e) => (body + e, body + e + 2, true),
                    None => (b.len(), b.len(), false),
                };
                out.extend(css[body..body_end].chars().filter(|&c| c == '\n'));
                if !closed {
                    return (out, false);
                }
                (i, copied) = (next, next);
            }
            b'"' | b'\'' => i = skip_string(b, i, b.len()),
            b'(' if opens_unquoted_url(b, i) => {
                i = b[i..]
                    .iter()
                    .position(|&c| c == b')')
                    .map_or(b.len(), |p| i + p + 1);
            }
            _ => i += 1,
        }
    }
    out.push_str(&css[copied..]);
    (out, true)
}

/// Whether the `(` at `open` starts an unquoted `url(...)` token, inside which `/*` is not a comment.
fn opens_unquoted_url(b: &[u8], open: usize) -> bool {
    open >= 3
        && b[open - 3..open].eq_ignore_ascii_case(b"url")
        && (open == 3 || !is_ident_byte(b[open - 4]))
        && !matches!(
            b[open + 1..].iter().find(|c| !c.is_ascii_whitespace()),
            Some(b'"' | b'\'')
        )
}

// ---------------------------------------------------------------------------------------------
// The part-selector contract (docs/designs/design-system.md, section 6).
// ---------------------------------------------------------------------------------------------

/// The public part names of the hosted card (site/content/docs/design/branding.mdx, "Part names"). Changed
/// only with one major version of deprecation.
pub const PARTS: &[&str] = &[
    "root",
    "page",
    "panel",
    "message",
    "card-box",
    "card",
    "card-header",
    "logo",
    "title",
    "subtitle",
    "card-body",
    "field",
    "label",
    "input",
    "hint",
    "error",
    "button",
    "divider",
    "alt-methods",
    "security",
    "card-footer",
    "footer-link",
    "language-picker",
    "legal",
    "skeleton",
    "empty",
];
/// The values of `data-lx-state`.
pub const STATES: &[&str] = &["loading", "error", "disabled", "success"];
/// The values of `data-lx-variant` (buttons).
pub const VARIANTS: &[&str] = &["primary", "secondary", "ghost", "link"];
/// The values of `data-lx-page`: which hosted page is shown. The one list: this validator, the
/// exporter of `contracts/css.txt` and the web type (`web/src/lib/pages.ts`, `PAGE_IDS`) use it.
///
/// The page map, which hosted page (a component of `web/src/pages/`) carries which id; mirrored
/// in `web/src/lib/pages.ts`:
///
/// - `UniversalLogin`, `SsoFinish`, `SsoConfirm`, `AppHandoff`: `sign-in`;
/// - `EmailVerify`: `sign-up`;
/// - `PasswordReset`, `PhonePasswordReset`, `PasswordResetComplete`, `RecoverAccount`,
///   `RecoverCancel`: `recovery`;
/// - `DevicePage`: `device`;
/// - `ConsentPage`: `consent`;
/// - `OrgSetup`: `org-setup`;
/// - `Invite`: `invitation`;
/// - `MagicLink`: `magic-link`;
/// - `mfa` is set while the `mfa` flow runs, on whichever page hosts it (Phase 3); until then the
///   MFA steps carry their page's id;
/// - `signed-out` is reserved for design-system Phase 4.
pub const PAGES: &[&str] = &[
    "sign-in",
    "sign-up",
    "recovery",
    "mfa",
    "device",
    "consent",
    "org-setup",
    "invitation",
    "magic-link",
    "signed-out",
];

/// The contract a brand's custom CSS was saved under. 1: today's free-form CSS, accepted with
/// warnings for one release; 2: only the part selectors.
pub const CONTRACT_VERSION: u32 = 2;

/// One thing [`check_parts`] found.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CssIssue {
    /// 1-based line in the stylesheet where `found` starts.
    pub line: usize,
    /// The selector or declaration at fault, as written.
    pub found: String,
    /// What is wrong, in words the console shows.
    pub message: String,
    /// The part selector to use instead, when one is known (e.g. `[data-lx-part="card"]`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
}

/// What [`check_parts`] found: issues that stop the save, and issues that only warn.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct CssReport {
    pub refused: Vec<CssIssue>,
    pub warnings: Vec<CssIssue>,
}

/// Parts whose text must stay visible: the deny list applies to rules that mention them.
const PROTECTED: &[&str] = &["security", "legal"];

/// Properties a rule mentioning a protected part may not set (after any vendor prefix is removed).
/// `color` and `text-fill-color` are refused only when set to `transparent`; every `overflow-*` too.
const DENIED: &[&str] = &[
    "display",
    "visibility",
    "opacity",
    "position",
    "clip-path",
    "clip",
    "content",
    "transform",
    "translate",
    "scale",
    "rotate",
    "zoom",
    "width",
    "height",
    "max-width",
    "max-height",
    "inline-size",
    "block-size",
    "max-inline-size",
    "max-block-size",
    "font-size",
    "overflow",
];

/// Selectors of the markup before the part API, and the part each one became.
const OLD_SELECTORS: &[(&str, &str)] = &[
    (".sf", "root"),
    (".sf__main", "page"),
    (".sf__panel", "panel"),
    (".sf__message", "message"),
    (".sf__wrap", "card-box"),
    (".sf__card", "card"),
    (".sf__brand", "logo"),
    (".sf__logo", "logo"),
    (".sf__icon", "logo"),
    (".sf__foot", "card-footer"),
    (".sf__powered", "legal"),
    ("button", "button"),
    ("input", "input"),
    ("label", "label"),
    ("h1", "title"),
    ("a", "footer-link"),
];

/// At-rules whose block holds more rules, checked like the top level.
const GROUP_AT_RULES: &[&str] = &["media", "supports", "container", "layer", "starting-style"];

/// At-rules whose block holds no selectors; their insides are not checked here.
const OPAQUE_AT_RULES: &[&str] = &[
    "font-face",
    "keyframes",
    "-webkit-keyframes",
    "-moz-keyframes",
    "-o-keyframes",
    "page",
    "property",
    "counter-style",
    "font-feature-values",
    "font-palette-values",
];

/// How deep rules and `:is(...)` may nest before the check gives up on them (and says so).
const MAX_DEPTH: usize = 16;

/// The part-selector contract. `contract_version` 1 (a brand saved before the contract): every
/// issue is a warning and the CSS is accepted. 2: selector issues and security-part issues are
/// refused. The existing [`check_css`] refusals are separate and always apply.
pub fn check_parts(css: &str, contract_version: u32) -> CssReport {
    let (text, _) = blank_comments(css);
    let mut walker = Walker {
        text: &text,
        newlines: text.match_indices('\n').map(|(i, _)| i).collect(),
        issues: Vec::new(),
    };
    walker.walk(0, text.len(), false, 0);
    if contract_version >= CONTRACT_VERSION {
        CssReport {
            refused: walker.issues,
            warnings: Vec::new(),
        }
    } else {
        CssReport {
            refused: Vec::new(),
            warnings: walker.issues,
        }
    }
}

struct Walker<'a> {
    /// The stylesheet with comments blanked (same lines as the original).
    text: &'a str,
    newlines: Vec<usize>,
    issues: Vec<CssIssue>,
}

impl Walker<'_> {
    fn issue(&mut self, at: usize, found: &str, message: String, replacement: Option<String>) {
        self.issues.push(CssIssue {
            line: self.newlines.partition_point(|&n| n < at) + 1,
            found: found.to_string(),
            message,
            replacement,
        });
    }

    /// Check the rules (and, inside a rule, the declarations) in `text[start..end]`. `protected`:
    /// the enclosing rule mentions a protected part, so declarations meet the deny list.
    fn walk(&mut self, start: usize, end: usize, protected: bool, depth: usize) {
        let text = self.text;
        for item in items(text, start, end) {
            match item {
                Item::Statement(s, e) => {
                    if protected {
                        self.declaration(s, e);
                    }
                }
                Item::Block { prelude, body } => {
                    let (at, head) = trimmed(text, prelude.0, prelude.1);
                    if depth >= MAX_DEPTH {
                        self.issue(
                            at,
                            head,
                            format!("Rules may nest at most {MAX_DEPTH} deep"),
                            None,
                        );
                    } else if let Some(rule) = head.strip_prefix('@') {
                        let name = rule[..ident_end(rule.as_bytes(), 0)].to_ascii_lowercase();
                        if GROUP_AT_RULES.contains(&name.as_str()) {
                            self.walk(body.0, body.1, protected, depth + 1);
                        } else if !OPAQUE_AT_RULES.contains(&name.as_str()) {
                            self.issue(
                                at,
                                head,
                                format!(
                                    "@{name} is not allowed in custom CSS: use @media, @supports, \
                                     @container or @layer"
                                ),
                                None,
                            );
                        }
                    } else {
                        let mentions = self.selectors(prelude.0, prelude.1);
                        self.walk(body.0, body.1, protected || mentions, depth + 1);
                    }
                }
            }
        }
    }

    /// Check each selector in the list at `text[start..end]`; true when any mentions a protected part.
    fn selectors(&mut self, start: usize, end: usize) -> bool {
        let text = self.text;
        let mut mentions = false;
        for (s, e) in split_commas(text, start, end) {
            let (at, selector) = trimmed(text, s, e);
            if selector.is_empty() {
                continue;
            }
            let mut check = SelectorCheck {
                rewrite: Some(String::new()),
                ..SelectorCheck::default()
            };
            check.scan(selector, 0);
            mentions |= check.protected;
            if !check.reasons.is_empty() {
                let message = format!("Use the part names: {}", check.reasons.join("; "));
                self.issue(at, selector, message, check.rewrite);
            }
        }
        mentions
    }

    /// Hold one declaration of a rule mentioning a protected part against the deny list.
    fn declaration(&mut self, start: usize, end: usize) {
        let (at, decl) = trimmed(self.text, start, end);
        let Some((prop, value)) = decl.split_once(':') else {
            return;
        };
        let prop = prop.trim().to_ascii_lowercase();
        let base = match prop.strip_prefix('-') {
            Some(rest) if !rest.starts_with('-') => rest.split_once('-').map_or(rest, |(_, p)| p),
            _ => prop.as_str(),
        };
        let value: String = value
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        let value = value.trim_end_matches("!important");
        let hides = DENIED.contains(&base)
            || base.starts_with("overflow-")
            || (matches!(base, "color" | "text-fill-color") && value == "transparent");
        if hides {
            self.issue(
                at,
                decl,
                format!(
                    "Security text and legal links can be restyled but not hidden: {prop} cannot \
                     be set on them"
                ),
                None,
            );
        }
    }
}

/// One piece of a rule list or a declaration block.
enum Item {
    /// Text ended by `;` (a declaration, or an at-rule without a block).
    Statement(usize, usize),
    /// A prelude and the inside of the `{...}` after it, as byte ranges.
    Block {
        prelude: (usize, usize),
        body: (usize, usize),
    },
}

/// Split `text[start..end]` into statements and blocks the way a CSS parser does: braces, brackets
/// and parentheses nest, and nothing inside a string counts.
fn items(text: &str, start: usize, end: usize) -> Vec<Item> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let (mut from, mut i) = (start, start);
    while i < end {
        match b[i] {
            b'"' | b'\'' => i = skip_string(b, i, end),
            b'(' | b'[' => i = skip_block(b, i, end).0,
            b';' => {
                out.push(Item::Statement(from, i));
                i += 1;
                from = i;
            }
            b'{' => {
                let (next, closed) = skip_block(b, i, end);
                out.push(Item::Block {
                    prelude: (from, i),
                    body: (i + 1, if closed { next - 1 } else { next }),
                });
                i = next;
                from = next;
            }
            _ => i += 1,
        }
    }
    if from < end {
        out.push(Item::Statement(from, end));
    }
    out
}

/// The byte ranges of the comma-separated entries of the selector list at `text[start..end]`.
fn split_commas(text: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let (mut from, mut i) = (start, start);
    while i < end {
        match b[i] {
            b'"' | b'\'' => i = skip_string(b, i, end),
            b'(' | b'[' | b'{' => i = skip_block(b, i, end).0,
            b',' => {
                out.push((from, i));
                i += 1;
                from = i;
            }
            _ => i += 1,
        }
    }
    out.push((from, end));
    out
}

/// The index just past the string opening at `open` (it ends at its quote, a newline or `end`).
fn skip_string(b: &[u8], open: usize, end: usize) -> usize {
    let quote = b[open];
    let mut j = open + 1;
    while j < end {
        match b[j] {
            b'\\' => j += 2,
            b'\n' => return j,
            c if c == quote => return j + 1,
            _ => j += 1,
        }
    }
    end
}

/// The index just past the bracket matching the `(`, `[` or `{` at `open`, and whether it was found
/// before `end`. Inner brackets nest; a closer of another kind is just a character, as in CSS.
fn skip_block(b: &[u8], open: usize, end: usize) -> (usize, bool) {
    let closer = |c: u8| match c {
        b'(' => b')',
        b'[' => b']',
        _ => b'}',
    };
    let mut stack = vec![closer(b[open])];
    let mut j = open + 1;
    while j < end {
        match b[j] {
            b'"' | b'\'' => {
                j = skip_string(b, j, end);
                continue;
            }
            c @ (b'(' | b'[' | b'{') => stack.push(closer(c)),
            c if Some(&c) == stack.last() => {
                stack.pop();
                if stack.is_empty() {
                    return (j + 1, true);
                }
            }
            _ => {}
        }
        j += 1;
    }
    (end, false)
}

/// `text[start..end]` trimmed, and the index where the trimmed text starts.
fn trimmed(text: &str, start: usize, end: usize) -> (usize, &str) {
    let slice = &text[start..end];
    let lead = slice.len() - slice.trim_start().len();
    (start + lead, slice.trim())
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c >= 0x80
}

/// The index where the identifier starting at `from` ends.
fn ident_end(b: &[u8], from: usize) -> usize {
    b[from..]
        .iter()
        .position(|&c| !is_ident_byte(c))
        .map_or(b.len(), |p| from + p)
}

/// What one selector was found to be, piece by piece.
#[derive(Default)]
struct SelectorCheck {
    /// Why each piece that is not a part selector is not one.
    reasons: Vec<String>,
    /// The selector with every known old piece swapped for its part; `None` once a piece has no
    /// known part.
    rewrite: Option<String>,
    /// The selector mentions a protected part.
    protected: bool,
    /// The attribute selector just checked was `[data-lx-page]` (read and cleared by `scan`).
    saw_page: bool,
    /// The attribute selector just checked was `[data-lx-part]` (read and cleared by `scan`).
    saw_part: bool,
    /// The last `:is()`/`:where()` just checked ended every alternative on a part (read and
    /// cleared by `scan`).
    nested_ends_on_part: bool,
    /// The last pseudo-class just checked held a page id (read and cleared by `scan`).
    nested_page: bool,
}

impl SelectorCheck {
    fn keep(&mut self, s: &str) {
        if let Some(r) = &mut self.rewrite {
            r.push_str(s);
        }
    }

    fn part(&mut self, name: &str) {
        if PROTECTED.contains(&name) {
            self.protected = true;
        }
    }

    /// A piece that is not a part selector; `part` is the part it stands for, when known.
    fn bad(&mut self, reason: String, part: Option<&str>) {
        self.reasons.push(reason);
        match part {
            Some(p) => {
                self.part(p);
                self.keep(&format!("[data-lx-part=\"{p}\"]"));
            }
            None => self.rewrite = None,
        }
    }

    fn not_a_part(&mut self, piece: &str, part: Option<&str>) {
        self.bad(format!("{piece} is not a part selector"), part);
    }

    /// Check a selector (or the selector list inside `:is(...)`), piece by piece.
    ///
    /// Returns whether every alternative of the list ends on a part (its last compound holds a
    /// `[data-lx-part]`), which `:is()` and `:where()` pass on to the selector around them, and
    /// whether any alternative used a page id. The page rule is applied at depth 0 only.
    fn scan(&mut self, sel: &str, depth: usize) -> (bool, bool) {
        let b = sel.as_bytes();
        let mut i = 0;
        let mut all_end_on_part = true;
        let mut any_page = false;
        // The alternative being read: a page id was used in it; its current compound has
        // something in it, holds a part.
        let mut page_used = false;
        let mut compound_filled = false;
        let mut compound_part = false;
        while i < b.len() {
            match b[i] {
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'>' | b'+' | b'~' => {
                    self.keep(&sel[i..=i]);
                    if compound_filled {
                        compound_filled = false;
                        compound_part = false;
                    }
                    i += 1;
                }
                b',' => {
                    self.keep(",");
                    all_end_on_part &= self.close_alternative(depth, page_used, compound_part);
                    any_page |= page_used;
                    page_used = false;
                    compound_filled = false;
                    compound_part = false;
                    i += 1;
                }
                b'*' | b'&' => {
                    self.keep(&sel[i..=i]);
                    compound_filled = true;
                    i += 1;
                }
                b'[' => {
                    let end = skip_block(b, i, b.len()).0;
                    self.attribute(&sel[i..end]);
                    page_used |= std::mem::take(&mut self.saw_page);
                    compound_part |= std::mem::take(&mut self.saw_part);
                    compound_filled = true;
                    i = end;
                }
                b':' => {
                    i = self.pseudo(sel, i, depth);
                    compound_part |= std::mem::take(&mut self.nested_ends_on_part);
                    page_used |= std::mem::take(&mut self.nested_page);
                    compound_filled = true;
                }
                c @ (b'.' | b'#') => {
                    let end = ident_end(b, i + 1);
                    let piece = &sel[i..end];
                    let part = (c == b'.')
                        .then(|| OLD_SELECTORS.iter().find(|(old, _)| *old == piece))
                        .flatten()
                        .map(|(_, p)| *p);
                    self.not_a_part(piece, part);
                    compound_filled = true;
                    i = end;
                }
                c if is_ident_byte(c) => {
                    let end = ident_end(b, i);
                    let piece = &sel[i..end];
                    let part = OLD_SELECTORS
                        .iter()
                        .find(|(old, _)| old.eq_ignore_ascii_case(piece))
                        .map(|(_, p)| *p);
                    self.not_a_part(piece, part);
                    compound_filled = true;
                    i = end;
                }
                _ => {
                    let len = sel[i..].chars().next().map_or(1, char::len_utf8);
                    self.not_a_part(&sel[i..i + len], None);
                    compound_filled = true;
                    i += len;
                }
            }
        }
        all_end_on_part &= self.close_alternative(depth, page_used, compound_part);
        (all_end_on_part, any_page | page_used)
    }

    /// The end of one selector of a list. A `[data-lx-page]` is only an ancestor qualifier: when
    /// the selector uses one, its last compound must hold a part, so that
    /// `[data-lx-page="sign-in"] { display: none }` (or `... *`) cannot reach the protected
    /// `security` part. Returns whether the last compound holds a part.
    fn close_alternative(&mut self, depth: usize, page_used: bool, last_has_part: bool) -> bool {
        if depth == 0 && page_used && !last_has_part {
            self.bad(
                "[data-lx-page] only qualifies a [data-lx-part] selector (put it in front of one, \
                 never last)"
                    .to_string(),
                None,
            );
        }
        last_has_part
    }

    /// Check the pseudo-class or pseudo-element at `sel[i..]` (starting with `:`); returns where it ends.
    fn pseudo(&mut self, sel: &str, i: usize, depth: usize) -> usize {
        let b = sel.as_bytes();
        let element = b.get(i + 1) == Some(&b':');
        let name_start = i + if element { 2 } else { 1 };
        let name_end = ident_end(b, name_start);
        let name = sel[name_start..name_end].to_ascii_lowercase();
        if name.is_empty() {
            self.not_a_part(&sel[i..name_end], None);
            return name_end;
        }
        if b.get(name_end) != Some(&b'(') {
            self.keep(&sel[i..name_end]);
            return name_end;
        }
        let (end, closed) = skip_block(b, name_end, b.len());
        let piece = &sel[i..end];
        let args = &sel[name_end + 1..if closed { end - 1 } else { end }];
        if element {
            self.bad(format!("{piece} is not allowed in a part selector"), None);
            return end;
        }
        // Where a selector sits inside the arguments, if they hold one.
        let selector_at = match name.as_str() {
            "is" | "where" | "not" | "has" | "matches" | "-webkit-any" | "-moz-any" => Some(0),
            "nth-child" | "nth-last-child" => {
                let lower = args.to_ascii_lowercase();
                let found = lower.match_indices("of").find(|(k, _)| {
                    *k > 0
                        && lower.as_bytes()[k - 1].is_ascii_whitespace()
                        && lower
                            .as_bytes()
                            .get(k + 2)
                            .is_some_and(u8::is_ascii_whitespace)
                });
                match found {
                    Some((k, _)) => Some(k + 2),
                    None => {
                        self.keep(piece);
                        return end;
                    }
                }
            }
            "nth-of-type" | "nth-last-of-type" | "lang" | "dir" | "state" => {
                self.keep(piece);
                return end;
            }
            _ => None,
        };
        match selector_at {
            Some(_) if depth >= MAX_DEPTH => {
                self.bad(format!("selectors may nest at most {MAX_DEPTH} deep"), None)
            }
            Some(k) => {
                self.keep(&sel[i..=name_end]);
                self.keep(&args[..k]);
                let (ends_on_part, page) = self.scan(&args[k..], depth + 1);
                self.nested_ends_on_part = ends_on_part && matches!(name.as_str(), "is" | "where");
                self.nested_page = page;
                self.keep(")");
            }
            None => self.bad(format!("{piece} is not allowed in a part selector"), None),
        }
        end
    }

    /// Check one attribute selector, `[...]` included.
    fn attribute(&mut self, piece: &str) {
        let Some(inner) = piece.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            self.not_a_part(piece, None);
            return;
        };
        let inner = inner.trim();
        let name_end = ident_end(inner.as_bytes(), 0);
        let name = inner[..name_end].to_ascii_lowercase();
        let value = attribute_value(inner[name_end..].trim_start());
        let (names, kind) = match name.as_str() {
            "data-lx-part" => (PARTS, "part"),
            "data-lx-state" => (STATES, "state"),
            "data-lx-variant" => (VARIANTS, "variant"),
            "data-lx-page" => (PAGES, "page"),
            "data-slot" => {
                let part = value.flatten().filter(|v| ["button", "input"].contains(v));
                self.not_a_part(piece, part);
                return;
            }
            _ => {
                self.not_a_part(piece, None);
                return;
            }
        };
        match value {
            Some(None) => {
                self.saw_part |= kind == "part";
                self.saw_page |= kind == "page";
                self.keep(piece);
            }
            Some(Some(v)) if names.contains(&v) => {
                if kind == "part" {
                    self.part(v);
                    self.saw_part = true;
                }
                self.saw_page |= kind == "page";
                self.keep(piece);
            }
            Some(Some(v)) => self.bad(format!("{v} is not a {kind} name"), None),
            None => self.bad(format!("{piece} must name one {kind} with = or ~="), None),
        }
    }
}

/// What follows an attribute's name inside `[...]`: `Some(None)` for none (`[data-lx-part]`),
/// `Some(Some(value))` for `="value"`, `~=value` and the like (an `i`/`s` flag may follow), and
/// `None` for any other form (`^=`, `*=`, junk).
fn attribute_value(rest: &str) -> Option<Option<&str>> {
    if rest.is_empty() {
        return Some(None);
    }
    let v = rest
        .strip_prefix("~=")
        .or_else(|| rest.strip_prefix('='))?
        .trim_start();
    let (value, tail) = match v.as_bytes().first() {
        Some(&q @ (b'"' | b'\'')) => {
            let close = v[1..].find(q as char)? + 1;
            (&v[1..close], &v[close + 1..])
        }
        _ => v.split_at(v.find(char::is_whitespace).unwrap_or(v.len())),
    };
    matches!(tail.trim(), "" | "i" | "I" | "s" | "S").then_some(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str =
        "/branding/assets/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.png";

    #[test]
    fn ordinary_styles_and_asset_urls_pass() {
        let css = format!(
            ".sf__card {{ border: 2px solid var(--primary-fill); }}\n\
             /* a comment */ [data-brand-part='panel'] {{ background: url(\"{ASSET}\") center/cover; }}\n\
             @media (max-width: 600px) {{ .sf__card {{ padding: 1rem; }} }}\n\
             svg {{ filter: url(#soft); }}"
        );
        assert_eq!(check_css(&css), Ok(()));
    }

    #[test]
    fn anything_that_loads_from_elsewhere_or_runs_script_is_refused() {
        for bad in [
            "@import url(https://evil.example/x.css);",
            "@IMPORT 'x.css';",
            "a { background: url(https://evil.example/a.png) }",
            "a { background: url( 'http://evil.example/a.png' ) }",
            "a { background: URL(//evil.example/a.png) }",
            "a { background: url(data:image/png;base64,AAAA) }",
            "a { background: u\\72l(https://evil.example) }",
            "a { background: image-set(\"https://evil.example/a.png\" 1x) }",
            "a { width: expression(alert(1)) }",
            "a { behavior: url(x.htc) }",
            "a { -moz-binding: url(x.xml#x) }",
            "</style><script>alert(1)</script>",
            "a { background: url(/branding/assets/abc.png) }",
            "a { background: url(/api/admin/users) }",
            "/* open comment",
            "a { background: url(",
            "a { b: c }\u{0}",
        ] {
            assert!(check_css(bad).is_err(), "{bad:?}");
        }
        assert!(check_css(&"a{}".repeat(MAX_CSS_BYTES)).is_err());
    }

    #[test]
    fn a_comment_cannot_hide_an_import() {
        assert!(check_css("@im/**/port 'x.css';").is_err());
        assert!(check_css("a { background: url/**/(https://evil.example) }").is_err());
    }

    #[test]
    fn comment_marks_inside_strings_or_urls_cannot_hide_a_url() {
        // A browser reads "/*" here as a string, so the url between the two strings is live.
        assert!(check_css(
            "a { content: \"/*\" } b { background: url(https://evil.example/x) } c { content: \"*/\" }"
        )
        .is_err());
        assert!(check_css(
            "a { background: url(#x/*) } b { background: url(https://evil.example/x) } c { d: url(#y*/) }"
        )
        .is_err());
        // Ordinary comments still go.
        assert_eq!(
            check_css("/* url(https://example.com) */ [data-lx-part=\"card\"] { color: red }"),
            Ok(())
        );
    }

    fn refused(css: &str) -> Vec<CssIssue> {
        let report = check_parts(css, CONTRACT_VERSION);
        assert!(report.warnings.is_empty());
        report.refused
    }

    const PART_ONLY: &str = r#":root { --lx-solid: #000; --lx-radius: 6px; }
[data-lx-part="card"] { border-radius: 4px; box-shadow: none; }
[data-lx-part='button'][data-lx-variant="primary"]:hover:not([data-lx-state="disabled"]) { background: var(--lx-solid); }
[data-lx-part=input]::placeholder, [data-lx-part="field"] > [data-lx-part~="label"] + * { color: #555; }
[data-lx-part="field"][data-lx-state="error"] ~ [data-lx-part="hint"] { color: crimson; }
:is([data-lx-part="title"], [data-lx-part="subtitle"])::after { content: ""; }
:where([data-lx-part="card-footer"]) [data-lx-part="footer-link"]:focus-visible { outline: 2px solid; }
[data-lx-part="alt-methods"] > :nth-child(2n+1 of [data-lx-variant="ghost"]) { margin: 0; }
[data-lx-part="card" i], [data-lx-state] { padding: 1rem; }
[data-lx-part="security"] { color: #333; font-weight: 600; background: #fff8e1; padding: 8px; }
[data-lx-part="legal"] { color: #666; text-decoration: underline; letter-spacing: 0.01em; }
[data-lx-part="panel"] { & [data-lx-part="logo"] { width: 48px; } }
@media (max-width: 600px) { @supports (display: grid) { [data-lx-part="card"] { display: grid; } } }
@container (min-width: 400px) { [data-lx-part="page"] { gap: 2rem; } }
@layer brand { [data-lx-part="divider"] { opacity: 0.4; } }
@layer a, b;
@font-face { font-family: Brand; font-display: swap; }
@keyframes pulse { from { opacity: 1 } 50% { opacity: 0.5 } to { opacity: 1 } }
"#;

    #[test]
    fn part_selectors_pass_clean() {
        assert_eq!(
            check_parts(PART_ONLY, CONTRACT_VERSION),
            CssReport::default()
        );
        assert_eq!(check_parts(PART_ONLY, 1), CssReport::default());
        assert_eq!(check_css(PART_ONLY), Ok(()));
    }

    #[test]
    fn root_custom_properties_are_fine() {
        assert_eq!(
            check_parts(":root { --lx-solid: #000 }", CONTRACT_VERSION),
            CssReport::default()
        );
    }

    #[test]
    fn an_old_class_is_refused_at_2_with_its_part_and_warned_at_1() {
        let css = ".sf__card { border-radius: 4px }";
        let issue = CssIssue {
            line: 1,
            found: ".sf__card".to_string(),
            message: "Use the part names: .sf__card is not a part selector".to_string(),
            replacement: Some("[data-lx-part=\"card\"]".to_string()),
        };
        assert_eq!(
            check_parts(css, 2),
            CssReport {
                refused: vec![issue.clone()],
                warnings: vec![],
            }
        );
        assert_eq!(
            check_parts(css, 1),
            CssReport {
                refused: vec![],
                warnings: vec![issue],
            }
        );
    }

    #[test]
    fn old_selectors_get_their_part_and_others_get_none() {
        for (selector, replacement) in [
            (".sf", Some(r#"[data-lx-part="root"]"#)),
            (".sf__main", Some(r#"[data-lx-part="page"]"#)),
            (".sf__panel", Some(r#"[data-lx-part="panel"]"#)),
            (".sf__wrap", Some(r#"[data-lx-part="card-box"]"#)),
            (".sf__brand", Some(r#"[data-lx-part="logo"]"#)),
            (".sf__logo", Some(r#"[data-lx-part="logo"]"#)),
            (".sf__icon", Some(r#"[data-lx-part="logo"]"#)),
            (".sf__foot", Some(r#"[data-lx-part="card-footer"]"#)),
            (".sf__powered", Some(r#"[data-lx-part="legal"]"#)),
            (
                r#"[data-slot="button"]"#,
                Some(r#"[data-lx-part="button"]"#),
            ),
            ("[data-slot=input]", Some(r#"[data-lx-part="input"]"#)),
            ("button", Some(r#"[data-lx-part="button"]"#)),
            ("INPUT", Some(r#"[data-lx-part="input"]"#)),
            ("label", Some(r#"[data-lx-part="label"]"#)),
            ("h1", Some(r#"[data-lx-part="title"]"#)),
            ("a", Some(r#"[data-lx-part="footer-link"]"#)),
            (
                ".sf__card > button:hover",
                Some(r#"[data-lx-part="card"] > [data-lx-part="button"]:hover"#),
            ),
            (
                r#":is(.sf__card, [data-lx-part="panel"])"#,
                Some(r#":is([data-lx-part="card"], [data-lx-part="panel"])"#),
            ),
            ("div", None),
            (".brand-card", None),
            ("#login", None),
            ("[href]", None),
            (r#"[data-slot="card"]"#, None),
            (".sf__card .extra", None),
            (r#"[data-lx-part="card"]::part(x)"#, None),
            (":host(.x)", None),
            ("*|*", None),
        ] {
            let issues = refused(&format!("{selector} {{ color: red }}"));
            assert_eq!(issues.len(), 1, "{selector}");
            assert_eq!(issues[0].found, selector);
            assert!(
                issues[0].message.starts_with("Use the part names: "),
                "{selector}"
            );
            assert_eq!(issues[0].replacement.as_deref(), replacement, "{selector}");
        }
    }

    #[test]
    fn unknown_part_state_and_variant_names_are_issues() {
        for (css, message) in [
            (r#"[data-lx-part="cardd"] {}"#, "cardd is not a part name"),
            (r#"[data-lx-state="hover"] {}"#, "hover is not a state name"),
            (
                "[data-lx-variant=danger] {}",
                "danger is not a variant name",
            ),
            (
                r#"[data-lx-part^="card"] {}"#,
                r#"[data-lx-part^="card"] must name one part with = or ~="#,
            ),
            (
                r#":not([data-lx-part="nope"]) {}"#,
                "nope is not a part name",
            ),
        ] {
            let issues = refused(css);
            assert_eq!(issues.len(), 1, "{css}");
            assert_eq!(issues[0].message, format!("Use the part names: {message}"));
            assert_eq!(issues[0].replacement, None);
        }
    }

    #[test]
    fn a_page_id_may_qualify_a_part_as_an_ancestor() {
        for css in [
            r#"[data-lx-page="sign-in"] [data-lx-part="card"] { border-radius: 4px }"#,
            r#"[data-lx-page=recovery] > [data-lx-part="button"][data-lx-variant="primary"] { color: red }"#,
            r#"[data-lx-page="mfa"] :is([data-lx-part="title"], [data-lx-part="subtitle"]) { color: red }"#,
            r#":is([data-lx-page="device"], [data-lx-page="consent"]) [data-lx-part="card"] { margin: 0 }"#,
            r#"[data-lx-page="signed-out"] [data-lx-part="panel"] { & [data-lx-part="logo"] { width: 48px } }"#,
        ] {
            assert_eq!(refused(css), vec![], "{css}");
        }
    }

    #[test]
    fn a_page_id_as_the_last_compound_is_refused() {
        for css in [
            r#"[data-lx-page="sign-in"] { display: none }"#,
            r#"[data-lx-page="sign-in"] * { display: none }"#,
            r#"[data-lx-page="sign-in"] > :not([data-lx-part="card"]) { display: none }"#,
            r#"[data-lx-part="card"], [data-lx-page="consent"] { color: red }"#,
            r#"[data-lx-part="root"] [data-lx-page="mfa"] { color: red }"#,
            r#":is([data-lx-page="device"]) { color: red }"#,
            "[data-lx-page] { color: red }",
        ] {
            let issues = refused(css);
            assert_eq!(issues.len(), 1, "{css}");
            assert!(
                issues[0].message.contains("[data-lx-page] only qualifies"),
                "{css}: {}",
                issues[0].message
            );
        }
    }

    #[test]
    fn an_unknown_page_id_is_refused() {
        for css in [
            r#"[data-lx-page="login"] [data-lx-part="card"] {}"#,
            r#"[data-lx-page=SIGN-IN] [data-lx-part="card"] {}"#,
        ] {
            let issues = refused(css);
            assert_eq!(issues.len(), 1, "{css}");
            assert!(issues[0].message.contains("is not a page name"), "{css}");
        }
        assert!(PAGES.contains(&"mfa") && PAGES.contains(&"signed-out"));
        assert_eq!(PAGES.len(), 10);
    }

    #[test]
    fn hiding_security_text_is_refused_at_2_and_warned_at_1() {
        let css = r#"[data-lx-part="security"] { display: none }"#;
        let report = check_parts(css, 2);
        assert_eq!(report.warnings, vec![]);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].found, "display: none");
        assert!(report.refused[0]
            .message
            .starts_with("Security text and legal links can be restyled but not hidden: "));
        let report = check_parts(css, 1);
        assert_eq!(report.refused, vec![]);
        assert_eq!(report.warnings.len(), 1);
    }

    #[test]
    fn every_way_to_hide_a_protected_part_is_caught() {
        for css in [
            r#"[data-lx-part="legal"] { visibility: hidden }"#,
            r#"[data-lx-part="security"] { opacity: 0 }"#,
            r#"[data-lx-part="security"] { position: absolute }"#,
            r#"[data-lx-part="security"] { clip-path: inset(50%) }"#,
            r#"[data-lx-part="security"] { clip: rect(0 0 0 0) }"#,
            r#"[data-lx-part="security"] { content: "" }"#,
            r#"[data-lx-part="security"] { -webkit-transform: scale(0) }"#,
            r#"[data-lx-part="security"] { scale: 0 }"#,
            r#"[data-lx-part="security"] { width: 0 }"#,
            r#"[data-lx-part="security"] { HEIGHT: 0 }"#,
            r#"[data-lx-part="security"] { max-width: 0 }"#,
            r#"[data-lx-part="security"] { max-height: 0 }"#,
            r#"[data-lx-part="security"] { font-size: 0 }"#,
            r#"[data-lx-part="security"] { overflow: hidden }"#,
            r#"[data-lx-part="security"] { overflow-y: hidden }"#,
            r#"[data-lx-part="security"] { color: Transparent !important }"#,
            r#"[data-lx-part="security"] { -webkit-text-fill-color: transparent }"#,
            r#"[data-lx-part="card"] [data-lx-part="legal"] * { display: none }"#,
            r#"[data-lx-part="card"] > :is([data-lx-part="security"]) { display: none }"#,
            r#"[data-lx-part~="legal" i]:hover { display: none }"#,
            r#"[data-lx-part="security"] { color: red; & { display: none } }"#,
            r#"[data-lx-part="security"] { @media (min-width: 1px) { display: none } }"#,
            r#"@media print { @layer x { [data-lx-part="legal"] { display: none } } }"#,
        ] {
            let issues = refused(css);
            assert_eq!(issues.len(), 1, "{css}: {issues:?}");
            assert!(issues[0].message.starts_with("Security text"), "{css}");
        }
        // The old class for the legal line is both a selector issue and a hiding issue.
        let issues = refused(".sf__powered { display: none }");
        assert_eq!(issues.len(), 2);
        let report = check_parts(".sf__powered { display: none }", 1);
        assert_eq!((report.refused.len(), report.warnings.len()), (0, 2));
    }

    #[test]
    fn restyling_security_text_is_fine() {
        for css in [
            r#"[data-lx-part="security"] { color: #333 }"#,
            r#"[data-lx-part="security"] { color: #333; background: #fff; border: 1px solid; padding: 4px 8px; font-weight: 700; }"#,
            r#"[data-lx-part="legal"] { color: inherit; text-decoration: none; --lx-x: 0; }"#,
            r#"[data-lx-part="card"] { display: none; opacity: 0.5 }"#,
        ] {
            assert_eq!(
                check_parts(css, CONTRACT_VERSION),
                CssReport::default(),
                "{css}"
            );
        }
    }

    #[test]
    fn nested_rules_are_checked_with_their_lines() {
        let css = "[data-lx-part=\"card\"] { color: red }\n\
                   /* a comment\n   over two lines */\n\
                   @media (max-width: 600px) {\n\
                   \x20 @supports (display: grid) {\n\
                   \x20   [data-lx-part=\"card\"],\n\
                   \x20   .sf__panel { padding: 0 }\n\
                   \x20 }\n\
                   }\n\
                   [data-lx-part=\"security\"] {\n\
                   \x20 color: #333;\n\
                   \x20 visibility: hidden;\n\
                   }\n\
                   @scope (.x) { [data-lx-part=\"card\"] { color: red } }\n";
        let issues = refused(css);
        let found: Vec<(usize, &str)> = issues.iter().map(|i| (i.line, i.found.as_str())).collect();
        assert_eq!(
            found,
            vec![
                (7, ".sf__panel"),
                (12, "visibility: hidden"),
                (14, "@scope (.x)"),
            ]
        );
        assert_eq!(
            issues[2].message,
            "@scope is not allowed in custom CSS: use @media, @supports, @container or @layer"
        );
    }

    #[test]
    fn a_string_cannot_hide_a_rule_from_the_part_check() {
        let css = "[data-lx-part=\"card\"] { content: \"/*\" }\nbutton { color: red }\n\
                   [data-lx-part=\"card\"] { content: \"*/\" }";
        let issues = refused(css);
        assert_eq!(issues.len(), 1);
        assert_eq!((issues[0].line, issues[0].found.as_str()), (2, "button"));
    }

    #[test]
    fn deep_nesting_is_an_issue_not_a_crash() {
        let css = format!("{}{}", "@media print {".repeat(2000), "}".repeat(2000));
        assert_eq!(refused(&css).len(), 1);
        let css = format!("{}{} {{}}", ":is(".repeat(2000), ")".repeat(2000));
        assert_eq!(refused(&css).len(), 1);
        let css = "{".repeat(5000);
        assert!(!refused(&css).is_empty());
    }

    #[test]
    fn check_css_still_refuses_what_the_part_check_lets_through() {
        for css in [
            "@import url(/branding/assets/x.css); [data-lx-part=\"card\"] { color: red }",
            "[data-lx-part=\"card\"] { background: url(https://evil.example/a.png) }",
            "[data-lx-part=\"card\"] { width: expression(alert(1)) }",
            "[data-lx-part=\"card\"] { behavior: url(x.htc) }",
            "[data-lx-part=\"card\"]::after { content: \"</style>\" }",
            "[data-lx-part=\"card\"] { color: r\\65 d }",
        ] {
            assert!(check_css(css).is_err(), "{css}");
        }
    }

    #[test]
    fn an_issue_serializes_without_an_empty_replacement() {
        let report = check_parts("div {} .sf__card {}", 1);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["refused"], serde_json::json!([]));
        assert!(json["warnings"][0].get("replacement").is_none());
        assert_eq!(
            json["warnings"][1]["replacement"],
            "[data-lx-part=\"card\"]"
        );
    }

    #[test]
    fn asset_paths_are_exact() {
        assert!(is_asset_path(ASSET));
        assert!(!is_asset_path(&ASSET.replace(".png", ".exe")));
        assert!(!is_asset_path(&ASSET.replace("0123", "0G23")));
        assert!(!is_asset_path("/branding/assets/../../etc/passwd.png"));
    }
}
