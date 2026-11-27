//! The emails a sign-in sends, in Hindi and Spanish (`crate::i18n::SUPPORTED`).
//!
//! The email code (`EmailOtp`), the sign-in link (`MagicLink`) and the sign-up link
//! (`MagicLinkSignUp`) are written in the language of the page that asked for them (its
//! `Accept-Language`, which the hosted pages set to the language the person picked). Every other
//! email, and every email in English, is [`crate::EmailTemplate`]'s own text. The operator's
//! email overrides (`email.<kind>.subject`, `.intro`, `email.footer`) are English and apply to
//! English emails only.

use crate::email::EmailTemplate;
use crate::html::escape as escape_html;

/// One language's words for the localized emails. `{product}`, `{name}`, `{minutes}` are filled
/// in.
pub struct EmailWords {
    pub greeting: &'static str,
    pub greeting_named: &'static str,
    pub footer: &'static str,
    pub code_subject: &'static str,
    pub code_intro: &'static str,
    pub code_expires: &'static str,
    pub code_ignore: &'static str,
    pub code_text: &'static str,
    pub link_subject: &'static str,
    pub link_intro: &'static str,
    pub link_button: &'static str,
    pub link_or_paste: &'static str,
    pub link_expires: &'static str,
    pub link_ignore: &'static str,
    pub link_text: &'static str,
    pub signup_subject: &'static str,
    pub signup_intro: &'static str,
    pub signup_button: &'static str,
    pub signup_ignore: &'static str,
    pub signup_text: &'static str,
}

const HI: EmailWords = EmailWords {
    greeting: "नमस्ते,",
    greeting_named: "नमस्ते {name},",
    footer: "यह ईमेल {product} ने भेजा है",
    code_subject: "{product} में साइन इन करने का आपका कोड",
    code_intro: "साइन इन करने के लिए आपका वेरिफ़िकेशन कोड है:",
    code_expires: "यह कोड {minutes} मिनट में समाप्त हो जाएगा।",
    code_ignore: "अगर आपने यह कोड नहीं माँगा था, तो इस ईमेल को अनदेखा कर दें।",
    code_text: "साइन इन करने के लिए आपका कोड: {code}\n\nयह {minutes} मिनट में समाप्त हो जाएगा।",
    link_subject: "{product} में साइन इन करने का आपका लिंक",
    link_intro: "{product} में साइन इन करने के लिए नीचे दिया गया बटन दबाएँ। पासवर्ड की ज़रूरत नहीं है।",
    link_button: "साइन इन करें",
    link_or_paste: "या यह लिंक कॉपी करके अपने ब्राउज़र में खोलें:",
    link_expires: "यह लिंक {minutes} मिनट में समाप्त हो जाएगा और सिर्फ़ एक बार काम करेगा।",
    link_ignore: "अगर आपने यह नहीं माँगा था, तो इस ईमेल को अनदेखा कर दें। इसे किसी को फ़ॉरवर्ड न करें: इस लिंक से कोई भी साइन इन कर सकता है।",
    link_text: "{product} में साइन इन करें: {link}\n\nयह लिंक {minutes} मिनट में समाप्त हो जाएगा और सिर्फ़ एक बार काम करेगा। अगर आपने यह नहीं माँगा था, तो इस ईमेल को अनदेखा कर दें। इसे किसी को फ़ॉरवर्ड न करें।",
    signup_subject: "अपना {product} खाता बनाना पूरा करें",
    signup_intro: "किसी ने इस ईमेल पते से {product} में साइन इन करने को कहा, लेकिन इस पते का अभी कोई खाता नहीं है। खाता बनाने के लिए नीचे दिया गया बटन दबाएँ।",
    signup_button: "मेरा खाता बनाएँ",
    signup_ignore: "अगर यह आप नहीं थे, तो इस ईमेल को अनदेखा कर दें। इसे किसी को फ़ॉरवर्ड न करें: इस लिंक का इस्तेमाल कोई भी कर सकता है।",
    signup_text: "किसी ने इस ईमेल पते से {product} में साइन इन करने को कहा, लेकिन इसका अभी कोई खाता नहीं है। खाता बनाएँ: {link}\n\nयह लिंक {minutes} मिनट में समाप्त हो जाएगा और सिर्फ़ एक बार काम करेगा। अगर यह आप नहीं थे, तो इस ईमेल को अनदेखा कर दें।",
};

const ES: EmailWords = EmailWords {
    greeting: "Hola:",
    greeting_named: "Hola, {name}:",
    footer: "Este correo lo ha enviado {product}",
    code_subject: "Tu código para entrar en {product}",
    code_intro: "Tu código de verificación para iniciar sesión es:",
    code_expires: "El código caduca en {minutes} minutos.",
    code_ignore: "Si no lo has pedido tú, puedes ignorar este correo.",
    code_text: "Tu código para iniciar sesión: {code}\n\nCaduca en {minutes} minutos.",
    link_subject: "Tu enlace para entrar en {product}",
    link_intro: "Pulsa el botón para iniciar sesión en {product}. No necesitas contraseña.",
    link_button: "Iniciar sesión",
    link_or_paste: "O copia y pega este enlace en el navegador:",
    link_expires: "El enlace caduca en {minutes} minutos y solo funciona una vez.",
    link_ignore: "Si no lo has pedido tú, puedes ignorar este correo. No lo reenvíes: cualquiera con el enlace podría iniciar sesión.",
    link_text: "Inicia sesión en {product}: {link}\n\nCaduca en {minutes} minutos y solo funciona una vez. Si no lo has pedido tú, ignora este correo. No lo reenvíes.",
    signup_subject: "Termina de crear tu cuenta de {product}",
    signup_intro: "Alguien ha pedido iniciar sesión en {product} con esta dirección de correo, pero todavía no tiene cuenta. Pulsa el botón para crearla.",
    signup_button: "Crear mi cuenta",
    signup_ignore: "Si no has sido tú, puedes ignorar este correo. No lo reenvíes: cualquiera con el enlace podría usarlo.",
    signup_text: "Alguien ha pedido iniciar sesión en {product} con esta dirección de correo, pero todavía no tiene cuenta. Créala aquí: {link}\n\nCaduca en {minutes} minutos y solo funciona una vez. Si no has sido tú, ignora este correo.",
};

/// The words for `locale`, when it is a translated language.
pub fn words(locale: &str) -> Option<&'static EmailWords> {
    match locale {
        "hi" => Some(&HI),
        "es" => Some(&ES),
        _ => None,
    }
}

/// Whether `template` has a translation (and so `locale` changes it).
pub fn is_localized(template: &EmailTemplate) -> bool {
    matches!(
        template,
        EmailTemplate::EmailOtp { .. }
            | EmailTemplate::MagicLink { .. }
            | EmailTemplate::MagicLinkSignUp { .. }
    )
}

fn fill(s: &str, product: &str) -> String {
    s.replace("{product}", product)
}

fn greeting(w: &EmailWords, name: Option<&str>) -> String {
    match name.filter(|n| !n.trim().is_empty()) {
        Some(n) => w.greeting_named.replace("{name}", n),
        None => w.greeting.to_string(),
    }
}

/// The subject in `locale`, or `None` to use the English one.
pub fn subject(template: &EmailTemplate, locale: &str, product: &str) -> Option<String> {
    let w = words(locale)?;
    let s = match template {
        EmailTemplate::EmailOtp { .. } => w.code_subject,
        EmailTemplate::MagicLink { .. } => w.link_subject,
        EmailTemplate::MagicLinkSignUp { .. } => w.signup_subject,
        _ => return None,
    };
    Some(fill(s, product))
}

/// The footer line in `locale`, or `None`.
pub fn footer(locale: &str, product: &str) -> Option<String> {
    words(locale).map(|w| fill(w.footer, product))
}

/// The HTML body in `locale` (the part inside the card), every value escaped and every link
/// checked, or `None` to use the English one. `#0071E3` marks the brand colour as in the English
/// bodies.
pub fn html_body(
    template: &EmailTemplate,
    locale: &str,
    product: &str,
    own_origin: &str,
) -> Option<String> {
    let w = words(locale)?;
    let product = escape_html(product);
    let p = |s: &str| {
        format!(
            "<p>{}</p>",
            escape_html(&fill(s, "\u{0}")).replace('\u{0}', &product)
        )
    };
    let href =
        |link: &str| crate::html::safe_url(link, own_origin).unwrap_or_else(|| "#".to_string());
    let button = |link: &str, label: &str| {
        format!(
            r#"<p style="text-align: center; margin: 30px 0;"><a href="{}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">{}</a></p>"#,
            href(link),
            escape_html(label)
        )
    };
    let raw_link = |link: &str| {
        format!(
            r#"<p style="word-break: break-all; color: #666;">{}</p>"#,
            href(link)
        )
    };
    let minutes = |s: &str, m: u32| s.replace("{minutes}", &m.to_string());
    Some(match template {
        EmailTemplate::EmailOtp {
            user_name,
            otp_code,
            expires_in_minutes,
        } => [
            p(&greeting(w, user_name.as_deref())),
            p(w.code_intro),
            format!(
                r#"<p style="text-align: center; margin: 30px 0;"><span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #0071E3; font-family: monospace;">{}</span></p>"#,
                escape_html(otp_code)
            ),
            p(&minutes(w.code_expires, *expires_in_minutes)),
            p(w.code_ignore),
        ]
        .join("\n"),
        EmailTemplate::MagicLink {
            user_name,
            link,
            expires_in_minutes,
        } => [
            p(&greeting(w, user_name.as_deref())),
            p(w.link_intro),
            button(link, w.link_button),
            p(w.link_or_paste),
            raw_link(link),
            p(&minutes(w.link_expires, *expires_in_minutes)),
            p(w.link_ignore),
        ]
        .join("\n"),
        EmailTemplate::MagicLinkSignUp {
            link,
            expires_in_minutes,
        } => [
            p(w.greeting),
            p(w.signup_intro),
            button(link, w.signup_button),
            p(w.link_or_paste),
            raw_link(link),
            p(&minutes(w.link_expires, *expires_in_minutes)),
            p(w.signup_ignore),
        ]
        .join("\n"),
        _ => return None,
    })
}

/// The plain-text body in `locale`, or `None` to use the English one.
pub fn text_body(template: &EmailTemplate, locale: &str, product: &str) -> Option<String> {
    let w = words(locale)?;
    let minutes = |m: &u32| m.to_string();
    Some(match template {
        EmailTemplate::EmailOtp {
            user_name,
            otp_code,
            expires_in_minutes,
        } => format!(
            "{}\n\n{}",
            greeting(w, user_name.as_deref()),
            w.code_text
                .replace("{code}", otp_code)
                .replace("{minutes}", &minutes(expires_in_minutes))
        ),
        EmailTemplate::MagicLink {
            user_name,
            link,
            expires_in_minutes,
        } => format!(
            "{}\n\n{}",
            greeting(w, user_name.as_deref()),
            fill(w.link_text, product)
                .replace("{link}", link)
                .replace("{minutes}", &minutes(expires_in_minutes))
        ),
        EmailTemplate::MagicLinkSignUp {
            link,
            expires_in_minutes,
        } => format!(
            "{}\n\n{}",
            w.greeting,
            fill(w.signup_text, product)
                .replace("{link}", link)
                .replace("{minutes}", &minutes(expires_in_minutes))
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::EmailBrand;

    fn brand() -> EmailBrand<'static> {
        EmailBrand {
            product_name: "Acme <ID>",
            base_url: "https://id.example.test",
            look: None,
        }
    }

    #[test]
    fn every_translated_email_is_in_the_language_and_escapes_its_values() {
        let code = EmailTemplate::EmailOtp {
            user_name: Some("<b>Asha</b>".into()),
            otp_code: "123456".into(),
            expires_in_minutes: 5,
        };
        let link = EmailTemplate::MagicLink {
            user_name: None,
            link: "https://id.example.test/magic?t=x".into(),
            expires_in_minutes: 15,
        };
        let evil = EmailTemplate::MagicLinkSignUp {
            link: "javascript:alert(1)".into(),
            expires_in_minutes: 15,
        };
        for (locale, word) in [("hi", "कोड"), ("es", "código")] {
            let b = brand();
            let html = code.render_html_in(&b, locale);
            assert!(
                html.contains("123456") && html.contains(word),
                "{locale}: {html}"
            );
            assert!(html.contains("&lt;b&gt;Asha&lt;/b&gt;") && !html.contains("<b>Asha"));
            assert!(html.contains("Acme &lt;ID&gt;") && !html.contains("Acme <ID>"));
            assert!(!html.contains("Your login verification code"));
            assert!(code.subject_in(&b, locale).contains("Acme <ID>"));
            assert!(code.render_text_in(&b, locale).contains("123456"));
            let html = link.render_html_in(&b, locale);
            assert!(html.contains(r#"href="https://id.example.test/magic?t=x""#));
            assert!(!html.contains("No password needed"));
            let html = evil.render_html_in(&b, locale);
            assert!(!html.contains("javascript:") && html.contains(r##"href="#""##));
        }
        // English, other templates and unknown languages keep the English text.
        let b = brand();
        assert!(code
            .render_html_in(&b, "en")
            .contains("Your login verification code"));
        assert!(code
            .render_html_in(&b, "fr")
            .contains("Your login verification code"));
        let welcome = EmailTemplate::Welcome { user_name: None };
        assert_eq!(welcome.subject_in(&b, "hi"), welcome.subject(&b));
    }
}
