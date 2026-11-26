//! Cloudflare Turnstile server-side verification.
//!
//! The hosted login page renders the widget and sends its token as `captcha_token`; the start
//! endpoints call [`TurnstileVerifier::verify`] before doing any work. The request is
//! `POST {base}/turnstile/v0/siteverify` with the form fields `secret`, `response` and (when
//! known) `remoteip`.
//!
//! Bot protection that fails open is pointless, so a failed call is an `Err` and the API turns
//! it into a refusal. The error carries only a class (`timeout`, `network`, `status`, `parse`);
//! the token, the secret, the client IP and the URL never appear in an error or a log line.

use std::time::Duration;

use serde::Deserialize;

/// Production Turnstile origin.
pub const TURNSTILE_BASE_URL: &str = "https://challenges.cloudflare.com";
/// Path of the verification endpoint under the base URL.
pub const SITEVERIFY_PATH: &str = "/turnstile/v0/siteverify";
/// Hard limit on one verification request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// A siteverify answer larger than this is not Turnstile.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Why a verification call failed. Carries no data from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CaptchaError {
    #[error("captcha verification timed out")]
    Timeout,
    #[error("captcha verification network error")]
    Network,
    #[error("captcha verification upstream returned a non-success status")]
    Status,
    #[error("captcha verification response could not be parsed")]
    Parse,
}

impl CaptchaError {
    /// Stable label safe to log.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Network => "network",
            Self::Status => "status",
            Self::Parse => "parse",
        }
    }
}

#[derive(Deserialize)]
struct SiteVerifyResponse {
    success: bool,
}

/// Turnstile siteverify client. Cheap to share behind an `Arc`.
pub struct TurnstileVerifier {
    client: reqwest::Client,
    base_url: String,
    secret: String,
}

impl std::fmt::Debug for TurnstileVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The secret is deliberately left out.
        f.debug_struct("TurnstileVerifier")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

fn build_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("treato-auth")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

impl TurnstileVerifier {
    /// Verifier for the production Turnstile endpoint.
    pub fn new(secret: impl Into<String>) -> Self {
        Self::with_base_url(secret, TURNSTILE_BASE_URL)
    }

    /// Verifier that posts to `{base_url}/turnstile/v0/siteverify`. Tests point this at a stub.
    pub fn with_base_url(secret: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self {
            client: build_client(REQUEST_TIMEOUT),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            secret: secret.into(),
        }
    }

    /// Replace the per-request timeout (default 3 s).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.client = build_client(timeout);
        self
    }

    /// The urlencoded siteverify body. Built outside the async fn so the serializer (which is
    /// not `Sync`) is never held across an await.
    fn form_body(&self, token: &str, remote_ip: Option<&str>) -> String {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("secret", &self.secret)
            .append_pair("response", token);
        if let Some(ip) = remote_ip.filter(|ip| !ip.is_empty()) {
            form.append_pair("remoteip", ip);
        }
        form.finish()
    }

    /// Whether Cloudflare accepts `token`. `Ok(false)` is a definite "not a human": an invalid,
    /// expired or already-used token. `Err` means no answer could be had.
    pub async fn verify(&self, token: &str, remote_ip: Option<&str>) -> Result<bool, CaptchaError> {
        let body = self.form_body(token, remote_ip);

        let response = self
            .client
            .post(format!("{}{}", self.base_url, SITEVERIFY_PATH))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(classify)?;
        if !response.status().is_success() {
            return Err(CaptchaError::Status);
        }
        let body = response.bytes().await.map_err(classify)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(CaptchaError::Parse);
        }
        let parsed: SiteVerifyResponse =
            serde_json::from_slice(&body).map_err(|_| CaptchaError::Parse)?;
        Ok(parsed.success)
    }
}

/// Map a reqwest error to its class without keeping the error (its text contains the URL).
fn classify(e: reqwest::Error) -> CaptchaError {
    if e.is_timeout() {
        CaptchaError::Timeout
    } else {
        CaptchaError::Network
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// What the stub answers: status line, body, and an optional delay before answering.
    #[derive(Clone)]
    struct Reply {
        status: &'static str,
        body: &'static str,
        delay: Duration,
    }

    /// One-shot-per-connection HTTP stub on loopback. Returns the base URL and the raw requests
    /// it saw.
    async fn stub(reply: Reply) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let reply = reply.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut total = 0;
                    // Read until the headers and the whole body have arrived.
                    loop {
                        let Ok(n) = socket.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        total += n;
                        let text = String::from_utf8_lossy(&buf[..total]).to_string();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let want = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if body.len() >= want {
                                break;
                            }
                        }
                    }
                    if let Ok(mut seen) = log.lock() {
                        seen.push(String::from_utf8_lossy(&buf[..total]).to_string());
                    }
                    tokio::time::sleep(reply.delay).await;
                    let out = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        reply.status,
                        reply.body.len(),
                        reply.body
                    );
                    let _ = socket.write_all(out.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn reply(status: &'static str, body: &'static str) -> Reply {
        Reply {
            status,
            body,
            delay: Duration::ZERO,
        }
    }

    #[tokio::test]
    async fn success_true_is_ok_true_and_the_form_is_posted() {
        let (base, seen) = stub(reply("200 OK", r#"{"success":true,"error-codes":[]}"#)).await;
        let v = TurnstileVerifier::with_base_url("s3cret", format!("{base}/"));
        assert_eq!(v.verify("tok en&1", Some("203.0.113.9")).await, Ok(true));

        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].starts_with("POST /turnstile/v0/siteverify HTTP/1.1"),
            "{}",
            seen[0]
        );
        let body = seen[0].split_once("\r\n\r\n").unwrap().1;
        assert_eq!(
            body,
            "secret=s3cret&response=tok+en%261&remoteip=203.0.113.9"
        );
    }

    #[tokio::test]
    async fn remote_ip_is_omitted_when_unknown() {
        let (base, seen) = stub(reply("200 OK", r#"{"success":true}"#)).await;
        let v = TurnstileVerifier::with_base_url("s", base);
        assert_eq!(v.verify("t", None).await, Ok(true));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen[0].split_once("\r\n\r\n").unwrap().1,
            "secret=s&response=t"
        );
    }

    #[tokio::test]
    async fn success_false_is_ok_false() {
        let (base, _) = stub(reply(
            "200 OK",
            r#"{"success":false,"error-codes":["invalid-input-response"]}"#,
        ))
        .await;
        let v = TurnstileVerifier::with_base_url("s", base);
        assert_eq!(v.verify("bad", None).await, Ok(false));
    }

    #[tokio::test]
    async fn upstream_failures_are_errors_not_passes() {
        let (base, _) = stub(reply("500 Internal Server Error", r#"{"success":true}"#)).await;
        let v = TurnstileVerifier::with_base_url("s", base);
        assert_eq!(v.verify("t", None).await, Err(CaptchaError::Status));

        let (base, _) = stub(reply("200 OK", "<html>not json</html>")).await;
        let v = TurnstileVerifier::with_base_url("s", base);
        assert_eq!(v.verify("t", None).await, Err(CaptchaError::Parse));

        // Port 1 on loopback refuses the connection.
        let v = TurnstileVerifier::with_base_url("s", "http://127.0.0.1:1");
        let err = v.verify("t", None).await.unwrap_err();
        assert_eq!(err, CaptchaError::Network);
        assert_eq!(err.class(), "network");
    }

    #[tokio::test]
    async fn a_slow_upstream_times_out_as_an_error() {
        let (base, _) = stub(Reply {
            status: "200 OK",
            body: r#"{"success":true}"#,
            delay: Duration::from_secs(2),
        })
        .await;
        let v =
            TurnstileVerifier::with_base_url("s", base).with_timeout(Duration::from_millis(100));
        assert_eq!(v.verify("t", None).await, Err(CaptchaError::Timeout));
    }

    #[test]
    fn default_timeout_is_three_seconds_and_errors_carry_no_request_data() {
        assert_eq!(REQUEST_TIMEOUT, Duration::from_secs(3));
        for e in [
            CaptchaError::Timeout,
            CaptchaError::Network,
            CaptchaError::Status,
            CaptchaError::Parse,
        ] {
            let text = format!("{e} {e:?}");
            assert!(!text.contains("http") && !text.contains("secret"));
        }
        let v = TurnstileVerifier::new("0xSUPERSECRET");
        assert!(!format!("{v:?}").contains("SUPERSECRET"));
    }
}
