//! User-initiated documentation fetch (infrastructure egress).
//!
//! Used only to download a policy page the user explicitly entered. It is not
//! a target-facing client: it never runs for discovered URLs, sends no cookies
//! or credentials, caps size and time, and reports the final URL after
//! redirects so the user sees what was actually fetched (ARCHITECTURE §1).
#![forbid(unsafe_code)]

use std::time::Duration;

pub const MAX_BYTES: usize = 10 * 1024 * 1024;
pub const TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_REDIRECTS: usize = 5;

#[derive(Debug)]
pub struct Fetched {
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
    pub final_url: String,
    pub status: u16,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("only http:// and https:// URLs can be fetched")]
    Scheme,
    #[error("URLs with embedded credentials are not allowed")]
    Credentials,
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("the server answered HTTP {0}")]
    Status(u16),
    #[error("the document is larger than {} MB", MAX_BYTES / 1024 / 1024)]
    TooLarge,
    #[error("network error: {0}")]
    Network(String),
}

fn validate(url: &str) -> Result<url::Url, FetchError> {
    let u = url::Url::parse(url.trim()).map_err(|e| FetchError::InvalidUrl(e.to_string()))?;
    if u.scheme() != "https" && u.scheme() != "http" {
        return Err(FetchError::Scheme);
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(FetchError::Credentials);
    }
    if u.host().is_none() {
        return Err(FetchError::InvalidUrl("missing host".into()));
    }
    Ok(u)
}

pub async fn fetch_document(url: &str) -> Result<Fetched, FetchError> {
    let u = validate(url)?;
    let client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
        .user_agent(concat!(
            "HOUND/",
            env!("CARGO_PKG_VERSION"),
            " (policy document fetch)"
        ))
        .build()
        .map_err(|e| FetchError::Network(e.to_string()))?;
    let mut resp = client
        .get(u)
        .header(
            reqwest::header::ACCEPT,
            "text/html, text/markdown, text/plain, application/pdf;q=0.9, */*;q=0.1",
        )
        .send()
        .await
        .map_err(|e| FetchError::Network(e.without_url().to_string()))?;
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        return Err(FetchError::Status(status));
    }
    if resp
        .content_length()
        .is_some_and(|l| l as usize > MAX_BYTES)
    {
        return Err(FetchError::TooLarge);
    }
    let final_url = resp.url().to_string();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FetchError::Network(e.without_url().to_string()))?
    {
        if bytes.len() + chunk.len() > MAX_BYTES {
            return Err(FetchError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Fetched {
        bytes,
        content_type,
        final_url,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Serve canned HTTP responses on a loopback port (test-only).
    fn serve(responses: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for resp in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn fetches_and_follows_redirects() {
        let base = serve(vec![
            "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".into(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<h1>hi</h1>".into(),
        ]);
        let f = fetch_document(&format!("{base}/start")).await.unwrap();
        assert_eq!(f.bytes, b"<h1>hi</h1>");
        assert!(f.final_url.ends_with("/final"));
        assert_eq!(f.content_type.as_deref(), Some("text/html"));
    }

    #[tokio::test]
    async fn reports_http_errors_and_size_limits() {
        let base = serve(vec![
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        assert!(matches!(
            fetch_document(&base).await,
            Err(FetchError::Status(404))
        ));
        let base = serve(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BYTES + 1
        )]);
        assert!(matches!(
            fetch_document(&base).await,
            Err(FetchError::TooLarge)
        ));
    }

    #[tokio::test]
    async fn rejects_bad_urls_without_network() {
        assert!(matches!(
            fetch_document("file:///etc/passwd").await,
            Err(FetchError::Scheme)
        ));
        assert!(matches!(
            fetch_document("https://user:pw@example.com").await,
            Err(FetchError::Credentials)
        ));
        assert!(matches!(
            fetch_document("not a url").await,
            Err(FetchError::InvalidUrl(_))
        ));
    }
}
