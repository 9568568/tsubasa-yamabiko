// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! HTTP/1.1 remote management client over `tsubasa:` streams (`/at/NAME/...`),
//! 60-second trial rollback orchestrator (`tryAfar`), and local `Things` discovery
//! (`third_party/tsubasa/internal/things/things.go`, `internal/yamabiko/afar.go`).

use crate::stream::{StreamError, TsubasaStream};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub const STREAM_TARGET_KEEPER: &str = "tsubasa:";
pub const STREAM_TARGET_THINGS: &str = ":";
pub const STREAM_TARGET_IP: &str = "ip:";
pub const TRIAL_POLL_INTERVAL: Duration = Duration::from_millis(300);
pub const DEFAULT_TRIAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Local service discovered on a mesh node (`things.Thing`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshThing {
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speaks: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
}

/// Response of `GET /v1/about` on remote `tsubasa-tun` or `yamabiko`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteAbout {
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub began: String,
    #[serde(default)]
    pub on_trial: bool,
    #[serde(default)]
    pub out: String,
    #[serde(default)]
    pub out_is_there: bool,
}

/// Response of `GET /v1/update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteUpdateCheck {
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub newer: bool,
}

/// Response of `POST /v1/update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteUpdateStart {
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub trial_ms: u64,
}

/// Final result of `try_set_settings` / `try_update` (`afar.go:tryAfar`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteTrialResult {
    pub release: String,
    pub kept: bool,
    pub straight: bool,
    pub began_before: String,
    pub began_after: String,
}

/// Raw HTTP/1.1 response decoded from a `tsubasa:` stream.
#[derive(Debug, Clone)]
pub struct MeshHttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl MeshHttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid json response: {e}"))
    }
}

/// Builds a wire-exact HTTP/1.1 request over `tsubasa:` (`Host: localhost`).
pub fn encode_http_request(
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let mut head = format!(
        "{method} {clean_path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yamabiko-win/313.33\r\nConnection: close\r\n"
    );
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        if let Some(ct) = content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Parses an HTTP/1.1 response buffer (supporting both `Content-Length` and `Transfer-Encoding: chunked`).
pub fn decode_http_response(raw: &[u8]) -> Result<MeshHttpResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "incomplete HTTP response headers".to_string())?;
    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "non-UTF8 HTTP response headers".to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_string())?;
    let mut parts = status_line.splitn(3, ' ');
    let _ver = parts
        .next()
        .ok_or_else(|| "malformed HTTP version".to_string())?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_string())?
        .parse()
        .map_err(|_| "invalid HTTP status code".to_string())?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body)?
    } else if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        raw_body[..raw_body.len().min(cl)].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok(MeshHttpResponse {
        status,
        reason,
        headers,
        body,
    })
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "invalid chunk header".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid chunk size: {size_str}"))?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

/// Performs one HTTP/1.1 request/response exchange over an already-opened `tsubasa:` `TsubasaStream`.
pub async fn http_over_stream(
    stream: &TsubasaStream,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> Result<MeshHttpResponse, String> {
    let req_bytes = encode_http_request(method, path, content_type, body);
    stream
        .write(&req_bytes)
        .await
        .map_err(|e| format!("mesh http write failed: {e}"))?;
    stream.close_write();

    let deadline = Instant::now() + timeout;
    let mut raw = Vec::with_capacity(4096);
    const MAX_RESP: usize = 4 * 1024 * 1024;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("mesh http response timed out".into());
        }
        match stream.read(16384, Some(rem)).await {
            Ok(chunk) if chunk.is_empty() => break,
            Ok(chunk) => {
                if raw.len() + chunk.len() > MAX_RESP {
                    return Err("mesh http response exceeds 4 MiB limit".into());
                }
                raw.extend_from_slice(&chunk);
            }
            Err(StreamError::Closed) => break,
            Err(e) => return Err(format!("mesh http read failed: {e}")),
        }
    }
    stream.close();
    decode_http_response(&raw)
}

/// Fetches the `:` JSON service list (`things.Thing[]`) from an already-opened `:` stream.
pub async fn things_over_stream(
    stream: &TsubasaStream,
    timeout: Duration,
) -> Result<Vec<MeshThing>, String> {
    let deadline = Instant::now() + timeout;
    let mut raw = Vec::with_capacity(1024);
    const MAX_THINGS: usize = 1024 * 1024;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("mesh things read timed out".into());
        }
        match stream.read(16384, Some(rem)).await {
            Ok(chunk) if chunk.is_empty() => break,
            Ok(chunk) => {
                if raw.len() + chunk.len() > MAX_THINGS {
                    return Err("mesh things response too large".into());
                }
                raw.extend_from_slice(&chunk);
            }
            Err(StreamError::Closed) => break,
            Err(e) => return Err(format!("mesh things read failed: {e}")),
        }
    }
    stream.close();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&raw).map_err(|e| format!("invalid things json: {e}"))
}

/// Orchestrates `POST /v1/settings` or `POST /v1/update` with 60-second trial verification
/// and confirmation (`POST /v1/settings/keep`, matching `internal/yamabiko/afar.go:tryAfar`).
pub async fn try_afar_trial<OpenF, Fut>(
    open_keeper: OpenF,
    trigger_path: &str,
    trigger_body: &[u8],
    is_direct_now: impl Fn() -> bool,
) -> Result<RemoteTrialResult, String>
where
    OpenF: Fn() -> Fut,
    Fut: Future<Output = Result<TsubasaStream, String>>,
{
    // 1. Capture pre-change `began` timestamp from `GET /v1/about`.
    let before = {
        let st = open_keeper().await?;
        let resp = http_over_stream(&st, "GET", "/v1/about", None, &[], Duration::from_secs(10)).await?;
        if resp.status >= 400 {
            return Err(format!("GET /v1/about failed (HTTP {}): {}", resp.status, resp.body_text()));
        }
        resp.json::<RemoteAbout>()?
    };

    // 2. Trigger trial settings or update (`POST /v1/settings` or `POST /v1/update`).
    let (release, trial_dur) = {
        let st = open_keeper().await?;
        let req_timeout = if trigger_path == "/v1/update" {
            Duration::from_secs(300) // allow download/verify
        } else {
            Duration::from_secs(20)
        };
        let resp = http_over_stream(
            &st,
            "POST",
            trigger_path,
            Some("application/json"),
            trigger_body,
            req_timeout,
        )
        .await?;
        if resp.status >= 400 {
            return Err(format!(
                "POST {trigger_path} failed (HTTP {}): {}",
                resp.status,
                resp.body_text()
            ));
        }
        if let Ok(info) = resp.json::<RemoteUpdateStart>() {
            let ms = if info.trial_ms > 0 {
                info.trial_ms.clamp(5_000, 120_000)
            } else {
                DEFAULT_TRIAL_TIMEOUT.as_millis() as u64
            };
            (info.release, Duration::from_millis(ms))
        } else {
            (String::new(), DEFAULT_TRIAL_TIMEOUT)
        }
    };

    // 3. Poll `GET /v1/about` every 300ms until `began` changes with `on_trial == true`.
    let deadline = Instant::now() + trial_dur;
    let mut after_began = String::new();
    let mut trial_confirmed = false;
    while Instant::now() < deadline {
        tokio::time::sleep(TRIAL_POLL_INTERVAL).await;
        if let Ok(st) = open_keeper().await {
            if let Ok(resp) =
                http_over_stream(&st, "GET", "/v1/about", None, &[], Duration::from_secs(5)).await
            {
                if resp.status < 400 {
                    if let Ok(about) = resp.json::<RemoteAbout>() {
                        if !about.began.is_empty() && about.began != before.began && about.on_trial {
                            after_began = about.began;
                            trial_confirmed = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if !trial_confirmed {
        return Err(
            "remote node did not come back on trial within 60s; it will automatically roll back"
                .into(),
        );
    }

    // 4. Commit the trial via `POST /v1/settings/keep`.
    let kept = {
        let st = open_keeper().await?;
        let resp =
            http_over_stream(&st, "POST", "/v1/settings/keep", None, &[], Duration::from_secs(10))
                .await?;
        if resp.status >= 400 {
            return Err(format!(
                "POST /v1/settings/keep failed (HTTP {}): {}",
                resp.status,
                resp.body_text()
            ));
        }
        true
    };

    // 5. Wait up to 3s to observe whether a direct path recovered (matching `afar.go`).
    let mut straight = is_direct_now();
    if !straight {
        let wait_end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_end {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if is_direct_now() {
                straight = true;
                break;
            }
        }
    }

    Ok(RemoteTrialResult {
        release,
        kept,
        straight,
        began_before: before.began,
        began_after: after_began,
    })
}

/// Probes a local listening TCP port to identify protocol (`smb`, `rdp`, `ssh`, `vnc`, `http`)
/// and HTML `<title>`, matching `internal/things/things.go`.
pub async fn probe_local_port(addr: SocketAddr) -> (String, String) {
    match addr.port() {
        445 => return ("smb".into(), String::new()),
        3389 => return ("rdp".into(), String::new()),
        9100..=9107 => return (String::new(), String::new()), // raw printers
        _ => {}
    }
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_secs(1), tokio::net::TcpStream::connect(addr)).await
    else {
        return (String::new(), String::new());
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    if n == 0 {
        return (String::new(), String::new());
    }
    let head = &buf[..n];
    if head.starts_with(b"SSH-") {
        return ("ssh".into(), String::new());
    }
    if head.starts_with(b"RFB ") {
        return ("vnc".into(), String::new());
    }
    if head.starts_with(b"HTTP/1.") && !head[..head.len().min(12)].ends_with(b" 400") {
        let title = extract_html_title(&String::from_utf8_lossy(head));
        return ("http".into(), title);
    }
    (String::new(), String::new())
}

pub fn extract_html_title(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let Some(start_tag) = lower.find("<title") else {
        return String::new();
    };
    let Some(gt_rel) = lower[start_tag..].find('>') else {
        return String::new();
    };
    let body_start = start_tag + gt_rel + 1;
    let Some(end_rel) = lower[body_start..].find("</title>") else {
        return String::new();
    };
    let raw = &html[body_start..body_start + end_rel];
    let collapsed = raw
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    collapsed.chars().take(80).collect()
}
