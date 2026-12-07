//! Browser challenge (Cloudflare-style interstitial) with a proof-of-work and a
//! signed clearance cookie.
//!
//! Flow:
//! 1. A WAF rule returns action `challenge` and the client has no clearance
//!    cookie, so the edge renders an interstitial at the requested URL.
//! 2. The inline script brute-forces `sha256(nonce:counter)` until it has the
//!    configured number of leading hex zeroes, then calls
//!    `/__lagran/challenge/verify?n=…&a=…&next=…`.
//! 3. The edge verifies the HMAC-signed nonce and the PoW, sets an HttpOnly
//!    clearance cookie and redirects back to `next`.
//!
//! The nonce and cookie are HMAC-SHA256 signed with a process secret
//! (`CHALLENGE_SECRET`, falling back to a random value). A small in-process
//! registry additionally makes each nonce single-use; cross-node replay would
//! require a shared store.

use crate::server::host_util::{self, TlsSni};
use crate::server::state::AppState;
use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode},
    response::{Html, IntoResponse, Response},
};
use ring::hmac;
use ring::rand::SecureRandom;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CLEARANCE_COOKIE: &str = "lagran_clearance";
const NONCE_TTL_SECS: u64 = 300;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hmac_hex(secret: &str, message: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, message.as_bytes());
    hex(tag.as_ref())
}

fn hmac_ok(secret: &str, message: &str, signature: &str) -> bool {
    // Decode the hex signature back to raw bytes so that ring's constant-time
    // `hmac::verify` can be used directly.  This is the only ring-approved way
    // to do HMAC verification without a timing side-channel; `hmac::sign` +
    // string `==` leaks the position of the first differing nibble.
    let sig_bytes = match decode_hex(signature) {
        Some(b) => b,
        None => return false,
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, message.as_bytes(), &sig_bytes).is_ok()
}

/// Decode a lowercase hex string into bytes; returns `None` on invalid input.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            Some((hi << 4) | lo)
        })
        .collect()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn random_hex() -> String {
    let mut buf = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut buf).is_ok() {
        hex(&buf)
    } else {
        // Extremely unlikely; still keep nonces unique enough for verification.
        format!("{:016x}", now_secs())
    }
}

/// SHA-256 hex digest, matching the JS implementation embedded in the page.
pub fn sha256_hex(input: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
    hex(digest.as_ref())
}

pub fn pow_ok(nonce: &str, answer: &str, difficulty: u8) -> bool {
    let difficulty = difficulty.clamp(1, 6);
    let prefix = "0".repeat(difficulty as usize);
    sha256_hex(&format!("{nonce}:{answer}")).starts_with(&prefix)
}

/// One-shot registry of nonces that have already produced a clearance cookie.
///
/// A valid PoW solution used to be replayable for the whole nonce TTL to mint
/// unlimited clearance cookies. Consuming it once per node closes that within a
/// single edge; multi-node deployments still need a shared store.
pub struct NonceStore {
    used: dashmap::DashMap<String, u64>,
    inserts: std::sync::atomic::AtomicU64,
}

impl Default for NonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceStore {
    pub fn new() -> Self {
        Self {
            used: dashmap::DashMap::new(),
            inserts: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Mark the nonce as used. Returns `false` when it was already consumed.
    pub fn consume(&self, nonce: &str) -> bool {
        let now = now_secs();
        let expires = now.saturating_add(NONCE_TTL_SECS);
        if self.used.insert(nonce.to_string(), expires).is_some() {
            return false;
        }
        if self
            .inserts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .is_multiple_of(1024)
        {
            self.used.retain(|_, deadline| *deadline > now);
        }
        true
    }
}

fn nonce_store() -> &'static NonceStore {
    static STORE: std::sync::OnceLock<NonceStore> = std::sync::OnceLock::new();
    STORE.get_or_init(NonceStore::new)
}

/// Consume a verified challenge nonce. Replays return `false`.
pub fn consume_nonce(nonce: &str) -> bool {
    nonce_store().consume(nonce)
}

pub fn issue_nonce(host: &str, secret: &str) -> String {
    let ts = now_secs();
    let rnd = random_hex();
    let sig = hmac_hex(secret, &format!("challenge|{host}|{ts}|{rnd}"));
    format!("{ts}.{rnd}.{sig}")
}

pub fn verify_nonce(host: &str, nonce: &str, secret: &str) -> bool {
    let parts: Vec<&str> = nonce.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(ts) = parts[0].parse::<u64>() else {
        return false;
    };
    if now_secs().saturating_sub(ts) > NONCE_TTL_SECS {
        return false;
    }
    let message = format!("challenge|{host}|{ts}|{}", parts[1]);
    hmac_ok(secret, &message, parts[2])
}

fn clearance_signature(host: &str, ts: u64, secret: &str) -> String {
    hmac_hex(secret, &format!("clearance|{host}|{ts}"))
}

pub fn clearance_value(host: &str, ttl_secs: u64, secret: &str) -> (String, u64) {
    let ts = now_secs();
    let ttl = ttl_secs.clamp(60, 86_400);
    (
        format!("{ts}.{}", clearance_signature(host, ts, secret)),
        ttl,
    )
}

/// Strip leading and trailing ASCII whitespace (RFC 9110 `OWS`).
fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = bytes {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Every value of cookie `name`, across *all* `Cookie` header fields.
///
/// The cookie header is not guaranteed to arrive as a single field: HTTP/2
/// explicitly allows it to be split into several `cookie` fields (RFC 9113
/// §8.2.3), and browsers split it once the cookie set is large. Reading only
/// `headers.get(COOKIE)` therefore silently ignored the clearance cookie
/// whenever it landed in a later field: the edge kept answering an
/// already-verified client with a fresh interstitial and deleted the valid
/// cookie, an endless challenge loop that vanished only when an unrelated
/// cookie from another site was removed and the header stopped being split.
///
/// Values are scanned as bytes so a single sibling cookie with non-ASCII
/// (`obs-text`) content cannot hide the whole header, which `to_str()` would
/// reject wholesale.
fn cookie_values<'a>(headers: &'a HeaderMap, name: &str) -> Vec<&'a [u8]> {
    let name = name.as_bytes();
    let mut values = Vec::new();
    for raw in headers.get_all(header::COOKIE) {
        for part in raw.as_bytes().split(|byte| *byte == b';') {
            let part = trim_ascii(part);
            let Some(equal) = part.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            if trim_ascii(&part[..equal]) == name {
                values.push(trim_ascii(&part[equal + 1..]));
            }
        }
    }
    values
}

fn clearance_valid(value: &[u8], host: &str, ttl_secs: u64, secret: &str) -> bool {
    // `value` is `<unix-seconds>.<hex hmac>`; reject anything else (including a
    // quoted value, extra separators or trailing junk) before touching HMAC.
    let Some(dot) = value.iter().position(|byte| *byte == b'.') else {
        return false;
    };
    let (ts_bytes, signature) = value.split_at(dot);
    let signature = &signature[1..];
    let Ok(ts) = std::str::from_utf8(ts_bytes) else {
        return false;
    };
    let Ok(ts) = ts.parse::<u64>() else {
        return false;
    };
    let Ok(signature) = std::str::from_utf8(signature) else {
        return false;
    };
    let ttl = ttl_secs.clamp(60, 86_400);
    if now_secs() > ts.saturating_add(ttl) {
        return false;
    }
    hmac_ok(secret, &format!("clearance|{host}|{ts}"), signature)
}

pub fn has_clearance(headers: &HeaderMap, host: &str, ttl_secs: u64, secret: &str) -> bool {
    // Browsers may send more than one lagran_clearance cookie (for example an
    // old Domain-scoped cookie plus a new host-only cookie after an upgrade),
    // and the cookie header itself may be split across fields (see
    // `cookie_values`). Accept any valid value instead of only the first one.
    cookie_values(headers, CLEARANCE_COOKIE)
        .into_iter()
        .any(|value| clearance_valid(value, host, ttl_secs, secret))
}

/// Whether the client reached us over TLS.
///
/// The header is only meaningful because both data planes overwrite it with the
/// value resolved by `security::trusted_proxy`; a client-supplied value never
/// survives to this point.
fn secure_request(req: &Request<Body>, headers: &HeaderMap) -> bool {
    if req.extensions().get::<TlsSni>().is_some() {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

/// Constrain a post-challenge redirect to a path on this host.
///
/// The value arrives in the query string, so it must not be able to send the
/// user to another origin. Browsers treat `\` as `/` in a special-scheme URL
/// (the WHATWG URL standard calls this `invalid-reverse-solidus`), which made
/// `/\evil.test` behave as `//evil.test`: a protocol-relative URL pointing at
/// an attacker's host, reached through a link on our own domain. Rejecting only
/// a leading `//` missed that, so a backslash is refused anywhere in the value.
fn safe_next(next: &str) -> String {
    let next = next.trim();
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.starts_with("/\\")
        && !next.starts_with("\\\\")
        && !next.contains(['\r', '\n', '\\']);
    if ok {
        next.to_string()
    } else {
        "/".to_string()
    }
}

/// The interstitial served at the original URL.
pub fn page(host: &str, nonce: &str, next: &str, difficulty: u8, secure: bool) -> Response {
    let nonce_json = serde_json::to_string(nonce).unwrap_or_else(|_| "\"\"".into());
    let next_json = serde_json::to_string(&safe_next(next)).unwrap_or_else(|_| "\"/\"".into());
    let difficulty = difficulty.clamp(1, 6);
    let host_html = host
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let html = PAGE_TEMPLATE
        .replace("__NONCE_JSON__", &nonce_json)
        .replace("__NEXT_JSON__", &next_json)
        .replace("__DIFFICULTY__", &difficulty.to_string())
        .replace("__HOST__", &host_html);

    let mut response = (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        Html(html),
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'self'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        "x-lagran-challenge",
        HeaderValue::from_static(if secure { "1; secure" } else { "1" }),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // Drop a stale host-only clearance cookie while re-challenging. Domain-scoped
    // legacy duplicates cannot be deleted from here, but has_clearance() now
    // accepts any valid value instead of blindly using the first one.
    let clear = if secure {
        "lagran_clearance=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
    } else {
        "lagran_clearance=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
    };
    if let Ok(v) = HeaderValue::from_str(clear) {
        headers.insert(header::SET_COOKIE, v);
    }
    response
}

#[derive(Deserialize)]
pub struct VerifyQuery {
    pub n: String,
    pub a: String,
    pub next: Option<String>,
}

/// `/__lagran/challenge/verify` — validate PoW + nonce, mint the clearance cookie.
pub async fn verify(
    State(state): State<Arc<AppState>>,
    Query(q): Query<VerifyQuery>,
    req: Request<Body>,
) -> Response {
    let headers = req.headers().clone();
    let host = host_util::resolve_request_host(&req);
    let entry = state.domains.get(&host).await;

    let (difficulty, ttl) = match entry {
        Some(entry) => (
            entry.waf.challenge_difficulty.clamp(1, 6),
            entry.waf.challenge_ttl_secs,
        ),
        None => (4, 1800),
    };

    if !verify_nonce(&host, &q.n, &state.challenge_secret) {
        return error_page("验证已过期", "质询已过期，请返回原页面刷新后重试。");
    }
    if !pow_ok(&q.n, &q.a, difficulty) {
        return error_page("验证未通过", "工作量证明不正确，请返回原页面重试。");
    }

    let (value, ttl) = clearance_value(&host, ttl, &state.challenge_secret);
    let mut cookie =
        format!("{CLEARANCE_COOKIE}={value}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax");
    if secure_request(&req, &headers) {
        cookie.push_str("; Secure");
    }

    let next = safe_next(q.next.as_deref().unwrap_or("/"));
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&next) {
        headers.insert(header::LOCATION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Direct verification used by the native Pingora path.
pub async fn verify_direct(
    state: &Arc<AppState>,
    host: &str,
    headers: &HeaderMap,
    n: &str,
    a: &str,
    next: Option<&str>,
    secure: bool,
) -> Response {
    // Bound the attacker-controlled strings before they reach HMAC/PoW work.
    if n.len() > 512 || a.len() > 128 {
        return error_page("验证未通过", "质询参数无效，请返回原页面刷新后重试。");
    }
    let entry = state.domains.get(host).await;
    let (difficulty, ttl) = match entry {
        Some(entry) => (
            entry.waf.challenge_difficulty.clamp(1, 6),
            entry.waf.challenge_ttl_secs,
        ),
        None => (4, 1800),
    };
    if !verify_nonce(host, n, &state.challenge_secret) {
        return error_page("验证已过期", "质询已过期，请返回原页面刷新后重试。");
    }
    if !pow_ok(n, a, difficulty) {
        return error_page("验证未通过", "工作量证明不正确，请返回原页面重试。");
    }
    if !consume_nonce(n) {
        return error_page("验证已失效", "该质询已被使用，请返回原页面刷新后重试。");
    }

    let (value, ttl) = clearance_value(host, ttl, &state.challenge_secret);
    let mut cookie =
        format!("{CLEARANCE_COOKIE}={value}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax");
    if secure {
        cookie.push_str("; Secure");
    }
    let next = safe_next(next.unwrap_or("/"));
    let mut response = StatusCode::SEE_OTHER.into_response();
    let out = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&next) {
        out.insert(header::LOCATION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        out.insert(header::SET_COOKIE, v);
    }
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let _ = headers;
    response
}

fn error_page(title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title} | Lagran CDN</title>
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f7fa;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#1d2129}}
.card{{max-width:440px;padding:32px;background:#fff;border:1px solid #e5e6eb;border-radius:12px;box-shadow:0 8px 24px rgba(29,33,41,.08);text-align:center}}
h1{{font-size:18px;margin:0 0 8px}}p{{color:#4e5969;font-size:14px;line-height:1.7;margin:0}}
.support{{display:inline-block;margin-top:14px;color:#1677ff;text-decoration:none;font-size:13px;border-bottom:1px solid rgba(22,119,255,.35)}}</style></head>
<body><div class="card"><h1>{title}</h1><p>{message}</p><a class="support" href="https://t.me/lagranedge" target="_blank" rel="noopener noreferrer">获取技术支持</a></div></body></html>"#
    );
    let mut response = (StatusCode::FORBIDDEN, Html(html)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

const PAGE_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>安全验证 | __HOST__</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #f5f7fa; color: #1d2129;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
  .card { width: min(460px, calc(100vw - 32px)); padding: 32px; background: #fff;
    border: 1px solid #e5e6eb; border-radius: 12px; box-shadow: 0 8px 24px rgba(29,33,41,.08); text-align: center; }
  .logo { width: 48px; height: 48px; margin: 0 auto 16px; border-radius: 12px;
    background: linear-gradient(135deg,#1677ff,#52a8ff); color: #fff; font-weight: 700; font-size: 20px;
    display: flex; align-items: center; justify-content: center; }
  h1 { font-size: 18px; margin: 0 0 8px; font-weight: 600; }
  p { margin: 0 0 18px; color: #4e5969; font-size: 14px; line-height: 1.7; }
  .slide-wrap { position: relative; margin: 22px 0 8px; }
  .slider { -webkit-appearance: none; appearance: none; width: 100%; height: 46px; margin: 0;
    border: 1px solid #e5e6eb; border-radius: 23px; outline: none; cursor: pointer;
    background: linear-gradient(90deg, #1677ff 0%, #1677ff var(--fill, 0%), #f2f3f5 var(--fill, 0%), #f2f3f5 100%);
    transition: border-color .15s ease; }
  .slider:hover { border-color: #bedaff; }
  .slider::-webkit-slider-thumb { -webkit-appearance: none; appearance: none; width: 38px; height: 38px;
    border-radius: 50%; border: 2px solid #1677ff; background: #fff; cursor: grab;
    box-shadow: 0 2px 8px rgba(29,33,41,.16); }
  .slider::-moz-range-thumb { width: 34px; height: 34px; border-radius: 50%; border: 2px solid #1677ff;
    background: #fff; cursor: grab; box-shadow: 0 2px 8px rgba(29,33,41,.16); }
  .slider:active::-webkit-slider-thumb { cursor: grabbing; }
  .slider:disabled { cursor: default; opacity: .6; }
  .slide-label { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
    pointer-events: none; font-size: 13px; color: #4e5969; letter-spacing: .01em; }
  .slide-label b { margin-left: 5px; color: #1677ff; font-size: 16px; line-height: 1; }

  /* ---- 引导滑动动画 ---- */
  .slide-hint { position: absolute; top: 50%; left: 0; z-index: 2;
    width: 38px; height: 38px; margin-top: -19px; border-radius: 50%;
    pointer-events: none; opacity: 0;
    background: radial-gradient(circle at 50% 50%,
      rgba(22,119,255,.95) 0%, rgba(22,119,255,.55) 45%, rgba(22,119,255,0) 72%);
    animation: hint-slide 2.4s cubic-bezier(.4,0,.2,1) infinite; }
  /* SVG 箭头：以元素自身为基准精确居中 */
  .slide-hint svg { position: absolute; top: 50%; left: 50%;
    width: 18px; height: 18px; display: block;
    transform: translate(-50%, -50%); }
  @keyframes hint-slide {
    0%   { left: 0; opacity: 0; transform: scale(.6); }
    10%  { opacity: 1; transform: scale(1); }
    50%  { left: calc(100% - 38px); opacity: 1; transform: scale(1); }
    62%  { left: calc(100% - 38px); opacity: 0; transform: scale(.85); }
    100% { left: 0; opacity: 0; transform: scale(.6); }
  }
  /* 提示箭头脉冲 */
  .slide-wrap:not(.engaged) .slide-label b { display: inline-block;
    animation: arrow-nudge 1.5s ease-in-out infinite; }
  @keyframes arrow-nudge {
    0%, 100% { transform: translateX(0); opacity: .7; }
    50%      { transform: translateX(6px); opacity: 1; }
  }
  /* 滑轨光晕呼吸 */
  .slide-wrap:not(.engaged) .slider { animation: slider-glow 2.4s ease-in-out infinite; }
  @keyframes slider-glow {
    0%, 100% { box-shadow: 0 0 0 0 rgba(22,119,255,.20); }
    50%      { box-shadow: 0 0 0 7px rgba(22,119,255,.07); }
  }
  /* 用户开始交互后停止引导 */
  .slide-wrap.engaged .slide-hint { animation: none; opacity: 0; }
  .slide-wrap.engaged .slide-label b,
  .slide-wrap.engaged .slider { animation: none; }

  .breath { display: grid; place-items: center; width: 58px; height: 58px; margin: 18px auto 10px;
    border-radius: 50%; position: relative; }
  .breath::before { content: ''; position: absolute; width: 24px; height: 24px; border-radius: 50%;
    background: #1677ff; animation: breathe-core 1.8s ease-in-out infinite; }
  .breath::after { content: ''; position: absolute; inset: 0; border-radius: 50%;
    box-shadow: 0 0 0 0 rgba(22,119,255,.28); animation: breathe-halo 1.8s ease-out infinite; }
  .breath.done::before { background: #00b42a; }
  .breath.done::after { animation: none; box-shadow: 0 0 0 8px rgba(0,180,42,.12); }
  @keyframes breathe-core { 0%, 100% { transform: scale(.72); opacity: .55; } 50% { transform: scale(1); opacity: 1; } }
  @keyframes breathe-halo { 0% { transform: scale(.7); opacity: .7; } 70%, 100% { transform: scale(1.35); opacity: 0; } }
  @media (prefers-reduced-motion: reduce) {
    .breath::before, .breath::after { animation: none; }
    .breath::before { transform: scale(.9); opacity: .9; }
    .slide-hint { animation: none; opacity: 0; }
    .slide-wrap:not(.engaged) .slide-label b,
    .slide-wrap:not(.engaged) .slider { animation: none; }
  }
  .status { font-size: 12px; color: #86909c; }
  .foot { margin-top: 18px; font-size: 12px; color: #86909c; }
  .foot a { color: #1677ff; text-decoration: none; border-bottom: 1px solid rgba(22,119,255,.35); margin-left: 6px; }
  noscript { display: block; margin-top: 16px; color: #f53f3f; font-size: 13px; }
</style>
</head>
<body>
  <div class="card">
    <div class="logo">L</div>
    <h1>正在进行安全验证</h1>
    <p>请先滑动下方按钮，浏览器会自动完成安全校验，完成后跳转。</p>
    <div class="slide-wrap" id="slideWrap">
      <input id="slide" class="slider" type="range" min="0" max="100" step="1" value="0"
        aria-label="滑动开始安全验证" />
      <span class="slide-label" id="slideLabel">滑动开始验证 <b>→</b></span>
      <span class="slide-hint" aria-hidden="true">
        <svg viewBox="0 0 24 24">
          <path d="M4 12h15M13 5l7 7-7 7" fill="none" stroke="#fff"
                stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </span>
    </div>
    <div class="breath" id="breath" hidden aria-hidden="true"></div>
    <div class="status" id="status" aria-live="polite">尚未开始</div>
    <div class="foot">Lagran CDN · 由 WAF 质询保护 · <a href="https://t.me/lagranedge" target="_blank" rel="noopener noreferrer">获取技术支持</a></div>
    <noscript>当前浏览器禁用了 JavaScript，无法完成安全验证。请启用后刷新页面。</noscript>
  </div>
<script>
(function () {
  var nonce = __NONCE_JSON__;
  var next = __NEXT_JSON__;
  var difficulty = __DIFFICULTY__;
  var target = new Array(difficulty + 1).join('0');

  /* Compact SHA-256 (hex output), shared by all modern browsers. */
  function sha256(ascii) {
    function rightRotate(value, amount) { return (value >>> amount) | (value << (32 - amount)); }
    var mathPow = Math.pow, maxWord = mathPow(2, 32), result = '', words = [], i, j;
    var asciiBitLength = ascii.length * 8;
    var hash = sha256.h = sha256.h || [];
    var k = sha256.k = sha256.k || [];
    var primeCounter = k.length, isComposite = {};
    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += '\x80';
    while (ascii.length % 64 - 56) ascii += '\x00';
    for (i = 0; i < ascii.length; i++) {
      j = ascii.charCodeAt(i);
      if (j >> 8) return '';
      words[i >> 2] |= j << ((3 - i) % 4) * 8;
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16);
      var oldHash = hash;
      hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var a = hash[0], e = hash[4];
        var temp1 = hash[7]
          + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
          + ((e & hash[5]) ^ ((~e) & hash[6]))
          + k[i]
          + (w[i] = (i < 16) ? w[i] : (
              w[i - 16]
              + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
              + w[i - 7]
              + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
            ) | 0
          );
        var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
          + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16) ? '0' : '') + b.toString(16);
      }
    }
    return result;
  }

  var counter = 0;
  var started = false;
  var slide = document.getElementById('slide');
  var slideWrap = document.getElementById('slideWrap');
  var slideLabel = document.getElementById('slideLabel');
  var breath = document.getElementById('breath');
  var statusEl = document.getElementById('status');
  var card = document.querySelector('.card');

  function setFill() {
    var pct = Number(slide.value) || 0;
    slide.style.setProperty('--fill', pct + '%');
    slideLabel.innerHTML = pct >= 98 ? '松开开始验证 <b>→</b>' : '滑动开始验证 <b>→</b>';
  }
  setFill();

  /* 用户一开始交互，就收起引导动画 */
  function stopHint() { slideWrap.classList.add('engaged'); }
  slide.addEventListener('pointerdown', stopHint, { passive: true });
  slide.addEventListener('touchstart', stopHint, { passive: true });
  slide.addEventListener('keydown', stopHint);

  slide.addEventListener('input', function () {
    setFill();
    if (Number(slide.value) > 0) stopHint();
  });
  slide.addEventListener('change', function () {
    if (Number(slide.value) >= 98) {
      start();
    } else {
      slide.value = 0;
      setFill();
      /* 没滑到位被弹回，重新开始引导 */
      slideWrap.classList.remove('engaged');
    }
  });

  function start() {
    if (started) return;
    started = true;
    slide.disabled = true;
    slideWrap.hidden = true;
    breath.hidden = false;
    card.classList.add('working');
    statusEl.textContent = '正在验证浏览器…';
    setTimeout(solve, 120);
  }

  function solve() {
    var deadline = Date.now() + 120;
    while (Date.now() < deadline) {
      var h = sha256(nonce + ':' + counter);
      if (h.slice(0, difficulty) === target) {
        statusEl.textContent = '验证通过，正在跳转…';
        breath.classList.add('done');
        window.location.href = '/__lagran/challenge/verify?n=' + encodeURIComponent(nonce)
          + '&a=' + encodeURIComponent(counter) + '&next=' + encodeURIComponent(next);
        return;
      }
      counter += 1;
    }
    setTimeout(solve, 0);
  }
})();
</script>
</body>
</html>"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn page_waits_for_a_slide_and_uses_a_breathing_light() {
        use http_body_util::BodyExt;

        let response = page("cdn.test", "nonce", "/", 2, true);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&body);

        assert!(html.contains("id=\"slide\""), "slider is required");
        assert!(
            html.contains("滑动开始验证"),
            "the user must be told to slide"
        );
        assert!(
            html.contains("class=\"breath\""),
            "calculation uses a breathing indicator"
        );
        assert!(
            !html.contains("class=\"progress\""),
            "the old progress bar must be gone"
        );
        // The PoW loop must not start at page load; it is called from the
        // slider's `change` handler.
        assert!(
            !html.contains("\n  solve();\n"),
            "PoW must wait for the slider release"
        );
        assert!(
            html.contains("slide.addEventListener('change'"),
            "slider release starts the calculation"
        );
    }

    #[test]
    fn nonce_solution_is_single_use() {
        let store = NonceStore::new();
        assert!(store.consume("n1"));
        assert!(!store.consume("n1"));
        assert!(store.consume("n2"));
    }

    #[test]
    fn nonce_roundtrip_and_expiry() {
        let host = "cdn.test";
        let nonce = issue_nonce(host, "secret");
        assert!(verify_nonce(host, &nonce, "secret"));
        assert!(!verify_nonce(host, &nonce, "other-secret"));
        assert!(!verify_nonce("evil.test", &nonce, "secret"));

        // Tampered timestamp is rejected.
        let mut parts: Vec<&str> = nonce.split('.').collect();
        parts[0] = "1";
        assert!(!verify_nonce(host, &parts.join("."), "secret"));
    }

    #[test]
    fn pow_matches_sha256() {
        let nonce = "123.abc";
        let mut answer = 0u64;
        while !pow_ok(nonce, &answer.to_string(), 2) {
            answer += 1;
            assert!(answer < 10_000, "difficulty 2 should be found quickly");
        }
        assert!(pow_ok(nonce, &answer.to_string(), 2));
        assert!(!pow_ok(nonce, &answer.to_string(), 6));
    }

    #[test]
    fn clearance_cookie_roundtrip() {
        let host = "cdn.test";
        let (value, ttl) = clearance_value(host, 300, "secret");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("a=1; {CLEARANCE_COOKIE}={value}")).unwrap(),
        );
        assert!(has_clearance(&headers, host, ttl, "secret"));
        assert!(!has_clearance(&headers, host, ttl, "other-secret"));
        assert!(!has_clearance(&headers, "evil.test", ttl, "secret"));
        assert!(!has_clearance(&HeaderMap::new(), host, ttl, "secret"));
    }

    #[test]
    fn stale_duplicate_cookie_does_not_shadow_valid_one() {
        let host = "cdn.test";
        let (value, ttl) = clearance_value(host, 300, "secret");
        let (stale, _) = clearance_value(host, 300, "old-secret");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!(
                "{CLEARANCE_COOKIE}={stale}; {CLEARANCE_COOKIE}={value}"
            ))
            .unwrap(),
        );
        assert!(has_clearance(&headers, host, ttl, "secret"));

        let mut bad = HeaderMap::new();
        bad.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!(
                "{CLEARANCE_COOKIE}=1.invalid; {CLEARANCE_COOKIE}={value}"
            ))
            .unwrap(),
        );
        assert!(has_clearance(&bad, host, ttl, "secret"));
    }

    /// HTTP/2 allows one logical cookie header to be split into several
    /// `cookie` fields (RFC 9113 §8.2.3), and clients/intermediaries do that
    /// once the cookie set is large. A clearance cookie that arrived in a later
    /// field used to be invisible, so the edge re-challenged an already
    /// verified client and deleted the valid cookie: an endless loop that
    /// disappeared as soon as an unrelated cookie from another site was
    /// removed and the header stopped being split.
    #[test]
    fn clearance_in_a_second_cookie_header_is_accepted() {
        let host = "cdn.test";
        let (value, ttl) = clearance_value(host, 300, "secret");
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("bnc-uuid=53715b48-fdd0-4398-b7c6-54b89b7f189b"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("{CLEARANCE_COOKIE}={value}")).unwrap(),
        );
        assert!(has_clearance(&headers, host, ttl, "secret"));
        // Splitting the header must not weaken the host or key binding.
        assert!(!has_clearance(&headers, host, ttl, "other-secret"));
        assert!(!has_clearance(&headers, "evil.test", ttl, "secret"));
    }

    /// A sibling cookie carrying raw `obs-text` bytes must not hide the whole
    /// header. The previous implementation decoded the header with `to_str()`
    /// and discarded every cookie when one value was not valid UTF-8.
    #[test]
    fn clearance_survives_a_non_utf8_sibling_cookie() {
        let host = "cdn.test";
        let (value, ttl) = clearance_value(host, 300, "secret");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"legacy=\x80\x81; ");
        raw.extend_from_slice(format!("{CLEARANCE_COOKIE}={value}").as_bytes());
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_bytes(&raw).unwrap());
        assert!(has_clearance(&headers, host, ttl, "secret"));
    }

    /// Malformed or tampered values are still rejected.
    #[test]
    fn malformed_clearance_values_are_rejected() {
        let host = "cdn.test";
        let (value, ttl) = clearance_value(host, 300, "secret");
        for probe in [
            format!("\"{value}\""),
            format!("{value}.junk"),
            "1.invalid".to_string(),
            "not-a-cookie".to_string(),
            String::new(),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                HeaderValue::from_str(&format!("{CLEARANCE_COOKIE}={probe}")).unwrap(),
            );
            assert!(
                !has_clearance(&headers, host, ttl, "secret"),
                "{probe:?} must not be accepted"
            );
        }
    }

    #[test]
    fn next_redirect_is_sanitised() {
        assert_eq!(safe_next("/a?b=1"), "/a?b=1");
        assert_eq!(safe_next("//evil.test"), "/");
        assert_eq!(safe_next("https://evil.test"), "/");
        assert_eq!(safe_next("/ok\r\nX: y"), "/");
    }

    /// Redirect targets that must be refused because a browser would resolve
    /// them to another origin.
    ///
    /// `\` is treated as `/` in a special-scheme URL, so `/\evil.test` and
    /// `//evil.test` are the same protocol-relative URL to an attacker's host.
    /// The original check only looked for a leading `//`.
    #[test]
    fn safe_next_rejects_cross_origin_targets() {
        for probe in [
            "//evil.test",
            "///evil.test",
            "/\\evil.test",
            "/\\/evil.test",
            "\\\\evil.test",
            "\\evil.test",
            "/path\\..\\..\\evil.test",
            "https://evil.test",
            "http://evil.test",
            "javascript:alert(1)",
            "data:text/html,x",
            "",
            "   ",
            "/ok\r\nX: y",
        ] {
            assert_eq!(
                safe_next(probe),
                "/",
                "{probe:?} must not be used as a redirect target"
            );
        }
    }

    /// Ordinary same-origin paths still round-trip unchanged.
    #[test]
    fn safe_next_keeps_same_origin_paths() {
        for probe in [
            "/",
            "/a",
            "/a?b=1",
            "/a/b/c",
            "/a%20b",
            "/a?next=/b",
            "/../etc",
            "/a#frag",
        ] {
            assert_eq!(safe_next(probe), probe, "{probe:?} should pass through");
        }
    }

    /// Surrounding whitespace is trimmed before the decision.
    #[test]
    fn safe_next_trims_before_deciding() {
        assert_eq!(safe_next("  /a  "), "/a");
        assert_eq!(safe_next("\t//evil.test\t"), "/");
    }

    /// `hmac_ok` must accept exactly the right signature and reject everything
    /// else – including a signature that shares a common prefix, which would
    /// cause an early-exit `==` to return at different loop iterations (the
    /// timing side-channel this fix closes).
    #[test]
    fn hmac_ok_accepts_valid_and_rejects_tampered() {
        let secret = "test-secret";
        let message = "challenge|cdn.test|1700000000|abcdef01";
        // Compute the canonical signature the same way hmac_hex does (full 32-byte hex).
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let tag = hmac::sign(&key, message.as_bytes());
        let valid_sig = hex(tag.as_ref());

        assert!(
            hmac_ok(secret, message, &valid_sig),
            "correct signature must be accepted"
        );

        // Flip the last nibble – same length, shares a 63-char prefix.
        let mut tampered = valid_sig.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(
            !hmac_ok(secret, message, &tampered),
            "tampered signature must be rejected"
        );

        // Wrong length must also be rejected (would panic an indexing comparison).
        assert!(
            !hmac_ok(secret, message, ""),
            "empty signature must be rejected"
        );
        assert!(
            !hmac_ok(secret, message, "00"),
            "short signature must be rejected"
        );
        // Old truncated format (32 chars) must also fail – guards against downgrade.
        let old_truncated = hex(&tag.as_ref()[..16]);
        assert!(
            !hmac_ok(secret, message, &old_truncated),
            "truncated old-format signature must be rejected"
        );
    }
}
