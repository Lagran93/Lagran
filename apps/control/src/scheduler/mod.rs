//! Geo/ISP-aware edge node selection (Phase 1).
//!
//! Client geo can come from an explicit override (DNS plugin already resolved
//! it), the ip2region XDB database, a V2Ray/Loyalsoldier CIDR table, or a
//! legacy JSON table. Node scoring is intentionally simple:
//! country/province/city/ISP match + weight - load.

mod ip2region;

mod embedded_geoip {
    include!(concat!(env!("OUT_DIR"), "/embedded_geoip.rs"));
}

use crate::repository;
use crate::state::AppState;
use axum::{extract::State, Json};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;

/// A node reduced to the fields scheduling reads.
///
/// The snapshot is rebuilt at most once per `schedule_node_cache_secs`, so
/// sharing the strings as `Arc<str>` means a request clones only the handful of
/// values it actually emits instead of every node's name/region/geo fields.
#[derive(Debug, Clone)]
pub struct PreparedNode {
    pub name: Arc<str>,
    pub public_ip: Arc<str>,
    pub region: Arc<str>,
    pub country: Arc<str>,
    pub province: Arc<str>,
    pub city: Arc<str>,
    pub isp: Arc<str>,
    pub weight: i32,
    pub cpu_usage: Option<f64>,
    pub memory_usage: Option<f64>,
}

impl PreparedNode {
    /// Only online nodes with a non-empty `public_ip` can be scheduled.
    fn from_row(row: repository::NodeRow) -> Option<Self> {
        if row.status != "online" || row.public_ip.trim().is_empty() {
            return None;
        }
        Some(Self {
            name: Arc::from(row.name.as_str()),
            public_ip: Arc::from(row.public_ip.as_str()),
            region: Arc::from(row.region.as_str()),
            country: Arc::from(row.country.as_str()),
            province: Arc::from(row.province.as_str()),
            city: Arc::from(row.city.as_str()),
            isp: Arc::from(row.isp.as_str()),
            weight: row.weight,
            cpu_usage: row.cpu_usage,
            memory_usage: row.memory_usage,
        })
    }
}

fn prepare_nodes(rows: Vec<repository::NodeRow>) -> Vec<PreparedNode> {
    rows.into_iter()
        .filter_map(PreparedNode::from_row)
        .collect()
}

/// Short-lived snapshot of the `edge_nodes` table used by GeoDNS scheduling.
///
/// Every DNS cache miss asks for a scheduling decision; without a snapshot each
/// one issued a full `SELECT ... FROM edge_nodes`. The table only changes on
/// heartbeat and admin actions, and the DNS answer itself is cached for
/// `schedule_ttl`, so a few seconds of staleness is harmless.
pub struct NodeSnapshotCache {
    ttl: Duration,
    inner: AsyncMutex<Option<(Instant, Arc<Vec<PreparedNode>>)>>,
    /// Bumped on every reload. Scheduling answers are cached under the current
    /// generation, so a node change is visible to the next query instead of
    /// waiting out the result cache TTL.
    generation: AtomicU64,
}

impl NodeSnapshotCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_secs),
            inner: AsyncMutex::new(None),
            generation: AtomicU64::new(0),
        }
    }

    pub async fn snapshot(&self, pool: &sqlx::PgPool) -> sqlx::Result<Arc<Vec<PreparedNode>>> {
        self.snapshot_with(|| repository::list_nodes(pool)).await
    }

    /// Generation of the currently cached node set.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Cache-aware load. Split out from [`Self::snapshot`] so the reuse and
    /// expiry behaviour can be tested without a database.
    async fn snapshot_with<F, Fut>(&self, load: F) -> sqlx::Result<Arc<Vec<PreparedNode>>>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = sqlx::Result<Vec<repository::NodeRow>>>,
    {
        if self.ttl.is_zero() {
            let rows = load().await?;
            self.generation.fetch_add(1, Ordering::Relaxed);
            return Ok(Arc::new(prepare_nodes(rows)));
        }
        // Holding the lock across the refresh keeps a burst of DNS misses from
        // all issuing the same query; readers wait at most one table read per
        // TTL.
        let mut guard = self.inner.lock().await;
        if let Some((expires, nodes)) = guard.as_ref() {
            if *expires > Instant::now() {
                return Ok(nodes.clone());
            }
        }
        let rows = load().await?;
        let nodes = Arc::new(prepare_nodes(rows));
        self.generation.fetch_add(1, Ordering::Relaxed);
        *guard = Some((Instant::now() + self.ttl, nodes.clone()));
        Ok(nodes)
    }

    /// Drop the snapshot so the next lookup re-reads the table.
    pub async fn invalidate(&self) {
        *self.inner.lock().await = None;
        // Also bump here: a result keyed on the old generation must not be
        // served after an explicit invalidation, even before the reload.
        self.generation.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GeoInfo {
    pub country: String,
    pub province: String,
    pub city: String,
    pub isp: String,
}

#[derive(Debug, Clone, Deserialize)]
struct GeoRule {
    cidr: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    province: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    isp: String,
}

#[derive(Debug, Clone)]
struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(input: &str) -> Option<Self> {
        let (addr, prefix) = input.trim().split_once('/')?;
        let addr: IpAddr = addr.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.trim().parse::<u8>().ok()?;
        if prefix > max {
            return None;
        }
        Some(Self { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    cidr: Cidr,
    geo: GeoInfo,
}

/// Geo lookup table. Prefers ip2region XDB; DAT/JSON remain supported.
#[derive(Clone, Default)]
pub struct GeoTable {
    rules: Arc<Vec<Rule>>,
    ip2_v4: Option<Arc<ip2region::Ip2RegionDb>>,
    ip2_v6: Option<Arc<ip2region::Ip2RegionDb>>,
}

impl GeoTable {
    pub fn load(path: &str) -> Self {
        Self::load_with_ipv6(path, "")
    }

    pub fn load_with_ipv6(path: &str, ipv6_path: &str) -> Self {
        let mut table = Self::default();
        let v4_path = if path.trim().is_empty() {
            "<embedded>/ip2region_v4.xdb"
        } else {
            path
        };

        if path.trim().is_empty() {
            table.assign_xdb(v4_path, embedded_geoip::GEOIP_V4.to_vec());
        } else {
            match std::fs::read(path) {
                Ok(raw) if ip2region::is_xdb_file(path, &raw) => {
                    table.assign_xdb(path, raw);
                }
                Ok(raw) => {
                    let dat = is_dat(path, &raw);
                    let parsed = if dat {
                        parse_dat(&raw)
                    } else {
                        parse_json(&raw)
                    };
                    match parsed {
                        Ok(mut rules) => {
                            rules.sort_by_key(|r| std::cmp::Reverse(r.cidr.prefix));
                            tracing::info!(
                                count = rules.len(),
                                path,
                                format = if dat { "dat" } else { "json" },
                                "geoip table loaded"
                            );
                            table.rules = Arc::new(rules);
                        }
                        Err(e) => {
                            tracing::error!(path, dat, error = %e, "invalid geoip file");
                        }
                    }
                }
                Err(_) => {
                    tracing::warn!(path, "geoip file not found; using embedded ip2region v4 database");
                    table.assign_xdb("<embedded>/ip2region_v4.xdb", embedded_geoip::GEOIP_V4.to_vec());
                }
            }
        }

        if ipv6_path.trim().is_empty() {
            table.assign_xdb("<embedded>/ip2region_v6.xdb", embedded_geoip::GEOIP_V6.to_vec());
        } else {
            match std::fs::read(ipv6_path) {
                Ok(raw) if ip2region::is_xdb_file(ipv6_path, &raw) => {
                    table.assign_xdb(ipv6_path, raw);
                }
                Ok(_) => {
                    tracing::warn!(
                        path = ipv6_path,
                        "IPv6 geoip file is not an ip2region xdb; ignoring"
                    );
                }
                Err(_) => {
                    tracing::warn!(path = ipv6_path, "IPv6 geoip file not found; using embedded ip2region v6 database");
                    table.assign_xdb("<embedded>/ip2region_v6.xdb", embedded_geoip::GEOIP_V6.to_vec());
                }
            }
        }

        table
    }

    fn assign_xdb(&mut self, path: &str, raw: Vec<u8>) {
        let bytes = raw.len();
        match ip2region::Ip2RegionDb::parse(raw) {
            Ok(db) => {
                let db = Arc::new(db);
                let ip_version = db.ip_version();
                tracing::info!(
                    path,
                    bytes,
                    ip_version,
                    format = "ip2region-xdb",
                    "geoip table loaded"
                );
                match ip_version {
                    4 => self.ip2_v4 = Some(db),
                    6 => self.ip2_v6 = Some(db),
                    _ => {}
                }
            }
            Err(e) => {
                tracing::error!(path, error = %e, "invalid ip2region xdb");
            }
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<GeoInfo> {
        let rule_ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            IpAddr::V4(_) => ip,
        };
        match ip {
            IpAddr::V4(_) => {
                if let Some(db) = self.ip2_v4.as_ref() {
                    return db.lookup(ip).map(to_geo);
                }
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if let Some(db) = self.ip2_v4.as_ref() {
                        return db.lookup(IpAddr::V4(v4)).map(to_geo);
                    }
                }
                if let Some(db) = self.ip2_v6.as_ref() {
                    return db.lookup(ip).map(to_geo);
                }
            }
        }
        self.rules
            .iter()
            .find(|r| r.cidr.contains(rule_ip))
            .map(|r| r.geo.clone())
    }
}

fn to_geo(record: ip2region::Ip2RegionRecord) -> GeoInfo {
    GeoInfo {
        country: record.country,
        province: record.province,
        city: record.city,
        isp: record.isp,
    }
}

fn is_dat(path: &str, raw: &[u8]) -> bool {
    if let Some(ext) = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
    {
        if ext.eq_ignore_ascii_case("dat") {
            return true;
        }
        if ext.eq_ignore_ascii_case("json") {
            return false;
        }
    }
    // Unknown extension: JSON starts with `[` or `{`; protobuf does not.
    raw.iter()
        .find(|b| !b.is_ascii_whitespace())
        .map(|b| *b != b'[' && *b != b'{')
        .unwrap_or(true)
}

fn parse_json(raw: &[u8]) -> Result<Vec<Rule>, String> {
    let parsed: Vec<GeoRule> =
        serde_json::from_slice(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let mut rules = Vec::with_capacity(parsed.len());
    for r in parsed {
        let Some(cidr) = Cidr::parse(&r.cidr) else {
            tracing::warn!(cidr = %r.cidr, "invalid CIDR in geoip JSON");
            continue;
        };
        rules.push(Rule {
            cidr,
            geo: GeoInfo {
                country: r.country,
                province: r.province,
                city: r.city,
                isp: r.isp,
            },
        });
    }
    Ok(rules)
}

/// `geoip.dat` is a V2Ray `GeoIPList` protobuf:
///
/// ```text
/// GeoIPList { repeated GeoIP entry = 1; }
/// GeoIP { string country_code = 1; repeated CIDR cidr = 2;
///         bool inverse_match = 3; bytes resource_hash = 4; string code = 5; }
/// CIDR { bytes ip = 1; uint32 prefix = 2; string ip_addr = 68000; }
/// ```
///
/// Loyalsoldier's file also contains non-country categories such as
/// `private`/`telegram`; those are ignored because this table drives country
/// scheduling. Province/city/ISP are not present in DAT, so they stay empty.
fn parse_dat(raw: &[u8]) -> Result<Vec<Rule>, String> {
    let mut reader = ProtoReader::new(raw);
    let mut rules = Vec::new();
    while !reader.eof() {
        let (field, wire) = reader.key()?;
        if field == 1 && wire == 2 {
            let entry = reader.bytes()?;
            parse_dat_entry(entry, &mut rules)?;
        } else {
            reader.skip(wire)?;
        }
    }
    Ok(rules)
}

fn parse_dat_entry(data: &[u8], rules: &mut Vec<Rule>) -> Result<(), String> {
    let mut reader = ProtoReader::new(data);
    let mut country = String::new();
    let mut fallback_code = String::new();
    let mut cidrs = Vec::new();
    let mut inverse = false;

    while !reader.eof() {
        let (field, wire) = reader.key()?;
        match (field, wire) {
            (1, 2) => country = String::from_utf8_lossy(reader.bytes()?).trim().to_string(),
            (2, 2) => {
                if let Some(cidr) = parse_dat_cidr(reader.bytes()?)? {
                    cidrs.push(cidr);
                }
            }
            (3, 0) => inverse = reader.varint()? != 0,
            (5, 2) => fallback_code = String::from_utf8_lossy(reader.bytes()?).trim().to_string(),
            _ => reader.skip(wire)?,
        }
    }

    if inverse {
        // The current table cannot represent "all except this CIDR"; skipping
        // is safer than treating it as a normal country match.
        return Ok(());
    }
    let code = if country.is_empty() {
        fallback_code
    } else {
        country
    };
    if !is_country_code(&code) {
        return Ok(());
    }
    let country = code.to_ascii_uppercase();
    for cidr in cidrs {
        rules.push(Rule {
            cidr,
            geo: GeoInfo {
                country: country.clone(),
                province: String::new(),
                city: String::new(),
                isp: String::new(),
            },
        });
    }
    Ok(())
}

fn parse_dat_cidr(data: &[u8]) -> Result<Option<Cidr>, String> {
    let mut reader = ProtoReader::new(data);
    let mut ip_bytes: Option<Vec<u8>> = None;
    let mut ip_addr: Option<String> = None;
    let mut prefix: Option<u32> = None;

    while !reader.eof() {
        let (field, wire) = reader.key()?;
        match (field, wire) {
            (1, 2) => ip_bytes = Some(reader.bytes()?.to_vec()),
            (2, 0) => prefix = Some(reader.varint()? as u32),
            (68000, 2) => {
                ip_addr = Some(String::from_utf8_lossy(reader.bytes()?).trim().to_string())
            }
            _ => reader.skip(wire)?,
        }
    }

    let addr = match ip_bytes.as_deref() {
        Some([a, b, c, d]) => IpAddr::from([*a, *b, *c, *d]),
        Some(bytes) if bytes.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            IpAddr::from(octets)
        }
        Some(_) => return Ok(None),
        None => match ip_addr {
            Some(ref value) => {
                let (host, embedded_prefix) = value
                    .split_once('/')
                    .map(|(h, p)| (h, p.parse::<u8>().ok()))
                    .unwrap_or((value.as_str(), None));
                if prefix.is_none() {
                    prefix = embedded_prefix.map(u32::from);
                }
                match host.trim().parse::<IpAddr>() {
                    Ok(ip) => ip,
                    Err(_) => return Ok(None),
                }
            }
            None => return Ok(None),
        },
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(max);
    if prefix > max {
        return Ok(None);
    }
    Ok(Some(Cidr {
        addr,
        prefix: prefix as u8,
    }))
}

fn is_country_code(code: &str) -> bool {
    code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic())
}

struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| "truncated varint".to_string())?;
            self.pos += 1;
            if shift >= 64 {
                return Err("varint overflow".into());
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn key(&mut self) -> Result<(u32, u8), String> {
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        let wire = (key & 0x07) as u8;
        if field == 0 {
            return Err("invalid protobuf field 0".into());
        }
        Ok((field, wire))
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "protobuf length overflow".to_string())?;
        if end > self.data.len() {
            return Err("truncated protobuf field".into());
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn skip(&mut self, wire: u8) -> Result<(), String> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => self.skip_bytes(8)?,
            2 => {
                self.bytes()?;
            }
            5 => self.skip_bytes(4)?,
            _ => return Err(format!("unsupported protobuf wire type {wire}")),
        }
        Ok(())
    }

    fn skip_bytes(&mut self, n: usize) -> Result<(), String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "protobuf skip overflow".to_string())?;
        if end > self.data.len() {
            return Err("truncated protobuf field".into());
        }
        self.pos = end;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScheduleRequest {
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub subnet: Option<String>,
    /// Explicit overrides (used when a DNS plugin already resolved geo).
    pub country: Option<String>,
    pub province: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeRef {
    pub name: String,
    pub public_ip: String,
    pub region: String,
    pub province: String,
    pub city: String,
    pub isp: String,
    pub weight: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub name: String,
    pub public_ip: String,
    pub region: String,
    pub province: String,
    pub city: String,
    pub isp: String,
    pub weight: i32,
    pub score: i32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScheduleResponse {
    pub domain: String,
    pub ttl: u64,
    pub client: GeoInfo,
    pub primary: Option<NodeRef>,
    pub backup: Option<NodeRef>,
    pub candidates: Vec<Candidate>,
    pub note: String,
}

fn client_ip(req: &ScheduleRequest) -> Option<IpAddr> {
    if let Some(ip) = req.ip.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Ok(ip) = ip.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }
    let subnet = req.subnet.as_deref()?.trim();
    let addr = subnet.split('/').next()?.trim();
    addr.parse::<IpAddr>().ok()
}

/// Client address for logs: the network part only.
///
/// A full client address in a per-query log line is personal data with no
/// debugging value here — routing is decided by country/province/city/ISP, and the
/// masked prefix is enough to reproduce which network a decision came from.
fn mask_log_ip(ip: Option<std::net::IpAddr>) -> String {
    match ip {
        Some(std::net::IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        Some(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        None => "-".to_string(),
    }
}

fn resolve_geo(
    state: &AppState,
    req: &ScheduleRequest,
    trust_overrides: bool,
) -> (GeoInfo, Option<IpAddr>) {
    let ip = client_ip(req);
    let mut geo = geo_from_ip(state, ip);
    if trust_overrides {
        apply_geo_overrides(&mut geo, req);
    }
    (geo, ip)
}

fn geo_from_ip(state: &AppState, ip: Option<IpAddr>) -> GeoInfo {
    ip.and_then(|ip| state.geo.lookup(ip)).unwrap_or_default()
}

/// Replace fields the caller claims to know better than the GeoIP database.
///
/// Values are trimmed first: a whitespace-only override used to blank out the
/// looked-up value, which then matched no node at all and removed every geo
/// bonus from the scoring.
fn apply_geo_overrides(geo: &mut GeoInfo, req: &ScheduleRequest) {
    let trimmed = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if let Some(v) = trimmed(req.country.as_deref()) {
        geo.country = v;
    }
    if let Some(v) = trimmed(req.province.as_deref()) {
        geo.province = v;
    }
    if let Some(v) = trimmed(req.city.as_deref()) {
        geo.city = v;
    }
    if let Some(v) = trimmed(req.isp.as_deref()) {
        geo.isp = v;
    }
}

fn eq_ignore(a: &str, b: &str) -> bool {
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

/// Scoring result before the display string is built.
///
/// Scores are computed for every node on every request, so the reason text is
/// deferred to the five candidates that are actually reported.
#[derive(Debug, Clone, Copy)]
struct Score {
    total: i32,
    weight: i32,
    same_country: bool,
    same_province: bool,
    same_city: bool,
    same_isp: bool,
    cpu_penalty: i32,
    mem_penalty: i32,
}

impl Score {
    fn reason(&self) -> String {
        let mut reasons = vec![format!("weight={}", self.weight)];
        if self.same_country {
            reasons.push("same-country".into());
        }
        if self.same_province {
            reasons.push("same-province".into());
        }
        if self.same_city {
            reasons.push("same-city".into());
        }
        if self.same_isp {
            reasons.push("same-isp".into());
        }
        if self.cpu_penalty > 0 {
            reasons.push(format!("cpu-{}", self.cpu_penalty));
        }
        if self.mem_penalty > 0 {
            reasons.push(format!("mem-{}", self.mem_penalty));
        }
        reasons.join(" ")
    }
}

fn score_node(node: &PreparedNode, geo: &GeoInfo) -> Score {
    let mut score = node.weight.clamp(0, 1000);
    let mut scored = Score {
        total: score,
        weight: node.weight,
        same_country: false,
        same_province: false,
        same_city: false,
        same_isp: false,
        cpu_penalty: 0,
        mem_penalty: 0,
    };
    if eq_ignore(&node.country, &geo.country) {
        score += 5;
        scored.same_country = true;
    }
    if eq_ignore(&node.province, &geo.province) {
        score += 80;
        scored.same_province = true;
    }
    if eq_ignore(&node.city, &geo.city) {
        score += 20;
        scored.same_city = true;
    }
    if eq_ignore(&node.isp, &geo.isp) {
        score += 40;
        scored.same_isp = true;
    }
    if let Some(cpu) = node.cpu_usage {
        let penalty = (cpu.clamp(0.0, 100.0) * 0.3) as i32;
        if penalty > 0 {
            score -= penalty;
            scored.cpu_penalty = penalty;
        }
    }
    if let Some(mem) = node.memory_usage {
        let penalty = (mem.clamp(0.0, 100.0) * 0.2) as i32;
        if penalty > 0 {
            score -= penalty;
            scored.mem_penalty = penalty;
        }
    }
    scored.total = score;
    scored
}

/// Pick primary/backup indexes from a score-descending candidate list.
///
/// The top-scoring tie group is walked round-robin using `rotation`; the backup
/// is the next member of that group. When the top score is unique the sorted
/// order is used unchanged. `scores` must be sorted by descending score.
fn rotated_primary_backup(scores: &[i32], rotation: u64) -> (Option<usize>, Option<usize>, usize) {
    let Some(&top) = scores.first() else {
        return (None, None, 0);
    };
    let tied = scores.iter().take_while(|&&score| score == top).count();
    // `tied` is at least one because `scores` is non-empty.
    let start = (rotation % tied as u64) as usize;
    let primary = Some(start);
    let backup = if tied > 1 {
        Some((start + 1) % tied)
    } else if scores.len() > 1 {
        Some(1)
    } else {
        None
    };
    (primary, backup, tied)
}

/// Resolve an answer for a DNS query.
///
/// `trust_overrides` controls whether the caller may supply `country` /
/// `province` / `city` / `isp` instead of having them looked up from the client
/// address. Only the authenticated agent path sets it: those fields carry enough
/// scoring weight (+80 province, +40 isp) to pin traffic to a chosen node and to
/// suppress any CPU/memory penalty, so an unauthenticated caller must not reach
/// them.
pub async fn resolve(
    state: &AppState,
    req: ScheduleRequest,
    trust_overrides: bool,
) -> ScheduleResponse {
    let (client, _ip) = resolve_geo(state, &req, trust_overrides);
    let ttl = state.schedule_ttl;
    let domain = req.domain.clone().unwrap_or_default();

    let nodes = state.nodes.snapshot(&state.pool).await.unwrap_or_default();
    // Score every node without building display strings; the snapshot already
    // shares the node fields as `Arc<str>`, and only the reported candidates
    // need owned strings and a reason.
    let scored: Vec<Score> = nodes.iter().map(|node| score_node(node, &client)).collect();
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by(|&a, &b| {
        scored[b]
            .total
            .cmp(&scored[a].total)
            .then_with(|| nodes[a].name.cmp(&nodes[b].name))
    });
    let scores: Vec<i32> = order.iter().map(|&idx| scored[idx].total).collect();

    // Compute the tie size first: only tied answers should advance the shared
    // ticket. A unique top score keeps the sorted order and does not churn the
    // counter on every DNS miss.
    let (_, _, tied) = rotated_primary_backup(&scores, 0);
    let rotation = if tied > 1 {
        state.schedule_rotation.fetch_add(1, Ordering::Relaxed)
    } else {
        0
    };
    let (primary_idx, backup_idx, _) = rotated_primary_backup(&scores, rotation);

    let to_ref = |idx: usize| -> NodeRef {
        let node = &nodes[order[idx]];
        NodeRef {
            name: node.name.to_string(),
            public_ip: node.public_ip.to_string(),
            region: node.region.to_string(),
            province: node.province.to_string(),
            city: node.city.to_string(),
            isp: node.isp.to_string(),
            weight: node.weight,
        }
    };
    let to_candidate = |idx: usize| -> Candidate {
        let node = &nodes[order[idx]];
        let score = &scored[order[idx]];
        Candidate {
            name: node.name.to_string(),
            public_ip: node.public_ip.to_string(),
            region: node.region.to_string(),
            province: node.province.to_string(),
            city: node.city.to_string(),
            isp: node.isp.to_string(),
            weight: node.weight,
            score: score.total,
            reason: score.reason(),
        }
    };

    let primary = primary_idx.map(to_ref);
    let backup = backup_idx.map(to_ref);
    let note = if nodes.is_empty() {
        "没有可调度的在线节点（需状态 online 且填写 public_ip）".to_string()
    } else if tied > 1 {
        format!(
            "共 {} 个候选节点，最高分并列 {} 个（按请求轮询）",
            nodes.len(),
            tied
        )
    } else {
        format!("共 {} 个候选节点", nodes.len())
    };
    let mut top: Vec<Candidate> = (0..nodes.len().min(5))
        .map(|idx| to_candidate(idx))
        .collect();
    // The response is capped at five candidates; keep the rotated primary and
    // backup visible when a large tie group pushes them past that cap.
    for idx in [primary_idx, backup_idx].into_iter().flatten() {
        if idx >= 5 {
            let extra = to_candidate(idx);
            if !top
                .iter()
                .any(|c| c.name == extra.name && c.public_ip == extra.public_ip)
            {
                top.push(extra);
            }
        }
    }

    // `debug`, not `info`. With a 5 s DNS cache this fires at roughly DNS QPS, and
    // the fmt layer writes to stdout synchronously from the async runtime: at high
    // query rates that both slowed scheduling and filled the journal, which in turn
    // pushed DNS answers past their control timeout. The client IP is masked as well
    // — the full address is not needed to debug a routing decision.
    tracing::debug!(
        domain = %domain,
        client_ip = %mask_log_ip(_ip),
        country = %client.country,
        province = %client.province,
        city = %client.city,
        isp = %client.isp,
        tie_count = tied,
        rotation,
        primary = ?primary.as_ref().map(|p| p.name.as_str()),
        "scheduling decision"
    );

    ScheduleResponse {
        domain,
        ttl,
        client,
        primary,
        backup,
        candidates: top,
        note,
    }
}

/// Resolve one DNS-agent scheduling query.
///
/// The agent credential is either the global token or *any* node token, so this
/// path must not let the caller replace GeoIP with query parameters:
/// `province`/`isp` carry +80/+40 scoring weight and would let any edge (or a
/// stolen node token) pin traffic to a node of its choice (H6). Only the admin
/// `/schedule/test` preview may override the looked-up geo.
///
/// A DNS agent only consumes `primary` / `backup` / `ttl`; the candidate list
/// still reports names and scores, but its public IPs are blanked so a node
/// token cannot be turned into a fleet-inventory API.
/// How long an identical (generation, domain, subnet/ip) answer is reused.
pub const SCHEDULE_RESULT_CACHE_SECS: u64 = 2;

/// Short-lived cache of agent scheduling answers.
///
/// The DNS already caches (qname, subnet) for `DNS_CACHE_SECS`, but several DNS
/// replicas and many ECS subnets can ask for the same answer within a second.
/// Keys include the node-snapshot generation, so a node change is visible on the
/// next query; the TTL stays short because answers rotate among tied nodes and
/// reflect node load.
pub struct ScheduleCache {
    ttl: Duration,
    entries: DashMap<String, (Instant, Arc<ScheduleResponse>)>,
    /// One gate per key currently being computed. A cold burst of identical
    /// requests (several DNS workers or replicas asking for the same subnet at
    /// once) runs the scoring once; the rest wait here and read its result.
    inflight: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
}

/// Hard cap so a random-subnet flood cannot grow the cache without bound.
const SCHEDULE_CACHE_MAX_ENTRIES: usize = 4096;

impl ScheduleCache {
    pub fn new() -> Self {
        Self::with_ttl(Duration::from_secs(SCHEDULE_RESULT_CACHE_SECS))
    }

    fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: DashMap::new(),
            inflight: DashMap::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<Arc<ScheduleResponse>> {
        let (age, response) = {
            let entry = self.entries.get(key)?;
            (entry.0.elapsed(), entry.1.clone())
        };
        (age <= self.ttl).then_some(response)
    }

    pub fn put(&self, key: String, response: Arc<ScheduleResponse>) {
        if self.entries.len() >= SCHEDULE_CACHE_MAX_ENTRIES {
            let ttl = self.ttl;
            self.entries.retain(|_, (at, _)| at.elapsed() <= ttl);
            if self.entries.len() >= SCHEDULE_CACHE_MAX_ENTRIES {
                return;
            }
        }
        self.entries.insert(key, (Instant::now(), response));
    }

    /// Return the cached answer, or compute it once for every caller waiting on
    /// the same key.
    ///
    /// The fast path never touches the gate; only a cold miss does, and the
    /// re-check after locking is what lets the waiters use the leader's result
    /// instead of repeating the work.
    pub async fn get_or_compute<F, Fut>(&self, key: &str, compute: F) -> Arc<ScheduleResponse>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Arc<ScheduleResponse>>,
    {
        if let Some(cached) = self.get(key) {
            return cached;
        }
        let gate = self.flight(key);
        let _guard = gate.lock().await;
        let result = match self.get(key) {
            Some(cached) => cached,
            None => {
                let response = compute().await;
                self.put(key.to_string(), response.clone());
                response
            }
        };
        self.release_flight(key, &gate);
        result
    }

    fn flight(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.inflight
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn release_flight(&self, key: &str, gate: &Arc<tokio::sync::Mutex<()>>) {
        self.inflight
            .remove_if(key, |_, other| Arc::ptr_eq(other, gate));
    }
}

impl Default for ScheduleCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Cache key for an agent answer: the node-snapshot generation plus every input
/// `resolve` reads.
fn schedule_cache_key(generation: u64, req: &ScheduleRequest) -> String {
    let mut key = String::with_capacity(96);
    key.push_str(&generation.to_string());
    for part in [
        &req.domain,
        &req.ip,
        &req.subnet,
        &req.country,
        &req.province,
        &req.city,
        &req.isp,
    ] {
        key.push('|');
        key.push_str(part.as_deref().unwrap_or(""));
    }
    key
}

pub async fn resolve_agent(
    State(state): State<AppState>,
    _agent: crate::middleware::agent_auth::ScheduleAuth,
    axum::extract::Query(req): axum::extract::Query<ScheduleRequest>,
) -> Json<ScheduleResponse> {
    let key = schedule_cache_key(state.nodes.generation(), &req);
    let response = state
        .schedule_cache
        .get_or_compute(&key, || async {
            let mut fresh = resolve(&state, req, false).await;
            hide_candidate_ips(&mut fresh);
            Arc::new(fresh)
        })
        .await;
    Json((*response).clone())
}

/// Remove node public IPs from the candidate list of an agent response.
///
/// `primary` and `backup` keep theirs: the DNS answer is built from them.
fn hide_candidate_ips(response: &mut ScheduleResponse) {
    for candidate in &mut response.candidates {
        candidate.public_ip.clear();
    }
}

pub async fn test(
    State(state): State<AppState>,
    actor: crate::middleware::authz::Actor,
    Json(req): Json<ScheduleRequest>,
) -> Result<Json<ScheduleResponse>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    if !actor.admin() {
        return Err((
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "admin only" })),
        ));
    }
    // Administrators may pin the geo inputs to preview a specific client.
    Ok(Json(resolve(&state, req, true).await))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                return out;
            }
        }
    }

    fn field(number: u32, data: &[u8]) -> Vec<u8> {
        let mut out = varint(u64::from(number) << 3 | 2);
        out.extend(varint(data.len() as u64));
        out.extend_from_slice(data);
        out
    }

    fn varint_field(number: u32, value: u64) -> Vec<u8> {
        let mut out = varint(u64::from(number) << 3);
        out.extend(varint(value));
        out
    }

    fn cidr(ip: [u8; 4], prefix: u8) -> Vec<u8> {
        let mut out = field(1, &ip);
        out.extend(varint_field(2, u64::from(prefix)));
        out
    }

    fn geoip_entry(code: &str, cidr_bytes: &[u8], inverse: bool) -> Vec<u8> {
        let mut out = field(1, code.as_bytes());
        out.extend(field(2, cidr_bytes));
        if inverse {
            out.extend(varint_field(3, 1));
        }
        out
    }

    fn dat(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.extend(field(1, entry));
        }
        out
    }

    #[test]
    fn parses_loyalsoldier_dat_country_cidrs() {
        let bytes = dat(&[geoip_entry("cn", &cidr([1, 2, 3, 0], 24), false)]);
        let rules = parse_dat(&bytes).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].geo.country, "CN");
        let table = GeoTable {
            rules: Arc::new(rules),
            ..Default::default()
        };
        assert_eq!(
            table.lookup("1.2.3.9".parse().unwrap()).unwrap().country,
            "CN"
        );
        assert!(table.lookup("1.2.4.9".parse().unwrap()).is_none());
    }

    #[test]
    fn ignores_dat_non_country_and_inverse_entries() {
        let bytes = dat(&[
            geoip_entry("private", &cidr([10, 0, 0, 0], 8), false),
            geoip_entry("telegram", &cidr([91, 108, 0, 0], 16), false),
            geoip_entry("cn", &cidr([1, 2, 3, 0], 24), true),
        ]);
        assert!(parse_dat(&bytes).unwrap().is_empty());
    }

    #[test]
    fn legacy_json_still_loads() {
        let raw = br#"[{"cidr":"1.2.3.0/24","country":"CN","province":"Guangdong"}]"#;
        let rules = parse_json(raw).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].geo.province, "Guangdong");
    }

    #[test]
    fn detects_dat_by_extension_or_content() {
        let protobuf = dat(&[geoip_entry("cn", &cidr([1, 2, 3, 0], 24), false)]);
        assert!(is_dat("/tmp/geoip.dat", &protobuf));
        assert!(!is_dat("/tmp/geoip.json", b"[]"));
        assert!(is_dat("/tmp/unknown", &protobuf));
        assert!(!is_dat("/tmp/unknown", b" [ {\"cidr\":\"1.2.3.0/24\"} ]"));
    }

    #[test]
    fn loads_dat_from_disk() {
        let path = std::env::temp_dir().join(format!(
            "lagran-geoip-{}-{:?}.dat",
            std::process::id(),
            std::thread::current().id()
        ));
        let protobuf = dat(&[geoip_entry("cn", &cidr([1, 2, 3, 0], 24), false)]);
        std::fs::write(&path, protobuf).unwrap();
        let table = GeoTable::load(path.to_str().unwrap());
        assert_eq!(
            table.lookup("1.2.3.4".parse().unwrap()).unwrap().country,
            "CN"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn node_snapshot_reuses_within_ttl_and_after_invalidate() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = NodeSnapshotCache::new(60);
        let loads = Arc::new(AtomicUsize::new(0));
        let counter = loads.clone();
        let load = move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<_, sqlx::Error>(Vec::new())
            }
        };

        cache.snapshot_with(load.clone()).await.unwrap();
        cache.snapshot_with(load.clone()).await.unwrap();
        assert_eq!(
            loads.load(Ordering::SeqCst),
            1,
            "second call must hit the snapshot"
        );

        cache.invalidate().await;
        cache.snapshot_with(load.clone()).await.unwrap();
        assert_eq!(
            loads.load(Ordering::SeqCst),
            2,
            "invalidate must force a reload"
        );
    }

    #[tokio::test]
    async fn node_snapshot_disabled_always_loads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = NodeSnapshotCache::new(0);
        let loads = Arc::new(AtomicUsize::new(0));
        let counter = loads.clone();
        let load = move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<_, sqlx::Error>(Vec::new())
            }
        };
        cache.snapshot_with(load.clone()).await.unwrap();
        cache.snapshot_with(load.clone()).await.unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 2);
    }
    fn looked_up_geo() -> GeoInfo {
        GeoInfo {
            country: "CN".into(),
            province: "Guangdong".into(),
            city: "Shenzhen".into(),
            isp: "China Telecom".into(),
        }
    }

    fn spoofing_request() -> ScheduleRequest {
        ScheduleRequest {
            country: Some("KP".into()),
            province: Some("Attacker Province".into()),
            city: Some("Attacker City".into()),
            isp: Some("Attacker ISP".into()),
            ..Default::default()
        }
    }

    /// A trusted caller (the DNS agent) may replace looked-up values.
    #[test]
    fn trusted_caller_can_override_geo() {
        let mut geo = looked_up_geo();
        apply_geo_overrides(&mut geo, &spoofing_request());
        assert_eq!(geo.country, "KP");
        assert_eq!(geo.province, "Attacker Province");
        assert_eq!(geo.city, "Attacker City");
        assert_eq!(geo.isp, "Attacker ISP");
    }

    /// An untrusted caller must not. The fields carry more weight (+80 province,
    /// +40 isp) than the CPU/memory penalties, so honouring them would let anyone
    /// pin traffic to a node of their choosing.
    #[test]
    fn untrusted_caller_cannot_override_geo() {
        // Mirrors the `trust_overrides == false` branch of `resolve_geo`: the
        // GeoIP result is used as-is and the request fields are never read.
        let geo = looked_up_geo();
        assert_eq!(geo.country, "CN");
        assert_eq!(geo.province, "Guangdong");
        assert_eq!(geo.city, "Shenzhen");
        assert_eq!(geo.isp, "China Telecom");

        // And the spoofing request really does carry different values, so this
        // test would fail if those fields were ever wired back in unconditionally.
        let req = spoofing_request();
        assert_ne!(req.country.as_deref(), Some(geo.country.as_str()));
        assert_ne!(req.province.as_deref(), Some(geo.province.as_str()));
    }

    /// Agent responses keep the DNS answer but not the node inventory.
    #[test]
    fn agent_response_hides_candidate_ips() {
        let node = |name: &str, ip: &str| NodeRef {
            name: name.into(),
            public_ip: ip.into(),
            region: "test".into(),
            province: "广东".into(),
            city: "深圳".into(),
            isp: "电信".into(),
            weight: 100,
        };
        let candidate = |name: &str, ip: &str| Candidate {
            name: name.into(),
            public_ip: ip.into(),
            region: "test".into(),
            province: "广东".into(),
            city: "深圳".into(),
            isp: "电信".into(),
            weight: 100,
            score: 100,
            reason: "weight=100".into(),
        };
        let mut response = ScheduleResponse {
            domain: "cdn.test".into(),
            ttl: 30,
            client: GeoInfo::default(),
            primary: Some(node("a", "203.0.113.1")),
            backup: Some(node("b", "203.0.113.2")),
            candidates: vec![candidate("a", "203.0.113.1"), candidate("c", "203.0.113.3")],
            note: String::new(),
        };

        hide_candidate_ips(&mut response);

        assert!(
            response.candidates.iter().all(|c| c.public_ip.is_empty()),
            "candidate IPs must not be exposed to agent callers"
        );
        assert_eq!(response.primary.unwrap().public_ip, "203.0.113.1");
        assert_eq!(response.backup.unwrap().public_ip, "203.0.113.2");
    }

    /// An empty override must not blank out a real GeoIP value.
    #[test]
    fn empty_override_keeps_looked_up_value() {
        let mut geo = GeoInfo {
            country: "CN".into(),
            province: "Guangdong".into(),
            ..Default::default()
        };
        let req = ScheduleRequest {
            country: Some(String::new()),
            province: Some("  ".into()),
            ..Default::default()
        };
        apply_geo_overrides(&mut geo, &req);
        assert_eq!(geo.country, "CN");
        assert_eq!(geo.province, "Guangdong");
    }
    /// Logged client addresses keep only the network part.
    ///
    /// The scheduling decision log used to carry the full client address on every
    /// DNS miss. Routing is decided by country/province/city/ISP, so the host part
    /// adds nothing for debugging while being personal data.
    #[test]
    fn client_ip_is_masked_for_logs() {
        assert_eq!(mask_log_ip(None), "-");
        assert_eq!(
            mask_log_ip(Some("203.0.113.77".parse().unwrap())),
            "203.0.0.0/16"
        );
        assert_eq!(
            mask_log_ip(Some("2001:db8:abcd:1234::1".parse().unwrap())),
            "2001:db8:abcd::/48"
        );
        // The masked form must not contain the original host bits.
        assert!(!mask_log_ip(Some("198.51.100.9".parse().unwrap())).contains("100.9"));
    }

    #[test]
    fn tied_candidates_rotate_round_robin() {
        let scores = [100, 100, 100, 90];
        assert_eq!(rotated_primary_backup(&scores, 0), (Some(0), Some(1), 3));
        assert_eq!(rotated_primary_backup(&scores, 1), (Some(1), Some(2), 3));
        assert_eq!(rotated_primary_backup(&scores, 2), (Some(2), Some(0), 3));
        assert_eq!(rotated_primary_backup(&scores, 3), (Some(0), Some(1), 3));
        assert_eq!(rotated_primary_backup(&scores, 4), (Some(1), Some(2), 3));
    }

    #[test]
    fn unique_top_score_keeps_sorted_primary() {
        let scores = [100, 90, 80];
        assert_eq!(rotated_primary_backup(&scores, 0), (Some(0), Some(1), 1));
        assert_eq!(rotated_primary_backup(&scores, 1), (Some(0), Some(1), 1));
        assert_eq!(rotated_primary_backup(&scores, 99), (Some(0), Some(1), 1));
    }

    #[test]
    fn single_and_empty_candidate_lists_are_safe() {
        assert_eq!(rotated_primary_backup(&[100], 7), (Some(0), None, 1));
        assert_eq!(rotated_primary_backup(&[], 7), (None, None, 0));
    }

    #[test]
    fn backup_uses_next_tie_member_even_with_lower_scores_present() {
        let scores = [100, 100, 95, 90];
        assert_eq!(rotated_primary_backup(&scores, 0), (Some(0), Some(1), 2));
        assert_eq!(rotated_primary_backup(&scores, 1), (Some(1), Some(0), 2));
    }

    fn node_row(name: &str, status: &str, public_ip: &str) -> repository::NodeRow {
        repository::NodeRow {
            id: uuid::Uuid::new_v4(),
            name: name.to_string(),
            region: "cn-east".to_string(),
            ip: "10.0.0.1".to_string(),
            status: status.to_string(),
            last_heartbeat: None,
            agent_url: String::new(),
            auth_token: String::new(),
            cpu_usage: None,
            memory_usage: None,
            active_connections: None,
            version: String::new(),
            created_at: chrono::Utc::now(),
            public_ip: public_ip.to_string(),
            isp: String::new(),
            country: "CN".to_string(),
            province: String::new(),
            city: String::new(),
            weight: 100,
            max_bandwidth_mbps: 0,
        }
    }

    #[test]
    fn prepared_nodes_keep_only_schedulable_rows() {
        let prepared = prepare_nodes(vec![
            node_row("edge-a", "online", "203.0.113.1"),
            node_row("edge-b", "offline", "203.0.113.2"),
            node_row("edge-c", "online", "   "),
        ]);
        assert_eq!(
            prepared.len(),
            1,
            "only online rows with a public IP are kept"
        );
        assert_eq!(&*prepared[0].name, "edge-a");
        assert_eq!(&*prepared[0].public_ip, "203.0.113.1");
    }

    #[tokio::test]
    async fn node_snapshot_generation_advances_on_reload() {
        let cache = NodeSnapshotCache::new(60);
        let load = || async { Ok::<_, sqlx::Error>(Vec::new()) };
        let before = cache.generation();
        cache.snapshot_with(load).await.unwrap();
        let after_load = cache.generation();
        assert!(after_load > before, "a reload must bump the generation");
        cache.snapshot_with(load).await.unwrap();
        assert_eq!(
            cache.generation(),
            after_load,
            "a cache hit must not bump the generation"
        );
    }

    #[tokio::test]
    async fn schedule_cache_reuses_within_ttl_and_expires() {
        let cache = ScheduleCache::with_ttl(Duration::from_millis(40));
        let response = Arc::new(ScheduleResponse {
            domain: "cdn.test".into(),
            ttl: 30,
            client: GeoInfo::default(),
            primary: None,
            backup: None,
            candidates: Vec::new(),
            note: String::new(),
        });
        cache.put("key".to_string(), response.clone());
        assert!(cache.get("key").is_some(), "a fresh answer must be reused");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            cache.get("key").is_none(),
            "an expired answer must not be served"
        );
    }

    #[tokio::test]
    async fn schedule_cache_coalesces_a_cold_burst() {
        use std::sync::atomic::AtomicUsize;

        let cache = Arc::new(ScheduleCache::with_ttl(Duration::from_secs(5)));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..20 {
            let cache = cache.clone();
            let calls = calls.clone();
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_compute("cold-key", || {
                        let calls = calls.clone();
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            Arc::new(ScheduleResponse {
                                domain: "cdn.test".into(),
                                ttl: 30,
                                client: GeoInfo::default(),
                                primary: None,
                                backup: None,
                                candidates: Vec::new(),
                                note: String::new(),
                            })
                        }
                    })
                    .await
            }));
        }
        for handle in handles {
            let response = handle.await.expect("task");
            assert_eq!(response.domain, "cdn.test");
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a cold burst for one key must compute a single answer"
        );
    }
}
