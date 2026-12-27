use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const DEFAULT_ADMIN_PASSWORD: &str = "admin";
pub const DEFAULT_URLTEST_INTERVAL_SECS: u64 = 3600;
pub const MIN_URLTEST_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_URLTEST_DAILY_TIME: &str = "04:00";

fn default_protocol() -> String {
    "vless".to_string()
}

fn default_supported() -> bool {
    true
}

fn default_schedule_mode() -> String {
    "interval".to_string()
}

fn default_interval_secs() -> u64 {
    DEFAULT_URLTEST_INTERVAL_SECS
}

fn default_daily_time() -> String {
    DEFAULT_URLTEST_DAILY_TIME.to_string()
}

fn default_dup_strategy() -> String {
    "overwrite".to_string()
}

fn default_sub_schedule_mode() -> String {
    "off".to_string()
}

fn default_sub_interval_secs() -> u64 {
    86_400
}

fn default_group_mode() -> String {
    "static".to_string()
}

fn default_dyn_update_trigger() -> String {
    "any_sub".to_string()
}

fn default_speedtest_target() -> String {
    "gstatic".to_string()
}

fn default_dg_fallback() -> String {
    "default".to_string()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Format a Unix timestamp (seconds) in CST+8 as `YYYY-MM-DD_HH:MM:SS`.
pub fn format_local_timestamp(unix_secs: u64) -> String {
    let cst = (unix_secs + 8 * 3600) as i64;
    let days = cst.div_euclid(86_400);
    let rem = cst.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}_{:02}:{:02}:{:02}",
        year, m, d, hour, min, sec
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpPreference {
    /// Happy Eyeballs (RFC 8305): race IPv6 & IPv4 with staggered start.
    Auto,
    /// Prefer IPv4 addresses first, falling back to IPv6 if IPv4 fails.
    #[default]
    PreferV4,
    /// Prefer IPv6 addresses first, falling back to IPv4 if IPv6 fails.
    PreferV6,
}

impl IpPreference {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "happy_eyeballs" | "happy-eyeballs" | "dual" => Some(Self::Auto),
            "prefer_v4" | "prefer-v4" | "ipv4" | "v4" => Some(Self::PreferV4),
            "prefer_v6" | "prefer-v6" | "ipv6" | "v6" => Some(Self::PreferV6),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PreferV4 => "prefer_v4",
            Self::PreferV6 => "prefer_v6",
        }
    }
}

fn default_ovpn_proto() -> String {
    "udp".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenVpnConfig {
    /// "udp" | "tcp"
    #[serde(default = "default_ovpn_proto")]
    pub proto: String,
    /// e.g. "AES-256-CBC" | "AES-256-GCM" | "AES-128-GCM" | "CHACHA20-POLY1305"
    #[serde(default)]
    pub cipher: String,
    /// e.g. "SHA1" | "SHA256" | "SHA512"
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub ca: String,
    #[serde(default)]
    pub cert: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub tls_auth: String,
    #[serde(default)]
    pub tls_crypt: String,
    /// 0 | 1 | None (bidirectional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_direction: Option<u8>,
    #[serde(default)]
    pub auth_user_pass: bool,
    #[serde(default)]
    pub comp_lzo: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireGuardConfig {
    /// Base64-encoded 32-byte Curve25519 private key.
    #[serde(default)]
    pub private_key: String,
    /// Base64-encoded 32-byte Curve25519 peer public key.
    #[serde(default)]
    pub peer_public_key: String,
    /// Optional Base64-encoded 32-byte preshared key (PSK).
    #[serde(default)]
    pub preshared_key: String,
    /// Local tunnel IPv4 address with optional prefix, e.g. "10.0.0.2/32".
    #[serde(default)]
    pub local_address: String,
    /// Optional IPv4 DNS server inside the tunnel, e.g. "1.1.1.1".
    #[serde(default)]
    pub dns: String,
    /// Tunnel MTU (0 defaults to 1420).
    #[serde(default)]
    pub mtu: u16,
    /// Persistent keepalive interval in seconds (0 disables).
    #[serde(default)]
    pub persistent_keepalive: u16,
    /// Optional 3-byte WireGuard reserved field.
    #[serde(default)]
    pub reserved: [u8; 3],
}

pub fn decode_wg_key(raw: &str) -> Result<[u8; 32], ()> {
    let trimmed = raw.trim();
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .map_err(|_| ())?;
    if decoded.len() != 32 {
        return Err(());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn parse_wg_local_ipv4(raw: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let first = raw.split(',').next()?.trim();
    if first.is_empty() {
        return None;
    }
    let (ip_str, prefix) = match first.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u8>().ok()?),
        None => (first, 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: std::net::Ipv4Addr = ip_str.parse().ok()?;
    Some((ip, prefix))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    /// "vless" | "http" | "socks" | "hysteria2" | "trojan" | "shadowsocks" | "openvpn" | "wireguard"
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    #[serde(default)]
    pub uuid: [u8; 16],
    #[serde(default)]
    pub uuid_str: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub ws_enabled: bool,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    #[serde(default)]
    pub early_data_len: usize,
    #[serde(default)]
    pub is_reality: bool,
    #[serde(default)]
    pub reality_public_key: [u8; 32],
    #[serde(default)]
    pub reality_short_id: [u8; 8],
    /// Optional REALITY post-quantum ML-DSA-65 verification public key (1952 bytes, from `pqv` / `mldsa65_verify`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reality_pqv: Vec<u8>,
    /// Optional VLESS Encryption config string (e.g. `mlkem768x25519plus.native.0rtt.<key>`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vless_encryption: String,
    /// Shadowsocks AEAD cipher method (e.g. `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ss_method: String,
    /// Optional Shadowsocks SIP003 plugin name (e.g. `simple-obfs`, `obfs-local`, `obfs`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ss_plugin: String,
    /// Optional Shadowsocks SIP003 plugin options (e.g. `obfs=http;obfs-host=example.com`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ss_plugin_opts: String,
    #[serde(default = "default_supported")]
    pub supported: bool,
    #[serde(default)]
    pub source_sub: Option<String>,
    /// Optional per-node IP version preference override ("auto" | "prefer_v4" | "prefer_v6").
    /// When `None`, inherits the global `ip_preference` setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_preference: Option<IpPreference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn: Option<OpenVpnConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<WireGuardConfig>,
}

impl ProxyNode {
    pub fn transport_label(&self) -> String {
        match self.protocol.as_str() {
            "http" => {
                if self.tls_enabled {
                    "HTTP+TLS".to_string()
                } else {
                    "HTTP".to_string()
                }
            }
            "socks" => "SOCKS5".to_string(),
            "hysteria2" => "Hysteria2".to_string(),
            "shadowsocks" => {
                let (_, obfs_mode, _) = parse_ss_plugin_opts(&self.ss_plugin, &self.ss_plugin_opts);
                if obfs_mode == "http" {
                    "SS+Obfs(HTTP)".to_string()
                } else if !self.ss_plugin.is_empty() {
                    format!("SS+{}", self.ss_plugin)
                } else {
                    "Shadowsocks".to_string()
                }
            }
            "openvpn" => {
                let proto = self
                    .openvpn
                    .as_ref()
                    .map(|o| o.proto.trim().to_ascii_uppercase())
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "UDP".to_string());
                format!("OpenVPN ({})", proto)
            }
            "wireguard" => "WireGuard".to_string(),
            "trojan" => {
                if self.ws_enabled {
                    if self.tls_enabled {
                        "Trojan+TLS+WS".to_string()
                    } else {
                        "Trojan+WS".to_string()
                    }
                } else if self.tls_enabled {
                    "Trojan+TLS".to_string()
                } else {
                    "Trojan".to_string()
                }
            }
            _ => {
                let enc_prefix = if !self.vless_encryption.is_empty() {
                    "VLESS+Enc"
                } else {
                    "VLESS"
                };
                if self.is_reality {
                    if !self.flow.is_empty() {
                        format!("{}+REALITY+Vision", enc_prefix)
                    } else {
                        format!("{}+REALITY", enc_prefix)
                    }
                } else if self.ws_enabled {
                    if self.tls_enabled {
                        format!("{}+TLS+WS", enc_prefix)
                    } else {
                        format!("{}+WS", enc_prefix)
                    }
                } else if self.tls_enabled {
                    format!("{}+TLS", enc_prefix)
                } else {
                    format!("{}+TCP", enc_prefix)
                }
            }
        }
    }

    /// Export this node as clean sing-box compatible JSON for viewing/editing in Web UI.
    pub fn to_singbox_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("type".into(), serde_json::json!(self.protocol));
        obj.insert("tag".into(), serde_json::json!(self.tag));
        obj.insert("server".into(), serde_json::json!(self.server));
        obj.insert("server_port".into(), serde_json::json!(self.server_port));

        match self.protocol.as_str() {
            "vless" => {
                obj.insert("uuid".into(), serde_json::json!(self.uuid_str));
                if !self.flow.is_empty() {
                    obj.insert("flow".into(), serde_json::json!(self.flow));
                }
                if !self.vless_encryption.is_empty() {
                    obj.insert(
                        "encryption".into(),
                        serde_json::json!(self.vless_encryption),
                    );
                }
                if self.tls_enabled || self.is_reality {
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), serde_json::json!(true));
                    if !self.sni.is_empty() {
                        tls.insert("server_name".into(), serde_json::json!(self.sni));
                    }
                    if self.tls_insecure {
                        tls.insert("insecure".into(), serde_json::json!(true));
                    }
                    if self.is_reality {
                        let pbk = URL_SAFE_NO_PAD.encode(self.reality_public_key);
                        let sid = hex_encode(&self.reality_short_id)
                            .trim_end_matches("00")
                            .to_string();
                        let mut reality_obj = serde_json::Map::new();
                        reality_obj.insert("enabled".into(), serde_json::json!(true));
                        reality_obj.insert("public_key".into(), serde_json::json!(pbk));
                        reality_obj.insert("short_id".into(), serde_json::json!(sid));
                        if !self.reality_pqv.is_empty() {
                            reality_obj.insert(
                                "mldsa65_verify".into(),
                                serde_json::json!(URL_SAFE_NO_PAD.encode(&self.reality_pqv)),
                            );
                        }
                        tls.insert("reality".into(), serde_json::Value::Object(reality_obj));
                    }
                    obj.insert("tls".into(), serde_json::Value::Object(tls));
                }
                if self.ws_enabled {
                    let path = if self.early_data_len > 0 {
                        format!("{}?ed={}", self.ws_path, self.early_data_len)
                    } else {
                        self.ws_path.clone()
                    };
                    obj.insert(
                        "transport".into(),
                        serde_json::json!({
                            "type": "ws",
                            "path": path,
                            "headers": {
                                "Host": self.ws_host
                            }
                        }),
                    );
                }
            }
            "http" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
                if self.tls_enabled {
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), serde_json::json!(true));
                    if !self.sni.is_empty() {
                        tls.insert("server_name".into(), serde_json::json!(self.sni));
                    }
                    if self.tls_insecure {
                        tls.insert("insecure".into(), serde_json::json!(true));
                    }
                    obj.insert("tls".into(), serde_json::Value::Object(tls));
                }
            }
            "socks" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
            }
            "hysteria2" => {
                obj.insert("password".into(), serde_json::json!(self.password));
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), serde_json::json!(true));
                if !self.sni.is_empty() {
                    tls.insert("server_name".into(), serde_json::json!(self.sni));
                }
                if self.tls_insecure {
                    tls.insert("insecure".into(), serde_json::json!(true));
                }
                obj.insert("tls".into(), serde_json::Value::Object(tls));
            }
            "shadowsocks" => {
                if !self.ss_method.is_empty() {
                    obj.insert("method".into(), serde_json::json!(self.ss_method));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
                if !self.ss_plugin.is_empty() {
                    obj.insert("plugin".into(), serde_json::json!(self.ss_plugin));
                }
                if !self.ss_plugin_opts.is_empty() {
                    obj.insert("plugin_opts".into(), serde_json::json!(self.ss_plugin_opts));
                }
            }
            "trojan" => {
                obj.insert("password".into(), serde_json::json!(self.password));
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), serde_json::json!(true));
                if !self.sni.is_empty() {
                    tls.insert("server_name".into(), serde_json::json!(self.sni));
                }
                if self.tls_insecure {
                    tls.insert("insecure".into(), serde_json::json!(true));
                }
                obj.insert("tls".into(), serde_json::Value::Object(tls));
                if self.ws_enabled {
                    let path = if self.early_data_len > 0 {
                        format!("{}?ed={}", self.ws_path, self.early_data_len)
                    } else {
                        self.ws_path.clone()
                    };
                    let mut headers = serde_json::Map::new();
                    headers.insert("Host".into(), serde_json::json!(self.ws_host));
                    obj.insert(
                        "transport".into(),
                        serde_json::json!({
                            "type": "ws",
                            "path": path,
                            "headers": headers
                        }),
                    );
                }
            }
            "openvpn" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
                if let Some(ref ovpn) = self.openvpn {
                    obj.insert("openvpn".into(), serde_json::json!(ovpn));
                }
            }
            "wireguard" => {
                if let Some(ref wg) = self.wireguard {
                    obj.insert("wireguard".into(), serde_json::json!(wg));
                }
            }
            _ => {}
        }

        if let Some(pref) = self.ip_preference {
            obj.insert("ip_preference".into(), serde_json::json!(pref.as_str()));
        }

        serde_json::Value::Object(obj)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    /// "overwrite" | "skip" | "coexist"
    #[serde(default = "default_dup_strategy")]
    pub dup_strategy: String,
    /// When true, syncing this subscription prunes stale nodes previously imported
    /// by this subscription that are no longer present in the latest fetch.
    #[serde(default)]
    pub prune_removed: bool,
    /// "off" | "interval" | "daily"
    #[serde(default = "default_sub_schedule_mode")]
    pub schedule_mode: String,
    /// Interval in seconds when schedule_mode == "interval" (3600 = 1h, 86400 = 1d, etc.)
    #[serde(default = "default_sub_interval_secs")]
    pub interval_secs: u64,
    /// Daily execution time "HH:MM" (CST+8) when schedule_mode == "daily"
    #[serde(default = "default_daily_time")]
    pub daily_time: String,
    #[serde(default)]
    pub last_updated_unix: u64,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<SubscriptionUserInfo>,
}

pub fn normalize_subscription(mut s: Subscription) -> Subscription {
    s.id = s.id.trim().to_string();
    s.name = s.name.trim().to_string();
    if s.name.is_empty() {
        s.name = "未命名订阅".to_string();
    }
    s.url = s.url.trim().to_string();
    s.dup_strategy = match s.dup_strategy.as_str() {
        "skip" => "skip".to_string(),
        "coexist" => "coexist".to_string(),
        _ => "overwrite".to_string(),
    };
    s.schedule_mode = match s.schedule_mode.as_str() {
        "interval" => "interval".to_string(),
        "daily" => "daily".to_string(),
        _ => "off".to_string(),
    };
    s.interval_secs = s.interval_secs.clamp(3600, 1000 * 86_400);
    s.daily_time = match parse_daily_hm(&s.daily_time) {
        Some((h, m)) => format!("{:02}:{:02}", h, m),
        None => DEFAULT_URLTEST_DAILY_TIME.to_string(),
    };
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundGroup {
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
    /// "static" | "dynamic"
    #[serde(default = "default_group_mode")]
    pub group_mode: String,
    /// Embedded node snapshots for static groups so deleting global nodes does not break the group.
    #[serde(default)]
    pub static_nodes: Vec<ProxyNode>,
    /// For static groups: whether deleting a global node automatically removes it from this group.
    #[serde(default)]
    pub auto_prune_deleted: bool,
    /// Dynamic match: optional subscription ID filter
    #[serde(default)]
    pub dyn_sub_id: String,
    /// Dynamic match: optional case-insensitive node tag keyword
    #[serde(default)]
    pub dyn_name_keyword: String,
    /// Dynamic match: optional case-insensitive server host keyword
    #[serde(default)]
    pub dyn_host_keyword: String,
    /// Dynamic update trigger: "any_sub" | "specific_sub"
    #[serde(default = "default_dyn_update_trigger")]
    pub dyn_update_trigger: String,
    /// Subscription ID when dyn_update_trigger == "specific_sub"
    #[serde(default)]
    pub dyn_trigger_sub_id: String,
    /// Optional speedtest target override for dynamic groups: "" (follow global) | "gstatic" | "google" | "cloudflare" | "microsoft" | "android"
    #[serde(default)]
    pub speedtest_target: String,
    /// "interval" | "daily"
    #[serde(default = "default_schedule_mode")]
    pub schedule_mode: String,
    /// Interval in seconds when schedule_mode == "interval" (default 3600, min 300).
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Daily execution time "HH:MM" (UTC+8) when schedule_mode == "daily".
    #[serde(default = "default_daily_time")]
    pub daily_time: String,
    /// Currently selected lowest-latency member tag.
    #[serde(default)]
    pub selected: Option<String>,
    /// Last urltest completion Unix timestamp (seconds).
    #[serde(default)]
    pub last_tested_unix: u64,
}

fn parse_keywords(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn normalize_keywords_str(raw: &str) -> String {
    raw.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

impl OutboundGroup {
    pub fn matches_dynamic(&self, node: &ProxyNode) -> bool {
        if !node.supported {
            return false;
        }
        let sub_f = self.dyn_sub_id.trim();
        let name_kws = parse_keywords(&self.dyn_name_keyword);
        let host_kws = parse_keywords(&self.dyn_host_keyword);
        if sub_f.is_empty() && name_kws.is_empty() && host_kws.is_empty() {
            return false;
        }
        if !sub_f.is_empty() && node.source_sub.as_deref() != Some(sub_f) {
            return false;
        }
        if !name_kws.is_empty() {
            let tag_lower = node.tag.to_ascii_lowercase();
            if !name_kws.iter().any(|kw| tag_lower.contains(kw)) {
                return false;
            }
        }
        if !host_kws.is_empty() {
            let srv_lower = node.server.to_ascii_lowercase();
            if !host_kws.iter().any(|kw| srv_lower.contains(kw)) {
                return false;
            }
        }
        true
    }
}

pub fn parse_daily_hm(s: &str) -> Option<(u32, u32)> {
    let (h_str, m_str) = s.trim().split_once(':')?;
    let h: u32 = h_str.parse().ok()?;
    let m: u32 = m_str.parse().ok()?;
    if h < 24 && m < 60 {
        Some((h, m))
    } else {
        None
    }
}

pub fn normalize_outbound_group(mut g: OutboundGroup) -> OutboundGroup {
    g.name = g.name.trim().to_string();
    if g.name.is_empty() {
        g.name = "未命名出口组".to_string();
    }
    g.group_mode = if g.group_mode == "dynamic" {
        "dynamic".to_string()
    } else {
        "static".to_string()
    };
    if g.group_mode != "static" {
        g.auto_prune_deleted = false;
    }
    g.dyn_sub_id = g.dyn_sub_id.trim().to_string();
    g.dyn_name_keyword = normalize_keywords_str(&g.dyn_name_keyword);
    g.dyn_host_keyword = normalize_keywords_str(&g.dyn_host_keyword);
    g.dyn_update_trigger = if g.dyn_update_trigger == "specific_sub" {
        "specific_sub".to_string()
    } else {
        "any_sub".to_string()
    };
    g.dyn_trigger_sub_id = g.dyn_trigger_sub_id.trim().to_string();
    let st = g.speedtest_target.trim();
    g.speedtest_target = if g.group_mode == "dynamic" && !st.is_empty() {
        crate::protocol::normalize_speedtest_target(st).to_string()
    } else {
        String::new()
    };

    let mut members: Vec<String> = Vec::new();
    for m in g.members {
        let t = m.trim().to_string();
        if !t.is_empty() && !members.contains(&t) {
            members.push(t);
        }
    }
    g.members = members;
    g.static_nodes.retain(|n| g.members.contains(&n.tag));
    g.schedule_mode = if g.schedule_mode == "daily" {
        "daily".to_string()
    } else {
        "interval".to_string()
    };
    g.interval_secs = if g.interval_secs == 0 {
        DEFAULT_URLTEST_INTERVAL_SECS
    } else {
        g.interval_secs.max(MIN_URLTEST_INTERVAL_SECS)
    };
    g.daily_time = match parse_daily_hm(&g.daily_time) {
        Some((h, m)) => format!("{:02}:{:02}", h, m),
        None => DEFAULT_URLTEST_DAILY_TIME.to_string(),
    };
    if let Some(ref sel) = g.selected {
        if !g.members.contains(sel) {
            g.selected = None;
        }
    }
    g
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedState {
    pub active_node_tag: String,
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<DomainGroup>,
    #[serde(default)]
    pub ip_groups: Vec<IpGroup>,
    #[serde(default)]
    pub outbound_groups: Vec<OutboundGroup>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub admin_password_hash: String,
    #[serde(default = "default_speedtest_target")]
    pub speedtest_target: String,
    #[serde(default)]
    pub ip_preference: IpPreference,
    #[serde(default)]
    pub mixed_enabled: bool,
    /// Optional explicit DNS upstream list overriding system DNS (e.g. `["10.0.0.53:53"]`).
    /// Empty means follow system DNS automatically with loop protection.
    #[serde(default)]
    pub dns_upstreams: Vec<String>,
    /// Optional override for built-in default fallback DNS upstreams.
    /// `None` uses default `["119.29.29.29:53", "223.5.5.5:53"]`; `Some([])` disables fallback;
    /// `Some([...])` completely replaces the built-in fallback list.
    #[serde(default)]
    pub dns_fallback_upstreams: Option<Vec<String>>,
    /// Optional explicit IPv4 TCP DNAT redirect rules applied in gateway `UNIPROXY` chain.
    /// Empty by default; never modified implicitly.
    #[serde(default)]
    pub ip_redirects: Vec<IpRedirectRule>,
    /// Reject IPv6 DNS (UDP/TCP 53) when transparent proxy is active so dual-stack
    /// clients fall back to IPv4 Fake-IP DNS instead of bypassing the proxy.
    #[serde(default = "default_supported")]
    pub block_ipv6_dns: bool,
    /// When true, gateway transparent proxy only intercepts traffic from source IPv4
    /// addresses/CIDRs listed in `tproxy_whitelist`.
    #[serde(default)]
    pub tproxy_whitelist_enabled: bool,
    /// Explicit source IPv4 / CIDR whitelist entries for gateway transparent proxy.
    #[serde(default)]
    pub tproxy_whitelist: Vec<String>,
}

fn default_ip_redirect_port() -> u16 {
    443
}

/// Explicit IPv4 TCP port redirect (DNAT) rule managed by the user.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpRedirectRule {
    pub source_ip: String,
    pub target_ip: String,
    #[serde(default = "default_ip_redirect_port")]
    pub port: u16,
    #[serde(default = "default_supported")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

/// Validate and normalize explicit IPv4 TCP DNAT redirect rules.
pub fn validate_and_normalize_ip_redirects(
    rules: Vec<IpRedirectRule>,
) -> Result<Vec<IpRedirectRule>, String> {
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    let mut out = Vec::with_capacity(rules.len());
    let mut seen: HashSet<(Ipv4Addr, u16)> = HashSet::new();

    for (idx, r) in rules.into_iter().enumerate() {
        let row = idx + 1;
        let src_s = r.source_ip.trim();
        let dst_s = r.target_ip.trim();
        let src: Ipv4Addr = src_s
            .parse()
            .map_err(|_| format!("第 {} 条规则的源 IP 无效：{}", row, src_s))?;
        let dst: Ipv4Addr = dst_s
            .parse()
            .map_err(|_| format!("第 {} 条规则的目标 IP 无效：{}", row, dst_s))?;
        if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() || dst.is_multicast()
        {
            return Err(format!("第 {} 条规则不能使用 0.0.0.0 或组播地址", row));
        }
        if src == dst {
            return Err(format!("第 {} 条规则的源 IP 与目标 IP 不能相同", row));
        }
        if r.port == 0 {
            return Err(format!("第 {} 条规则的端口必须在 1-65535 之间", row));
        }
        if !seen.insert((src, r.port)) {
            return Err(format!(
                "第 {} 条规则存在重复的源 IP 与端口：{}:{}",
                row, src, r.port
            ));
        }
        let note: String = r.note.trim().chars().take(64).collect();
        out.push(IpRedirectRule {
            source_ip: src.to_string(),
            target_ip: dst.to_string(),
            port: r.port,
            enabled: r.enabled,
            note,
        });
    }
    Ok(out)
}

pub const MAX_TPROXY_WHITELIST_ENTRIES: usize = 256;

/// Pre-compiled IPv4 source allowlist for lock-free / zero-allocation hot-path matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceIpAllowlist {
    /// `(network_u32, mask_u32)` in host byte order.
    cidrs: Vec<(u32, u32)>,
}

impl SourceIpAllowlist {
    pub fn from_entries(entries: &[String]) -> Self {
        let mut cidrs = Vec::with_capacity(entries.len());
        for raw in entries {
            if let Some((net, mask)) = parse_ipv4_or_cidr(raw) {
                cidrs.push((net, mask));
            }
        }
        Self { cidrs }
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    pub fn matches(&self, ip: std::net::Ipv4Addr) -> bool {
        let v = u32::from(ip);
        self.cidrs.iter().any(|&(net, mask)| (v & mask) == net)
    }
}

fn parse_ipv4_or_cidr(raw: &str) -> Option<(u32, u32)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (ip_s, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u8>().ok()?),
        None => (s, 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: std::net::Ipv4Addr = ip_s.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let mask = if prefix == 0 {
        return None; // Reject 0.0.0.0/0 as a whitelist entry
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = u32::from(ip) & mask;
    Some((net, mask))
}

/// Validate and normalize source IPv4 / CIDR whitelist entries for gateway transparent proxy.
pub fn validate_and_normalize_tproxy_whitelist(
    entries: Vec<String>,
) -> Result<Vec<String>, String> {
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    let mut out = Vec::with_capacity(entries.len());
    let mut seen: HashSet<(u32, u32)> = HashSet::new();

    for (idx, raw) in entries.into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.len() >= MAX_TPROXY_WHITELIST_ENTRIES {
            return Err(format!(
                "白名单条目数量不能超过 {} 条",
                MAX_TPROXY_WHITELIST_ENTRIES
            ));
        }
        let (ip_s, prefix) = match trimmed.split_once('/') {
            Some((ip, p)) => {
                let p_num: u8 = p
                    .trim()
                    .parse()
                    .map_err(|_| format!("第 {} 条白名单 CIDR 前缀无效：{}", idx + 1, trimmed))?;
                if p_num == 0 || p_num > 32 {
                    return Err(format!(
                        "第 {} 条白名单 CIDR 前缀必须在 1-32 之间：{}",
                        idx + 1,
                        trimmed
                    ));
                }
                (ip.trim(), p_num)
            }
            None => (trimmed, 32),
        };
        let ip: Ipv4Addr = ip_s.parse().map_err(|_| {
            format!(
                "第 {} 条白名单仅支持 IPv4 地址或 IPv4 CIDR：{}",
                idx + 1,
                trimmed
            )
        })?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(format!(
                "第 {} 条白名单不能使用 0.0.0.0 或组播地址：{}",
                idx + 1,
                trimmed
            ));
        }
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(ip) & mask;
        let canonical = if prefix == 32 {
            ip.to_string()
        } else {
            format!("{}/{}", Ipv4Addr::from(net), prefix)
        };
        if seen.insert((net, mask)) {
            out.push(canonical);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainGroup {
    pub name: String,
    /// "__default__", "__direct__", "group:<outbound_group_name>", or a specific node tag
    pub outbound: String,
    pub domains: Vec<String>,
    /// Fallback when bound node is deleted or bound outbound group is empty/missing:
    /// "default" (default) | "direct"
    #[serde(default = "default_dg_fallback")]
    pub fallback: String,
    #[serde(default = "default_supported")]
    pub enabled: bool,
    /// When `outbound == "__direct__"` and `remote_dns == true`, resolve `A` via
    /// DNS-over-TCP through a proxy node and return the real IP directly instead of
    /// Fake-IP (avoids GFW DNS poisoning on direct CDN hosts).
    #[serde(default)]
    pub remote_dns: bool,
    /// Explicit remote DNS server IP or `IP:port` when `remote_dns == true`
    /// (e.g. `"1.1.1.1"` or `"1.1.1.1:53"`). Empty defaults to `"1.1.1.1:53"`.
    #[serde(default)]
    pub remote_dns_server: String,
    /// Explicit outbound used to carry the remote DNS query when `remote_dns == true`:
    /// `"__default__"`, `"group:<name>"`, or a specific node tag. Empty defaults to `"__default__"`.
    #[serde(default)]
    pub remote_dns_outbound: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpGroup {
    pub name: String,
    /// "__default__", "__direct__", "group:<outbound_group_name>", or a specific node tag
    pub outbound: String,
    pub cidrs: Vec<String>,
    /// Fallback when bound node is deleted or bound outbound group is empty/missing:
    /// "default" (default) | "direct"
    #[serde(default = "default_dg_fallback")]
    pub fallback: String,
    #[serde(default = "default_supported")]
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub nodes: Vec<ProxyNode>,
    pub domain_groups: Vec<DomainGroup>,
    pub dns_upstream: String,
}

#[derive(Deserialize)]
pub struct SbOutbound {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub server_port: u16,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub encryption: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub plugin: String,
    #[serde(default)]
    pub plugin_opts: String,
    #[serde(default)]
    pub tls: Option<SbTls>,
    #[serde(default)]
    pub transport: Option<SbTransport>,
    #[serde(default)]
    pub ip_preference: Option<String>,
    #[serde(default)]
    pub openvpn: Option<OpenVpnConfig>,
    #[serde(default)]
    pub wireguard: Option<WireGuardConfig>,
}

#[derive(Deserialize)]
pub struct SbTls {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub reality: Option<SbReality>,
}

#[derive(Deserialize)]
pub struct SbReality {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default, alias = "pqv")]
    pub mldsa65_verify: String,
}

#[derive(Deserialize)]
pub struct SbTransport {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid uuid length: {}", s));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid uuid hex: {}", s))?;
    }
    Ok(out)
}

pub fn parse_ws_early_data(path: &str) -> (String, usize) {
    if let Some(idx) = path.find("?ed=") {
        let base = path[..idx].to_string();
        let rest = &path[idx + 4..];
        let num_str = rest.split('&').next().unwrap_or("0");
        let ed = num_str.parse::<usize>().unwrap_or(0);
        (
            if base.is_empty() {
                "/".to_string()
            } else {
                base
            },
            ed,
        )
    } else if path.is_empty() {
        ("/".to_string(), 0)
    } else {
        (path.to_string(), 0)
    }
}

pub fn parse_reality_pubkey(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

/// Parse REALITY post-quantum ML-DSA-65 verification key (`pqv` / `mldsa65_verify`, 1952 bytes).
pub fn parse_reality_pqv(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .ok()?;
    if decoded.len() != 1952 {
        return None;
    }
    Some(decoded)
}

/// Validate and normalize VLESS `encryption` string.
/// Returns `Ok(normalized)` (`""` for empty/`"none"`, or the validated config string)
/// or `Err(())` if the encryption scheme is unsupported or malformed.
pub fn parse_vless_encryption_param(s: &str) -> Result<String, ()> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(String::new());
    }
    if crate::protocol::vless_enc::VlessEncryptionConfig::parse(trimmed).is_ok() {
        Ok(trimmed.to_string())
    } else {
        Err(())
    }
}

pub fn parse_reality_short_id(s: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let hex = s.trim();
    let pairs = (hex.len() / 2).min(8);
    for (i, slot) in out.iter_mut().enumerate().take(pairs) {
        if let Ok(b) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            *slot = b;
        }
    }
    out
}

pub fn is_supported_ss_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" | "chacha20-poly1305"
    )
}

/// Parse SIP003 plugin name and semicolon-separated plugin options (`obfs=http;obfs-host=...`).
/// Returns `(is_supported, normalized_obfs_mode, obfs_host)`.
pub fn parse_ss_plugin_opts(plugin: &str, opts: &str) -> (bool, String, String) {
    let p = plugin.trim().to_ascii_lowercase();
    if p.is_empty() {
        return (true, String::new(), String::new());
    }
    if !matches!(p.as_str(), "simple-obfs" | "obfs-local" | "obfs") {
        return (false, String::new(), String::new());
    }
    let mut mode = String::new();
    let mut host = String::new();
    // Unescape `\;` if present, then split on `;`.
    let normalized_opts = opts.replace("\\;", ";");
    for part in normalized_opts.split(';') {
        let seg = part.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((k, v)) = seg.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "obfs" | "mode" => mode = v.trim().to_ascii_lowercase(),
                "obfs-host" | "host" => host = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if mode.is_empty() {
        mode = "http".to_string();
    }
    let ok = mode == "http";
    (ok, mode, host)
}

pub fn sb_outbound_to_node(ob: SbOutbound) -> Option<ProxyNode> {
    if ob.server.is_empty() || ob.server_port == 0 {
        return None;
    }
    let kind = ob.kind.trim().to_ascii_lowercase();
    let tag = if ob.tag.trim().is_empty() {
        format!("{}:{}", ob.server, ob.server_port)
    } else {
        ob.tag.trim().to_string()
    };

    let tls_enabled = ob.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    let tls_insecure = ob.tls.as_ref().map(|t| t.insecure).unwrap_or(false);
    let sni = ob
        .tls
        .as_ref()
        .map(|t| t.server_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ob.server.clone());

    let ip_preference = ob.ip_preference.as_deref().and_then(IpPreference::parse);

    match kind.as_str() {
        "vless" => {
            let uuid = parse_uuid(&ob.uuid).ok()?;
            let reality_cfg = ob.tls.as_ref().and_then(|t| t.reality.as_ref());
            let is_reality = reality_cfg.map(|r| r.enabled).unwrap_or(false);
            let (reality_public_key, reality_short_id, reality_pqv, reality_ok) = if is_reality {
                let pk = reality_cfg.and_then(|r| parse_reality_pubkey(&r.public_key));
                let sid = reality_cfg
                    .map(|r| parse_reality_short_id(&r.short_id))
                    .unwrap_or([0u8; 8]);
                let pqv_raw = reality_cfg.map(|r| r.mldsa65_verify.trim()).unwrap_or("");
                let (pqv, pqv_ok) = if pqv_raw.is_empty() {
                    (Vec::new(), true)
                } else {
                    match parse_reality_pqv(pqv_raw) {
                        Some(v) => (v, true),
                        None => (Vec::new(), false),
                    }
                };
                match pk {
                    Some(k) => (k, sid, pqv, pqv_ok),
                    None => ([0u8; 32], sid, pqv, false),
                }
            } else {
                ([0u8; 32], [0u8; 8], Vec::new(), true)
            };
            let (vless_encryption, enc_ok) = match parse_vless_encryption_param(&ob.encryption) {
                Ok(v) => (v, true),
                Err(()) => (ob.encryption.trim().to_string(), false),
            };
            let (ws_enabled, ws_path, ws_host, early_data_len) = match ob.transport {
                Some(ref tr) if tr.kind == "ws" => {
                    let (p, ed) = parse_ws_early_data(&tr.path);
                    let host = tr
                        .headers
                        .get("Host")
                        .or_else(|| tr.headers.get("host"))
                        .cloned()
                        .unwrap_or_else(|| sni.clone());
                    (true, p, host, ed)
                }
                _ => (false, "/".to_string(), sni.clone(), 0),
            };
            Some(ProxyNode {
                protocol: "vless".to_string(),
                tag,
                server: ob.server,
                server_port: ob.server_port,
                uuid,
                uuid_str: ob.uuid,
                flow: ob.flow.trim().to_string(),
                username: String::new(),
                password: String::new(),
                tls_enabled,
                tls_insecure,
                sni,
                ws_enabled,
                ws_path,
                ws_host,
                early_data_len,
                is_reality,
                reality_public_key,
                reality_short_id,
                reality_pqv,
                vless_encryption,
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported: reality_ok && enc_ok,
                source_sub: None,
                ip_preference,
                openvpn: None,
                wireguard: None,
            })
        }
        "http" => Some(ProxyNode {
            protocol: "http".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: ob.username,
            password: ob.password,
            tls_enabled,
            tls_insecure,
            sni,
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            ss_method: String::new(),
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            supported: true,
            source_sub: None,
            ip_preference,
            openvpn: None,
            wireguard: None,
        }),
        "socks" | "socks5" => Some(ProxyNode {
            protocol: "socks".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: ob.username,
            password: ob.password,
            tls_enabled: false,
            tls_insecure: false,
            sni: String::new(),
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            ss_method: String::new(),
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            supported: true,
            source_sub: None,
            ip_preference,
            openvpn: None,
            wireguard: None,
        }),
        "trojan" => {
            let (ws_enabled, ws_path, ws_host, early_data_len) = match ob.transport.as_ref() {
                Some(tr) if tr.kind == "ws" => {
                    let (p, ed) = parse_ws_early_data(&tr.path);
                    let host = tr
                        .headers
                        .get("Host")
                        .or_else(|| tr.headers.get("host"))
                        .cloned()
                        .unwrap_or_else(|| sni.clone());
                    (true, p, host, ed)
                }
                _ => (false, "/".to_string(), sni.clone(), 0),
            };
            Some(ProxyNode {
                protocol: "trojan".to_string(),
                tag,
                server: ob.server,
                server_port: ob.server_port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: String::new(),
                password: ob.password,
                tls_enabled: true,
                tls_insecure,
                sni,
                ws_enabled,
                ws_path,
                ws_host,
                early_data_len,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported: true,
                source_sub: None,
                ip_preference,
                openvpn: None,
                wireguard: None,
            })
        }
        "hysteria2" => Some(ProxyNode {
            protocol: "hysteria2".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: ob.password,
            tls_enabled: true,
            tls_insecure,
            sni,
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            ss_method: String::new(),
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            supported: true,
            source_sub: None,
            ip_preference,
            openvpn: None,
            wireguard: None,
        }),
        "shadowsocks" | "ss" => {
            let method = ob.method.trim().to_ascii_lowercase();
            let plugin = ob.plugin.trim().to_string();
            let plugin_opts = ob.plugin_opts.trim().to_string();
            let (plugin_ok, _, _) = parse_ss_plugin_opts(&plugin, &plugin_opts);
            let supported = is_supported_ss_method(&method) && plugin_ok && !ob.password.is_empty();
            Some(ProxyNode {
                protocol: "shadowsocks".to_string(),
                tag,
                server: ob.server,
                server_port: ob.server_port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: String::new(),
                password: ob.password,
                tls_enabled: false,
                tls_insecure: false,
                sni: String::new(),
                ws_enabled: false,
                ws_path: String::new(),
                ws_host: String::new(),
                early_data_len: 0,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: method,
                ss_plugin: plugin,
                ss_plugin_opts: plugin_opts,
                supported,
                source_sub: None,
                ip_preference,
                openvpn: None,
                wireguard: None,
            })
        }
        "openvpn" => {
            let mut ovpn = ob.openvpn?;
            ovpn.proto = if ovpn.proto.trim().eq_ignore_ascii_case("tcp") {
                "tcp".to_string()
            } else {
                "udp".to_string()
            };
            let supported = !ovpn.ca.trim().is_empty();
            Some(ProxyNode {
                protocol: "openvpn".to_string(),
                tag,
                server: ob.server,
                server_port: ob.server_port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: ob.username,
                password: ob.password,
                tls_enabled: true,
                tls_insecure,
                sni,
                ws_enabled: false,
                ws_path: String::new(),
                ws_host: String::new(),
                early_data_len: 0,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported,
                source_sub: None,
                ip_preference,
                openvpn: Some(ovpn),
                wireguard: None,
            })
        }
        "wireguard" | "wg" => {
            let mut wg = ob.wireguard?;
            wg.private_key = wg.private_key.trim().to_string();
            wg.peer_public_key = wg.peer_public_key.trim().to_string();
            wg.preshared_key = wg.preshared_key.trim().to_string();
            wg.local_address = wg.local_address.trim().to_string();
            wg.dns = wg.dns.trim().to_string();
            let psk_ok = wg.preshared_key.is_empty() || decode_wg_key(&wg.preshared_key).is_ok();
            let supported = decode_wg_key(&wg.private_key).is_ok()
                && decode_wg_key(&wg.peer_public_key).is_ok()
                && psk_ok
                && parse_wg_local_ipv4(&wg.local_address).is_some()
                && !ob.server.trim().is_empty()
                && ob.server_port > 0;
            Some(ProxyNode {
                protocol: "wireguard".to_string(),
                tag,
                server: ob.server.trim().to_string(),
                server_port: ob.server_port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: String::new(),
                password: String::new(),
                tls_enabled: false,
                tls_insecure: false,
                sni: String::new(),
                ws_enabled: false,
                ws_path: String::new(),
                ws_host: String::new(),
                early_data_len: 0,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported,
                source_sub: None,
                ip_preference,
                openvpn: None,
                wireguard: Some(wg),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vless_node() -> ProxyNode {
        ProxyNode {
            protocol: "vless".into(),
            tag: "HK-Edge".into(),
            server: "edge.example.com".into(),
            server_port: 443,
            uuid: parse_uuid("ee9e38b3-b701-4c5a-8a6b-bacf4116cd14").unwrap(),
            uuid_str: "ee9e38b3-b701-4c5a-8a6b-bacf4116cd14".into(),
            flow: "xtls-rprx-vision".into(),
            username: String::new(),
            password: String::new(),
            tls_enabled: true,
            tls_insecure: false,
            sni: "cdn.example.com".into(),
            ws_enabled: false,
            ws_path: "/".into(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: true,
            reality_public_key: [7u8; 32],
            reality_short_id: [0xab, 0xcd, 0, 0, 0, 0, 0, 0],
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            ss_method: String::new(),
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            supported: true,
            source_sub: Some("sub_1".into()),
            ip_preference: Some(IpPreference::Auto),
            openvpn: None,
            wireguard: None,
        }
    }

    #[test]
    fn test_ip_preference_parse_and_serde() {
        assert_eq!(IpPreference::default(), IpPreference::PreferV4);
        assert_eq!(IpPreference::parse("auto"), Some(IpPreference::Auto));
        assert_eq!(
            IpPreference::parse("happy_eyeballs"),
            Some(IpPreference::Auto)
        );
        assert_eq!(
            IpPreference::parse("PREFER_V4"),
            Some(IpPreference::PreferV4)
        );
        assert_eq!(IpPreference::parse("v6"), Some(IpPreference::PreferV6));
        assert_eq!(IpPreference::parse("unknown"), None);

        assert_eq!(IpPreference::Auto.as_str(), "auto");
        assert_eq!(IpPreference::PreferV4.as_str(), "prefer_v4");
        assert_eq!(IpPreference::PreferV6.as_str(), "prefer_v6");

        let j = serde_json::to_string(&IpPreference::PreferV6).unwrap();
        assert_eq!(j, "\"prefer_v6\"");
        let back: IpPreference = serde_json::from_str(&j).unwrap();
        assert_eq!(back, IpPreference::PreferV6);
    }

    #[test]
    fn test_openvpn_singbox_roundtrip_and_label() {
        let raw = serde_json::json!({
            "type": "openvpn",
            "tag": "Sample-OpenVPN",
            "server": "192.0.2.1",
            "server_port": 4911,
            "username": "alice",
            "password": "secret",
            "openvpn": {
                "proto": "udp",
                "cipher": "AES-256-CBC",
                "auth": "SHA1",
                "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                "cert": "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----",
                "key": "-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----",
                "tls_auth": "-----BEGIN OpenVPN Static key V1-----\n0011\n-----END OpenVPN Static key V1-----",
                "key_direction": 1,
                "auth_user_pass": true,
                "comp_lzo": "no"
            }
        });
        let ob: SbOutbound = serde_json::from_value(raw).unwrap();
        let node = sb_outbound_to_node(ob).expect("openvpn node");
        assert_eq!(node.protocol, "openvpn");
        assert_eq!(node.transport_label(), "OpenVPN (UDP)");
        assert!(node.supported);
        assert_eq!(node.username, "alice");
        assert_eq!(node.password, "secret");
        let json = node.to_singbox_json();
        let ob2: SbOutbound = serde_json::from_value(json).unwrap();
        let back = sb_outbound_to_node(ob2).unwrap();
        assert_eq!(back.openvpn, node.openvpn);
        assert_eq!(back.username, "alice");
        assert_eq!(back.password, "secret");
    }

    #[test]
    fn test_wireguard_singbox_roundtrip_and_validation() {
        let priv_key = STANDARD.encode([0x11u8; 32]);
        let pub_key = STANDARD.encode([0x22u8; 32]);
        let psk = STANDARD.encode([0x33u8; 32]);
        let ob: SbOutbound = serde_json::from_value(serde_json::json!({
            "type": "wireguard",
            "tag": "US-WG",
            "server": "198.51.100.10",
            "server_port": 51820,
            "wireguard": {
                "private_key": priv_key,
                "peer_public_key": pub_key,
                "preshared_key": psk,
                "local_address": "10.0.0.2/32",
                "dns": "1.1.1.1",
                "mtu": 1420,
                "persistent_keepalive": 25,
                "reserved": [0, 0, 0]
            }
        }))
        .expect("deserialize wg outbound");
        let node = sb_outbound_to_node(ob).expect("wg node");
        assert_eq!(node.protocol, "wireguard");
        assert_eq!(node.transport_label(), "WireGuard");
        assert!(node.supported);

        let exported = node.to_singbox_json();
        let ob_back: SbOutbound = serde_json::from_value(exported).expect("re-parse wg outbound");
        let back = sb_outbound_to_node(ob_back).expect("wg roundtrip");
        assert_eq!(back.wireguard, node.wireguard);
        assert!(back.supported);

        // Invalid key length marks node unsupported
        let bad_ob: SbOutbound = serde_json::from_value(serde_json::json!({
            "type": "wireguard",
            "tag": "Bad-WG",
            "server": "198.51.100.11",
            "server_port": 51820,
            "wireguard": {
                "private_key": "not-a-valid-key",
                "peer_public_key": STANDARD.encode([0x22u8; 32]),
                "local_address": "10.0.0.2/32"
            }
        }))
        .expect("deserialize bad wg");
        let bad_node = sb_outbound_to_node(bad_ob).expect("bad wg node");
        assert!(!bad_node.supported);
    }

    #[test]
    fn test_https_proxy_subdomain_token_outbound() {
        let host = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.edge.example.com";
        let ob: SbOutbound = serde_json::from_value(serde_json::json!({
            "type": "http",
            "tag": "US-HTTPS",
            "server": host,
            "server_port": 7167,
            "username": "",
            "password": "",
            "tls": {
                "enabled": true,
                "server_name": host,
                "insecure": false
            }
        }))
        .expect("deserialize https outbound");
        let node = sb_outbound_to_node(ob).expect("https node");
        assert_eq!(node.protocol, "http");
        assert_eq!(node.transport_label(), "HTTP+TLS");
        assert!(node.tls_enabled);
        assert!(!node.tls_insecure);
        assert_eq!(node.server, host);
        assert_eq!(node.server_port, 7167);
        assert_eq!(node.sni, host);
        assert!(node.supported);
    }

    #[test]
    fn test_format_local_timestamp_and_daily_hm() {
        // 2024-01-01 00:00:00 UTC == 2024-01-01 08:00:00 CST+8
        assert_eq!(format_local_timestamp(1_704_067_200), "2024-01-01_08:00:00");
        assert_eq!(parse_daily_hm("04:30"), Some((4, 30)));
        assert_eq!(parse_daily_hm("23:59"), Some((23, 59)));
        assert_eq!(parse_daily_hm("24:00"), None);
        assert_eq!(parse_daily_hm("12:60"), None);
        assert_eq!(parse_daily_hm("bad"), None);
    }

    #[test]
    fn test_parse_reality_keys() {
        let pk_b64 = URL_SAFE_NO_PAD.encode([0x5au8; 32]);
        assert_eq!(parse_reality_pubkey(&pk_b64), Some([0x5au8; 32]));
        assert_eq!(parse_reality_pubkey(""), None);
        assert_eq!(parse_reality_pubkey("AAAA"), None);

        assert_eq!(
            parse_reality_short_id("abcd1234"),
            [0xab, 0xcd, 0x12, 0x34, 0, 0, 0, 0]
        );
        assert_eq!(parse_reality_short_id(""), [0u8; 8]);
    }

    #[test]
    fn test_transport_labels_and_singbox_roundtrip() {
        let n = sample_vless_node();
        assert_eq!(n.transport_label(), "VLESS+REALITY+Vision");
        let j = n.to_singbox_json();
        assert_eq!(j["ip_preference"], "auto");

        let ob: SbOutbound = serde_json::from_value(j).unwrap();
        let back = sb_outbound_to_node(ob).unwrap();
        assert_eq!(back.ip_preference, Some(IpPreference::Auto));
        assert_eq!(back.protocol, "vless");
        assert_eq!(back.flow, "xtls-rprx-vision");
        assert!(back.is_reality);
    }

    #[test]
    fn test_outbound_group_matches_dynamic() {
        let node = sample_vless_node();
        let mut g = OutboundGroup {
            name: "dyn".into(),
            members: vec![],
            group_mode: "dynamic".into(),
            static_nodes: vec![],
            auto_prune_deleted: false,
            dyn_sub_id: "sub_1".into(),
            dyn_name_keyword: "hk".into(),
            dyn_host_keyword: "EXAMPLE.COM".into(),
            dyn_update_trigger: "any_sub".into(),
            dyn_trigger_sub_id: String::new(),
            speedtest_target: String::new(),
            schedule_mode: "interval".into(),
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: None,
            last_tested_unix: 0,
        };
        assert!(g.matches_dynamic(&node));

        g.dyn_sub_id = "sub_2".into();
        assert!(!g.matches_dynamic(&node));

        g.dyn_sub_id.clear();
        g.dyn_name_keyword.clear();
        g.dyn_host_keyword.clear();
        assert!(!g.matches_dynamic(&node));

        // Comma-separated multiple keywords (OR within field, AND across fields)
        g.dyn_name_keyword = "jp, HK , sg".into();
        g.dyn_host_keyword = "other.net, EXAMPLE.COM".into();
        assert!(g.matches_dynamic(&node));

        g.dyn_host_keyword = "other.net, another.org".into();
        assert!(!g.matches_dynamic(&node));

        // Only commas / whitespace should not match anything
        g.dyn_name_keyword = " , , ".into();
        g.dyn_host_keyword = " , ".into();
        assert!(!g.matches_dynamic(&node));

        // Normalization cleans up extra spaces and empty comma segments
        let norm = normalize_outbound_group(g);
        assert_eq!(norm.dyn_name_keyword, "");
        assert_eq!(norm.dyn_host_keyword, "");
    }

    #[test]
    fn test_outbound_group_speedtest_target_normalize_and_serde() {
        let legacy_json = r#"{"name":"legacy","group_mode":"dynamic","members":[]}"#;
        let parsed: OutboundGroup = serde_json::from_str(legacy_json).expect("legacy json");
        assert_eq!(parsed.speedtest_target, "");

        let mut dyn_cf = parsed.clone();
        dyn_cf.speedtest_target = " CLOUDFLARE ".into();
        let norm_cf = normalize_outbound_group(dyn_cf);
        assert_eq!(norm_cf.speedtest_target, "cloudflare");

        let mut dyn_gs = parsed.clone();
        dyn_gs.speedtest_target = " GSTATIC ".into();
        let norm_gs = normalize_outbound_group(dyn_gs);
        assert_eq!(norm_gs.speedtest_target, "gstatic");

        let mut dyn_unknown = parsed.clone();
        dyn_unknown.speedtest_target = "custom".into();
        let norm_default = normalize_outbound_group(dyn_unknown);
        assert_eq!(norm_default.speedtest_target, "gstatic");

        let mut dyn_ms = parsed.clone();
        dyn_ms.speedtest_target = " MICROSOFT ".into();
        assert_eq!(
            normalize_outbound_group(dyn_ms).speedtest_target,
            "microsoft"
        );

        let mut dyn_ad = parsed.clone();
        dyn_ad.speedtest_target = " ANDROID ".into();
        assert_eq!(normalize_outbound_group(dyn_ad).speedtest_target, "android");

        let mut static_grp = parsed;
        static_grp.group_mode = "static".into();
        static_grp.speedtest_target = "cloudflare".into();
        let norm_static = normalize_outbound_group(static_grp);
        assert_eq!(norm_static.speedtest_target, "");
    }

    #[test]
    fn test_domain_and_ip_group_fallback_defaults_to_default() {
        let dg_json = r#"{"name":"AI","outbound":"__default__","domains":["example.com"]}"#;
        let dg: DomainGroup = serde_json::from_str(dg_json).expect("domain group json");
        assert_eq!(dg.fallback, "default");
        assert!(dg.enabled);
        assert!(!dg.remote_dns);

        let dg_rdns_json =
            r#"{"name":"CDN","outbound":"__direct__","domains":["example.com"],"remote_dns":true}"#;
        let dg_rdns: DomainGroup =
            serde_json::from_str(dg_rdns_json).expect("domain group remote_dns json");
        assert!(dg_rdns.remote_dns);

        let dg_direct_json = r#"{"name":"AI","outbound":"__default__","domains":["example.com"],"fallback":"direct"}"#;
        let dg_direct: DomainGroup =
            serde_json::from_str(dg_direct_json).expect("domain group direct json");
        assert_eq!(dg_direct.fallback, "direct");

        let ig_json = r#"{"name":"TG","outbound":"__default__","cidrs":["198.51.100.0/24"]}"#;
        let ig: IpGroup = serde_json::from_str(ig_json).expect("ip group json");
        assert_eq!(ig.fallback, "default");
        assert!(ig.enabled);

        let ig_direct_json = r#"{"name":"TG","outbound":"__default__","cidrs":["198.51.100.0/24"],"fallback":"direct"}"#;
        let ig_direct: IpGroup =
            serde_json::from_str(ig_direct_json).expect("ip group direct json");
        assert_eq!(ig_direct.fallback, "direct");
    }

    #[test]
    fn test_validate_and_normalize_ip_redirects() {
        let valid = vec![IpRedirectRule {
            source_ip: " 198.51.100.10 ".into(),
            target_ip: " 198.51.100.11 ".into(),
            port: 443,
            enabled: true,
            note: "  test fallback  ".into(),
        }];
        let out = validate_and_normalize_ip_redirects(valid).expect("valid redirects");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].source_ip, "198.51.100.10");
        assert_eq!(out[0].target_ip, "198.51.100.11");
        assert_eq!(out[0].port, 443);
        assert!(out[0].enabled);
        assert_eq!(out[0].note, "test fallback");

        // Self redirect rejected
        assert!(validate_and_normalize_ip_redirects(vec![IpRedirectRule {
            source_ip: "198.51.100.10".into(),
            target_ip: "198.51.100.10".into(),
            port: 443,
            enabled: true,
            note: String::new(),
        }])
        .is_err());

        // Port 0 rejected
        assert!(validate_and_normalize_ip_redirects(vec![IpRedirectRule {
            source_ip: "198.51.100.10".into(),
            target_ip: "198.51.100.11".into(),
            port: 0,
            enabled: true,
            note: String::new(),
        }])
        .is_err());

        // Unspecified IP rejected
        assert!(validate_and_normalize_ip_redirects(vec![IpRedirectRule {
            source_ip: "0.0.0.0".into(),
            target_ip: "198.51.100.11".into(),
            port: 443,
            enabled: true,
            note: String::new(),
        }])
        .is_err());

        // Duplicate (source_ip, port) rejected
        assert!(validate_and_normalize_ip_redirects(vec![
            IpRedirectRule {
                source_ip: "198.51.100.10".into(),
                target_ip: "198.51.100.11".into(),
                port: 443,
                enabled: true,
                note: String::new(),
            },
            IpRedirectRule {
                source_ip: "198.51.100.10".into(),
                target_ip: "198.51.100.12".into(),
                port: 443,
                enabled: false,
                note: String::new(),
            },
        ])
        .is_err());

        // Backward compat: SavedState without ip_redirects deserializes to empty vec
        let old_state = r#"{
            "active_node_tag": "",
            "nodes": [],
            "groups": []
        }"#;
        let parsed: SavedState = serde_json::from_str(old_state).expect("old state json");
        assert!(parsed.ip_redirects.is_empty());

        // Note length capped to 64 chars
        let long_note = "a".repeat(100);
        let capped = validate_and_normalize_ip_redirects(vec![IpRedirectRule {
            source_ip: "198.51.100.20".into(),
            target_ip: "198.51.100.21".into(),
            port: 8443,
            enabled: true,
            note: long_note,
        }])
        .expect("capped note");
        assert_eq!(capped[0].note.chars().count(), 64);
    }

    #[test]
    fn test_validate_and_normalize_tproxy_whitelist() {
        let out = validate_and_normalize_tproxy_whitelist(vec![
            " 198.51.100.10 ".into(),
            "198.51.100.10/32".into(), // duplicate canonical
            "198.51.100.55/24".into(), // host bits cleared
            "".into(),                 // blank skipped
            "203.0.113.0/24".into(),
        ])
        .expect("valid whitelist");
        assert_eq!(
            out,
            vec!["198.51.100.10", "198.51.100.0/24", "203.0.113.0/24"]
        );

        assert!(validate_and_normalize_tproxy_whitelist(vec!["0.0.0.0".into()]).is_err());
        assert!(validate_and_normalize_tproxy_whitelist(vec!["0.0.0.0/0".into()]).is_err());
        assert!(validate_and_normalize_tproxy_whitelist(vec!["224.0.0.1".into()]).is_err());
        assert!(validate_and_normalize_tproxy_whitelist(vec!["2001:db8::1".into()]).is_err());
        assert!(validate_and_normalize_tproxy_whitelist(vec!["198.51.100.1/33".into()]).is_err());

        let allow = SourceIpAllowlist::from_entries(&out);
        assert!(allow.matches("198.51.100.10".parse().unwrap()));
        assert!(allow.matches("198.51.100.99".parse().unwrap()));
        assert!(allow.matches("203.0.113.42".parse().unwrap()));
        assert!(!allow.matches("192.0.2.1".parse().unwrap()));

        // Backward compatibility: older SavedState defaults block_ipv6_dns=true, whitelist_enabled=false
        let old_state = r#"{
            "active_node_tag": "",
            "nodes": [],
            "groups": []
        }"#;
        let parsed: SavedState = serde_json::from_str(old_state).expect("old state json");
        assert!(parsed.block_ipv6_dns);
        assert!(!parsed.tproxy_whitelist_enabled);
        assert!(parsed.tproxy_whitelist.is_empty());
    }
}
