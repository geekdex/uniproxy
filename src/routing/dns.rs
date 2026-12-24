use super::fakeip::{DomainRules, FakeIpPool};
use crate::sys::{
    is_lan_ipv4, read_system_dns_upstreams, resolve_dns_upstreams, DnsLoopGuard,
    ResolvedDnsUpstreams,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SVCB: u16 = 64;
const QTYPE_HTTPS: u16 = 65;
const QCLASS_IN: u16 = 1;
const DNS_PACKET_BUF_SIZE: usize = 4096;
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1500);
const UNHEALTHY_FAILURE_THRESHOLD: u32 = 2;
const UNHEALTHY_COOLDOWN: Duration = Duration::from_secs(30);
const RESOLV_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Shared runtime snapshot of the currently active DNS upstreams for status/topology APIs.
#[derive(Debug, Clone)]
pub struct DnsRuntimeInfo {
    pub upstreams: Vec<String>,
    pub source: &'static str,
}

impl DnsRuntimeInfo {
    pub fn from_resolved(resolved: &ResolvedDnsUpstreams) -> Self {
        Self {
            upstreams: resolved.upstreams.iter().map(ToString::to_string).collect(),
            source: resolved.source.as_str(),
        }
    }

    pub fn display_string(&self) -> String {
        if self.upstreams.is_empty() {
            "-".to_string()
        } else {
            self.upstreams.join(", ")
        }
    }
}

#[derive(Default)]
struct UpstreamHealthEntry {
    consecutive_failures: u32,
    unhealthy_until: Option<Instant>,
}

/// Minimal health tracker so a dead primary upstream does not stall every query for the full timeout.
#[derive(Default)]
struct UpstreamHealth {
    entries: Mutex<HashMap<SocketAddr, UpstreamHealthEntry>>,
}

impl UpstreamHealth {
    fn order_upstreams(&self, upstreams: &[SocketAddr], now: Instant) -> Vec<SocketAddr> {
        let map = self.entries.lock().unwrap();
        let mut healthy = Vec::with_capacity(upstreams.len());
        let mut cooling = Vec::new();
        for &addr in upstreams {
            let is_cooling = map
                .get(&addr)
                .and_then(|e| e.unhealthy_until)
                .map(|until| now < until)
                .unwrap_or(false);
            if is_cooling {
                cooling.push(addr);
            } else {
                healthy.push(addr);
            }
        }
        healthy.extend(cooling);
        healthy
    }

    fn record_success(&self, addr: SocketAddr) {
        let mut map = self.entries.lock().unwrap();
        if let Some(entry) = map.get_mut(&addr) {
            entry.consecutive_failures = 0;
            entry.unhealthy_until = None;
        }
    }

    fn record_failure(&self, addr: SocketAddr, now: Instant) {
        let mut map = self.entries.lock().unwrap();
        let entry = map.entry(addr).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= UNHEALTHY_FAILURE_THRESHOLD {
            entry.unhealthy_until = Some(now + UNHEALTHY_COOLDOWN);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

/// Parse the first question from a standard RFC 1035 DNS packet.
pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut end_offset = 0usize;
    let mut guard = 0usize;

    loop {
        if pos >= pkt.len() || guard > 64 {
            return None;
        }
        guard += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_offset = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                end_offset = pos + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
            continue;
        }
        let l = len as usize;
        if pos + 1 + l > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos + 1..pos + 1 + l]).ok()?;
        labels.push(label.to_string());
        pos += 1 + l;
    }

    if end_offset + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[end_offset], pkt[end_offset + 1]]);
    let qclass = u16::from_be_bytes([pkt[end_offset + 2], pkt[end_offset + 3]]);
    Some(DnsQuestion {
        name: labels.join("."),
        qtype,
        qclass,
        end_offset: end_offset + 4,
    })
}

/// Build a minimal DNS A-record response with short TTL (5s) for a Fake-IP.
pub fn build_fake_a_response(req: &[u8], q: &DnsQuestion, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset + 16);
    // Header (12 bytes)
    resp.extend_from_slice(&req[0..2]); // ID
    let rd = req[2] & 0x01;
    resp.push(0x81 | rd); // QR=1, Opcode=0, RD copied
    resp.push(0x80); // RA=1, RCODE=0 (NOERROR)
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                                                 // Copy original question section
    resp.extend_from_slice(&req[12..q.end_offset]);
    // Answer: pointer to name at offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&QTYPE_A.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&5u32.to_be_bytes()); // TTL = 5s
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Build a NODATA (NOERROR, ANCOUNT=0) response (used for AAAA on proxy domains).
pub fn build_nodata_response(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset);
    resp.extend_from_slice(&req[0..2]);
    let rd = req[2] & 0x01;
    resp.push(0x81 | rd);
    resp.push(0x80);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&req[12..q.end_offset]);
    resp
}

/// Retry a DNS query over TCP (RFC 1035 §4.2.2) when an upstream UDP reply is truncated (TC=1).
async fn forward_dns_query_tcp(
    req: &[u8],
    target: SocketAddr,
    timeout: Duration,
) -> Option<Vec<u8>> {
    if req.len() > u16::MAX as usize {
        return None;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout_at(deadline, crate::sys::connect_tcp_marked(target))
        .await
        .ok()?
        .ok()?;
    let len_prefix = (req.len() as u16).to_be_bytes();
    tokio::time::timeout_at(deadline, async {
        stream.write_all(&len_prefix).await?;
        stream.write_all(req).await
    })
    .await
    .ok()?
    .ok()?;
    let mut resp_len_buf = [0u8; 2];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut resp_len_buf))
        .await
        .ok()?
        .ok()?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if !(12..=DNS_PACKET_BUF_SIZE).contains(&resp_len) {
        return None;
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut resp))
        .await
        .ok()?
        .ok()?;
    Some(resp)
}

/// Forward a raw DNS query to `upstreams` in health-aware order, returning the first valid response.
/// Each upstream gets `per_upstream_timeout`; late replies from a previous upstream are ignored.
/// If a UDP response has the TC (truncated) bit set, falls back to TCP against the same upstream.
async fn forward_dns_query_with_health(
    req: &[u8],
    upstreams: &[SocketAddr],
    per_upstream_timeout: Duration,
    health: Option<&UpstreamHealth>,
) -> Option<Vec<u8>> {
    if upstreams.is_empty() {
        return None;
    }
    let ordered: Vec<SocketAddr> = match health {
        Some(h) => h.order_upstreams(upstreams, Instant::now()),
        None => upstreams.to_vec(),
    };
    let up = crate::sys::bind_udp_marked("0.0.0.0:0".parse().unwrap())
        .await
        .ok()?;
    let mut rbuf = [0u8; DNS_PACKET_BUF_SIZE];
    for target in ordered {
        if up.send_to(req, target).await.is_err() {
            if let Some(h) = health {
                h.record_failure(target, Instant::now());
            }
            continue;
        }
        let deadline = tokio::time::Instant::now() + per_upstream_timeout;
        let mut received = None;
        loop {
            match tokio::time::timeout_at(deadline, up.recv_from(&mut rbuf)).await {
                Ok(Ok((rn, from))) if from == target => {
                    received = Some(rbuf[..rn].to_vec());
                    break;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }
        if let Some(resp) = received {
            if let Some(h) = health {
                h.record_success(target);
            }
            if resp.len() >= 3 && (resp[2] & 0x02) != 0 {
                if let Some(tcp_resp) =
                    forward_dns_query_tcp(req, target, per_upstream_timeout).await
                {
                    return Some(tcp_resp);
                }
            }
            return Some(resp);
        }
        if let Some(h) = health {
            h.record_failure(target, Instant::now());
        }
    }
    None
}

#[cfg(test)]
async fn forward_dns_query(
    req: &[u8],
    upstreams: &[SocketAddr],
    per_upstream_timeout: Duration,
) -> Option<Vec<u8>> {
    forward_dns_query_with_health(req, upstreams, per_upstream_timeout, None).await
}

pub struct DnsServerConfig {
    pub initial: ResolvedDnsUpstreams,
    pub user_upstreams: Vec<SocketAddr>,
    pub fallback_upstreams: Vec<SocketAddr>,
    pub loop_guard: Arc<DnsLoopGuard>,
    pub refresh_system_dns: bool,
    pub runtime_info: Arc<RwLock<DnsRuntimeInfo>>,
}

pub async fn run_dns_server(
    sock: UdpSocket,
    cfg: DnsServerConfig,
    pool: Arc<FakeIpPool>,
    rules: Arc<DomainRules>,
    local_host_mode: bool,
) -> std::io::Result<()> {
    let listen_addr = sock.local_addr()?;
    let sock = Arc::new(sock);
    let health = Arc::new(UpstreamHealth::default());
    let mut current_resolved = cfg.initial;
    let mut current_upstreams: Arc<[SocketAddr]> = Arc::from(current_resolved.upstreams.as_slice());
    eprintln!(
        "[dns] listening on {} (source: {}, upstreams: {:?}, auto_refresh: {})",
        listen_addr,
        current_resolved.source.as_str(),
        current_upstreams,
        cfg.refresh_system_dns
    );

    let mut last_resolv_refresh = Instant::now();
    let mut buf = [0u8; DNS_PACKET_BUF_SIZE];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[dns] recv_from error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !local_host_mode && !is_lan_ipv4(peer.ip()) {
            continue;
        }
        if local_host_mode && !peer.ip().is_ipv4() {
            continue;
        }
        let req_slice = &buf[..n];
        if let Some(q) = parse_question(req_slice) {
            if q.qclass == QCLASS_IN && rules.is_proxy(&q.name) {
                if q.qtype == QTYPE_A {
                    let fake_ip = pool.get_or_alloc(&q.name);
                    let resp = build_fake_a_response(req_slice, &q, fake_ip);
                    let _ = sock.send_to(&resp, peer).await;
                    eprintln!(
                        "[dns] PROXY  {} -> {} (from {})",
                        q.name,
                        fake_ip,
                        peer.ip()
                    );
                    continue;
                } else if matches!(q.qtype, QTYPE_AAAA | QTYPE_SVCB | QTYPE_HTTPS) {
                    let resp = build_nodata_response(req_slice, &q);
                    let _ = sock.send_to(&resp, peer).await;
                    continue;
                }
            }
        }

        // DIRECT: refresh system DNS periodically when not overridden by user config
        if cfg.refresh_system_dns && last_resolv_refresh.elapsed() >= RESOLV_REFRESH_INTERVAL {
            last_resolv_refresh = Instant::now();
            let system_candidates = read_system_dns_upstreams(&cfg.loop_guard);
            let next = resolve_dns_upstreams(
                &cfg.user_upstreams,
                &system_candidates,
                &cfg.fallback_upstreams,
                &cfg.loop_guard,
            );
            if next != current_resolved {
                eprintln!(
                    "[dns] upstreams updated (source: {}, upstreams: {:?})",
                    next.source.as_str(),
                    next.upstreams
                );
                if let Ok(mut info) = cfg.runtime_info.write() {
                    *info = DnsRuntimeInfo::from_resolved(&next);
                }
                current_upstreams = Arc::from(next.upstreams.as_slice());
                current_resolved = next;
            }
        }
        let target_upstreams = Arc::clone(&current_upstreams);
        let req = req_slice.to_vec();
        let sock_clone = Arc::clone(&sock);
        let health_clone = Arc::clone(&health);
        tokio::spawn(async move {
            if let Some(resp) = forward_dns_query_with_health(
                &req,
                &target_upstreams,
                DNS_UPSTREAM_TIMEOUT,
                Some(&health_clone),
            )
            .await
            {
                let _ = sock_clone.send_to(&resp, peer).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_and_build_dns() {
        // Minimal DNS query for "example.com" A IN
        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = parse_question(&query).expect("valid query");
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, QCLASS_IN);

        let resp = build_fake_a_response(&query, &q, Ipv4Addr::new(198, 19, 240, 1));
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[resp.len() - 4..], &[198, 19, 240, 1]);

        let nodata = build_nodata_response(&query, &q);
        assert_eq!(&nodata[0..2], &[0x12, 0x34]);
        // ANCOUNT == 0
        assert_eq!(&nodata[6..8], &[0x00, 0x00]);
    }

    #[test]
    fn test_parse_question_truncated_or_invalid() {
        assert!(parse_question(&[]).is_none());
        assert!(parse_question(&[0u8; 11]).is_none());
        // Pointer compression in question section is rejected
        let mut bad = vec![0u8; 14];
        bad[4] = 0x00;
        bad[5] = 0x01;
        bad[12] = 0xc0;
        assert!(parse_question(&bad).is_none());
    }

    #[tokio::test]
    async fn test_dns_server_fakeip_and_aaaa_nodata() {
        use crate::config::DomainGroup;
        use crate::sys::DnsUpstreamSource;
        use std::collections::HashSet;

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = sock.local_addr().unwrap();
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 64));
        let rules = Arc::new(DomainRules::new(vec![DomainGroup {
            name: "Proxy".into(),
            outbound: "__default__".into(),
            domains: vec!["example.com".into()],
            fallback: "direct".into(),
            enabled: true,
        }]));
        let initial = ResolvedDnsUpstreams {
            upstreams: vec![],
            source: DnsUpstreamSource::Fallback,
        };
        let cfg = DnsServerConfig {
            runtime_info: Arc::new(RwLock::new(DnsRuntimeInfo::from_resolved(&initial))),
            initial,
            user_upstreams: vec![],
            fallback_upstreams: vec![],
            loop_guard: Arc::new(DnsLoopGuard::new(dns_addr, HashSet::new())),
            refresh_system_dns: false,
        };
        let srv = tokio::spawn(async move {
            let _ = run_dns_server(sock, cfg, pool, rules, false).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A query for example.com
        let q_a: Vec<u8> = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        client.send_to(&q_a, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[0..2], &[0xaa, 0xbb]);
        assert_eq!(&buf[n - 4..n - 1], &[198, 19, 240]);

        // AAAA / HTTPS / SVCB queries for example.com -> NODATA (ANCOUNT=0)
        for (idx, qtype) in [QTYPE_AAAA, QTYPE_HTTPS, QTYPE_SVCB].iter().enumerate() {
            let mut q_nodata = q_a.clone();
            q_nodata[0] = 0xcc + idx as u8;
            q_nodata[1] = 0xdd;
            let qtype_idx = q_nodata.len() - 3;
            q_nodata[qtype_idx] = *qtype as u8;
            client.send_to(&q_nodata, dns_addr).await.unwrap();
            let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n2 >= 12);
            assert_eq!(&buf[0..2], &[0xcc + idx as u8, 0xdd]);
            assert_eq!(&buf[6..8], &[0x00, 0x00]);
        }

        srv.abort();
    }

    #[tokio::test]
    async fn test_dns_server_direct_domain_forwards_real_response() {
        use crate::config::DomainGroup;
        use crate::sys::DnsUpstreamSource;
        use std::collections::HashSet;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80; // QR=1
                resp[3] = 0x80; // RA=1
                resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&[198, 51, 100, 88]);
                let _ = upstream.send_to(&resp, from).await;
            }
        });

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = sock.local_addr().unwrap();
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 64));
        let rules = Arc::new(DomainRules::new(vec![DomainGroup {
            name: "Direct".into(),
            outbound: "__direct__".into(),
            domains: vec!["direct.example".into()],
            fallback: "direct".into(),
            enabled: true,
        }]));
        let initial = ResolvedDnsUpstreams {
            upstreams: vec![upstream_addr],
            source: DnsUpstreamSource::System,
        };
        let cfg = DnsServerConfig {
            runtime_info: Arc::new(RwLock::new(DnsRuntimeInfo::from_resolved(&initial))),
            initial,
            user_upstreams: vec![],
            fallback_upstreams: vec![],
            loop_guard: Arc::new(DnsLoopGuard::new(dns_addr, HashSet::new())),
            refresh_system_dns: false,
        };
        let srv = tokio::spawn(async move {
            let _ = run_dns_server(sock, cfg, pool, rules, false).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q_direct: Vec<u8> = vec![
            0x22, 0x33, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 6, b'd', b'i',
            b'r', b'e', b'c', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01,
            0x00, 0x01,
        ];
        client.send_to(&q_direct, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[0..2], &[0x22, 0x33]);
        assert_eq!(&buf[n - 4..n], &[198, 51, 100, 88]);

        srv.abort();
        upstream_task.abort();
    }

    #[test]
    fn test_upstream_health_demotes_and_recovers() {
        let health = UpstreamHealth::default();
        let u1: SocketAddr = "198.51.100.1:53".parse().unwrap();
        let u2: SocketAddr = "198.51.100.2:53".parse().unwrap();
        let t0 = Instant::now();

        assert_eq!(health.order_upstreams(&[u1, u2], t0), vec![u1, u2]);
        // Single failure does not cool down yet
        health.record_failure(u1, t0);
        assert_eq!(health.order_upstreams(&[u1, u2], t0), vec![u1, u2]);
        // Second failure cools down u1, promoting u2 first
        health.record_failure(u1, t0);
        assert_eq!(health.order_upstreams(&[u1, u2], t0), vec![u2, u1]);
        // After cooldown expires, u1 returns to primary position
        let t_after = t0 + UNHEALTHY_COOLDOWN + Duration::from_secs(1);
        assert_eq!(health.order_upstreams(&[u1, u2], t_after), vec![u1, u2]);
        // Explicit success clears cooldown immediately
        health.record_failure(u1, t0);
        health.record_failure(u1, t0);
        assert_eq!(health.order_upstreams(&[u1, u2], t0), vec![u2, u1]);
        health.record_success(u1);
        assert_eq!(health.order_upstreams(&[u1, u2], t0), vec![u1, u2]);
    }

    #[tokio::test]
    async fn test_forward_dns_query_tcp_fallback_on_truncated_udp() {
        use tokio::net::TcpListener;

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let udp_sock = UdpSocket::bind(addr).await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = udp_sock.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x82; // QR=1, TC=1 (truncated)
                let _ = udp_sock.send_to(&resp, from).await;
            }
        });
        let tcp_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = tcp_listener.accept().await {
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await.unwrap();
                let req_len = u16::from_be_bytes(len_buf) as usize;
                let mut req = vec![0u8; req_len];
                stream.read_exact(&mut req).await.unwrap();
                let mut full_resp = req;
                full_resp[2] = (full_resp[2] | 0x80) & !0x02; // QR=1, TC=0
                full_resp.extend_from_slice(&[0u8; 16]);
                let resp_len = (full_resp.len() as u16).to_be_bytes();
                stream.write_all(&resp_len).await.unwrap();
                stream.write_all(&full_resp).await.unwrap();
            }
        });

        let query = vec![0x77, 0x88, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let resp = forward_dns_query(&query, &[addr], Duration::from_secs(1))
            .await
            .expect("should fall back to TCP on TC=1");
        assert_eq!(&resp[0..2], &[0x77, 0x88]);
        assert_eq!(resp[2] & 0x02, 0);
        assert_eq!(resp.len(), query.len() + 16);

        udp_task.abort();
        tcp_task.abort();
    }

    #[tokio::test]
    async fn test_forward_dns_query_falls_back_on_timeout() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup_addr = backup.local_addr().unwrap();
        let backup_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = backup.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80; // set QR bit
                let _ = backup.send_to(&resp, from).await;
            }
        });

        let query = vec![
            0x01, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let resp = forward_dns_query(
            &query,
            &[silent_addr, backup_addr],
            Duration::from_millis(120),
        )
        .await
        .expect("should fall back to backup upstream");
        assert_eq!(&resp[0..2], &[0x01, 0x02]);
        assert_eq!(resp[2] & 0x80, 0x80);

        backup_task.abort();
    }

    #[tokio::test]
    async fn test_forward_dns_query_all_timeout_returns_none() {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = [0x03u8; 16];
        let resp = forward_dns_query(
            &query,
            &[s1.local_addr().unwrap(), s2.local_addr().unwrap()],
            Duration::from_millis(60),
        )
        .await;
        assert!(resp.is_none());
    }

    #[tokio::test]
    async fn test_forward_dns_query_large_response_not_truncated() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let expected_len = 3500usize;
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((_, from)) = upstream.recv_from(&mut buf).await {
                let mut large = vec![0xabu8; expected_len];
                large[0] = buf[0];
                large[1] = buf[1];
                let _ = upstream.send_to(&large, from).await;
            }
        });

        let query = [0x55u8, 0x66, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let resp = forward_dns_query(&query, &[upstream_addr], Duration::from_secs(1))
            .await
            .expect("should receive large response");
        assert_eq!(resp.len(), expected_len);
        assert_eq!(&resp[0..2], &[0x55, 0x66]);

        srv.abort();
    }
}
