use crate::routing::TproxyCidrRule;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// Kernel fwmark (`SO_MARK`) applied to `uniproxy`'s own outbound sockets in local host mode
/// so `OUTPUT` iptables rules can bypass them without creating a routing loop.
/// Remains `0` in router `gateway` mode to avoid interfering with hardware offload marks.
pub const LOCAL_OUTBOUND_MARK: u32 = 0x2334;
const LOCAL_OUTBOUND_MARK_HEX: &str = "0x2334";

static OUTBOUND_MARK: AtomicU32 = AtomicU32::new(0);

pub fn set_outbound_mark(mark: u32) {
    OUTBOUND_MARK.store(mark, Ordering::Relaxed);
}

pub fn get_outbound_mark() -> u32 {
    OUTBOUND_MARK.load(Ordering::Relaxed)
}

/// Apply `SO_MARK` to a socket file descriptor when local outbound marking is active.
pub fn apply_outbound_mark<T: AsRawFd>(sock: &T) -> io::Result<()> {
    let mark = get_outbound_mark();
    if mark == 0 {
        return Ok(());
    }
    let val: libc::c_uint = mark;
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &val as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Enable TCP keepalive on a socket (best-effort, Linux only) to detect dead peers.
pub fn set_tcp_keepalive<T: AsRawFd>(_sock: &T, _idle_secs: u32, _interval_secs: u32, _count: u32) {
    #[cfg(target_os = "linux")]
    unsafe {
        let fd = _sock.as_raw_fd();
        let on: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let idle = _idle_secs as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            &idle as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let intvl = _interval_secs as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            &intvl as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let cnt = _count as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            &cnt as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Connect a TCP stream, applying `SO_MARK` before `connect()` when local outbound marking is active.
pub async fn connect_tcp_marked(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    if get_outbound_mark() == 0 {
        return tokio::net::TcpStream::connect(addr).await;
    }
    let sock = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    apply_outbound_mark(&sock)?;
    sock.connect(addr).await
}

/// Bind a standard non-blocking UDP socket, applying `SO_MARK` when local outbound marking is active.
pub fn bind_std_udp_marked(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let sock = std::net::UdpSocket::bind(addr)?;
    sock.set_nonblocking(true)?;
    apply_outbound_mark(&sock)?;
    Ok(sock)
}

/// Bind a Tokio UDP socket, applying `SO_MARK` when local outbound marking is active.
pub async fn bind_udp_marked(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let std_sock = bind_std_udp_marked(addr)?;
    tokio::net::UdpSocket::from_std(std_sock)
}

fn read_ip_forward_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn read_default_route_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 && cols[1] == "00000000" && cols[7] == "00000000" {
            let iface = cols[0].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

fn read_local_subnet_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Non-default direct subnet route (Destination != 00000000 and Gateway == 00000000)
        if cols.len() >= 8 && cols[1] != "00000000" && cols[2] == "00000000" {
            let iface = cols[0].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

fn read_sysfs_u32(path: &std::path::Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn is_router_firmware() -> bool {
    std::path::Path::new("/etc/openwrt_release").exists()
        || std::path::Path::new("/Plugin").exists()
        || std::path::Path::new("/status").exists()
}

/// Kernel `ARPHRD_ETHER` (`type == 1`) filters out `lo` (772), `tun`/`NodeBabyLink` (65534),
/// `ppp` (512), `sit` (776), etc. by kernel device type rather than interface name.
fn is_ethernet_iface(iface_path: &std::path::Path) -> bool {
    read_sysfs_u32(&iface_path.join("type")) == Some(1)
}

/// `veth` / cross-netns container links have `ifindex != iflink`.
fn is_same_netns_iface(iface_path: &std::path::Path) -> bool {
    match (
        read_sysfs_u32(&iface_path.join("ifindex")),
        read_sysfs_u32(&iface_path.join("iflink")),
    ) {
        (Some(idx), Some(lnk)) => idx == lnk,
        _ => true,
    }
}

fn is_wlan_uevent(iface_path: &std::path::Path) -> bool {
    std::fs::read_to_string(iface_path.join("uevent"))
        .map(|s| s.lines().any(|l| l.trim() == "DEVTYPE=wlan"))
        .unwrap_or(false)
}

fn is_hardware_lan_port(port_path: &std::path::Path) -> bool {
    is_ethernet_iface(port_path)
        && is_same_netns_iface(port_path)
        && (port_path.join("device").exists()
            || port_path.join("wireless").exists()
            || is_wlan_uevent(port_path))
}

fn has_real_bridge_port(bridge_path: &std::path::Path, router_fw: bool) -> bool {
    let Ok(entries) = std::fs::read_dir(bridge_path.join("brif")) else {
        return false;
    };
    for entry in entries.flatten() {
        let port = entry.file_name().to_string_lossy().to_string();
        let port_path = std::path::Path::new("/sys/class/net").join(&port);
        if !is_ethernet_iface(&port_path) || !is_same_netns_iface(&port_path) {
            continue;
        }
        // On dedicated router firmware (e.g. SoC switch drivers), switch ports may lack `device/`
        if router_fw || is_hardware_lan_port(&port_path) {
            return true;
        }
    }
    false
}

fn is_iface_up(name: &str) -> bool {
    let state_path = format!("/sys/class/net/{}/operstate", name);
    match std::fs::read_to_string(state_path) {
        Ok(s) => {
            let st = s.trim();
            st == "up" || st == "unknown"
        }
        Err(_) => false,
    }
}

/// Auto-detect a router/gateway LAN interface from system role, `/proc/net/route`,
/// and `/sys/class/net` kernel attributes (no interface-name blacklist):
/// 1. Detect whether the system is dedicated router firmware (OpenWrt / ZTE) or generic Linux.
/// 2. Any UP non-WAN Ethernet bridge (`type == 1`) containing real local LAN ports.
/// 3. Otherwise, if `ip_forward=1`, any UP non-WAN physical wired NIC with a local subnet route.
fn auto_detect_router_lan_if() -> Option<String> {
    let router_fw = is_router_firmware();
    let wan_ifaces = read_default_route_ifaces();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return None;
    };

    let mut bridges = Vec::new();
    let mut physicals = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if wan_ifaces.iter().any(|w| w == &name) || !is_iface_up(&name) {
            continue;
        }
        let path = entry.path();
        if !is_ethernet_iface(&path) || !is_same_netns_iface(&path) {
            continue;
        }
        if path.join("bridge").exists() {
            if has_real_bridge_port(&path, router_fw) {
                bridges.push(name);
            }
        } else if path.join("device").exists() && !path.join("wireless").exists() {
            physicals.push(name);
        }
    }
    bridges.sort();
    if let Some(br) = bridges.into_iter().next() {
        return Some(br);
    }
    if read_ip_forward_enabled() {
        let subnet_ifaces = read_local_subnet_ifaces();
        physicals.retain(|n| subnet_ifaces.iter().any(|s| s == n));
        physicals.sort();
        return physicals.into_iter().next();
    }
    None
}

/// Resolve the transparent proxy LAN interface:
/// - Explicit `--lan-if <iface>` (except `"auto"` or empty) uses gateway forwarding on `<iface>`.
/// - Otherwise auto-detects any router LAN bridge/interface (e.g. `br-lan`, `br0`, `eth1`).
/// - Returns `None` on single-host Linux PCs, meaning host `OUTPUT` chain hijacking.
pub fn detect_tproxy_lan_if(cli_lan_if: Option<&str>) -> Option<String> {
    if let Some(iface) = cli_lan_if.map(str::trim).filter(|s| !s.is_empty()) {
        if !iface.eq_ignore_ascii_case("auto") {
            return Some(iface.to_string());
        }
    }
    auto_detect_router_lan_if()
}

pub const DEFAULT_DNS_UPSTREAM: &str = "119.29.29.29:53";

/// Built-in default fallback DNS upstreams (DNSPod + Aliyun DNS).
/// Used only when neither explicit user upstreams nor valid system DNS upstreams are available.
/// Can be overridden, extended, or completely removed via configuration or CLI flags.
pub const DEFAULT_DNS_FALLBACK_UPSTREAMS: [&str; 2] = ["119.29.29.29:53", "223.5.5.5:53"];

/// Candidate system resolv.conf files checked in order:
/// 1. Standard Linux `/etc/resolv.conf`
/// 2. `systemd-resolved` real upstream file `/run/systemd/resolve/resolv.conf`
/// 3. OpenWrt generated WAN upstream files (`/tmp/resolv.conf.d/resolv.conf.auto`, `/tmp/resolv.conf.auto`)
pub const SYSTEM_RESOLV_PATHS: [&str; 4] = [
    "/etc/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/tmp/resolv.conf.d/resolv.conf.auto",
    "/tmp/resolv.conf.auto",
];

/// Source category of the currently active DNS upstream list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsUpstreamSource {
    User,
    System,
    Fallback,
}

impl DnsUpstreamSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsUpstreamSource::User => "user",
            DnsUpstreamSource::System => "system",
            DnsUpstreamSource::Fallback => "fallback",
        }
    }
}

/// Result of resolving DNS upstreams according to priority and loop protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDnsUpstreams {
    pub upstreams: Vec<SocketAddr>,
    pub source: DnsUpstreamSource,
}

/// Checks whether a candidate upstream DNS address could loop back to uniproxy itself.
#[derive(Debug, Clone)]
pub struct DnsLoopGuard {
    listen_addr: SocketAddr,
    local_ips: HashSet<Ipv4Addr>,
}

impl DnsLoopGuard {
    pub fn new(listen_addr: SocketAddr, local_ips: HashSet<Ipv4Addr>) -> Self {
        Self {
            listen_addr,
            local_ips,
        }
    }

    /// Returns `true` if forwarding a DNS query to `candidate` could loop back to uniproxy
    /// (unspecified, loopback, exact listener address, or a local/LAN IP on port 53 / listener port).
    pub fn would_loop(&self, candidate: SocketAddr) -> bool {
        match candidate.ip() {
            IpAddr::V4(ip) => {
                if ip.is_unspecified() || ip.is_loopback() {
                    return true;
                }
                if candidate == self.listen_addr {
                    return true;
                }
                if self.local_ips.contains(&ip)
                    && (candidate.port() == 53
                        || (self.listen_addr.ip().is_unspecified()
                            && candidate.port() == self.listen_addr.port()))
                {
                    return true;
                }
                false
            }
            // The current UDP DNS forwarder is IPv4-only; filter IPv6 targets safely.
            IpAddr::V6(_) => true,
        }
    }

    /// Filter out looping candidates while preserving order and deduplicating.
    pub fn filter_safe(&self, candidates: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(candidates.len());
        for &addr in candidates {
            if !self.would_loop(addr) && !out.contains(&addr) {
                out.push(addr);
            }
        }
        out
    }
}

/// Parse an IPv4 DNS upstream address (`ip` defaults to port `53`, or `ip:port`).
pub fn parse_dns_upstream_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return if addr.is_ipv4() && addr.port() != 0 {
            Some(addr)
        } else {
            None
        };
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Some(SocketAddr::new(IpAddr::V4(ip), 53));
    }
    None
}

/// Parse a list of DNS upstream strings (each entry may contain comma/whitespace separated items).
pub fn parse_dns_upstream_list(entries: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for entry in entries {
        for token in entry.split([',', ' ', '\t']) {
            if let Some(addr) = parse_dns_upstream_addr(token) {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// Return the built-in default fallback DNS upstream addresses (`119.29.29.29:53`, `223.5.5.5:53`).
pub fn default_dns_fallback_upstreams() -> Vec<SocketAddr> {
    DEFAULT_DNS_FALLBACK_UPSTREAMS
        .iter()
        .filter_map(|raw| raw.parse::<SocketAddr>().ok())
        .collect()
}

/// Collect all IPv4 addresses assigned to local network interfaces via `libc::getifaddrs`.
pub fn collect_local_ipv4_addrs() -> HashSet<Ipv4Addr> {
    let mut addrs = HashSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `ifap` on success (return 0) and is freed by `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return addrs;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` is non-null.
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                // SAFETY: `ifa_addr` has `AF_INET` family so it points to a `sockaddr_in`.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                addrs.insert(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `ifap` was returned by `getifaddrs`.
    unsafe { libc::freeifaddrs(ifap) };
    addrs
}

/// Parse all non-loopback, non-unspecified IPv4 nameservers from resolv.conf content,
/// preserving order and deduplicating.
pub fn parse_resolv_conf_ipv4_dns_list(content: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let Some(token) = rest.split_whitespace().next() else {
                continue;
            };
            if let Ok(ip) = token.parse::<Ipv4Addr>() {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    let addr = SocketAddr::new(IpAddr::V4(ip), 53);
                    if !servers.contains(&addr) {
                        servers.push(addr);
                    }
                }
            }
        }
    }
    servers
}

/// Read the first resolv.conf file in `SYSTEM_RESOLV_PATHS` that yields at least one
/// safe (non-looping) IPv4 nameserver according to `guard`.
pub fn read_system_dns_upstreams(guard: &DnsLoopGuard) -> Vec<SocketAddr> {
    for resolv_path in SYSTEM_RESOLV_PATHS {
        if let Ok(content) = std::fs::read_to_string(resolv_path) {
            let parsed = parse_resolv_conf_ipv4_dns_list(&content);
            let safe = guard.filter_safe(&parsed);
            if !safe.is_empty() {
                return safe;
            }
        }
    }
    Vec::new()
}

/// Read all non-loopback IPv4 nameservers from the host's resolv.conf files.
#[allow(dead_code)]
pub fn read_host_resolv_ipv4_dns_list() -> Vec<SocketAddr> {
    for resolv_path in SYSTEM_RESOLV_PATHS {
        if let Ok(content) = std::fs::read_to_string(resolv_path) {
            let servers = parse_resolv_conf_ipv4_dns_list(&content);
            if !servers.is_empty() {
                return servers;
            }
        }
    }
    Vec::new()
}

/// Resolve active DNS upstreams by priority without forcibly mixing in public fallback DNS:
/// 1. User-configured upstreams (after loop filtering)
/// 2. System-configured DNS upstreams (after loop filtering)
/// 3. Configured fallback upstreams (default: DNSPod + Aliyun DNS, after loop filtering)
pub fn resolve_dns_upstreams(
    user_configured: &[SocketAddr],
    system_candidates: &[SocketAddr],
    fallback_configured: &[SocketAddr],
    guard: &DnsLoopGuard,
) -> ResolvedDnsUpstreams {
    let safe_user = guard.filter_safe(user_configured);
    if !safe_user.is_empty() {
        return ResolvedDnsUpstreams {
            upstreams: safe_user,
            source: DnsUpstreamSource::User,
        };
    }
    let safe_system = guard.filter_safe(system_candidates);
    if !safe_system.is_empty() {
        return ResolvedDnsUpstreams {
            upstreams: safe_system,
            source: DnsUpstreamSource::System,
        };
    }
    let safe_fallback = guard.filter_safe(fallback_configured);
    ResolvedDnsUpstreams {
        upstreams: safe_fallback,
        source: DnsUpstreamSource::Fallback,
    }
}

/// Format a list of DNS upstream addresses for display/status APIs.
pub fn format_dns_upstream_list(upstreams: &[SocketAddr]) -> String {
    if upstreams.is_empty() {
        return "-".to_string();
    }
    upstreams
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Unlock CPU affinity so the process can utilize all online cores (0..num_cpus),
/// overcoming SR7410's default single-core (CPU 0) lock inherited from dlspeed/dropbear.
pub fn unlock_cpu_affinity() -> io::Result<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .max(2);
        for cpu in 0..cpus {
            libc::CPU_SET(cpu, &mut set);
        }
        let ret = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cpus)
    }
}

/// Raise RLIMIT_NOFILE from SR7410's default 1024 to `target` (e.g. 8192).
pub fn raise_nofile_limit(target: u64) -> io::Result<u64> {
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return Err(io::Error::last_os_error());
        }
        let new_cur = target.min(rl.rlim_max.max(target));
        let new_max = rl.rlim_max.max(target);
        let req = libc::rlimit {
            rlim_cur: new_cur,
            rlim_max: new_max,
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &req) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(new_cur)
    }
}

/// Tune glibc's ptmalloc2 allocator on Linux to limit per-thread arena bloat and
/// return freed temporary buffers (e.g. subscription imports, JSON responses) promptly.
/// No-op on musl or non-Linux targets.
pub fn tune_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 64 * 1024);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 64 * 1024);
    }
}

/// Ask glibc to release free top-of-heap pages back to the kernel.
/// No-op on musl or non-Linux targets.
pub fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Query Linux netfilter `SO_ORIGINAL_DST` on an accepted TCP stream (for iptables REDIRECT).
pub fn get_original_dst_v4<T: AsRawFd>(sock: &T) -> io::Result<SocketAddrV4> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ret = libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(SocketAddrV4::new(ip, port))
    }
}

/// Query Linux netfilter `IP6T_SO_ORIGINAL_DST` on an accepted IPv6 TCP stream (for ip6tables REDIRECT).
pub fn get_original_dst_v6<T: AsRawFd>(sock: &T) -> io::Result<SocketAddrV6> {
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
    unsafe {
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let ret = libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in6 as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Ok(SocketAddrV6::new(
            ip,
            port,
            addr.sin6_flowinfo,
            addr.sin6_scope_id,
        ))
    }
}

/// Bind an IPv6-only (`IPV6_V6ONLY = 1`) non-blocking TCP listener on `[::]:port`.
pub fn bind_tcp_v6_only(port: u16) -> io::Result<std::net::TcpListener> {
    unsafe {
        let fd = libc::socket(
            libc::AF_INET6,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let yes: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &yes as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &yes as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        if libc::bind(
            fd,
            &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        if libc::listen(fd, 1024) != 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        Ok(std::net::TcpListener::from_raw_fd(fd))
    }
}

/// Strictly allow only private / loopback IPv4 addresses (blocks WAN & IPv6).
pub fn is_lan_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

fn run_iptables_cmd(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn has_cmd(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {} >/dev/null 2>&1", bin)])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_nft_script(script: &str) -> bool {
    use std::io::Write;
    let Ok(mut child) = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

fn run_iptables(args: &[&str]) -> bool {
    run_iptables_cmd("iptables", args)
}

fn run_ip6tables(args: &[&str]) -> bool {
    run_iptables_cmd("ip6tables", args)
}

/// Query kernel iptables/nftables to check if the `UNIPROXY` or `UNIPROXY_OUT` chain is currently active.
pub fn is_tproxy_enabled(lan_if: Option<&str>) -> bool {
    match lan_if {
        Some(iface) => run_iptables(&[
            "-t",
            "nat",
            "-C",
            "PREROUTING",
            "-i",
            iface,
            "-j",
            "UNIPROXY",
        ]),
        None => {
            run_iptables(&["-t", "nat", "-C", "OUTPUT", "-j", "UNIPROXY_OUT"])
                || run_iptables_cmd("nft", &["list", "table", "inet", "uniproxy"])
        }
    }
}

fn disable_gateway_tproxy(lan_if: &str) {
    for bin in ["iptables", "ip6tables"] {
        while run_iptables_cmd(
            bin,
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                lan_if,
                "-j",
                "UNIPROXY",
            ],
        ) {}
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-F", "UNIPROXY"]);
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-X", "UNIPROXY"]);
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-F", "UNIPROXY_PROXY"]);
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-X", "UNIPROXY_PROXY"]);

        while run_iptables_cmd(bin, &["-D", "FORWARD", "-i", lan_if, "-j", "UNIPROXY_FWD"]) {}
        let _ = run_iptables_cmd(bin, &["-F", "UNIPROXY_FWD"]);
        let _ = run_iptables_cmd(bin, &["-X", "UNIPROXY_FWD"]);
        let _ = run_iptables_cmd(bin, &["-F", "UNIPROXY_FWD_PROXY"]);
        let _ = run_iptables_cmd(bin, &["-X", "UNIPROXY_FWD_PROXY"]);

        while run_iptables_cmd(bin, &["-D", "INPUT", "-i", lan_if, "-j", "UNIPROXY_IN"]) {}
        let _ = run_iptables_cmd(bin, &["-F", "UNIPROXY_IN"]);
        let _ = run_iptables_cmd(bin, &["-X", "UNIPROXY_IN"]);
    }
    // Legacy single-rule cleanup for smooth upgrades
    while run_iptables(&[
        "-D",
        "FORWARD",
        "-i",
        lan_if,
        "-p",
        "udp",
        "-d",
        "198.19.240.0/20",
        "--dport",
        "443",
        "-j",
        "REJECT",
    ]) {}
}

fn disable_local_tproxy() {
    let _ = run_iptables_cmd("nft", &["delete", "table", "inet", "uniproxy"]);
    for bin in ["iptables", "ip6tables"] {
        while run_iptables_cmd(bin, &["-t", "nat", "-D", "OUTPUT", "-j", "UNIPROXY_OUT"]) {}
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-F", "UNIPROXY_OUT"]);
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-X", "UNIPROXY_OUT"]);

        while run_iptables_cmd(bin, &["-D", "OUTPUT", "-j", "UNIPROXY_OUT_FWD"]) {}
        let _ = run_iptables_cmd(bin, &["-F", "UNIPROXY_OUT_FWD"]);
        let _ = run_iptables_cmd(bin, &["-X", "UNIPROXY_OUT_FWD"]);
    }
}

/// Cleanly remove UNIPROXY transparent proxy iptables/ip6tables rules (idempotent, safe to call anytime).
pub fn disable_tproxy(lan_if: Option<&str>) {
    match lan_if {
        Some(iface) => disable_gateway_tproxy(iface),
        None => disable_local_tproxy(),
    }
}

/// Remove both gateway and local transparent proxy rules (used by `--cleanup`).
pub fn cleanup_all_tproxy(lan_if: Option<&str>) {
    disable_local_tproxy();
    if let Some(iface) = lan_if {
        disable_gateway_tproxy(iface);
    }
    // Only scan other interfaces if a UNIPROXY chain still exists
    let chain_remains = run_iptables(&["-t", "nat", "-L", "UNIPROXY", "-n"])
        || run_ip6tables(&["-t", "nat", "-L", "UNIPROXY", "-n"]);
    if chain_remains {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let path = entry.path();
                if Some(name.as_str()) != lan_if && is_ethernet_iface(&path) {
                    disable_gateway_tproxy(&name);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TproxyPolicy {
    pub block_ipv6_dns: bool,
    pub whitelist_enabled: bool,
    pub whitelist_ips: Vec<String>,
}

impl Default for TproxyPolicy {
    fn default() -> Self {
        Self {
            block_ipv6_dns: true,
            whitelist_enabled: false,
            whitelist_ips: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct TproxyApplyStatus {
    pub ipv6_dns_blocked: bool,
    /// True when whitelist mode is active and IPv6 DNS blocking is scoped by source MAC.
    pub ipv6_dns_mac_filtered: bool,
    /// Optional human-readable hint when a requested capability is unavailable or degraded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LanClientInfo {
    pub ip: String,
    pub mac: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FirewallCapabilities {
    pub has_iptables: bool,
    pub has_ip6tables: bool,
    pub has_nft: bool,
    /// Only populated when `deep_probe` is requested (unhooked temporary chain, zero traffic impact).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip6_reject_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip6_tcp_reset_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip6_mac_match_supported: Option<bool>,
}

/// Probe host firewall commands and (when `deep_probe` is true) kernel ip6tables modules
/// using an unhooked temporary chain that is immediately removed (zero traffic impact).
pub fn probe_firewall_capabilities(deep_probe: bool) -> FirewallCapabilities {
    let has_iptables = has_cmd("iptables");
    let has_ip6tables = has_cmd("ip6tables");
    let has_nft = has_cmd("nft");
    let mut caps = FirewallCapabilities {
        has_iptables,
        has_ip6tables,
        has_nft,
        ip6_reject_supported: None,
        ip6_tcp_reset_supported: None,
        ip6_mac_match_supported: None,
    };
    if deep_probe && has_ip6tables {
        const PROBE_CHAIN: &str = "UNIPROXY_CAP_PROBE";
        let _ = run_ip6tables(&["-F", PROBE_CHAIN]);
        let _ = run_ip6tables(&["-X", PROBE_CHAIN]);
        if run_ip6tables(&["-N", PROBE_CHAIN]) {
            caps.ip6_reject_supported = Some(run_ip6tables(&[
                "-A",
                PROBE_CHAIN,
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "REJECT",
            ]));
            caps.ip6_tcp_reset_supported = Some(run_ip6tables(&[
                "-A",
                PROBE_CHAIN,
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]));
            caps.ip6_mac_match_supported = Some(run_ip6tables(&[
                "-A",
                PROBE_CHAIN,
                "-m",
                "mac",
                "--mac-source",
                "02:00:00:00:00:01",
                "-j",
                "RETURN",
            ]));
            let _ = run_ip6tables(&["-F", PROBE_CHAIN]);
            let _ = run_ip6tables(&["-X", PROBE_CHAIN]);
        } else {
            caps.ip6_reject_supported = Some(false);
            caps.ip6_tcp_reset_supported = Some(false);
            caps.ip6_mac_match_supported = Some(false);
        }
    }
    caps
}

fn build_local_nftables_script(
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
    block_ipv6_dns: bool,
) -> String {
    let mut s = String::new();
    s.push_str("table inet uniproxy {\n");
    s.push_str("  chain output_nat {\n");
    s.push_str("    type nat hook output priority -100; policy accept;\n");
    s.push_str(&format!(
        "    meta mark {} return\n",
        LOCAL_OUTBOUND_MARK_HEX
    ));
    s.push_str(&format!(
        "    meta nfproto ipv4 udp dport 53 redirect to :{}\n",
        dns_port
    ));
    s.push_str("    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } meta l4proto tcp return\n");
    for r in v4_rules {
        if r.is_direct {
            s.push_str(&format!(
                "    ip daddr {} meta l4proto tcp return\n",
                r.cidr
            ));
        } else {
            s.push_str(&format!(
                "    ip daddr {} meta l4proto tcp redirect to :{}\n",
                r.cidr, tcp_port
            ));
        }
    }
    s.push_str(&format!(
        "    ip daddr 198.19.240.0/20 meta l4proto tcp redirect to :{}\n",
        tcp_port
    ));
    if let Some(v6_p) = tcp_v6_port {
        if v6_rules.iter().any(|r| !r.is_direct) {
            for r in v6_rules {
                if r.is_direct {
                    s.push_str(&format!(
                        "    ip6 daddr {} meta l4proto tcp return\n",
                        r.cidr
                    ));
                } else {
                    s.push_str(&format!(
                        "    ip6 daddr {} meta l4proto tcp redirect to :{}\n",
                        r.cidr, v6_p
                    ));
                }
            }
        }
    }
    s.push_str("  }\n");
    s.push_str("  chain output_fwd {\n");
    s.push_str("    type filter hook output priority 0; policy accept;\n");
    s.push_str(&format!(
        "    meta mark {} return\n",
        LOCAL_OUTBOUND_MARK_HEX
    ));
    if block_ipv6_dns {
        s.push_str("    meta nfproto ipv6 udp dport 53 reject\n");
        s.push_str("    meta nfproto ipv6 tcp dport 53 reject with tcp reset\n");
    }
    for r in v4_rules {
        let act = if r.is_direct { "return" } else { "reject" };
        s.push_str(&format!("    ip daddr {} udp dport 443 {}\n", r.cidr, act));
    }
    s.push_str("    ip daddr 198.19.240.0/20 udp dport 443 reject\n");
    if tcp_v6_port.is_some() && v6_rules.iter().any(|r| !r.is_direct) {
        for r in v6_rules {
            let act = if r.is_direct { "return" } else { "reject" };
            s.push_str(&format!("    ip6 daddr {} udp dport 443 {}\n", r.cidr, act));
        }
    }
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

fn enable_local_tproxy_nft(
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
    policy: &TproxyPolicy,
) -> Result<TproxyApplyStatus, String> {
    let s = build_local_nftables_script(
        dns_port,
        tcp_port,
        tcp_v6_port,
        v4_rules,
        v6_rules,
        policy.block_ipv6_dns,
    );

    if !run_nft_script(&s) {
        disable_local_tproxy();
        return Err(
            "写入 nftables 本机透明代理规则失败（需要 root 或 CAP_NET_ADMIN 权限）".to_string(),
        );
    }
    Ok(TproxyApplyStatus {
        ipv6_dns_blocked: policy.block_ipv6_dns,
        ipv6_dns_mac_filtered: false,
        warning: None,
    })
}

fn enable_local_tproxy(
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
    policy: &TproxyPolicy,
) -> Result<TproxyApplyStatus, String> {
    disable_local_tproxy();

    if has_cmd("nft") {
        return enable_local_tproxy_nft(
            dns_port,
            tcp_port,
            tcp_v6_port,
            v4_rules,
            v6_rules,
            policy,
        );
    }

    let dns_p = dns_port.to_string();
    let tcp_p = tcp_port.to_string();

    if !run_iptables(&["-t", "nat", "-N", "UNIPROXY_OUT"]) {
        return Err(
            "创建 iptables 链 UNIPROXY_OUT 失败（需要 root 或 CAP_NET_ADMIN 权限）".to_string(),
        );
    }

    // 1. Always bypass uniproxy's own outbound & upstream DNS traffic first
    let mut ok = run_iptables(&[
        "-t",
        "nat",
        "-A",
        "UNIPROXY_OUT",
        "-m",
        "mark",
        "--mark",
        LOCAL_OUTBOUND_MARK_HEX,
        "-j",
        "RETURN",
    ]);

    // 2. Intercept local DNS (UDP/53, including 127.0.0.53) -> Fake-IP DNS
    ok = ok
        && run_iptables(&[
            "-t",
            "nat",
            "-A",
            "UNIPROXY_OUT",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            &dns_p,
        ]);

    // 3. Bypass local/private/multicast TCP destinations so LAN & loopback traffic is untouched
    if ok {
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        ] {
            if !run_iptables(&[
                "-t",
                "nat",
                "-A",
                "UNIPROXY_OUT",
                "-p",
                "tcp",
                "-d",
                cidr,
                "-j",
                "RETURN",
            ]) {
                ok = false;
                break;
            }
        }
    }

    // 4. Ordered IPv4 CIDR rules
    if ok {
        for r in v4_rules {
            let step = if r.is_direct {
                run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "UNIPROXY_OUT",
                    "-p",
                    "tcp",
                    "-d",
                    &r.cidr,
                    "-j",
                    "RETURN",
                ])
            } else {
                run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "UNIPROXY_OUT",
                    "-p",
                    "tcp",
                    "-d",
                    &r.cidr,
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &tcp_p,
                ])
            };
            if !step {
                ok = false;
                break;
            }
        }
    }

    // 5. Fake-IP TCP -> transparent proxy port
    ok =
        ok && run_iptables(&[
            "-t",
            "nat",
            "-A",
            "UNIPROXY_OUT",
            "-p",
            "tcp",
            "-d",
            "198.19.240.0/20",
            "-j",
            "REDIRECT",
            "--to-ports",
            &tcp_p,
        ]) && run_iptables(&["-t", "nat", "-I", "OUTPUT", "1", "-j", "UNIPROXY_OUT"]);

    if !ok {
        disable_local_tproxy();
        return Err("写入本机 OUTPUT 透明代理规则失败，已自动回滚".to_string());
    }

    // Best-effort QUIC fallback on OUTPUT for proxied IPv4 CIDRs + Fake-IP range
    if run_iptables(&["-N", "UNIPROXY_OUT_FWD"]) {
        let _ = run_iptables(&[
            "-A",
            "UNIPROXY_OUT_FWD",
            "-m",
            "mark",
            "--mark",
            LOCAL_OUTBOUND_MARK_HEX,
            "-j",
            "RETURN",
        ]);
        for r in v4_rules {
            let target = if r.is_direct { "RETURN" } else { "REJECT" };
            let _ = run_iptables(&[
                "-A",
                "UNIPROXY_OUT_FWD",
                "-p",
                "udp",
                "-d",
                &r.cidr,
                "--dport",
                "443",
                "-j",
                target,
            ]);
        }
        let _ = run_iptables(&[
            "-A",
            "UNIPROXY_OUT_FWD",
            "-p",
            "udp",
            "-d",
            "198.19.240.0/20",
            "--dport",
            "443",
            "-j",
            "REJECT",
        ]);
        let _ = run_iptables(&["-I", "OUTPUT", "1", "-j", "UNIPROXY_OUT_FWD"]);
    }

    // Best-effort IPv6 local transparent proxy + IPv6 DNS (UDP/53) rejection so dual-stack
    // hosts always route DNS through local IPv4 Fake-IP DNS instead of leaking AAAA/real IPs.
    let mut v6_nat_active = false;
    if let Some(v6_p_num) = tcp_v6_port {
        if v6_rules.iter().any(|r| !r.is_direct)
            && run_ip6tables(&["-t", "nat", "-N", "UNIPROXY_OUT"])
        {
            let v6_p = v6_p_num.to_string();
            let mut v6_ok = run_ip6tables(&[
                "-t",
                "nat",
                "-A",
                "UNIPROXY_OUT",
                "-m",
                "mark",
                "--mark",
                LOCAL_OUTBOUND_MARK_HEX,
                "-j",
                "RETURN",
            ]);
            if v6_ok {
                for r in v6_rules {
                    let step = if r.is_direct {
                        run_ip6tables(&[
                            "-t",
                            "nat",
                            "-A",
                            "UNIPROXY_OUT",
                            "-p",
                            "tcp",
                            "-d",
                            &r.cidr,
                            "-j",
                            "RETURN",
                        ])
                    } else {
                        run_ip6tables(&[
                            "-t",
                            "nat",
                            "-A",
                            "UNIPROXY_OUT",
                            "-p",
                            "tcp",
                            "-d",
                            &r.cidr,
                            "-j",
                            "REDIRECT",
                            "--to-ports",
                            &v6_p,
                        ])
                    };
                    if !step {
                        v6_ok = false;
                        break;
                    }
                }
            }
            if v6_ok && run_ip6tables(&["-t", "nat", "-I", "OUTPUT", "1", "-j", "UNIPROXY_OUT"]) {
                v6_nat_active = true;
            } else {
                let _ = run_ip6tables(&["-t", "nat", "-F", "UNIPROXY_OUT"]);
                let _ = run_ip6tables(&["-t", "nat", "-X", "UNIPROXY_OUT"]);
            }
        }
    }
    let mut ipv6_dns_blocked = false;
    let mut warning = None;
    if (policy.block_ipv6_dns || v6_nat_active) && run_ip6tables(&["-N", "UNIPROXY_OUT_FWD"]) {
        let _ = run_ip6tables(&[
            "-A",
            "UNIPROXY_OUT_FWD",
            "-m",
            "mark",
            "--mark",
            LOCAL_OUTBOUND_MARK_HEX,
            "-j",
            "RETURN",
        ]);
        if policy.block_ipv6_dns {
            let udp_ok = run_ip6tables(&[
                "-A",
                "UNIPROXY_OUT_FWD",
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "REJECT",
            ]);
            let tcp_ok = run_ip6tables(&[
                "-A",
                "UNIPROXY_OUT_FWD",
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]) || run_ip6tables(&[
                "-A",
                "UNIPROXY_OUT_FWD",
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REJECT",
            ]);
            if udp_ok && tcp_ok {
                ipv6_dns_blocked = true;
            } else if udp_ok {
                ipv6_dns_blocked = true;
                warning = Some("IPv6 DNS UDP/53 已拦截，但 TCP/53 拒绝规则写入失败".to_string());
            } else {
                warning =
                    Some("当前系统不支持 ip6tables REJECT 拦截 IPv6 DNS（UDP/TCP 53）".to_string());
            }
        }
        if v6_nat_active {
            for r in v6_rules {
                let target = if r.is_direct { "RETURN" } else { "REJECT" };
                let _ = run_ip6tables(&[
                    "-A",
                    "UNIPROXY_OUT_FWD",
                    "-p",
                    "udp",
                    "-d",
                    &r.cidr,
                    "--dport",
                    "443",
                    "-j",
                    target,
                ]);
            }
        }
        if !run_ip6tables(&["-I", "OUTPUT", "1", "-j", "UNIPROXY_OUT_FWD"]) && policy.block_ipv6_dns
        {
            ipv6_dns_blocked = false;
            warning = Some("挂载 ip6tables OUTPUT 规则失败，IPv6 DNS 拦截未生效".to_string());
        }
    } else if policy.block_ipv6_dns {
        warning = Some("未检测到可用的 ip6tables，IPv6 DNS 拦截未生效".to_string());
    }

    Ok(TproxyApplyStatus {
        ipv6_dns_blocked,
        ipv6_dns_mac_filtered: false,
        warning,
    })
}

fn add_ip6_dns_reject_rules(chain: &str, mac: Option<&str>) -> (bool, bool) {
    let udp_ok = match mac {
        Some(m) => run_ip6tables(&[
            "-A",
            chain,
            "-m",
            "mac",
            "--mac-source",
            m,
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REJECT",
        ]),
        None => run_ip6tables(&["-A", chain, "-p", "udp", "--dport", "53", "-j", "REJECT"]),
    };
    let tcp_ok = match mac {
        Some(m) => {
            run_ip6tables(&[
                "-A",
                chain,
                "-m",
                "mac",
                "--mac-source",
                m,
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]) || run_ip6tables(&[
                "-A",
                chain,
                "-m",
                "mac",
                "--mac-source",
                m,
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REJECT",
            ])
        }
        None => {
            run_ip6tables(&[
                "-A",
                chain,
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]) || run_ip6tables(&["-A", chain, "-p", "tcp", "--dport", "53", "-j", "REJECT"])
        }
    };
    (udp_ok, tcp_ok)
}

/// Match active LAN ARP clients against the IPv4/CIDR whitelist and return deduplicated MACs.
pub(crate) fn match_whitelist_macs(
    clients: &[LanClientInfo],
    whitelist_ips: &[String],
) -> Vec<String> {
    let allow = crate::config::SourceIpAllowlist::from_entries(whitelist_ips);
    if allow.is_empty() {
        return Vec::new();
    }
    let mut macs = Vec::new();
    let mut seen = HashSet::new();
    for c in clients {
        if let Ok(ip) = c.ip.parse::<Ipv4Addr>() {
            if allow.matches(ip) && seen.insert(c.mac.to_ascii_lowercase()) {
                macs.push(c.mac.to_ascii_lowercase());
            }
        }
    }
    macs
}

/// Install transparent proxy rules:
/// - When `lan_if` is `Some(iface)`: gateway mode (`PREROUTING -i <iface>` + `FORWARD -i <iface>`),
///   preserving 100% stock FFE hardware offload on routers.
/// - When `lan_if` is `None`: generic Linux host mode (`OUTPUT` chain + `SO_MARK` bypass).
#[allow(clippy::too_many_arguments)]
pub fn enable_tproxy(
    lan_if: Option<&str>,
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
    dnat_rules: &[crate::config::IpRedirectRule],
    policy: &TproxyPolicy,
) -> Result<TproxyApplyStatus, String> {
    let Some(lan_if) = lan_if else {
        return enable_local_tproxy(dns_port, tcp_port, tcp_v6_port, v4_rules, v6_rules, policy);
    };
    disable_gateway_tproxy(lan_if);

    let dns_p = dns_port.to_string();
    let tcp_p = tcp_port.to_string();

    if !run_iptables(&["-t", "nat", "-N", "UNIPROXY"]) {
        return Err("创建 iptables 链 UNIPROXY 失败（需要 root 权限）".to_string());
    }

    // Determine target chain for NAT proxy rules:
    // - Whitelist disabled: write straight into `UNIPROXY` (zero extra chain/hop).
    // - Whitelist enabled & empty: `UNIPROXY` only contains `RETURN` (no devices proxied).
    // - Whitelist enabled & non-empty: `UNIPROXY` dispatches matching `-s` to `UNIPROXY_PROXY`, then `RETURN`.
    let mut ok = true;
    let nat_target_chain = if policy.whitelist_enabled {
        if policy.whitelist_ips.is_empty() {
            ok = run_iptables(&["-t", "nat", "-A", "UNIPROXY", "-j", "RETURN"]);
            None
        } else if !run_iptables(&["-t", "nat", "-N", "UNIPROXY_PROXY"]) {
            disable_gateway_tproxy(lan_if);
            return Err("创建 iptables 链 UNIPROXY_PROXY 失败（需要 root 权限）".to_string());
        } else {
            for src in &policy.whitelist_ips {
                if !run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "UNIPROXY",
                    "-s",
                    src,
                    "-j",
                    "UNIPROXY_PROXY",
                ]) {
                    ok = false;
                    break;
                }
            }
            ok = ok && run_iptables(&["-t", "nat", "-A", "UNIPROXY", "-j", "RETURN"]);
            Some("UNIPROXY_PROXY")
        }
    } else {
        Some("UNIPROXY")
    };

    if let Some(target_chain) = nat_target_chain {
        ok = ok
            && run_iptables(&[
                "-t",
                "nat",
                "-A",
                target_chain,
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "REDIRECT",
                "--to-ports",
                &dns_p,
            ]);
        if ok {
            for r in dnat_rules {
                if !r.enabled {
                    continue;
                }
                let src_cidr = format!("{}/32", r.source_ip);
                let port_s = r.port.to_string();
                let dst = format!("{}:{}", r.target_ip, r.port);
                if !run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    target_chain,
                    "-p",
                    "tcp",
                    "-d",
                    &src_cidr,
                    "--dport",
                    &port_s,
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &dst,
                ]) {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            for r in v4_rules {
                let step = if r.is_direct {
                    run_iptables(&[
                        "-t",
                        "nat",
                        "-A",
                        target_chain,
                        "-p",
                        "tcp",
                        "-d",
                        &r.cidr,
                        "-j",
                        "RETURN",
                    ])
                } else {
                    run_iptables(&[
                        "-t",
                        "nat",
                        "-A",
                        target_chain,
                        "-p",
                        "tcp",
                        "-d",
                        &r.cidr,
                        "-j",
                        "REDIRECT",
                        "--to-ports",
                        &tcp_p,
                    ])
                };
                if !step {
                    ok = false;
                    break;
                }
            }
        }
        ok = ok
            && run_iptables(&[
                "-t",
                "nat",
                "-A",
                target_chain,
                "-p",
                "tcp",
                "-d",
                "198.19.240.0/20",
                "-j",
                "REDIRECT",
                "--to-ports",
                &tcp_p,
            ]);
    }

    ok = ok
        && run_iptables(&[
            "-t",
            "nat",
            "-I",
            "PREROUTING",
            "1",
            "-i",
            lan_if,
            "-j",
            "UNIPROXY",
        ]);

    if !ok {
        disable_gateway_tproxy(lan_if);
        return Err("写入 iptables 透明代理规则失败，已自动回滚".to_string());
    }

    // Best-effort QUIC fallback for proxied IPv4 CIDRs + DNATed 443 targets + Fake-IP range
    if run_iptables(&["-N", "UNIPROXY_FWD"]) {
        let fwd_target_chain = if policy.whitelist_enabled {
            if policy.whitelist_ips.is_empty() {
                let _ = run_iptables(&["-A", "UNIPROXY_FWD", "-j", "RETURN"]);
                None
            } else if run_iptables(&["-N", "UNIPROXY_FWD_PROXY"]) {
                for src in &policy.whitelist_ips {
                    let _ = run_iptables(&[
                        "-A",
                        "UNIPROXY_FWD",
                        "-s",
                        src,
                        "-j",
                        "UNIPROXY_FWD_PROXY",
                    ]);
                }
                let _ = run_iptables(&["-A", "UNIPROXY_FWD", "-j", "RETURN"]);
                Some("UNIPROXY_FWD_PROXY")
            } else {
                None
            }
        } else {
            Some("UNIPROXY_FWD")
        };
        if let Some(fc) = fwd_target_chain {
            for r in dnat_rules {
                if !r.enabled || r.port != 443 {
                    continue;
                }
                let src_cidr = format!("{}/32", r.source_ip);
                let _ = run_iptables(&[
                    "-A",
                    fc,
                    "-p",
                    "udp",
                    "-d",
                    &src_cidr,
                    "--dport",
                    "443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp-port-unreachable",
                ]);
            }
            for r in v4_rules {
                if r.is_direct {
                    let _ = run_iptables(&[
                        "-A", fc, "-p", "udp", "-d", &r.cidr, "--dport", "443", "-j", "RETURN",
                    ]);
                } else {
                    let _ = run_iptables(&[
                        "-A", fc, "-p", "udp", "-d", &r.cidr, "--dport", "443", "-j", "REJECT",
                    ]);
                }
            }
            let _ = run_iptables(&[
                "-A",
                fc,
                "-p",
                "udp",
                "-d",
                "198.19.240.0/20",
                "--dport",
                "443",
                "-j",
                "REJECT",
            ]);
        }
        let _ = run_iptables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "UNIPROXY_FWD"]);
    }

    // Best-effort IPv6 transparent proxy (only installed when whitelist is disabled and at least one non-direct IPv6 rule exists)
    let mut v6_nat_active = false;
    if !policy.whitelist_enabled {
        if let Some(v6_p_num) = tcp_v6_port {
            if v6_rules.iter().any(|r| !r.is_direct)
                && run_ip6tables(&["-t", "nat", "-N", "UNIPROXY"])
            {
                let v6_p = v6_p_num.to_string();
                let mut v6_ok = true;
                for r in v6_rules {
                    let step = if r.is_direct {
                        run_ip6tables(&[
                            "-t", "nat", "-A", "UNIPROXY", "-p", "tcp", "-d", &r.cidr, "-j",
                            "RETURN",
                        ])
                    } else {
                        run_ip6tables(&[
                            "-t",
                            "nat",
                            "-A",
                            "UNIPROXY",
                            "-p",
                            "tcp",
                            "-d",
                            &r.cidr,
                            "-j",
                            "REDIRECT",
                            "--to-ports",
                            &v6_p,
                        ])
                    };
                    if !step {
                        v6_ok = false;
                        break;
                    }
                }
                if v6_ok
                    && run_ip6tables(&[
                        "-t",
                        "nat",
                        "-I",
                        "PREROUTING",
                        "1",
                        "-i",
                        lan_if,
                        "-j",
                        "UNIPROXY",
                    ])
                {
                    v6_nat_active = true;
                } else {
                    let _ = run_ip6tables(&["-t", "nat", "-F", "UNIPROXY"]);
                    let _ = run_ip6tables(&["-t", "nat", "-X", "UNIPROXY"]);
                }
            }
        }
    }

    // Best-effort IPv6 DNS (UDP/TCP 53) rejection on LAN INPUT & FORWARD so dual-stack LAN clients
    // fall back to IPv4 DNS (redirected to UniProxy Fake-IP DNS) instead of leaking AAAA/real IPs.
    // When whitelist mode is active, scope the rejection to whitelisted devices' MACs from ARP
    // so non-whitelisted devices keep native IPv6 DNS untouched.
    let mut ipv6_dns_blocked = false;
    let mut ipv6_dns_mac_filtered = false;
    let mut warning = None;

    if policy.block_ipv6_dns {
        if policy.whitelist_enabled {
            ipv6_dns_mac_filtered = true;
            let clients = collect_lan_clients(Some(lan_if));
            let macs = match_whitelist_macs(&clients, &policy.whitelist_ips);
            if macs.is_empty() {
                warning = Some(
                    "白名单模式已开启，但当前 ARP 表未匹配到在线白名单设备 MAC；为避免误伤其他设备，暂未拦截 IPv6 DNS，设备上线后请重新保存或刷新规则".to_string(),
                );
            } else {
                let in_created = run_ip6tables(&["-N", "UNIPROXY_IN"]);
                let fwd_created = run_ip6tables(&["-N", "UNIPROXY_FWD"]);
                let mut any_udp_ok = false;
                let mut any_tcp_ok = false;
                for m in &macs {
                    if in_created {
                        let (u, t) = add_ip6_dns_reject_rules("UNIPROXY_IN", Some(m));
                        any_udp_ok |= u;
                        any_tcp_ok |= t;
                    }
                    if fwd_created {
                        let (u, t) = add_ip6_dns_reject_rules("UNIPROXY_FWD", Some(m));
                        any_udp_ok |= u;
                        any_tcp_ok |= t;
                    }
                }
                let in_hooked = in_created
                    && any_udp_ok
                    && run_ip6tables(&["-I", "INPUT", "1", "-i", lan_if, "-j", "UNIPROXY_IN"]);
                let fwd_hooked = fwd_created
                    && any_udp_ok
                    && run_ip6tables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "UNIPROXY_FWD"]);
                if in_hooked || fwd_hooked {
                    ipv6_dns_blocked = true;
                    if !any_tcp_ok {
                        warning = Some(
                            "已按白名单 MAC 拦截 IPv6 DNS UDP/53，但 TCP/53 拒绝规则写入失败"
                                .to_string(),
                        );
                    }
                } else {
                    if in_created {
                        let _ = run_ip6tables(&["-F", "UNIPROXY_IN"]);
                        let _ = run_ip6tables(&["-X", "UNIPROXY_IN"]);
                    }
                    if fwd_created {
                        let _ = run_ip6tables(&["-F", "UNIPROXY_FWD"]);
                        let _ = run_ip6tables(&["-X", "UNIPROXY_FWD"]);
                    }
                    warning = Some(
                        "当前系统不支持 ip6tables MAC 匹配或 REJECT 模块；为避免误伤其他设备，未开启全局 IPv6 DNS 拦截".to_string(),
                    );
                }
            }
        } else {
            let in_created = run_ip6tables(&["-N", "UNIPROXY_IN"]);
            let (in_u, in_t) = if in_created {
                add_ip6_dns_reject_rules("UNIPROXY_IN", None)
            } else {
                (false, false)
            };
            let in_hooked = in_created
                && in_u
                && run_ip6tables(&["-I", "INPUT", "1", "-i", lan_if, "-j", "UNIPROXY_IN"]);

            let fwd_created = run_ip6tables(&["-N", "UNIPROXY_FWD"]);
            let (fwd_u, fwd_t) = if fwd_created {
                add_ip6_dns_reject_rules("UNIPROXY_FWD", None)
            } else {
                (false, false)
            };
            if fwd_created && v6_nat_active {
                for r in v6_rules {
                    let target = if r.is_direct { "RETURN" } else { "REJECT" };
                    let _ = run_ip6tables(&[
                        "-A",
                        "UNIPROXY_FWD",
                        "-p",
                        "udp",
                        "-d",
                        &r.cidr,
                        "--dport",
                        "443",
                        "-j",
                        target,
                    ]);
                }
            }
            let fwd_hooked = fwd_created
                && (fwd_u || v6_nat_active)
                && run_ip6tables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "UNIPROXY_FWD"]);

            if in_hooked || (fwd_hooked && fwd_u) {
                ipv6_dns_blocked = true;
                if !(in_t || fwd_t) {
                    warning =
                        Some("IPv6 DNS UDP/53 已拦截，但 TCP/53 拒绝规则写入失败".to_string());
                }
            } else {
                if in_created && !in_hooked {
                    let _ = run_ip6tables(&["-F", "UNIPROXY_IN"]);
                    let _ = run_ip6tables(&["-X", "UNIPROXY_IN"]);
                }
                if fwd_created && !fwd_hooked {
                    let _ = run_ip6tables(&["-F", "UNIPROXY_FWD"]);
                    let _ = run_ip6tables(&["-X", "UNIPROXY_FWD"]);
                }
                warning = Some(
                    "未检测到可用的 ip6tables 或 REJECT 内核模块，IPv6 DNS 拦截未生效".to_string(),
                );
            }
        }
    } else if v6_nat_active && run_ip6tables(&["-N", "UNIPROXY_FWD"]) {
        for r in v6_rules {
            let target = if r.is_direct { "RETURN" } else { "REJECT" };
            let _ = run_ip6tables(&[
                "-A",
                "UNIPROXY_FWD",
                "-p",
                "udp",
                "-d",
                &r.cidr,
                "--dport",
                "443",
                "-j",
                target,
            ]);
        }
        let _ = run_ip6tables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "UNIPROXY_FWD"]);
    }

    Ok(TproxyApplyStatus {
        ipv6_dns_blocked,
        ipv6_dns_mac_filtered,
        warning,
    })
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    /// "wan" | "lan" | "bridge" | "other"
    pub role: String,
    pub up: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u32>,
    pub is_bridge: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bridge_ports: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkTopologySnapshot {
    pub hostname: String,
    /// "router_zte" | "router_openwrt" | "linux_gateway" | "linux_host"
    pub device_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    /// "gateway" | "host"
    pub deploy_mode: &'static str,
    /// "PREROUTING" | "OUTPUT + SO_MARK"
    pub fw_mode: &'static str,
    pub ip_forward: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wan_if: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wan_ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wan_rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wan_tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_gateway: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_gateway_v6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_upstream_v6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_if: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_ipv4: Option<String>,
    pub lan_clients_count: usize,
    pub interfaces: Vec<NetworkInterfaceInfo>,
}

fn read_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "linux".to_string())
}

pub(crate) fn sanitize_device_model(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let s = cleaned.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("default string")
        || lower.contains("to be filled")
        || lower == "system product name"
        || lower == "none"
        || lower == "unknown"
    {
        return None;
    }
    Some(s.chars().take(64).collect())
}

fn read_device_model() -> Option<String> {
    for path in [
        "/proc/device-tree/model",
        "/sys/firmware/devicetree/base/model",
        "/sys/devices/virtual/dmi/id/product_name",
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Some(model) = sanitize_device_model(&raw) {
                return Some(model);
            }
        }
    }
    None
}

fn detect_device_kind(is_gateway: bool) -> &'static str {
    if std::path::Path::new("/Plugin").exists() || std::path::Path::new("/status").exists() {
        "router_zte"
    } else if std::path::Path::new("/etc/openwrt_release").exists() {
        "router_openwrt"
    } else if is_gateway {
        "linux_gateway"
    } else {
        "linux_host"
    }
}

fn read_sysfs_u64(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn parse_route_hex_ipv4(hex: &str) -> Option<Ipv4Addr> {
    let val = u32::from_str_radix(hex.trim(), 16).ok()?;
    let ip = Ipv4Addr::from(val.to_ne_bytes());
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// Parse `/proc/net/route` to extract the primary default route `(wan_iface, default_gateway)`.
/// Picks the lowest-metric default route when multiple default routes exist.
pub(crate) fn parse_proc_net_route_default(content: &str) -> (Option<String>, Option<String>) {
    let mut best: Option<(u32, String, Option<String>)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        if cols[1] == "00000000" && cols[7] == "00000000" {
            let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
            let iface = cols[0].to_string();
            let gw = parse_route_hex_ipv4(cols[2]).map(|ip| ip.to_string());
            let replace = match &best {
                None => true,
                Some((best_metric, _, _)) => metric < *best_metric,
            };
            if replace {
                best = Some((metric, iface, gw));
            }
        }
    }
    match best {
        Some((_, iface, gw)) => (Some(iface), gw),
        None => (None, None),
    }
}

fn parse_route_hex_ipv6(hex: &str) -> Option<Ipv6Addr> {
    let s = hex.trim();
    if s.len() != 32 {
        return None;
    }
    let val = u128::from_str_radix(s, 16).ok()?;
    let ip = Ipv6Addr::from(val);
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// Parse `/proc/net/ipv6_route` to extract the primary IPv6 default gateway.
/// Prefers `prefer_iface` (typically WAN) when present, then picks the lowest-metric UP route.
pub(crate) fn parse_proc_net_ipv6_route_default(
    content: &str,
    prefer_iface: Option<&str>,
) -> Option<String> {
    let mut best: Option<(bool, u32, String)> = None;
    for line in content.lines().take(1024) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[0] != "00000000000000000000000000000000" || cols[1] != "00" {
            continue;
        }
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        // Must be RTF_UP (0x1) and not RTF_REJECT (0x200).
        if (flags & 0x1) == 0 || (flags & 0x200) != 0 {
            continue;
        }
        let gw = match parse_route_hex_ipv6(cols[4]) {
            Some(ip) => ip.to_string(),
            None => continue,
        };
        let metric = u32::from_str_radix(cols[5], 16).unwrap_or(u32::MAX);
        let matches_pref = prefer_iface.map(|p| cols[9] == p).unwrap_or(false);
        let replace = match &best {
            None => true,
            Some((best_pref, best_metric, _)) => {
                (matches_pref && !*best_pref)
                    || (matches_pref == *best_pref && metric < *best_metric)
            }
        };
        if replace {
            best = Some((matches_pref, metric, gw));
        }
    }
    best.map(|(_, _, gw)| gw)
}

/// Parse `/etc/resolv.conf` to extract the first non-loopback IPv6 nameserver, if any.
pub(crate) fn parse_resolv_conf_ipv6_dns(content: &str) -> Option<String> {
    for line in content.lines().take(64) {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let raw_addr = match parts.next() {
            Some(a) => a.split('%').next().unwrap_or(a),
            None => continue,
        };
        if let Ok(ip) = raw_addr.parse::<Ipv6Addr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// Parse `/proc/net/arp` to list active neighbor IPv4 devices (non-zero flags and non-zero MAC).
pub(crate) fn parse_proc_net_arp_clients(
    content: &str,
    filter_iface: Option<&str>,
) -> Vec<LanClientInfo> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in content.lines().skip(1).take(1024) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let ip = cols[0];
        let flags = cols[2];
        let mac = cols[3];
        let dev = cols[5];
        if flags == "0x0" || mac == "00:00:00:00:00:00" {
            continue;
        }
        if let Some(target_dev) = filter_iface {
            if dev != target_dev {
                continue;
            }
        }
        if let Ok(parsed_ip) = ip.parse::<Ipv4Addr>() {
            if seen.insert(parsed_ip) {
                out.push(LanClientInfo {
                    ip: parsed_ip.to_string(),
                    mac: mac.to_ascii_lowercase(),
                });
            }
        }
    }
    out.sort_by_key(|c| c.ip.parse::<Ipv4Addr>().ok());
    out
}

/// Read active LAN neighbor IPv4/MAC entries from `/proc/net/arp`.
pub fn collect_lan_clients(lan_if: Option<&str>) -> Vec<LanClientInfo> {
    let arp_txt = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    parse_proc_net_arp_clients(&arp_txt, lan_if)
}

/// Parse `/proc/net/arp` to count active neighbor IPv4 devices (non-zero flags and non-zero MAC).
pub(crate) fn parse_proc_net_arp_count(content: &str, filter_iface: Option<&str>) -> usize {
    parse_proc_net_arp_clients(content, filter_iface).len()
}

/// Collect primary IPv4 addresses per interface via `libc::getifaddrs` (zero subprocesses).
fn collect_iface_ipv4_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `ifap` on success (return 0) and is freed by `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return map;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` is non-null.
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                // SAFETY: `ifa_addr` has `AF_INET` family so it points to a `sockaddr_in`.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                if !ip.is_loopback() && !ip.is_unspecified() {
                    // SAFETY: `ifa_name` is a valid NUL-terminated C string.
                    if let Ok(name) = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_str() {
                        map.entry(name.to_string())
                            .or_insert_with(|| ip.to_string());
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `ifap` was returned by `getifaddrs`.
    unsafe { libc::freeifaddrs(ifap) };
    map
}

fn read_iface_speed_mbps(iface_path: &std::path::Path) -> Option<u32> {
    let raw = std::fs::read_to_string(iface_path.join("speed")).ok()?;
    let val = raw.trim().parse::<i32>().ok()?;
    if val > 0 && val <= 400_000 {
        Some(val as u32)
    } else {
        None
    }
}

fn read_bridge_ports(iface_path: &std::path::Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(iface_path.join("brif")) else {
        return Vec::new();
    };
    let mut ports: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    ports.sort();
    ports.truncate(8);
    ports
}

/// Collect a lightweight, zero-subprocess snapshot of ONLY the interfaces participating in
/// UniProxy's traffic takeover path (WAN default route & gateway LAN interface).
/// Unrelated overlay/virtual NICs (ZeroTier, VPN, Docker, veth, etc.) are intentionally excluded.
pub fn collect_network_topology(lan_if: Option<&str>) -> NetworkTopologySnapshot {
    let hostname = read_hostname();
    let ip_forward = read_ip_forward_enabled();
    let route_txt = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let (wan_if, default_gateway) = parse_proc_net_route_default(&route_txt);
    let route_v6_txt = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let default_gateway_v6 = parse_proc_net_ipv6_route_default(&route_v6_txt, wan_if.as_deref());
    let resolv_txt = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dns_upstream_v6 = parse_resolv_conf_ipv6_dns(&resolv_txt);
    let ipv4_map = collect_iface_ipv4_map();

    let wan_ipv4 = wan_if.as_deref().and_then(|w| ipv4_map.get(w).cloned());
    let (wan_rx_bytes, wan_tx_bytes) = wan_if
        .as_deref()
        .map(|w| {
            let stats = std::path::Path::new("/sys/class/net")
                .join(w)
                .join("statistics");
            (
                read_sysfs_u64(&stats.join("rx_bytes")),
                read_sysfs_u64(&stats.join("tx_bytes")),
            )
        })
        .unwrap_or((None, None));

    let lan_if_owned = lan_if
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let lan_ipv4 = lan_if_owned
        .as_deref()
        .and_then(|l| ipv4_map.get(l).cloned())
        .or_else(|| wan_ipv4.clone());

    let lan_clients_count = if let Some(ref lif) = lan_if_owned {
        let arp_txt = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
        parse_proc_net_arp_count(&arp_txt, Some(lif.as_str()))
    } else {
        0
    };

    let mut interfaces = Vec::with_capacity(2);
    let mut push_role_iface = |name: &str, role: &str| {
        if interfaces
            .iter()
            .any(|i: &NetworkInterfaceInfo| i.name == name)
        {
            return;
        }
        let path = std::path::Path::new("/sys/class/net").join(name);
        let is_bridge = path.join("bridge").exists();
        let up = is_iface_up(name);
        let ipv4 = ipv4_map.get(name).cloned();
        let speed_mbps = read_iface_speed_mbps(&path);
        let bridge_ports = if is_bridge {
            read_bridge_ports(&path)
        } else {
            Vec::new()
        };
        interfaces.push(NetworkInterfaceInfo {
            name: name.to_string(),
            ipv4,
            role: role.to_string(),
            up,
            speed_mbps,
            is_bridge,
            bridge_ports,
        });
    };

    if let Some(ref w) = wan_if {
        push_role_iface(w, "wan");
    }
    if let Some(ref l) = lan_if_owned {
        push_role_iface(l, "lan");
    }

    let is_gateway = lan_if_owned.is_some();
    let device_kind = detect_device_kind(is_gateway);
    let device_model = read_device_model();
    let (deploy_mode, fw_mode) = if is_gateway {
        ("gateway", "PREROUTING")
    } else {
        ("host", "OUTPUT + SO_MARK")
    };

    NetworkTopologySnapshot {
        hostname,
        device_kind,
        device_model,
        deploy_mode,
        fw_mode,
        ip_forward,
        wan_if,
        wan_ipv4,
        wan_rx_bytes,
        wan_tx_bytes,
        default_gateway,
        default_gateway_v6,
        dns_upstream_v6,
        lan_if: lan_if_owned,
        lan_ipv4,
        lan_clients_count,
        interfaces,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_lan_ipv4() {
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 7))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(100, 68, 96, 172))));
        assert!(!is_lan_ipv4(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_detect_tproxy_lan_if_explicit_override() {
        assert_eq!(detect_tproxy_lan_if(Some("eth1")).as_deref(), Some("eth1"));
        assert_eq!(
            detect_tproxy_lan_if(Some(" br-lan ")).as_deref(),
            Some("br-lan")
        );
    }

    #[test]
    fn test_dns_loop_guard_filters_self_loopback_unspecified_and_lan_ip() {
        let mut local_ips = HashSet::new();
        local_ips.insert(Ipv4Addr::new(192, 168, 1, 1));
        local_ips.insert(Ipv4Addr::new(198, 51, 100, 2));

        // Router/gateway mode listening on 0.0.0.0:15353
        let guard = DnsLoopGuard::new("0.0.0.0:15353".parse().unwrap(), local_ips.clone());
        assert!(guard.would_loop("127.0.0.1:53".parse().unwrap()));
        assert!(guard.would_loop("127.0.0.53:53".parse().unwrap()));
        assert!(guard.would_loop("0.0.0.0:53".parse().unwrap()));
        assert!(guard.would_loop("0.0.0.0:15353".parse().unwrap()));
        assert!(guard.would_loop("192.168.1.1:53".parse().unwrap()));
        assert!(guard.would_loop("192.168.1.1:15353".parse().unwrap()));
        assert!(guard.would_loop("198.51.100.2:53".parse().unwrap()));
        assert!(guard.would_loop("[::1]:53".parse().unwrap()));
        assert!(!guard.would_loop("10.0.0.53:53".parse().unwrap()));
        assert!(!guard.would_loop("192.168.1.2:53".parse().unwrap()));
        assert!(!guard.would_loop("192.168.1.1:5353".parse().unwrap()));

        // Host mode listening on 127.0.0.1:15353
        let host_guard = DnsLoopGuard::new("127.0.0.1:15353".parse().unwrap(), local_ips);
        assert!(host_guard.would_loop("127.0.0.1:15353".parse().unwrap()));
        assert!(host_guard.would_loop("127.0.0.53:53".parse().unwrap()));
        assert!(host_guard.would_loop("0.0.0.0:53".parse().unwrap()));
        assert!(host_guard.would_loop("198.51.100.2:53".parse().unwrap()));
        assert!(!host_guard.would_loop("10.0.0.53:53".parse().unwrap()));
    }

    #[test]
    fn test_resolve_dns_upstreams_priority_and_fallback() {
        let mut local_ips = HashSet::new();
        local_ips.insert(Ipv4Addr::new(192, 168, 1, 1));
        let guard = DnsLoopGuard::new("0.0.0.0:15353".parse().unwrap(), local_ips);
        let defaults = default_dns_fallback_upstreams();
        assert_eq!(
            defaults,
            vec![
                "119.29.29.29:53".parse::<SocketAddr>().unwrap(),
                "223.5.5.5:53".parse::<SocketAddr>().unwrap(),
            ]
        );

        // 1. User configured overrides system and fallback (no public DNS appended)
        let user = vec!["198.51.100.10:53".parse().unwrap()];
        let sys = vec!["198.51.100.20:53".parse().unwrap()];
        let res = resolve_dns_upstreams(&user, &sys, &defaults, &guard);
        assert_eq!(res.source, DnsUpstreamSource::User);
        assert_eq!(res.upstreams, user);

        // 2. System DNS (DHCP/static/multiple) used when user not set (no public DNS appended)
        let multi_sys = vec![
            "127.0.0.53:53".parse().unwrap(),
            "192.168.1.1:53".parse().unwrap(),
            "10.0.0.53:53".parse().unwrap(),
            "10.0.0.54:53".parse().unwrap(),
        ];
        let res = resolve_dns_upstreams(&[], &multi_sys, &defaults, &guard);
        assert_eq!(res.source, DnsUpstreamSource::System);
        assert_eq!(
            res.upstreams,
            vec![
                "10.0.0.53:53".parse::<SocketAddr>().unwrap(),
                "10.0.0.54:53".parse::<SocketAddr>().unwrap(),
            ]
        );

        // 3. Router LAN DNS pointing to self -> filtered -> falls back to built-in defaults
        let self_only = vec![
            "127.0.0.1:53".parse().unwrap(),
            "0.0.0.0:53".parse().unwrap(),
            "192.168.1.1:53".parse().unwrap(),
        ];
        let res = resolve_dns_upstreams(&[], &self_only, &defaults, &guard);
        assert_eq!(res.source, DnsUpstreamSource::Fallback);
        assert_eq!(res.upstreams, defaults);

        // 4. User can replace or completely remove fallback list
        let custom_fb = vec!["198.51.100.53:53".parse().unwrap()];
        let res = resolve_dns_upstreams(&[], &self_only, &custom_fb, &guard);
        assert_eq!(res.source, DnsUpstreamSource::Fallback);
        assert_eq!(res.upstreams, custom_fb);

        let res_empty = resolve_dns_upstreams(&[], &self_only, &[], &guard);
        assert_eq!(res_empty.source, DnsUpstreamSource::Fallback);
        assert!(res_empty.upstreams.is_empty());
    }

    #[test]
    fn test_parse_dns_upstream_list_and_resolv_conf() {
        let parsed = parse_dns_upstream_list(&[
            "198.51.100.10, 198.51.100.20:5353".to_string(),
            "198.51.100.10".to_string(),
            "invalid".to_string(),
            "192.0.2.1:0".to_string(),
            "2001:db8::1".to_string(),
        ]);
        assert_eq!(
            parsed,
            vec![
                "198.51.100.10:53".parse::<SocketAddr>().unwrap(),
                "198.51.100.20:5353".parse::<SocketAddr>().unwrap(),
            ]
        );

        let content = r#"
# comment
nameserver 127.0.0.53
nameserver 0.0.0.0
nameserver 198.51.100.10 # primary
nameserver 198.51.100.20
nameserver 2001:db8::1
nameserver 198.51.100.10
nameserver 192.0.2.53
"#;
        let resolv = parse_resolv_conf_ipv4_dns_list(content);
        assert_eq!(
            resolv,
            vec![
                "198.51.100.10:53".parse::<SocketAddr>().unwrap(),
                "198.51.100.20:53".parse::<SocketAddr>().unwrap(),
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn test_local_host_sysfs_detection() {
        // On a normal Linux host (without router firmware), any local Docker/VPN virtual
        // interfaces must not be misidentified as a router LAN interface.
        if !is_router_firmware() && std::path::Path::new("/sys/class/net/docker0").exists() {
            assert!(!has_real_bridge_port(
                std::path::Path::new("/sys/class/net/docker0"),
                false
            ));
        }
        if std::path::Path::new("/sys/class/net/lo").exists() {
            assert!(!is_ethernet_iface(std::path::Path::new(
                "/sys/class/net/lo"
            )));
        }
    }

    #[test]
    fn test_build_nftables_script_blocks_ipv6_dns_and_fakeip_quic() {
        let v4 = vec![TproxyCidrRule {
            cidr: "10.0.0.0/8".into(),
            is_direct: true,
        }];
        let v6 = vec![TproxyCidrRule {
            cidr: "2001:db8::/32".into(),
            is_direct: false,
        }];
        let script = build_local_nftables_script(15353, 12345, Some(12346), &v4, &v6, true);
        assert!(script.contains("meta nfproto ipv4 udp dport 53 redirect to :15353"));
        assert!(script.contains("meta nfproto ipv6 udp dport 53 reject"));
        assert!(script.contains("meta nfproto ipv6 tcp dport 53 reject with tcp reset"));
        assert!(script.contains("ip daddr 198.19.240.0/20 udp dport 443 reject"));
        assert!(script.contains("ip6 daddr 2001:db8::/32 udp dport 443 reject"));

        let script_no_v6 = build_local_nftables_script(15353, 12345, Some(12346), &v4, &v6, false);
        assert!(!script_no_v6.contains("meta nfproto ipv6 udp dport 53 reject"));
        assert!(!script_no_v6.contains("meta nfproto ipv6 tcp dport 53 reject"));
    }

    #[test]
    fn test_parse_proc_net_arp_clients_and_match_whitelist_macs() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
198.51.100.20    0x1         0x2         AA:BB:CC:DD:EE:02     *        br-lan
198.51.100.10    0x1         0x2         AA:BB:CC:DD:EE:01     *        br-lan
198.51.100.30    0x1         0x0         00:00:00:00:00:00     *        br-lan
203.0.113.10     0x1         0x2         AA:BB:CC:DD:EE:03     *        eth0
";
        let clients = parse_proc_net_arp_clients(sample, Some("br-lan"));
        assert_eq!(clients.len(), 2);
        assert_eq!(clients[0].ip, "198.51.100.10");
        assert_eq!(clients[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(clients[1].ip, "198.51.100.20");
        let macs = match_whitelist_macs(&clients, &["198.51.100.20".into()]);
        assert_eq!(macs, vec!["aa:bb:cc:dd:ee:02"]);
        let cidr_macs = match_whitelist_macs(&clients, &["198.51.100.0/24".into()]);
        assert_eq!(cidr_macs, vec!["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]);
    }

    #[test]
    fn test_parse_proc_net_route_default_picks_lowest_metric() {
        let gw_primary = u32::from_ne_bytes([198, 51, 100, 1]);
        let gw_backup = u32::from_ne_bytes([203, 0, 113, 1]);
        let sample = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth1\t00000000\t{:08X}\t0003\t0\t0\t200\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{:08X}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             br-lan\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
            gw_backup, gw_primary
        );
        let (iface, gw) = parse_proc_net_route_default(&sample);
        assert_eq!(iface.as_deref(), Some("eth0"));
        assert_eq!(gw.as_deref(), Some("198.51.100.1"));

        // Point-to-point default route (e.g. pppoe-wan with 0.0.0.0 gateway)
        let pppoe = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     pppoe-wan\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n";
        let (p_if, p_gw) = parse_proc_net_route_default(pppoe);
        assert_eq!(p_if.as_deref(), Some("pppoe-wan"));
        assert_eq!(p_gw, None);

        // Empty / malformed content
        assert_eq!(parse_proc_net_route_default(""), (None, None));
    }

    #[test]
    fn test_parse_proc_net_arp_count_filters_invalid_and_iface() {
        let sample = "IP address       HW type     Flags       HW address            Mask     Device\n\
                      192.0.2.10       0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n\
                      192.0.2.11       0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n\
                      192.0.2.11       0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n\
                      192.0.2.12       0x1         0x0         00:00:00:00:00:00     *        br-lan\n\
                      198.51.100.1     0x1         0x2         aa:bb:cc:dd:ee:03     *        eth0\n";
        assert_eq!(parse_proc_net_arp_count(sample, Some("br-lan")), 2);
        assert_eq!(parse_proc_net_arp_count(sample, Some("eth0")), 1);
        assert_eq!(parse_proc_net_arp_count(sample, None), 3);
        assert_eq!(parse_proc_net_arp_count("", None), 0);
    }

    #[test]
    fn test_sanitize_device_model() {
        assert_eq!(
            sanitize_device_model("ZTE SR7410\0\n").as_deref(),
            Some("ZTE SR7410")
        );
        assert_eq!(sanitize_device_model("Default string"), None);
        assert_eq!(sanitize_device_model("To Be Filled By O.E.M."), None);
        assert_eq!(sanitize_device_model("   \0 "), None);
    }

    #[test]
    fn test_collect_network_topology_modes() {
        let host = collect_network_topology(None);
        assert_eq!(host.deploy_mode, "host");
        assert_eq!(host.fw_mode, "OUTPUT + SO_MARK");
        assert!(!host.hostname.is_empty());
        assert_eq!(host.lan_clients_count, 0);
        // Must only include WAN/LAN takeover interfaces (no ZeroTier/Docker/VPN virtual NICs)
        assert!(host.interfaces.len() <= 2);
        assert!(host
            .interfaces
            .iter()
            .all(|i| i.role == "wan" || i.role == "lan"));

        let gw = collect_network_topology(Some("br-lan"));
        assert_eq!(gw.deploy_mode, "gateway");
        assert_eq!(gw.fw_mode, "PREROUTING");
        assert_eq!(gw.lan_if.as_deref(), Some("br-lan"));
        assert!(gw.interfaces.len() <= 2);
        assert!(gw
            .interfaces
            .iter()
            .all(|i| i.role == "wan" || i.role == "lan"));
    }

    #[test]
    fn test_parse_proc_net_ipv6_route_default_and_resolv_v6() {
        let sample_v6_route = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000200 00000001 00000000 00000003 eth1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000001 00000001 00000000 00000201 eth0
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0
";
        // Reject route (0x201) is ignored; lowest metric UP route on eth0 is selected.
        assert_eq!(
            parse_proc_net_ipv6_route_default(sample_v6_route, Some("eth0")).as_deref(),
            Some("fe80::1")
        );
        // Preferring eth1 selects eth1's default gateway even with higher metric.
        assert_eq!(
            parse_proc_net_ipv6_route_default(sample_v6_route, Some("eth1")).as_deref(),
            Some("fe80::2")
        );
        assert_eq!(parse_proc_net_ipv6_route_default("", None), None);

        let resolv = "\
# comment
nameserver 198.51.100.1
nameserver ::1
nameserver 2001:db8::53%eth0 # inline comment
nameserver 2001:db8::54
";
        assert_eq!(
            parse_resolv_conf_ipv6_dns(resolv).as_deref(),
            Some("2001:db8::53")
        );
        assert_eq!(
            parse_resolv_conf_ipv6_dns("nameserver 198.51.100.1\n"),
            None
        );
    }
}
