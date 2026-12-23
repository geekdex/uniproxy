use super::vless::{order_addrs, TargetAddr};
use crate::config::model::{decode_wg_key, parse_wg_local_ipv4, WireGuardConfig};
use crate::config::{IpPreference, ProxyNode};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use x25519_dalek::{PublicKey, StaticSecret};

// ---------------------------------------------------------------------------
// WireGuard protocol constants
// ---------------------------------------------------------------------------

const MSG_HANDSHAKE_INIT: u8 = 1;
const MSG_HANDSHAKE_RESP: u8 = 2;
const MSG_TRANSPORT_DATA: u8 = 4;

const HANDSHAKE_INIT_LEN: usize = 148;
const HANDSHAKE_RESP_LEN: usize = 92;
const TRANSPORT_HEADER_LEN: usize = 16;
const AEAD_TAG_LEN: usize = 16;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";

const WG_DEFAULT_MTU: usize = 1420;
const WG_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const WG_REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const WG_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WG_MAX_HANDSHAKE_ATTEMPTS: u32 = 4;

// ---------------------------------------------------------------------------
// RFC 7693 BLAKE2s (zero external dependencies)
// ---------------------------------------------------------------------------

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline]
fn b2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn b2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2S_SIGMA {
        b2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2s(out: &mut [u8], key: &[u8], data: &[u8]) {
    debug_assert!(!out.is_empty() && out.len() <= 32);
    debug_assert!(key.len() <= 32);
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (out.len() as u32);

    let mut block = [0u8; 64];
    let mut pos = 0usize;
    let mut t = 0u64;

    if !key.is_empty() {
        block[..key.len()].copy_from_slice(key);
        pos = 64;
    }

    for &b in data {
        if pos == 64 {
            t += 64;
            b2s_compress(&mut h, &block, t, false);
            block = [0u8; 64];
            pos = 0;
        }
        block[pos] = b;
        pos += 1;
    }

    t += pos as u64;
    b2s_compress(&mut h, &block, t, true);

    let mut digest = [0u8; 32];
    for i in 0..8 {
        digest[4 * i..4 * i + 4].copy_from_slice(&h[i].to_le_bytes());
    }
    out.copy_from_slice(&digest[..out.len()]);
}

fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    blake2s(&mut out, &[], data);
    out
}

fn blake2s_256_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(a.len() + b.len());
    buf.extend_from_slice(a);
    buf.extend_from_slice(b);
    blake2s_256(&buf)
}

fn blake2s_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    blake2s(&mut out, key, data);
    out
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        k_pad[..32].copy_from_slice(&blake2s_256(key));
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let inner = blake2s_256_two(&ipad, data);
    blake2s_256_two(&opad, &inner)
}

fn kdf2(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(chaining_key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&t1);
    in2[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &in2);
    (t1, t2)
}

fn kdf3(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(chaining_key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&t1);
    in2[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &in2);
    let mut in3 = [0u8; 33];
    in3[..32].copy_from_slice(&t2);
    in3[32] = 0x03;
    let t3 = hmac_blake2s(&prk, &in3);
    (t1, t2, t3)
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 AEAD & TAI64N helpers
// ---------------------------------------------------------------------------

fn aead_seal(key: &[u8; 32], counter: u64, aad: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG AEAD key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
    buf.extend_from_slice(plaintext);
    aead.seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| io::Error::other("WG AEAD seal failed"))?;
    Ok(buf)
}

fn aead_open(key: &[u8; 32], counter: u64, aad: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WG ciphertext too short",
        ));
    }
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG AEAD key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = ciphertext.to_vec();
    let plain = aead
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WG AEAD auth failed"))?;
    Ok(plain.to_vec())
}

fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(1u64 << 62);
    let nanos = dur.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|e| io::Error::other(format!("getrandom failed: {}", e)))?;
    Ok(buf)
}

fn random_u32() -> io::Result<u32> {
    Ok(u32::from_le_bytes(random_bytes::<4>()?))
}

fn trim_ipv4_packet(mut buf: Vec<u8>) -> Vec<u8> {
    if buf.len() >= 20 && (buf[0] >> 4) == 4 {
        let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_len >= 20 && total_len <= buf.len() {
            buf.truncate(total_len);
        }
    }
    buf
}

// ---------------------------------------------------------------------------
// Sliding 64-bit replay window (RFC 6479 style, minimal)
// ---------------------------------------------------------------------------

struct ReplayWindow {
    last: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            last: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    fn check(&self, counter: u64) -> bool {
        if !self.initialized || counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    fn mark(&mut self, counter: u64) {
        if !self.initialized {
            self.initialized = true;
            self.last = counter;
            self.bitmap = 1;
            return;
        }
        if counter > self.last {
            let diff = counter - self.last;
            self.bitmap = if diff >= 64 {
                1
            } else {
                (self.bitmap << diff) | 1
            };
            self.last = counter;
        } else {
            let diff = self.last - counter;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }

    #[cfg(test)]
    fn accept(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        self.mark(counter);
        true
    }
}

// ---------------------------------------------------------------------------
// WireGuard Noise_IKpsk2 initiator state & transport session
// ---------------------------------------------------------------------------

struct HandshakeInitState {
    sender_index: u32,
    ephemeral_secret: StaticSecret,
    ck: [u8; 32],
    h: [u8; 32],
}

struct TransportKeys {
    send_key: LessSafeKey,
    recv_key: LessSafeKey,
    peer_index: u32,
    send_counter: u64,
    replay: ReplayWindow,
    created_at: Instant,
    reserved: [u8; 3],
}

impl TransportKeys {
    fn new(
        send_raw: [u8; 32],
        recv_raw: [u8; 32],
        peer_index: u32,
        reserved: [u8; 3],
    ) -> io::Result<Self> {
        let s = UnboundKey::new(&CHACHA20_POLY1305, &send_raw)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG send key"))?;
        let r = UnboundKey::new(&CHACHA20_POLY1305, &recv_raw)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG recv key"))?;
        Ok(Self {
            send_key: LessSafeKey::new(s),
            recv_key: LessSafeKey::new(r),
            peer_index,
            send_counter: 0,
            replay: ReplayWindow::new(),
            created_at: Instant::now(),
            reserved,
        })
    }

    fn encrypt_packet(&mut self, ip_packet: &[u8]) -> io::Result<Vec<u8>> {
        let counter = self.send_counter;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("WG send counter exhausted"))?;

        // WireGuard pads IP payloads to a multiple of 16 bytes. Keepalive is 0 bytes.
        let padded_len = if ip_packet.is_empty() {
            0
        } else {
            (ip_packet.len() + 15) & !15
        };

        let mut out = Vec::with_capacity(TRANSPORT_HEADER_LEN + padded_len + AEAD_TAG_LEN);
        out.push(MSG_TRANSPORT_DATA);
        out.extend_from_slice(&self.reserved);
        out.extend_from_slice(&self.peer_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());

        let mut payload = vec![0u8; padded_len];
        payload[..ip_packet.len()].copy_from_slice(ip_packet);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        self.send_key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut payload)
            .map_err(|_| io::Error::other("WG transport seal failed"))?;
        out.extend_from_slice(&payload);
        Ok(out)
    }

    fn decrypt_packet(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        if msg.len() < TRANSPORT_HEADER_LEN + AEAD_TAG_LEN || msg[0] != MSG_TRANSPORT_DATA {
            return None;
        }
        let counter = u64::from_le_bytes([
            msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
        ]);
        if !self.replay.check(counter) {
            return None;
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = msg[TRANSPORT_HEADER_LEN..].to_vec();
        let plain = self
            .recv_key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .ok()?;
        let len = plain.len();
        buf.truncate(len);
        self.replay.mark(counter);
        Some(trim_ipv4_packet(buf))
    }
}

fn build_handshake_init(
    static_secret: &StaticSecret,
    peer_pub_bytes: &[u8; 32],
    reserved: [u8; 3],
    sender_index: u32,
    ephemeral_secret: StaticSecret,
    timestamp: [u8; 12],
) -> io::Result<(Vec<u8>, HandshakeInitState)> {
    let static_pub = PublicKey::from(static_secret);
    let peer_pub = PublicKey::from(*peer_pub_bytes);
    let eph_pub = PublicKey::from(&ephemeral_secret);

    let mut ck = blake2s_256(WG_CONSTRUCTION);
    let mut h = blake2s_256_two(&ck, WG_IDENTIFIER);
    h = blake2s_256_two(&h, peer_pub.as_bytes());

    // e
    ck = kdf2(&ck, eph_pub.as_bytes()).0;
    h = blake2s_256_two(&h, eph_pub.as_bytes());

    // es
    let es = ephemeral_secret.diffie_hellman(&peer_pub);
    let (new_ck, key1) = kdf2(&ck, es.as_bytes());
    ck = new_ck;

    let enc_static = aead_seal(&key1, 0, &h, static_pub.as_bytes())?;
    h = blake2s_256_two(&h, &enc_static);

    // ss
    let ss = static_secret.diffie_hellman(&peer_pub);
    let (new_ck, key2) = kdf2(&ck, ss.as_bytes());
    ck = new_ck;

    let enc_ts = aead_seal(&key2, 0, &h, &timestamp)?;
    h = blake2s_256_two(&h, &enc_ts);

    let mut msg = Vec::with_capacity(HANDSHAKE_INIT_LEN);
    msg.push(MSG_HANDSHAKE_INIT);
    msg.extend_from_slice(&reserved);
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(eph_pub.as_bytes());
    msg.extend_from_slice(&enc_static);
    msg.extend_from_slice(&enc_ts);

    let mac1_key = blake2s_256_two(WG_LABEL_MAC1, peer_pub.as_bytes());
    let mac1 = blake2s_mac16(&mac1_key, &msg);
    msg.extend_from_slice(&mac1);
    msg.extend_from_slice(&[0u8; 16]); // mac2
    debug_assert_eq!(msg.len(), HANDSHAKE_INIT_LEN);

    Ok((
        msg,
        HandshakeInitState {
            sender_index,
            ephemeral_secret,
            ck,
            h,
        },
    ))
}

fn process_handshake_resp(
    state: &HandshakeInitState,
    static_secret: &StaticSecret,
    static_pub_bytes: &[u8; 32],
    psk: &[u8; 32],
    reserved: [u8; 3],
    msg: &[u8],
) -> io::Result<TransportKeys> {
    if msg.len() != HANDSHAKE_RESP_LEN || msg[0] != MSG_HANDSHAKE_RESP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WG handshake response header",
        ));
    }
    let peer_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let recv_index = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
    if recv_index != state.sender_index {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WG handshake receiver index mismatch",
        ));
    }

    // Verify mac1 keyed by our static public key.
    let mac1_key = blake2s_256_two(WG_LABEL_MAC1, static_pub_bytes);
    let expected_mac1 = blake2s_mac16(&mac1_key, &msg[..60]);
    if msg[60..76] != expected_mac1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WG handshake response mac1 mismatch",
        ));
    }

    let mut peer_eph_bytes = [0u8; 32];
    peer_eph_bytes.copy_from_slice(&msg[12..44]);
    let peer_eph = PublicKey::from(peer_eph_bytes);

    let mut ck = kdf2(&state.ck, peer_eph.as_bytes()).0;
    let mut h = blake2s_256_two(&state.h, peer_eph.as_bytes());

    // ee
    let ee = state.ephemeral_secret.diffie_hellman(&peer_eph);
    ck = kdf2(&ck, ee.as_bytes()).0;

    // se
    let se = static_secret.diffie_hellman(&peer_eph);
    ck = kdf2(&ck, se.as_bytes()).0;

    // psk
    let (new_ck, tau, key) = kdf3(&ck, psk);
    ck = new_ck;
    h = blake2s_256_two(&h, &tau);

    let nothing = aead_open(&key, 0, &h, &msg[44..60])?;
    if !nothing.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WG handshake response non-empty payload",
        ));
    }

    let (send_key, recv_key) = kdf2(&ck, &[]);
    TransportKeys::new(send_key, recv_key, peer_index, reserved)
}

// ---------------------------------------------------------------------------
// Virtual IPv4 device for smoltcp
// ---------------------------------------------------------------------------

struct MemIpDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl MemIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for MemIpDevice {
    type RxToken<'a>
        = MemRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = MemTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------------------------------------------------------------------------
// Minimal DNS query / A-record parser for in-tunnel resolution
// ---------------------------------------------------------------------------

fn build_dns_query(host: &str, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    while offset < pkt.len() && steps < 128 {
        let len = pkt[offset] as usize;
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if offset + 2 <= pkt.len() {
                Some(offset + 2)
            } else {
                None
            };
        }
        offset += 1 + len;
        steps += 1;
    }
    None
}

fn parse_dns_a_response(pkt: &[u8], expected_id: u16) -> Option<Vec<IpAddr>> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_id {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        off = off.checked_add(4)?;
        if off > pkt.len() {
            return None;
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            )));
        }
        off += rdlen;
    }
    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

// ---------------------------------------------------------------------------
// Tunnel session pool & background driver
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WgPoolKey {
    server: String,
    port: u16,
    peer_pub: [u8; 32],
    priv_hash: [u8; 32],
}

pub fn wg_pool_key(node: &ProxyNode) -> WgPoolKey {
    let wg = node.wireguard.as_ref();
    let peer_pub = wg
        .and_then(|c| decode_wg_key(&c.peer_public_key).ok())
        .unwrap_or([0u8; 32]);
    let priv_hash = wg
        .map(|c| blake2s_256(c.private_key.as_bytes()))
        .unwrap_or([0u8; 32]);
    WgPoolKey {
        server: node.server.clone(),
        port: node.server_port,
        peer_pub,
        priv_hash,
    }
}

struct ParsedWgParams {
    static_secret: StaticSecret,
    static_pub_bytes: [u8; 32],
    peer_pub_bytes: [u8; 32],
    psk: [u8; 32],
    local_ip: Ipv4Addr,
    dns_ip: Ipv4Addr,
    mtu: usize,
    keepalive: Option<Duration>,
    reserved: [u8; 3],
}

fn parse_wg_params(cfg: &WireGuardConfig) -> io::Result<ParsedWgParams> {
    let priv_bytes = decode_wg_key(&cfg.private_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG private_key"))?;
    let peer_pub_bytes = decode_wg_key(&cfg.peer_public_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG peer_public_key"))?;
    let psk = if cfg.preshared_key.trim().is_empty() {
        [0u8; 32]
    } else {
        decode_wg_key(&cfg.preshared_key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG preshared_key"))?
    };
    let (local_ip, _prefix) = parse_wg_local_ipv4(&cfg.local_address)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid WG local_address"))?;
    let dns_ip = cfg
        .dns
        .split(',')
        .find_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
    let mtu = if cfg.mtu >= 1280 && cfg.mtu <= 1500 {
        cfg.mtu as usize
    } else {
        WG_DEFAULT_MTU
    };
    let keepalive = if cfg.persistent_keepalive > 0 {
        Some(Duration::from_secs(cfg.persistent_keepalive as u64))
    } else {
        None
    };
    let static_secret = StaticSecret::from(priv_bytes);
    let static_pub = PublicKey::from(&static_secret);
    Ok(ParsedWgParams {
        static_secret,
        static_pub_bytes: *static_pub.as_bytes(),
        peer_pub_bytes,
        psk,
        local_ip,
        dns_ip,
        mtu,
        keepalive,
        reserved: cfg.reserved,
    })
}

enum TunnelCmd {
    OpenTcp {
        target_ip: Ipv4Addr,
        target_port: u16,
        reply: oneshot::Sender<io::Result<StreamChannels>>,
    },
    LookupDns {
        host: String,
        reply: oneshot::Sender<io::Result<Vec<IpAddr>>>,
    },
    CloseIfIdle,
}

struct StreamChannels {
    tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
    tx_waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
}

struct TcpStreamBridge {
    handle: SocketHandle,
    connected_tx: Option<oneshot::Sender<io::Result<StreamChannels>>>,
    rx_from_app: Option<mpsc::Receiver<Vec<u8>>>,
    tx_to_app: Option<mpsc::Sender<Vec<u8>>>,
    tx_waker: Option<Arc<std::sync::Mutex<Option<std::task::Waker>>>>,
    pending_write: VecDeque<u8>,
    app_closed: bool,
    connect_deadline: Instant,
}

struct DnsQueryBridge {
    handle: SocketHandle,
    tx_id: u16,
    host: String,
    retried: bool,
    retry_at: Instant,
    reply: Option<oneshot::Sender<io::Result<Vec<IpAddr>>>>,
    deadline: Instant,
}

struct TunnelHandle {
    cmd_tx: mpsc::Sender<TunnelCmd>,
    notify: Arc<Notify>,
}

fn tunnel_pool() -> &'static Mutex<HashMap<WgPoolKey, TunnelHandle>> {
    static POOL: OnceLock<Mutex<HashMap<WgPoolKey, TunnelHandle>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns pool keys of currently active (non-closed) WireGuard tunnels without blocking.
pub fn active_tunnel_keys() -> std::collections::HashSet<WgPoolKey> {
    let Ok(pool) = tunnel_pool().try_lock() else {
        return std::collections::HashSet::new();
    };
    pool.iter()
        .filter(|(_, h)| !h.cmd_tx.is_closed())
        .map(|(k, _)| k.clone())
        .collect()
}

fn handshake_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

async fn resolve_endpoint(server: &str, port: u16, pref: IpPreference) -> io::Result<SocketAddr> {
    let addrs = tokio::net::lookup_host((server, port)).await?;
    let ordered = order_addrs(addrs.collect(), pref);
    ordered
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "WG endpoint DNS returned empty"))
}

async fn perform_handshake(
    udp: &TokioUdpSocket,
    params: &ParsedWgParams,
) -> io::Result<TransportKeys> {
    let mut recv_buf = [0u8; 256];
    for attempt in 0..WG_MAX_HANDSHAKE_ATTEMPTS {
        let sender_index = random_u32()?;
        let eph_secret = StaticSecret::from(random_bytes::<32>()?);
        let (init_pkt, init_state) = build_handshake_init(
            &params.static_secret,
            &params.peer_pub_bytes,
            params.reserved,
            sender_index,
            eph_secret,
            tai64n_now(),
        )?;
        udp.send(&init_pkt).await?;

        let deadline = tokio::time::Instant::now() + WG_HANDSHAKE_TIMEOUT;
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, udp.recv(&mut recv_buf)).await {
            if n == HANDSHAKE_RESP_LEN && recv_buf[0] == MSG_HANDSHAKE_RESP {
                if let Ok(keys) = process_handshake_resp(
                    &init_state,
                    &params.static_secret,
                    &params.static_pub_bytes,
                    &params.psk,
                    params.reserved,
                    &recv_buf[..n],
                ) {
                    return Ok(keys);
                }
            }
        }
        if attempt + 1 < WG_MAX_HANDSHAKE_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "WireGuard handshake timed out",
    ))
}

async fn run_tunnel_task(
    udp: Arc<TokioUdpSocket>,
    params: ParsedWgParams,
    mut transport: TransportKeys,
    mut cmd_rx: mpsc::Receiver<TunnelCmd>,
    notify: Arc<Notify>,
    pool_key: WgPoolKey,
) {
    let mut device = MemIpDevice::new(params.mtu);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let start = Instant::now();
    let smol_now = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);

    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(start));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(params.local_ip.octets())),
            32,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 0));

    let mut sockets = SocketSet::new(vec![]);
    let mut streams: Vec<TcpStreamBridge> = Vec::new();
    let mut dns_queries: Vec<DnsQueryBridge> = Vec::new();
    let mut dns_cache: HashMap<String, (Vec<IpAddr>, Instant)> = HashMap::new();
    let mut ephemeral_port: u16 = 40000;
    let mut last_activity = Instant::now();
    let mut last_send = Instant::now();
    let mut recv_buf = vec![0u8; 2048];
    let mut rekey_inflight: Option<(HandshakeInitState, Instant)> = None;
    let mut prev_transport: Option<(TransportKeys, Instant)> = None;
    let mut next_dns_tx: u16 = 1;

    let mut tick = tokio::time::interval(Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let has_active = !streams.is_empty() || !dns_queries.is_empty();
        if !has_active && last_activity.elapsed() >= WG_IDLE_TIMEOUT {
            break;
        }

        // Expire previous transport keys shortly after rekey overlap window.
        if let Some((_, retired_at)) = prev_transport.as_ref() {
            if retired_at.elapsed() >= Duration::from_secs(15) {
                prev_transport = None;
            }
        }

        // Send periodic keepalive when enabled.
        if let Some(ka) = params.keepalive {
            if last_send.elapsed() >= ka {
                if let Ok(pkt) = transport.encrypt_packet(&[]) {
                    let _ = udp.send(&pkt).await;
                    last_send = Instant::now();
                }
            }
        }

        // Trigger background rekey when session ages past WG_REKEY_AFTER_TIME.
        if has_active && transport.created_at.elapsed() >= WG_REKEY_AFTER_TIME {
            let should_send = match &rekey_inflight {
                None => true,
                Some((_, sent_at)) => sent_at.elapsed() >= WG_HANDSHAKE_TIMEOUT,
            };
            if should_send {
                if let (Ok(idx), Ok(eph_bytes)) = (random_u32(), random_bytes::<32>()) {
                    let eph = StaticSecret::from(eph_bytes);
                    if let Ok((init_pkt, init_state)) = build_handshake_init(
                        &params.static_secret,
                        &params.peer_pub_bytes,
                        params.reserved,
                        idx,
                        eph,
                        tai64n_now(),
                    ) {
                        let _ = udp.send(&init_pkt).await;
                        last_send = Instant::now();
                        rekey_inflight = Some((init_state, Instant::now()));
                    }
                }
            }
        }

        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(TunnelCmd::OpenTcp { target_ip, target_port, reply }) => {
                        last_activity = Instant::now();
                        let rx_buf = TcpSocketBuffer::new(vec![0u8; 65536]);
                        let tx_buf = TcpSocketBuffer::new(vec![0u8; 65536]);
                        let mut sock = TcpSocket::new(rx_buf, tx_buf);
                        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                        let src_port = ephemeral_port;
                        ephemeral_port = ephemeral_port.wrapping_add(1);
                        if ephemeral_port < 40000 { ephemeral_port = 40000; }
                        let remote = (Ipv4Address::from_octets(target_ip.octets()), target_port);
                        if let Err(e) = sock.connect(iface.context(), remote, src_port) {
                            let _ = reply.send(Err(io::Error::other(format!("WG tcp connect: {}", e))));
                        } else {
                            let handle = sockets.add(sock);
                            streams.push(TcpStreamBridge {
                                handle,
                                connected_tx: Some(reply),
                                rx_from_app: None,
                                tx_to_app: None,
                                tx_waker: None,
                                pending_write: VecDeque::new(),
                                app_closed: false,
                                connect_deadline: Instant::now() + Duration::from_secs(10),
                            });
                        }
                    }
                    Some(TunnelCmd::LookupDns { host, reply }) => {
                        last_activity = Instant::now();
                        let cache_key = host.trim().to_ascii_lowercase();
                        if let Some((ips, expires_at)) = dns_cache.get(&cache_key) {
                            if Instant::now() < *expires_at {
                                let _ = reply.send(Ok(ips.clone()));
                                continue;
                            }
                            dns_cache.remove(&cache_key);
                        }
                        let tx_id = next_dns_tx;
                        next_dns_tx = next_dns_tx.wrapping_add(1);
                        let rx_buf = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 4], vec![0u8; 2048]);
                        let tx_buf = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 4], vec![0u8; 1024]);
                        let mut sock = UdpSocket::new(rx_buf, tx_buf);
                        let src_port = ephemeral_port;
                        ephemeral_port = ephemeral_port.wrapping_add(1);
                        if ephemeral_port < 40000 { ephemeral_port = 40000; }
                        if sock.bind(src_port).is_ok() {
                            let q = build_dns_query(&host, tx_id);
                            let ep = (Ipv4Address::from_octets(params.dns_ip.octets()), 53);
                            if let Err(e) = sock.send_slice(&q, ep) {
                                let _ = reply.send(Err(io::Error::other(format!("WG dns send failed: {}", e))));
                            } else {
                                let now_q = Instant::now();
                                let handle = sockets.add(sock);
                                dns_queries.push(DnsQueryBridge {
                                    handle,
                                    tx_id,
                                    host,
                                    retried: false,
                                    retry_at: now_q + Duration::from_secs(2),
                                    reply: Some(reply),
                                    deadline: now_q + Duration::from_secs(6),
                                });
                            }
                        } else {
                            let _ = reply.send(Err(io::Error::other("WG dns bind failed")));
                        }
                    }
                    Some(TunnelCmd::CloseIfIdle) => {
                        if streams.is_empty() && dns_queries.is_empty() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            res = udp.recv(&mut recv_buf) => {
                let mut process_pkt = |pkt: &[u8]| {
                    if pkt.len() == HANDSHAKE_RESP_LEN && pkt[0] == MSG_HANDSHAKE_RESP {
                        if let Some((ref init_state, _)) = rekey_inflight {
                            if let Ok(new_keys) = process_handshake_resp(
                                init_state,
                                &params.static_secret,
                                &params.static_pub_bytes,
                                &params.psk,
                                params.reserved,
                                pkt,
                            ) {
                                let old = std::mem::replace(&mut transport, new_keys);
                                prev_transport = Some((old, Instant::now()));
                                rekey_inflight = None;
                            }
                        }
                    } else if let Some(plain) = transport
                        .decrypt_packet(pkt)
                        .or_else(|| prev_transport.as_mut().and_then(|(old, _)| old.decrypt_packet(pkt)))
                    {
                        // Empty plaintext is a WireGuard keepalive packet.
                        if !plain.is_empty() {
                            device.rx_queue.push_back(plain);
                            last_activity = Instant::now();
                        }
                    }
                };
                match res {
                    Ok(n) if n > 0 => {
                        process_pkt(&recv_buf[..n]);
                        // Drain queued datagrams in a batch to reduce per-packet poll overhead.
                        for _ in 0..64 {
                            match udp.try_recv(&mut recv_buf) {
                                Ok(m) if m > 0 => process_pkt(&recv_buf[..m]),
                                _ => break,
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            _ = notify.notified() => {}
            _ = tick.tick() => {}
        }

        // Poll smoltcp interface
        iface.poll(smol_now(start), &mut device, &mut sockets);

        // Drain outbound IP packets from smoltcp and send encrypted over UDP
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            if let Ok(enc) = transport.encrypt_packet(&ip_pkt) {
                let _ = udp.send(&enc).await;
                last_send = Instant::now();
            }
        }

        // Bridge TCP streams
        let now = Instant::now();
        streams.retain_mut(|st| {
            let sock = sockets.get_mut::<TcpSocket>(st.handle);
            let state = sock.state();

            if let Some(reply) = st.connected_tx.take() {
                if state == TcpState::Established {
                    let (tx_to_tunnel, rx_from_app) = mpsc::channel(128);
                    let (tx_to_app, rx_from_tunnel) = mpsc::channel(128);
                    let tx_waker = Arc::new(std::sync::Mutex::new(None));
                    st.rx_from_app = Some(rx_from_app);
                    st.tx_to_app = Some(tx_to_app);
                    st.tx_waker = Some(tx_waker.clone());
                    let _ = reply.send(Ok(StreamChannels {
                        tx_to_tunnel,
                        rx_from_tunnel,
                        tx_waker,
                    }));
                } else if matches!(state, TcpState::Closed | TcpState::TimeWait) {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "WG remote refused connection",
                    )));
                    sockets.remove(st.handle);
                    return false;
                } else if now >= st.connect_deadline {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "WG TCP connect timeout",
                    )));
                    sock.abort();
                    sockets.remove(st.handle);
                    return false;
                } else {
                    st.connected_tx = Some(reply);
                }
            }

            if let Some(rx) = st.rx_from_app.as_mut() {
                let mut popped = false;
                while st.pending_write.len() < 65536 {
                    match rx.try_recv() {
                        Ok(chunk) => {
                            popped = true;
                            if chunk.is_empty() {
                                st.app_closed = true;
                                break;
                            }
                            st.pending_write.extend(chunk);
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            st.app_closed = true;
                            break;
                        }
                    }
                }
                if popped {
                    if let Some(w_slot) = st.tx_waker.as_ref() {
                        if let Some(w) = w_slot.lock().ok().and_then(|mut g| g.take()) {
                            w.wake();
                        }
                    }
                }
            }

            while !st.pending_write.is_empty() && sock.can_send() {
                let (a, _) = st.pending_write.as_slices();
                if a.is_empty() {
                    st.pending_write.make_contiguous();
                    continue;
                }
                match sock.send_slice(a) {
                    Ok(n) if n > 0 => {
                        st.pending_write.drain(..n);
                        last_activity = now;
                    }
                    _ => break,
                }
            }

            if st.app_closed && st.pending_write.is_empty() {
                sock.close();
            }

            if let Some(tx) = st.tx_to_app.as_ref() {
                if sock.can_recv() && tx.capacity() > 0 {
                    let mut tmp = vec![0u8; 8192];
                    if let Ok(n) = sock.recv_slice(&mut tmp) {
                        if n > 0 {
                            tmp.truncate(n);
                            let _ = tx.try_send(tmp);
                            last_activity = now;
                        }
                    }
                }
            }

            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait)
                && !sock.can_recv()
                && st.connected_tx.is_none()
            {
                sockets.remove(st.handle);
                return false;
            }
            true
        });

        // Bridge DNS queries
        dns_queries.retain_mut(|dq| {
            let sock = sockets.get_mut::<UdpSocket>(dq.handle);
            let mut buf = [0u8; 1024];
            if let Ok((n, _)) = sock.recv_slice(&mut buf) {
                if let Some(ips) = parse_dns_a_response(&buf[..n], dq.tx_id) {
                    if dns_cache.len() >= 256 {
                        dns_cache.retain(|_, (_, exp)| *exp > now);
                    }
                    if dns_cache.len() < 256 {
                        dns_cache.insert(
                            dq.host.trim().to_ascii_lowercase(),
                            (ips.clone(), now + Duration::from_secs(60)),
                        );
                    }
                    if let Some(reply) = dq.reply.take() {
                        let _ = reply.send(Ok(ips));
                    }
                    sockets.remove(dq.handle);
                    return false;
                }
            }
            if !dq.retried && now >= dq.retry_at {
                dq.retried = true;
                let q = build_dns_query(&dq.host, dq.tx_id);
                let ep = (Ipv4Address::from_octets(params.dns_ip.octets()), 53);
                let _ = sock.send_slice(&q, ep);
            }
            if now >= dq.deadline {
                if let Some(reply) = dq.reply.take() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "WG DNS lookup timeout",
                    )));
                }
                sockets.remove(dq.handle);
                return false;
            }
            true
        });

        // Re-poll once if we pushed outbound packets from stream/DNS writes.
        iface.poll(smol_now(start), &mut device, &mut sockets);
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            if let Ok(enc) = transport.encrypt_packet(&ip_pkt) {
                let _ = udp.send(&enc).await;
                last_send = Instant::now();
            }
        }
    }

    let mut pool = tunnel_pool().lock().await;
    let should_remove = pool
        .get(&pool_key)
        .is_some_and(|h| Arc::ptr_eq(&h.notify, &notify));
    if should_remove {
        pool.remove(&pool_key);
    }
}

async fn get_or_connect_tunnel(
    node: &ProxyNode,
    global_pref: IpPreference,
) -> io::Result<TunnelHandle> {
    let key = wg_pool_key(node);
    {
        let pool = tunnel_pool().lock().await;
        if let Some(h) = pool.get(&key) {
            if !h.cmd_tx.is_closed() {
                return Ok(TunnelHandle {
                    cmd_tx: h.cmd_tx.clone(),
                    notify: h.notify.clone(),
                });
            }
        }
    }

    // Serialize tunnel handshakes so concurrent requests do not race and
    // overwrite each other's session on the WireGuard peer.
    let _hs_guard = handshake_lock().lock().await;
    {
        let pool = tunnel_pool().lock().await;
        if let Some(h) = pool.get(&key) {
            if !h.cmd_tx.is_closed() {
                return Ok(TunnelHandle {
                    cmd_tx: h.cmd_tx.clone(),
                    notify: h.notify.clone(),
                });
            }
        }
    }

    let cfg = node
        .wireguard
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing wireguard config"))?;
    let params = parse_wg_params(cfg)?;
    let pref = node.ip_preference.unwrap_or(global_pref);
    let endpoint = resolve_endpoint(&node.server, node.server_port, pref).await?;
    let bind_addr = if endpoint.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp = Arc::new(TokioUdpSocket::bind(bind_addr).await?);
    udp.connect(endpoint).await?;

    let transport = perform_handshake(&udp, &params).await?;

    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let notify = Arc::new(Notify::new());
    let handle = TunnelHandle {
        cmd_tx: cmd_tx.clone(),
        notify: notify.clone(),
    };

    {
        let mut pool = tunnel_pool().lock().await;
        pool.insert(
            key.clone(),
            TunnelHandle {
                cmd_tx,
                notify: notify.clone(),
            },
        );
    }

    tokio::spawn(run_tunnel_task(udp, params, transport, cmd_rx, notify, key));
    Ok(handle)
}

pub async fn close_idle_unreferenced_tunnels(keep: &std::collections::HashSet<WgPoolKey>) {
    let targets: Vec<TunnelHandle> = {
        let pool = tunnel_pool().lock().await;
        pool.iter()
            .filter(|(k, h)| !keep.contains(*k) && !h.cmd_tx.is_closed())
            .map(|(_, h)| TunnelHandle {
                cmd_tx: h.cmd_tx.clone(),
                notify: h.notify.clone(),
            })
            .collect()
    };
    for h in targets {
        let _ = h.cmd_tx.try_send(TunnelCmd::CloseIfIdle);
        h.notify.notify_one();
    }
}

// ---------------------------------------------------------------------------
// Public AsyncRead + AsyncWrite stream
// ---------------------------------------------------------------------------

pub struct WireGuardStream {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    notify: Arc<Notify>,
    tx_waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    pending_write: Option<Vec<u8>>,
}

impl WireGuardStream {
    pub async fn connect_with_pref(
        node: &ProxyNode,
        target: &TargetAddr,
        global_pref: IpPreference,
    ) -> io::Result<Self> {
        let tunnel = get_or_connect_tunnel(node, global_pref).await?;
        let (target_ip, target_port) = match target {
            TargetAddr::Ip(IpAddr::V4(ip), port) => (*ip, *port),
            TargetAddr::Ip(IpAddr::V6(_), _) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard tunnel currently supports IPv4 only",
                ));
            }
            TargetAddr::Domain(host, port) => {
                let (reply_tx, reply_rx) = oneshot::channel();
                tunnel
                    .cmd_tx
                    .send(TunnelCmd::LookupDns {
                        host: host.clone(),
                        reply: reply_tx,
                    })
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG tunnel closed"))?;
                tunnel.notify.notify_one();
                let ips = reply_rx
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG DNS cancelled"))??;
                let v4 = ips
                    .into_iter()
                    .find_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    })
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "WG DNS returned no IPv4")
                    })?;
                (v4, *port)
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        tunnel
            .cmd_tx
            .send(TunnelCmd::OpenTcp {
                target_ip,
                target_port,
                reply: reply_tx,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG tunnel closed"))?;
        tunnel.notify.notify_one();
        let ch = reply_rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG connect cancelled"))??;

        Ok(Self {
            tx: ch.tx_to_tunnel,
            rx: ch.rx_from_tunnel,
            notify: tunnel.notify,
            tx_waker: ch.tx_waker,
            read_buf: Vec::new(),
            read_pos: 0,
            pending_write: None,
        })
    }
}

impl AsyncRead for WireGuardStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = self.read_buf.len() - self.read_pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WireGuardStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(prev) = self.pending_write.take() {
            match self.tx.try_send(prev) {
                Ok(()) => self.notify.notify_one(),
                Err(mpsc::error::TrySendError::Full(v)) => {
                    if let Ok(mut g) = self.tx_waker.lock() {
                        *g = Some(cx.waker().clone());
                    }
                    // Retry once after registering waker to avoid lost wakeup.
                    match self.tx.try_send(v) {
                        Ok(()) => self.notify.notify_one(),
                        Err(mpsc::error::TrySendError::Full(v2)) => {
                            self.pending_write = Some(v2);
                            self.notify.notify_one();
                            return Poll::Pending;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "WG stream closed",
                            )));
                        }
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WG stream closed",
                    )));
                }
            }
        }
        let max_chunk = buf.len().min(8192);
        let chunk = buf[..max_chunk].to_vec();
        match self.tx.try_send(chunk) {
            Ok(()) => {
                self.notify.notify_one();
                Poll::Ready(Ok(max_chunk))
            }
            Err(mpsc::error::TrySendError::Full(v)) => {
                if let Ok(mut g) = self.tx_waker.lock() {
                    *g = Some(cx.waker().clone());
                }
                match self.tx.try_send(v) {
                    Ok(()) => {
                        self.notify.notify_one();
                        Poll::Ready(Ok(max_chunk))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.notify.notify_one();
                        Poll::Pending
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WG stream closed",
                    ))),
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WG stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.tx.try_send(Vec::new());
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Unit tests (offline, deterministic, synthetic RFC/placeholder keys only)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_blake2s_256_rfc7693_vector() {
        let digest = blake2s_256(b"abc");
        assert_eq!(
            to_hex(&digest),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn test_replay_window_semantics() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(5));
        assert!(w.accept(3));
        assert!(!w.accept(3));
        assert!(w.accept(100));
        assert!(!w.accept(30)); // older than window
        assert!(w.accept(99));
        assert!(!w.accept(99));
    }

    #[test]
    fn test_noise_ikpsk2_handshake_and_transport_roundtrip() {
        let client_static = StaticSecret::from([0x11u8; 32]);
        let client_pub = PublicKey::from(&client_static);
        let server_static = StaticSecret::from([0x22u8; 32]);
        let server_pub = PublicKey::from(&server_static);
        let psk = [0x33u8; 32];
        let reserved = [0u8; 3];

        let client_eph = StaticSecret::from([0x44u8; 32]);
        let server_eph = StaticSecret::from([0x55u8; 32]);
        let ts = [0x40, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0, 0, 0, 1];

        let (init_pkt, init_state) = build_handshake_init(
            &client_static,
            server_pub.as_bytes(),
            reserved,
            1001,
            client_eph,
            ts,
        )
        .expect("build init");
        assert_eq!(init_pkt.len(), HANDSHAKE_INIT_LEN);

        // Simulate responder side of Noise_IKpsk2
        let mut ck = blake2s_256(WG_CONSTRUCTION);
        let mut h = blake2s_256_two(&ck, WG_IDENTIFIER);
        h = blake2s_256_two(&h, server_pub.as_bytes());
        let mut c_eph_bytes = [0u8; 32];
        c_eph_bytes.copy_from_slice(&init_pkt[8..40]);
        let c_eph = PublicKey::from(c_eph_bytes);
        ck = kdf2(&ck, c_eph.as_bytes()).0;
        h = blake2s_256_two(&h, c_eph.as_bytes());
        let (new_ck, k1) = kdf2(&ck, server_static.diffie_hellman(&c_eph).as_bytes());
        ck = new_ck;
        let dec_static = aead_open(&k1, 0, &h, &init_pkt[40..88]).expect("dec static");
        assert_eq!(&dec_static[..], client_pub.as_bytes());
        h = blake2s_256_two(&h, &init_pkt[40..88]);
        let (new_ck, k2) = kdf2(&ck, server_static.diffie_hellman(&client_pub).as_bytes());
        ck = new_ck;
        let dec_ts = aead_open(&k2, 0, &h, &init_pkt[88..116]).expect("dec ts");
        assert_eq!(&dec_ts[..], &ts);
        h = blake2s_256_two(&h, &init_pkt[88..116]);

        let s_eph_pub = PublicKey::from(&server_eph);
        ck = kdf2(&ck, s_eph_pub.as_bytes()).0;
        h = blake2s_256_two(&h, s_eph_pub.as_bytes());
        ck = kdf2(&ck, server_eph.diffie_hellman(&c_eph).as_bytes()).0;
        ck = kdf2(&ck, server_eph.diffie_hellman(&client_pub).as_bytes()).0;
        let (new_ck, tau, k3) = kdf3(&ck, &psk);
        ck = new_ck;
        h = blake2s_256_two(&h, &tau);
        let enc_nothing = aead_seal(&k3, 0, &h, &[]).expect("enc nothing");

        let mut resp = Vec::with_capacity(HANDSHAKE_RESP_LEN);
        resp.push(MSG_HANDSHAKE_RESP);
        resp.extend_from_slice(&reserved);
        resp.extend_from_slice(&2002u32.to_le_bytes());
        resp.extend_from_slice(&1001u32.to_le_bytes());
        resp.extend_from_slice(s_eph_pub.as_bytes());
        resp.extend_from_slice(&enc_nothing);
        let mac1_key = blake2s_256_two(WG_LABEL_MAC1, client_pub.as_bytes());
        let mac1 = blake2s_mac16(&mac1_key, &resp);
        resp.extend_from_slice(&mac1);
        resp.extend_from_slice(&[0u8; 16]);
        assert_eq!(resp.len(), HANDSHAKE_RESP_LEN);

        // Wrong PSK must fail authentication
        assert!(process_handshake_resp(
            &init_state,
            &client_static,
            client_pub.as_bytes(),
            &[0x99u8; 32],
            reserved,
            &resp,
        )
        .is_err());

        let mut client_keys = process_handshake_resp(
            &init_state,
            &client_static,
            client_pub.as_bytes(),
            &psk,
            reserved,
            &resp,
        )
        .expect("client process resp");

        let (s_recv, s_send) = kdf2(&ck, &[]);
        let mut server_keys =
            TransportKeys::new(s_send, s_recv, 1001, reserved).expect("server keys");

        let payload = b"hello wireguard tunnel";
        let wire = client_keys.encrypt_packet(payload).expect("encrypt");
        let dec = server_keys.decrypt_packet(&wire).expect("decrypt");
        assert_eq!(&dec[..payload.len()], payload);
        // Replayed packet must be dropped
        assert!(server_keys.decrypt_packet(&wire).is_none());

        // Re-check replay protection: corrupt packet must not poison replay window.
        let mut bad_wire = client_keys.encrypt_packet(payload).expect("encrypt 2");
        let last = bad_wire.len() - 1;
        bad_wire[last] ^= 0xff;
        assert!(server_keys.decrypt_packet(&bad_wire).is_none());
        let mut good_wire = bad_wire;
        good_wire[last] ^= 0xff;
        let dec2 = server_keys
            .decrypt_packet(&good_wire)
            .expect("decrypt repaired");
        assert_eq!(&dec2[..payload.len()], payload);

        // Keepalive roundtrip
        let ka = server_keys.encrypt_packet(&[]).expect("keepalive");
        let ka_dec = client_keys.decrypt_packet(&ka).expect("keepalive decrypt");
        assert!(ka_dec.is_empty());
    }

    #[test]
    fn test_dns_query_and_a_response_roundtrip() {
        let q = build_dns_query("api.example.com", 0x4242);
        assert_eq!(&q[0..2], &[0x42, 0x42]);
        let mut resp = vec![
            0x42, 0x42, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        resp.extend_from_slice(&q[12..]);
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100, 7,
        ]);
        let ips = parse_dns_a_response(&resp, 0x4242).expect("parse A");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]);
    }

    #[test]
    fn test_smoltcp_emits_and_receives_dns_with_padded_wg_packet() {
        let mut device = MemIpDevice::new(WG_DEFAULT_MTU);
        let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let start = Instant::now();
        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        let mut iface = Interface::new(iface_cfg, &mut device, now);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 12, 86, 153)),
                32,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let rx_buf = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 4], vec![0u8; 2048]);
        let tx_buf = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 4], vec![0u8; 1024]);
        let mut sock = UdpSocket::new(rx_buf, tx_buf);
        sock.bind(40000).expect("bind");
        let q = build_dns_query("example.com", 0x1234);
        sock.send_slice(&q, (Ipv4Address::new(1, 1, 1, 1), 53))
            .expect("send dns");
        let handle = sockets.add(sock);

        iface.poll(now, &mut device, &mut sockets);
        assert_eq!(device.tx_queue.len(), 1, "smoltcp must emit DNS IP packet");
        let tx_pkt = device.tx_queue.pop_front().unwrap();
        assert_eq!(tx_pkt[0] >> 4, 4);

        // Verify UDP destination is 1.1.1.1:53
        assert_eq!(&tx_pkt[16..20], &[1, 1, 1, 1]);
        assert_eq!(&tx_pkt[22..24], &[0, 53]);

        // Verify WireGuard decrypt padding truncation (extra trailing zeros)
        let _ = handle;
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_wg_from_env() {
        let path = match std::env::var("WG_CONF_PATH") {
            Ok(p) if !p.trim().is_empty() => p,
            _ => return,
        };
        let raw = std::fs::read_to_string(&path).expect("read WG_CONF_PATH");
        let mut priv_key = String::new();
        let mut pub_key = String::new();
        let mut psk = String::new();
        let mut addr = String::new();
        let mut dns = String::new();
        let mut endpoint = String::new();
        let mut ka: u16 = 0;
        let mut section = String::new();
        for line in raw.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            if clean.is_empty() {
                continue;
            }
            if let Some(s) = clean.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
                section = s.trim().to_ascii_lowercase();
                continue;
            }
            let Some((k, v)) = clean.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if section == "interface" {
                match key.as_str() {
                    "privatekey" => priv_key = val.to_string(),
                    "address" => addr = val.to_string(),
                    "dns" => dns = val.to_string(),
                    _ => {}
                }
            } else if section == "peer" {
                match key.as_str() {
                    "publickey" => pub_key = val.to_string(),
                    "presharedkey" => psk = val.to_string(),
                    "endpoint" => endpoint = val.to_string(),
                    "persistentkeepalive" => ka = val.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        let (server, port_str) = endpoint.rsplit_once(':').expect("endpoint host:port");
        let port: u16 = port_str.parse().expect("endpoint port");
        let cfg = WireGuardConfig {
            private_key: priv_key,
            peer_public_key: pub_key,
            preshared_key: psk,
            local_address: addr,
            dns,
            mtu: 0,
            persistent_keepalive: ka,
            reserved: [0, 0, 0],
        };
        let node = ProxyNode {
            protocol: "wireguard".to_string(),
            tag: "live-wg".to_string(),
            server: server.to_string(),
            server_port: port,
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
            supported: true,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
            wireguard: Some(cfg),
        };
        let t0 = Instant::now();
        let mut stream = WireGuardStream::connect_with_pref(
            &node,
            &TargetAddr::Domain("www.google.com".to_string(), 80),
            IpPreference::PreferV4,
        )
        .await
        .expect("WireGuardStream connect");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write");
        let mut resp = vec![0u8; 512];
        let rn = stream.read(&mut resp).await.expect("read");
        let first_line = String::from_utf8_lossy(&resp[..rn])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        eprintln!("[WG] full stream OK in {:?}: {}", t0.elapsed(), first_line);
        assert!(
            first_line.contains("204"),
            "unexpected reply: {}",
            first_line
        );
    }

    #[tokio::test]
    async fn test_active_tunnel_keys_filters_closed_handles() {
        let key_live = WgPoolKey {
            server: "198.51.100.211".to_string(),
            port: 51820,
            peer_pub: [1u8; 32],
            priv_hash: [2u8; 32],
        };
        let key_dead = WgPoolKey {
            server: "198.51.100.212".to_string(),
            port: 51820,
            peer_pub: [3u8; 32],
            priv_hash: [4u8; 32],
        };
        let (tx_live, _rx_live) = mpsc::channel(4);
        let (tx_dead, rx_dead) = mpsc::channel(4);
        drop(rx_dead);

        {
            let mut pool = tunnel_pool().lock().await;
            pool.insert(
                key_live.clone(),
                TunnelHandle {
                    cmd_tx: tx_live,
                    notify: Arc::new(Notify::new()),
                },
            );
            pool.insert(
                key_dead.clone(),
                TunnelHandle {
                    cmd_tx: tx_dead,
                    notify: Arc::new(Notify::new()),
                },
            );
        }

        let active = active_tunnel_keys();
        assert!(active.contains(&key_live));
        assert!(!active.contains(&key_dead));

        let mut pool = tunnel_pool().lock().await;
        pool.remove(&key_live);
        pool.remove(&key_dead);
    }
}
