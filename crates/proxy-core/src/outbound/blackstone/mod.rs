use std::{
    collections::HashMap,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use aws_lc_rs::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    cipher::{AES_128, AES_256, EncryptingKey, UnboundCipherKey},
    hmac,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use flate2::read::GzDecoder;
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex as SyncMutex;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    sync::Mutex as AsyncMutex,
};
use tokio_rustls::TlsConnector;

use crate::{
    addr::{HostName, TargetAddr, UOT_V2_MAGIC_ADDR},
    crypto::tls::build_tls_client_config,
    dns::FakeIpDnsEngine,
    outbound::{
        BoxedStream, OutboundHandler, OutboundUdpSession, ss::ShadowsocksOutbound,
    },
    platform::socket_protect::{
        protected_tcp_connect_host_with_dns, protected_udp_bind, resolve_protected_host_addrs,
    },
};

const XHTTP_PRIV_KEY: &[u8] = b"NiKNssxJcXp7Mh4yjjFGdrcFoC66wcVu5j1LgBevGCm8utV4qg089xdb20tAKu";
const XHTTP_PUB_KEY: &[u8] = b"jMJaXZXGc1CbTri1UnRdvJ3izp8f0jGhXGr2jjr9nMkBKUZDoh3Avoijc4jQUw";
const XHTTP_API_HOST: &str = "g.just4test.xyz";
const XHTTP_API_CDN_HOST: &str = "cdn.heysocks.life";
const XHTTP_API_IP: &str = "104.21.41.69";
const XHTTP_MAX_API_RESPONSE_BYTES: usize = 8 << 20;
const XHTTP_MAX_PLAINTEXT_BYTES: usize = 16 << 20;
const BLACKSTONE_TOKEN_SALT: &[u8] = b"do not hack this protocol please";
const VMESS_AEAD_KDF_SALT: &[u8] = b"VMess AEAD KDF";
const INIT_CACHE_TTL: Duration = Duration::from_secs(3600);
const INIT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct BlackstoneOutboundConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub node_id: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub cipher: Option<String>,
    pub udp: bool,
    pub extra_ca_der: Vec<CertificateDer<'static>>,
}

#[derive(Clone)]
enum AesCtrKey {
    Aes128([u8; 16]),
    Aes256([u8; 32]),
}

impl AesCtrKey {
    fn from_cipher_and_pass(cipher_name: &str, pass: &[u8]) -> io::Result<Self> {
        let upper = cipher_name.trim().to_ascii_uppercase();
        let key_size = match upper.as_str() {
            "" | "AES-128-CTR" => 16,
            "AES-256-CTR" => 32,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("blackstone: unsupported cipher '{other}'"),
                ));
            }
        };
        let mut key = Vec::with_capacity(key_size + 16);
        let mut last: Option<[u8; 16]> = None;
        while key.len() < key_size {
            let mut h = Md5::new();
            if let Some(prev) = &last {
                Md5Digest::update(&mut h, prev);
            }
            Md5Digest::update(&mut h, pass);
            let sum: [u8; 16] = h.finalize().into();
            last = Some(sum);
            key.extend_from_slice(&sum);
        }
        if key_size == 16 {
            let mut k = [0u8; 16];
            k.copy_from_slice(&key[..16]);
            Ok(Self::Aes128(k))
        } else {
            let mut k = [0u8; 32];
            k.copy_from_slice(&key[..32]);
            Ok(Self::Aes256(k))
        }
    }

    fn new_stream(&self, iv: [u8; 16]) -> io::Result<AesCtrStream> {
        let unbound = match self {
            Self::Aes128(k) => UnboundCipherKey::new(&AES_128, k),
            Self::Aes256(k) => UnboundCipherKey::new(&AES_256, k),
        }
        .map_err(|_| io::Error::other("blackstone: AES key init failed"))?;
        let ecb = EncryptingKey::ecb(unbound)
            .map_err(|_| io::Error::other("blackstone: AES-ECB init failed"))?;
        Ok(AesCtrStream {
            ecb,
            counter: iv,
            keystream: [0u8; 16],
            offset: 16,
        })
    }
}

struct AesCtrStream {
    ecb: EncryptingKey,
    counter: [u8; 16],
    keystream: [u8; 16],
    offset: usize,
}

impl AesCtrStream {
    fn next_block(&mut self) -> io::Result<()> {
        self.keystream = self.counter;
        self.ecb
            .encrypt(&mut self.keystream)
            .map_err(|_| io::Error::other("blackstone: AES-ECB encrypt failed"))?;
        for b in self.counter.iter_mut().rev() {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
        self.offset = 0;
        Ok(())
    }

    fn apply_keystream(&mut self, data: &mut [u8]) -> io::Result<()> {
        for byte in data.iter_mut() {
            if self.offset >= 16 {
                self.next_block()?;
            }
            *byte ^= self.keystream[self.offset];
            self.offset += 1;
        }
        Ok(())
    }
}

struct BlackstoneClientState {
    key: AesCtrKey,
    token: [u8; 16],
    tcp_fake: Vec<u8>,
    udp_fake: Vec<u8>,
    auth: SyncMutex<Vec<u8>>,
}

impl BlackstoneClientState {
    fn new(password: &str, cipher: &str, tcp_fake_hex: &str, udp_fake_hex: &str) -> io::Result<Self> {
        let (pass_str, auth_hex) = password
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "blackstone: password requires auth hex"))?;
        if auth_hex.len() > 512 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: auth blob too large"));
        }
        let auth = hex::decode(auth_hex)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "blackstone: malformed auth hex"))?;
        let tcp_fake = hex::decode(tcp_fake_hex)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "blackstone: invalid TCP fake prefix"))?;
        if tcp_fake.len() > 128 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: TCP fake prefix > 128 bytes"));
        }
        let udp_fake = hex::decode(udp_fake_hex)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "blackstone: invalid UDP fake prefix"))?;
        if udp_fake.len() > 128 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: UDP fake prefix > 128 bytes"));
        }
        let key = AesCtrKey::from_cipher_and_pass(cipher, pass_str.as_bytes())?;
        let mut th = Md5::new();
        Md5Digest::update(&mut th, pass_str.as_bytes());
        Md5Digest::update(&mut th, BLACKSTONE_TOKEN_SALT);
        let token: [u8; 16] = th.finalize().into();
        Ok(Self {
            key,
            token,
            tcp_fake,
            udp_fake,
            auth: SyncMutex::new(auth),
        })
    }

    fn snapshot_auth(&self) -> Vec<u8> {
        self.auth.lock().clone()
    }

    fn publish_auth(&self, next: &[u8]) {
        *self.auth.lock() = next.to_vec();
    }

    fn build_uplink(&self, auth: &[u8], prefix: &[u8]) -> io::Result<(Vec<u8>, AesCtrStream)> {
        let mut header = vec![0u8; 161 + auth.len()];
        header[..prefix.len()].copy_from_slice(prefix);
        if prefix.len() < 128 {
            rand::rng().fill_bytes(&mut header[prefix.len()..128]);
        }
        header[128..144].copy_from_slice(&self.token);
        header[144..144 + auth.len()].copy_from_slice(auth);
        let offset = 144 + auth.len();
        header[offset] = 16;
        let mut iv = [0u8; 16];
        rand::rng().fill_bytes(&mut iv);
        header[offset + 1..].copy_from_slice(&iv);
        let stream = self.key.new_stream(iv)?;
        Ok((header, stream))
    }

    fn parse_downlink_header(&self, fixed145: &[u8; 145], rest_reader: impl FnOnce(usize) -> io::Result<Vec<u8>>) -> io::Result<(AesCtrStream, Vec<u8>)> {
        // Constant-time compare token at [128..144]
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= fixed145[128 + i] ^ self.token[i];
        }
        if diff != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: token mismatch"));
        }
        let auth_len = fixed145[144] as usize;
        let tail = rest_reader(auth_len + 17)?;
        let mut auth = Vec::with_capacity(1 + auth_len);
        auth.push(fixed145[144]);
        auth.extend_from_slice(&tail[..auth_len]);
        if tail[auth_len] != 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: invalid IV length"));
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&tail[auth_len + 1..auth_len + 17]);
        let stream = self.key.new_stream(iv)?;
        Ok((stream, auth))
    }
}

fn encode_socks_addr(target: &TargetAddr, uot: bool) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    match &target.host {
        HostName::Ip(IpAddr::V4(v4)) => {
            out.push(if uot { 0 } else { 1 });
            out.extend_from_slice(&v4.octets());
        }
        HostName::Ip(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                out.push(if uot { 0 } else { 1 });
                out.extend_from_slice(&v4.octets());
            } else {
                out.push(if uot { 1 } else { 4 });
                out.extend_from_slice(&v6.octets());
            }
        }
        HostName::Domain(domain) => {
            if domain.is_empty() || domain.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: invalid domain length"));
            }
            out.push(if uot { 2 } else { 3 });
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

fn decode_socks_addr(buf: &[u8], uot: bool) -> io::Result<(TargetAddr, usize)> {
    if buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: empty address"));
    }
    let atyp = buf[0];
    let (is_v4, is_v6, is_domain) = if uot {
        (atyp == 0, atyp == 1, atyp == 2)
    } else {
        (atyp == 1, atyp == 4, atyp == 3)
    };
    if is_v4 {
        if buf.len() < 7 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: short ipv4 addr"));
        }
        let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
        let port = u16::from_be_bytes([buf[5], buf[6]]);
        Ok((TargetAddr::new_ip(IpAddr::V4(ip), port), 7))
    } else if is_v6 {
        if buf.len() < 19 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: short ipv6 addr"));
        }
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&buf[1..17]);
        let ip = Ipv6Addr::from(octets);
        let port = u16::from_be_bytes([buf[17], buf[18]]);
        Ok((TargetAddr::new_ip(IpAddr::V6(ip), port), 19))
    } else if is_domain {
        if buf.len() < 2 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: short domain len"));
        }
        let dlen = buf[1] as usize;
        if buf.len() < 2 + dlen + 2 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: short domain addr"));
        }
        let domain = String::from_utf8(buf[2..2 + dlen].to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blackstone: invalid domain utf8"))?;
        let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
        Ok((TargetAddr { host: HostName::Domain(domain), port }, 4 + dlen))
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, format!("blackstone: unknown atyp {atyp}")))
    }
}

struct BlackstoneStream {
    inner: BoxedStream,
    client: Arc<BlackstoneClientState>,
    writer: Option<AesCtrStream>,
    reader: Option<AesCtrStream>,
    downlink_buf: Vec<u8>,
    pending_write: Vec<u8>,
    pending_write_pos: usize,
    pending_plain_len: usize,
}

impl BlackstoneStream {
    async fn connect(
        server: &str,
        port: u16,
        dns: Option<&FakeIpDnsEngine>,
        client: Arc<BlackstoneClientState>,
        destination: &TargetAddr,
    ) -> io::Result<Self> {
        let mut tcp = protected_tcp_connect_host_with_dns(server, port, dns).await?;
        let _ = tcp.set_nodelay(true);
        let auth = client.snapshot_auth();
        let (mut header, mut writer) = client.build_uplink(&auth, &client.tcp_fake)?;
        let mut dest_bytes = encode_socks_addr(destination, false)?;
        writer.apply_keystream(&mut dest_bytes)?;
        header.extend_from_slice(&dest_bytes);
        tcp.write_all(&header).await?;
        Ok(Self {
            inner: Box::new(tcp),
            client,
            writer: Some(writer),
            reader: None,
            downlink_buf: Vec::new(),
            pending_write: Vec::new(),
            pending_write_pos: 0,
            pending_plain_len: 0,
        })
    }
}

impl AsyncRead for BlackstoneStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if let Some(reader) = &mut this.reader {
                let before = buf.filled().len();
                let res = Pin::new(&mut this.inner).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = &res {
                    let filled = buf.filled_mut();
                    if filled.len() > before {
                        reader.apply_keystream(&mut filled[before..])?;
                    }
                }
                return res;
            }

            // Need to read downlink header first: 145 bytes fixed, then auth_len + 17 bytes.
            let mut tmp = [0u8; 512];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = tmp_buf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "blackstone: EOF before downlink header",
                        )));
                    }
                    this.downlink_buf.extend_from_slice(tmp_buf.filled());
                    if this.downlink_buf.len() < 145 {
                        continue;
                    }
                    let auth_len = this.downlink_buf[144] as usize;
                    let total_hdr = 145 + auth_len + 17;
                    if this.downlink_buf.len() < total_hdr {
                        continue;
                    }
                    let mut fixed145 = [0u8; 145];
                    fixed145.copy_from_slice(&this.downlink_buf[..145]);
                    let tail = this.downlink_buf[145..total_hdr].to_vec();
                    let (mut stream, auth) = this
                        .client
                        .parse_downlink_header(&fixed145, |_| Ok(tail))?;
                    this.client.publish_auth(&auth);

                    let leftover = this.downlink_buf.split_off(total_hdr);
                    this.downlink_buf.clear();
                    this.reader = Some(stream);
                    if !leftover.is_empty() {
                        let mut dec = leftover;
                        this.reader.as_mut().unwrap().apply_keystream(&mut dec)?;
                        let take = dec.len().min(buf.remaining());
                        buf.put_slice(&dec[..take]);
                        if take < dec.len() {
                            // Rare edge case: buffer smaller than leftover header read; store back?
                            // In practice ReadBuf is 4KiB-64KiB and tmp is 512B so take == dec.len().
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "blackstone: read buffer too small for initial payload",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for BlackstoneStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.pending_write.is_empty() {
            while this.pending_write_pos < this.pending_write.len() {
                match Pin::new(&mut this.inner)
                    .poll_write(cx, &this.pending_write[this.pending_write_pos..])
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "blackstone: write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.pending_write_pos += n,
                }
            }
            let done = this.pending_plain_len;
            this.pending_write.clear();
            this.pending_write_pos = 0;
            this.pending_plain_len = 0;
            return Poll::Ready(Ok(done));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(writer) = &mut this.writer else {
            return Poll::Ready(Err(io::Error::other("blackstone: missing uplink writer")));
        };
        let mut encrypted = buf.to_vec();
        writer.apply_keystream(&mut encrypted)?;
        let mut written = 0usize;
        while written < encrypted.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &encrypted[written..]) {
                Poll::Pending => {
                    this.pending_write = encrypted;
                    this.pending_write_pos = written;
                    this.pending_plain_len = buf.len();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "blackstone: write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => written += n,
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct BlackstoneUotSession {
    stream: AsyncMutex<BlackstoneStream>,
    initial_addr: Vec<u8>,
    first_sent: SyncMutex<bool>,
    uot_version: u8,
}

#[async_trait]
impl OutboundUdpSession for BlackstoneUotSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> io::Result<()> {
        if payload.len() > 65535 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: UOT payload too large"));
        }
        let addr_bytes = encode_socks_addr(target, true)?;
        let mut frame = Vec::with_capacity(1 + self.initial_addr.len() + addr_bytes.len() + 2 + payload.len());
        {
            let mut first = self.first_sent.lock();
            if !*first && self.uot_version != 1 {
                frame.push(0);
                frame.extend_from_slice(&self.initial_addr);
                *first = true;
            }
        }
        frame.extend_from_slice(&addr_bytes);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let mut s = self.stream.lock().await;
        s.write_all(&frame).await
    }

    async fn recv_from(&self) -> io::Result<(Vec<u8>, TargetAddr)> {
        let mut s = self.stream.lock().await;
        let mut atyp = [0u8; 1];
        s.read_exact(&mut atyp).await?;
        let target = match atyp[0] {
            0 => {
                let mut buf = [0u8; 6];
                s.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                TargetAddr::new_ip(IpAddr::V4(ip), port)
            }
            1 => {
                let mut buf = [0u8; 18];
                s.read_exact(&mut buf).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                TargetAddr::new_ip(IpAddr::V6(ip), port)
            }
            2 => {
                let mut dlen = [0u8; 1];
                s.read_exact(&mut dlen).await?;
                let len = dlen[0] as usize;
                let mut buf = vec![0u8; len + 2];
                s.read_exact(&mut buf).await?;
                let domain = String::from_utf8(buf[..len].to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blackstone: invalid UOT domain"))?;
                let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
                TargetAddr { host: HostName::Domain(domain), port }
            }
            other => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("blackstone: unknown UOT atyp {other}")));
            }
        };
        let mut len_buf = [0u8; 2];
        s.read_exact(&mut len_buf).await?;
        let plen = u16::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; plen];
        s.read_exact(&mut payload).await?;
        Ok((payload, target))
    }
}

struct BlackstoneUdpSession {
    socket: UdpSocket,
    remote: SocketAddr,
    client: Arc<BlackstoneClientState>,
    auth: Vec<u8>,
}

#[async_trait]
impl OutboundUdpSession for BlackstoneUdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> io::Result<()> {
        let addr_bytes = encode_socks_addr(target, false)?;
        if 161 + self.auth.len() + addr_bytes.len() + payload.len() > 65507 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: UDP datagram too large"));
        }
        let (mut packet, mut stream) = self.client.build_uplink(&self.auth, &self.client.udp_fake)?;
        let mut plain = Vec::with_capacity(addr_bytes.len() + payload.len());
        plain.extend_from_slice(&addr_bytes);
        plain.extend_from_slice(payload);
        stream.apply_keystream(&mut plain)?;
        packet.extend_from_slice(&plain);
        self.socket.send_to(&packet, self.remote).await?;
        Ok(())
    }

    async fn recv_from(&self) -> io::Result<(Vec<u8>, TargetAddr)> {
        let mut buf = vec![0u8; 65536];
        let (n, _) = self.socket.recv_from(&mut buf).await?;
        if n < 145 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: short UDP packet"));
        }
        let mut fixed145 = [0u8; 145];
        fixed145.copy_from_slice(&buf[..145]);
        let (mut stream, auth) = self.client.parse_downlink_header(&fixed145, |need| {
            if n < 145 + need {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: truncated UDP header"));
            }
            Ok(buf[145..145 + need].to_vec())
        })?;
        let hdr_len = 145 + (fixed145[144] as usize) + 17;
        let mut plain = buf[hdr_len..n].to_vec();
        stream.apply_keystream(&mut plain)?;
        let (src, addr_len) = decode_socks_addr(&plain, false)?;
        self.client.publish_auth(&auth);
        Ok((plain[addr_len..].to_vec(), src))
    }
}

#[derive(Clone)]
struct RealXhttpConfig {
    name: String,
    kind: String,
    server: String,
    port: u16,
    password: String,
    cipher: String,
    tcp_fake: String,
    udp_fake: String,
    udp: bool,
    udp_over_tcp: bool,
    udp_over_tcp_version: u8,
}

enum ActiveDelegate {
    Blackstone {
        cfg: RealXhttpConfig,
        client: Arc<BlackstoneClientState>,
    },
    Shadowsocks {
        outbound: Arc<ShadowsocksOutbound>,
    },
}

struct InitCache {
    delegate: Option<ActiveDelegate>,
    last_fetch: Option<Instant>,
}

pub struct BlackstoneOutbound {
    cfg: BlackstoneOutboundConfig,
    dns: Option<Arc<FakeIpDnsEngine>>,
    init_lock: AsyncMutex<InitCache>,
}

impl BlackstoneOutbound {
    pub fn new(cfg: BlackstoneOutboundConfig) -> io::Result<Self> {
        if cfg.server.trim().is_empty() || cfg.port == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: invalid server/port"));
        }
        if cfg.password.trim().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: password is required"));
        }
        Ok(Self {
            cfg,
            dns: None,
            init_lock: AsyncMutex::new(InitCache {
                delegate: None,
                last_fetch: None,
            }),
        })
    }

    pub fn with_dns(mut self, dns: Option<Arc<FakeIpDnsEngine>>) -> Self {
        self.dns = dns;
        self
    }

    async fn ensure_initialized(&self) -> io::Result<ActiveDelegate> {
        let mut guard = self.init_lock.lock().await;
        if let (Some(delegate), Some(ts)) = (&guard.delegate, guard.last_fetch) {
            if ts.elapsed() < INIT_CACHE_TTL {
                return Ok(match delegate {
                    ActiveDelegate::Blackstone { cfg, client } => ActiveDelegate::Blackstone {
                        cfg: cfg.clone(),
                        client: Arc::clone(client),
                    },
                    ActiveDelegate::Shadowsocks { outbound } => ActiveDelegate::Shadowsocks {
                        outbound: Arc::clone(outbound),
                    },
                });
            }
        }

        let configs = tokio::time::timeout(INIT_TIMEOUT, self.fetch_dynamic_config())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "blackstone: control fetch timed out"))??;

        let best = self.ping_race(&configs).await?;
        let delegate = if best.kind == "ss" {
            let ss = ShadowsocksOutbound::new(
                &best.name,
                &best.server,
                best.port,
                &best.cipher,
                &best.password,
                best.udp,
            )
            .map_err(|e| io::Error::other(format!("blackstone ss delegate: {e}")))?
            .with_dns(self.dns.clone());
            ActiveDelegate::Shadowsocks {
                outbound: Arc::new(ss),
            }
        } else {
            let client = Arc::new(BlackstoneClientState::new(
                &best.password,
                &best.cipher,
                &best.tcp_fake,
                &best.udp_fake,
            )?);
            ActiveDelegate::Blackstone { cfg: best, client }
        };

        guard.last_fetch = Some(Instant::now());
        guard.delegate = Some(match &delegate {
            ActiveDelegate::Blackstone { cfg, client } => ActiveDelegate::Blackstone {
                cfg: cfg.clone(),
                client: Arc::clone(client),
            },
            ActiveDelegate::Shadowsocks { outbound } => ActiveDelegate::Shadowsocks {
                outbound: Arc::clone(outbound),
            },
        });
        Ok(delegate)
    }

    async fn ping_race(&self, configs: &[RealXhttpConfig]) -> io::Result<RealXhttpConfig> {
        if configs.len() == 1 {
            return Ok(configs[0].clone());
        }
        let mut set = tokio::task::JoinSet::new();
        for cfg in configs.iter().cloned() {
            let dns = self.dns.clone();
            set.spawn(async move {
                let res = tokio::time::timeout(
                    Duration::from_secs(3),
                    protected_tcp_connect_host_with_dns(&cfg.server, cfg.port, dns.as_deref()),
                )
                .await;
                match res {
                    Ok(Ok(_stream)) => Ok(cfg),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "tcp ping timeout")),
                }
            });
        }
        let mut first_err = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(winner)) => {
                    set.abort_all();
                    return Ok(winner);
                }
                Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
                _ => {}
            }
        }
        Err(first_err.unwrap_or_else(|| io::Error::other("all dynamic nodes failed tcp ping")))
    }

    async fn fetch_dynamic_config(&self) -> io::Result<Vec<RealXhttpConfig>> {
        let device_ctx = self.cfg.device_id.as_deref().is_some_and(|s| !s.is_empty())
            && self.cfg.device_name.as_deref().is_some_and(|s| !s.is_empty());

        let req_json = serde_json::json!({
            "fastest_ping": {},
            "energy": false,
            "id": self.cfg.node_id,
            "strategy": "smart",
        })
        .to_string();
        let payload_json = serde_json::json!({
            "data": xor_b64_encrypt(req_json.as_bytes(), XHTTP_PUB_KEY)
        })
        .to_string();
        let x_header = self.build_x_header(device_ctx);

        let body_bytes = if device_ctx {
            match self
                .post_https_json(XHTTP_API_CDN_HOST, 443, XHTTP_API_CDN_HOST, &x_header, &payload_json)
                .await
            {
                Ok(b) => b,
                Err(_) => {
                    self.post_https_json(XHTTP_API_HOST, 443, XHTTP_API_HOST, &x_header, &payload_json)
                        .await?
                }
            }
        } else {
            self.post_https_json(XHTTP_API_IP, 443, XHTTP_API_HOST, &x_header, &payload_json)
                .await?
        };

        let encrypted_b64 = if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
            v.get("data")
                .and_then(|d| d.as_str())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "blackstone: missing data field in API response"))?
                .to_string()
        } else {
            String::from_utf8_lossy(&body_bytes)
                .trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace())
                .to_string()
        };

        self.process_selection_data(&encrypted_b64)
    }

    async fn post_https_json(
        &self,
        dial_host: &str,
        port: u16,
        sni_host: &str,
        x_header: &str,
        body: &str,
    ) -> io::Result<Vec<u8>> {
        let tcp = protected_tcp_connect_host_with_dns(dial_host, port, self.dns.as_deref()).await?;
        let tls_cfg = build_tls_client_config(
            false,
            &self.cfg.extra_ca_der,
            &[b"http/1.1".to_vec()],
        )?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(sni_host.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "blackstone: invalid SNI"))?;
        let mut tls = connector.connect(server_name, tcp).await?;

        let x_ver = if self.cfg.device_id.is_some() && self.cfg.device_name.is_some() {
            "540"
        } else {
            "520"
        };
        let req = format!(
            "POST /api/v3/proxy/config HTTP/1.1\r\n\
             Host: {sni_host}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             x-version: {x_ver}\r\n\
             x-platform: android\r\n\
             user-agent: okhttp/4.9.2\r\n\
             x-header: {x_header}\r\n\
             accept: application/json, text/plain, */*\r\n\
             accept-language: zh_CN\r\n\
             Connection: close\r\n\r\n\
             {body}",
            body.len()
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw_resp = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw_resp.len() + n > XHTTP_MAX_API_RESPONSE_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: API response too large"));
            }
            raw_resp.extend_from_slice(&buf[..n]);
        }

        let header_end = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "blackstone: malformed HTTP response"))?;
        let head = String::from_utf8_lossy(&raw_resp[..header_end]);
        let status_line = head.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status_code != 200 {
            return Err(io::Error::other(format!("blackstone: API HTTP status {status_code}")));
        }
        let body_slice = &raw_resp[header_end + 4..];
        let is_chunked = head
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        if is_chunked {
            decode_http_chunked(body_slice)
        } else {
            Ok(body_slice.to_vec())
        }
    }

    fn build_x_header(&self, device_ctx: bool) -> String {
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1779367490);
        let map = if device_ctx {
            serde_json::json!({
                "X-IDENTIFIER": self.cfg.device_id.as_deref().unwrap_or(""),
                "X-DEVICE-NAME": self.cfg.device_name.as_deref().unwrap_or(""),
                "X-TOKEN": self.cfg.password,
                "X-TIMESTAMP": now_ts.to_string(),
                "X-SOURCE": r#"{"mvjarp":"gp","sracun":"gp"}"#,
                "X-CHECK-MOBILE": r#"{"isRoot":true,"isEmulator":false,"bundleID":"com.heysocks.android"}"#,
                "X-BUNDLE-ID": "",
                "X-ABIS": "arm64-v8a,armeabi-v7a,armeabi",
                "X-INSTALLREFERRER": "unknown",
                "X-OS-VERSION": "30",
                "X-ISP": "",
                "X-COUNTRY-CODE": "CN",
                "X-LOADED": "false",
            })
        } else {
            serde_json::json!({
                "X-DEVICE-NAME": "Lenovo - Lenovo TB-J606F",
                "X-IDENTIFIER": "ed7295e154b50905",
                "X-TOKEN": self.cfg.password,
                "X-TIMESTAMP": "1779367490",
                "X-CHECK-MOBILE": r#"{"isRoot":true,"isEmulator":false,"bundleID":"com.heysocks.android"}"#,
                "X-OS-VERSION": "30",
            })
        };
        xor_b64_encrypt(map.to_string().as_bytes(), XHTTP_PUB_KEY)
    }

    fn process_selection_data(&self, encrypted_b64: &str) -> io::Result<Vec<RealXhttpConfig>> {
        let mut raw = decode_b64_unpadded(encrypted_b64)?;
        for (i, b) in raw.iter_mut().enumerate() {
            *b ^= XHTTP_PRIV_KEY[i % XHTTP_PRIV_KEY.len()];
        }
        if raw.starts_with(&[0x1f, 0x8b]) {
            raw = gunzip_limited(&raw)?;
        }
        let layer1: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("blackstone envelope json: {e}")))?;
        let smart_b64 = layer1
            .get("data")
            .and_then(|d| d.get("smart"))
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "blackstone: missing smart field"))?;

        let smart_raw = decode_b64_unpadded(smart_b64)?;
        let smart_plain = decrypt_blackstone_payload(&smart_raw)?;

        #[derive(Deserialize)]
        struct SmartDoc {
            #[serde(default)]
            proxies: Vec<serde_json::Value>,
        }
        let smart_doc: SmartDoc = serde_saphyr::from_slice(&smart_plain)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("blackstone smart yaml: {e}")))?;

        let mut out = Vec::new();
        for proxy in smart_doc.proxies {
            let p_name = proxy.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let p_type = proxy.get("type").and_then(|v| v.as_str()).unwrap_or("");
            match p_type {
                "ss" | "os" => {
                    let server = proxy.get("server").and_then(json_scalar_str).unwrap_or_default();
                    let port = proxy.get("port").and_then(json_port).unwrap_or(0);
                    let password = proxy.get("password").and_then(json_scalar_str).unwrap_or_default();
                    let mut cipher = proxy.get("cipher").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if cipher.is_empty() || cipher == "<nil>" {
                        cipher = if p_type == "os" {
                            "aes-128-ctr".to_string()
                        } else {
                            "2022-blake3-aes-128-gcm".to_string()
                        };
                    }
                    let udp = proxy.get("udp").and_then(|v| v.as_bool()).unwrap_or(true);
                    if !server.is_empty() && port > 0 && !password.is_empty() {
                        out.push(RealXhttpConfig {
                            name: p_name,
                            kind: "ss".to_string(),
                            server,
                            port,
                            password,
                            cipher,
                            tcp_fake: String::new(),
                            udp_fake: String::new(),
                            udp,
                            udp_over_tcp: false,
                            udp_over_tcp_version: 0,
                        });
                    }
                }
                "xhttp" => {
                    if let Some(cert_pem) = proxy.get("certificate").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        if let Ok(mut cfg) = crack_certificate(cert_pem) {
                            cfg.name = p_name;
                            out.push(cfg);
                        }
                    } else if let Ok(mut cfg) = parse_xhttp_wire(&proxy) {
                        cfg.name = p_name;
                        out.push(cfg);
                    }
                }
                _ => {}
            }
        }
        if out.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: api returned no supported nodes"));
        }
        Ok(out)
    }
}

#[async_trait]
impl OutboundHandler for BlackstoneOutbound {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn protocol(&self) -> &'static str {
        "Blackstone"
    }

    fn udp_supported(&self) -> bool {
        self.cfg.udp
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxedStream> {
        match self.ensure_initialized().await? {
            ActiveDelegate::Shadowsocks { outbound } => outbound.connect_tcp(target).await,
            ActiveDelegate::Blackstone { cfg, client } => {
                let s = BlackstoneStream::connect(
                    &cfg.server,
                    cfg.port,
                    self.dns.as_deref(),
                    client,
                    target,
                )
                .await?;
                Ok(Box::new(s))
            }
        }
    }

    async fn open_udp_session(&self) -> io::Result<Box<dyn OutboundUdpSession>> {
        match self.ensure_initialized().await? {
            ActiveDelegate::Shadowsocks { outbound } => outbound.open_udp_session().await,
            ActiveDelegate::Blackstone { cfg, client } => {
                if !cfg.udp {
                    return Err(io::Error::new(io::ErrorKind::Unsupported, "blackstone: UDP disabled on selected node"));
                }
                if cfg.udp_over_tcp {
                    let magic_port = if cfg.udp_over_tcp_version == 2 { 1 } else { 0 };
                    let uot_dest = TargetAddr {
                        host: HostName::Domain(UOT_V2_MAGIC_ADDR.to_string()),
                        port: magic_port,
                    };
                    let stream = BlackstoneStream::connect(
                        &cfg.server,
                        cfg.port,
                        self.dns.as_deref(),
                        client,
                        &uot_dest,
                    )
                    .await?;
                    let initial_addr = encode_socks_addr(&TargetAddr::new_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), true)?;
                    return Ok(Box::new(BlackstoneUotSession {
                        stream: AsyncMutex::new(stream),
                        initial_addr,
                        first_sent: SyncMutex::new(false),
                        uot_version: cfg.udp_over_tcp_version,
                    }));
                }
                let addrs = resolve_protected_host_addrs(&cfg.server, cfg.port, self.dns.as_deref()).await?;
                let remote = *addrs
                    .first()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::HostUnreachable, "blackstone: UDP host unresolved"))?;
                let bind_addr = match remote {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let socket = protected_udp_bind(bind_addr, Some(remote))?;
                let auth = client.snapshot_auth();
                Ok(Box::new(BlackstoneUdpSession {
                    socket,
                    remote,
                    client,
                    auth,
                }))
            }
        }
    }
}

fn xor_b64_encrypt(raw: &[u8], key: &[u8]) -> String {
    let mut out = vec![0u8; raw.len()];
    for (i, &b) in raw.iter().enumerate() {
        out[i] = b ^ key[i % key.len()];
    }
    B64.encode(out)
}

fn decode_b64_unpadded(raw: &str) -> io::Result<Vec<u8>> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let pad = (4 - (clean.len() % 4)) % 4;
    let padded = format!("{clean}{}", "=".repeat(pad));
    B64.decode(padded)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("blackstone base64: {e}")))
}

fn gunzip_limited(data: &[u8]) -> io::Result<Vec<u8>> {
    let decoder = GzDecoder::new(data);
    let mut limited = decoder.take((XHTTP_MAX_PLAINTEXT_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > XHTTP_MAX_PLAINTEXT_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: gzip payload too large"));
    }
    Ok(out)
}

fn hmac_sha256_base(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn vmess_kdf_eval(paths: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    let Some((&last_key, parent_paths)) = paths.split_last() else {
        return hmac_sha256_base(VMESS_AEAD_KDF_SALT, msg);
    };
    let mut padded = [0u8; 64];
    if last_key.len() > 64 {
        let hashed = vmess_kdf_eval(parent_paths, last_key);
        padded[..32].copy_from_slice(&hashed);
    } else {
        padded[..last_key.len()].copy_from_slice(last_key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_digest = vmess_kdf_eval(parent_paths, &inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_digest);
    vmess_kdf_eval(parent_paths, &outer)
}

fn decrypt_blackstone_payload(raw: &[u8]) -> io::Result<Vec<u8>> {
    if raw.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: payload too short"));
    }
    let chunk_count = raw[0] as usize;
    let header_size = 1 + chunk_count * 8;
    if raw.len() < header_size {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: header size error"));
    }
    let payload = &raw[header_size..];
    let mut is_key = vec![false; payload.len()];
    for i in 0..chunk_count {
        let ptr = 1 + i * 8;
        let start = u32::from_be_bytes([raw[ptr], raw[ptr + 1], raw[ptr + 2], raw[ptr + 3]]) as usize;
        let end = u32::from_be_bytes([raw[ptr + 4], raw[ptr + 5], raw[ptr + 6], raw[ptr + 7]]) as usize;
        if start > end || end > payload.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: invalid chunk range"));
        }
        for flag in &mut is_key[start..end] {
            *flag = true;
        }
    }
    let mut key_seed = Vec::new();
    let mut ciphertext = Vec::new();
    for (i, &b) in payload.iter().enumerate() {
        if is_key[i] {
            key_seed.push(b);
        } else {
            ciphertext.push(b);
        }
    }
    let secret_bytes = match std::str::from_utf8(&key_seed).ok().and_then(|s| hex::decode(s).ok()) {
        Some(decoded) => decoded,
        None => key_seed,
    };
    let derived_key = vmess_kdf_eval(&[b"CHACHA 20 POLY 1305"], &secret_bytes);
    if ciphertext.len() < 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: ciphertext too short"));
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&ciphertext[..12]);
    let mut in_out = ciphertext[12..].to_vec();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &derived_key)
        .map_err(|_| io::Error::other("blackstone: chacha key init failed"))?;
    let key = LessSafeKey::new(unbound);
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut in_out)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blackstone: chacha20poly1305 open failed"))?;
    if plain.starts_with(&[0x1f, 0x8b]) {
        gunzip_limited(plain)
    } else {
        Ok(plain.to_vec())
    }
}

fn crack_certificate(cert_pem: &str) -> io::Result<RealXhttpConfig> {
    let b64: String = cert_pem
        .replace("-----BEGIN CERTIFICATE-----", "")
        .replace("-----END CERTIFICATE-----", "")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw = decode_b64_unpadded(&b64)?;
    for offset in [48usize, 52, 56, 64] {
        if offset >= raw.len() {
            continue;
        }
        if let Ok(plain) = decrypt_blackstone_payload(&raw[offset..]) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&plain) {
                if let Ok(cfg) = parse_xhttp_wire(&val) {
                    return Ok(cfg);
                }
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: all certificate offsets failed"))
}

fn parse_xhttp_wire(val: &serde_json::Value) -> io::Result<RealXhttpConfig> {
    let server = val.get("server").and_then(json_scalar_str).unwrap_or_default();
    let port = val.get("port").and_then(json_port).unwrap_or(0);
    let password = val.get("password").and_then(json_scalar_str).unwrap_or_default();
    if server.is_empty() || port == 0 || password.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: missing required wire fields"));
    }
    let cipher = val.get("cipher").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let udp = val.get("udp").and_then(|v| v.as_bool()).unwrap_or(false);
    let udp_over_tcp = val.get("udp-over-tcp").and_then(|v| v.as_bool()).unwrap_or(false);
    let uot_ver = val
        .get("udp-over-tcp-version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u8;
    let fake_net = val.get("fake-net").and_then(|v| v.as_object());
    let tcp_fake = fake_net
        .and_then(|m| m.get("tcp"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let udp_fake = fake_net
        .and_then(|m| m.get("udp"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(RealXhttpConfig {
        name: String::new(),
        kind: "xhttp".to_string(),
        server,
        port,
        password,
        cipher,
        tcp_fake,
        udp_fake,
        udp,
        udp_over_tcp,
        udp_over_tcp_version: uot_ver,
    })
}

fn json_scalar_str(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_port(v: &serde_json::Value) -> Option<u16> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        serde_json::Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn decode_http_chunked(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk hex"))?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunk"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}
