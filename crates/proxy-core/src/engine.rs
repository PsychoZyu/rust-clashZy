use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router as AxumRouter, extract::Query, http::StatusCode, response::IntoResponse,
    routing::get,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Mutex as AsyncMutex, Semaphore, watch},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::{
    config::{
        ClashConfig, DnsConfig, ProxyGroupConfig, ProxyGroupType, ProxyNodeConfig, REDACTED_SECRET,
        RunMode, TunConfig,
    },
    crypto::tls::generate_self_signed_server_config,
    dns::FakeIpDnsEngine,
    error::{ProxyError, Result},
    inbound::{
        mixed::{MixedInboundPolicy, spawn_mixed_inbound_with_policy},
        tun::{
            OsTunGuard, VirtualTunHandle, attach_os_tun_with_spec, spawn_userspace_tun_with_options,
        },
    },
    outbound::{
        DirectOutbound, DynOutbound, RejectOutbound,
        anytls::{
            AnyTlsOutbound, AnyTlsOutboundConfig, AnyTlsServerConfig, padding::PaddingScheme,
            spawn_anytls_server,
        },
        blackstone::{BlackstoneOutbound, BlackstoneOutboundConfig},
        http_proxy::{HttpOutbound, HttpOutboundConfig},
        hysteria2::{
            Hysteria2Outbound, Hysteria2OutboundConfig, parse_hy2_bandwidth_bytes_per_sec,
        },
        quic_common::QuicCongestionControl,
        socks5::{Socks5Outbound, Socks5OutboundConfig},
        ss::{ShadowsocksOutbound, spawn_ss_server},
        trojan::{TrojanOutbound, TrojanOutboundConfig},
        tuic::{TuicOutbound, TuicOutboundConfig, TuicUdpRelayMode},
        vless::{
            VlessOutbound, VlessOutboundConfig, VlessServerConfig,
            encryption::{config::XorMode, generate_vless_encryption_pair},
            reality::{RealityClientConfig, decode_reality_public_key, decode_reality_short_id},
            spawn_vless_server,
            vision::VlessVisionFlow,
        },
        vmess::{VmessOutbound, VmessOutboundConfig, crypto::VmessSecurity},
    },
    platform::{
        recovery::{default_state_dir, recover_stale_network_state},
        tun::{DEFAULT_TUN_IPV6_CIDR, TunHealthSnapshot, TunLaunchSpec, preflight_system_tun},
    },
    router::Router,
    tracker::TelemetryHub,
};

/// Build concrete `DynOutbound` instances from `ClashConfig::proxies`.
pub fn build_outbounds(
    nodes: &[ProxyNodeConfig],
    extra_ca_der: &[CertificateDer<'static>],
) -> Result<HashMap<String, DynOutbound>> {
    build_outbounds_with_dns(nodes, extra_ca_der, None)
}

/// Build concrete `DynOutbound` instances wired to `FakeIpDnsEngine` so `DIRECT` domain
/// resolution uses Mainland-safe `direct-nameserver` and domain-based proxy servers resolve
/// via protected bootstrap DNS without Fake-IP self-loops.
pub fn build_outbounds_with_dns(
    nodes: &[ProxyNodeConfig],
    extra_ca_der: &[CertificateDer<'static>],
    dns: Option<Arc<FakeIpDnsEngine>>,
) -> Result<HashMap<String, DynOutbound>> {
    let mut map: HashMap<String, DynOutbound> = HashMap::new();
    let direct_ob = match &dns {
        Some(d) => DirectOutbound::with_dns("DIRECT", Arc::clone(d)),
        None => DirectOutbound::default(),
    };
    map.insert("DIRECT".to_string(), Arc::new(direct_ob));
    map.insert("REJECT".to_string(), Arc::new(RejectOutbound::default()));

    for node in nodes {
        let ws_opts = node.effective_ws_opts();
        match node {
            ProxyNodeConfig::Ss {
                name,
                server,
                port,
                cipher,
                password,
                udp,
            } => {
                let ob = ShadowsocksOutbound::new(name, server, *port, cipher, password, *udp)
                    .map_err(|e| ProxyError::Config(format!("SS node '{name}': {e}")))?
                    .with_dns(dns.clone());
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Vless {
                name,
                server,
                port,
                uuid,
                encryption,
                tls,
                servername,
                skip_cert_verify,
                alpn,
                flow,
                reality_opts,
                client_fingerprint,
                network: _,
                ws_opts: _,
                udp,
            } => {
                let parsed_flow = match flow {
                    Some(f) => VlessVisionFlow::parse(f)
                        .map_err(|e| ProxyError::Config(format!("VLESS node '{name}': {e}")))?,
                    None => None,
                };
                let alpn_bytes: Vec<Vec<u8>> = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                let reality_cfg = match reality_opts {
                    Some(ropts) => {
                        let public_key =
                            decode_reality_public_key(&ropts.public_key).map_err(|_| {
                                ProxyError::Config(format!(
                                    "VLESS node '{name}': invalid REALITY public-key"
                                ))
                            })?;
                        let short_id = match &ropts.short_id {
                            Some(sid) => decode_reality_short_id(sid).map_err(|_| {
                                ProxyError::Config(format!(
                                    "VLESS node '{name}': invalid REALITY short-id"
                                ))
                            })?,
                            None => [0u8; 8],
                        };
                        let sni_name = servername
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| server.clone());
                        Some(RealityClientConfig {
                            public_key,
                            short_id,
                            server_name: sni_name,
                            fingerprint: client_fingerprint
                                .clone()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| "chrome".to_string()),
                            spider_x: ropts.spider_x.clone().unwrap_or_default(),
                            alpn: alpn_bytes.clone(),
                        })
                    }
                    None => None,
                };
                let ob = VlessOutbound::new_with_vision_and_reality(
                    VlessOutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        uuid: *uuid,
                        encryption: encryption.clone(),
                        tls: *tls || reality_cfg.is_some(),
                        servername: servername.clone(),
                        skip_cert_verify: *skip_cert_verify && reality_cfg.is_none(),
                        alpn: alpn_bytes,
                        extra_ca_der: extra_ca_der.to_vec(),
                        udp: *udp,
                    },
                    ws_opts,
                    parsed_flow,
                    reality_cfg,
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("VLESS node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Vmess {
                name,
                server,
                port,
                uuid,
                alter_id: _,
                cipher,
                global_padding,
                tls,
                servername,
                skip_cert_verify,
                alpn,
                network: _,
                ws_opts: _,
                udp,
            } => {
                let security = VmessSecurity::parse(cipher)
                    .map_err(|e| ProxyError::Config(format!("VMess node '{name}': {e}")))?;
                let alpn_bytes = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                let ob = VmessOutbound::new_with_transport(
                    VmessOutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        uuid: *uuid,
                        security,
                        global_padding: *global_padding,
                        tls: *tls,
                        servername: servername.clone(),
                        skip_cert_verify: *skip_cert_verify,
                        alpn: alpn_bytes,
                        extra_ca_der: extra_ca_der.to_vec(),
                        udp: *udp,
                    },
                    ws_opts,
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("VMess node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Hysteria2 {
                name,
                server,
                port,
                ports,
                password,
                obfs,
                obfs_password,
                up,
                down,
                sni,
                skip_cert_verify,
                alpn,
                udp,
            } => {
                let obfs_salamander_password = match obfs.as_deref().map(str::trim) {
                    Some(m) if m.eq_ignore_ascii_case("salamander") => obfs_password.clone(),
                    Some(m) if !m.is_empty() && !m.eq_ignore_ascii_case("none") => {
                        return Err(ProxyError::Config(format!(
                            "Hysteria2 node '{name}': unsupported obfs '{m}'"
                        )));
                    }
                    _ => None,
                };
                let up_bps = parse_hy2_bandwidth_bytes_per_sec(up.as_deref())
                    .map_err(|e| ProxyError::Config(format!("Hysteria2 node '{name}': {e}")))?;
                let down_bps = parse_hy2_bandwidth_bytes_per_sec(down.as_deref())
                    .map_err(|e| ProxyError::Config(format!("Hysteria2 node '{name}': {e}")))?;
                let alpn_bytes = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                let ob = Hysteria2Outbound::new_with_dns(
                    Hysteria2OutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        ports: ports.clone(),
                        password: password.clone(),
                        obfs_salamander_password,
                        up_bytes_per_sec: up_bps,
                        down_bytes_per_sec: down_bps,
                        servername: sni.clone(),
                        skip_cert_verify: *skip_cert_verify,
                        alpn: alpn_bytes,
                        extra_ca_der: extra_ca_der.to_vec(),
                        udp: *udp,
                    },
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("Hysteria2 node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Tuic {
                name,
                server,
                port,
                uuid,
                password,
                udp_relay_mode,
                congestion_controller,
                reduce_rtt,
                disable_sni,
                heartbeat_interval,
                sni,
                skip_cert_verify,
                alpn,
                udp,
            } => {
                let udp_mode = TuicUdpRelayMode::parse_opt(udp_relay_mode.as_deref())
                    .map_err(|e| ProxyError::Config(format!("TUIC node '{name}': {e}")))?;
                let cc = QuicCongestionControl::parse_opt(congestion_controller.as_deref())
                    .map_err(|e| ProxyError::Config(format!("TUIC node '{name}': {e}")))?;
                let alpn_bytes = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                let ob = TuicOutbound::new_with_dns(
                    TuicOutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        uuid: *uuid,
                        password: password.clone(),
                        udp_relay_mode: udp_mode,
                        congestion_control: cc,
                        zero_rtt_handshake: *reduce_rtt,
                        disable_sni: *disable_sni,
                        heartbeat_interval: Duration::from_millis((*heartbeat_interval).max(1_000)),
                        servername: sni.clone(),
                        skip_cert_verify: *skip_cert_verify,
                        alpn: alpn_bytes,
                        extra_ca_der: extra_ca_der.to_vec(),
                        udp: *udp,
                    },
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("TUIC node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Anytls {
                name,
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                alpn,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                udp,
            } => {
                let alpn_bytes = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                let ob = AnyTlsOutbound::new(AnyTlsOutboundConfig {
                    name: name.clone(),
                    server: server.clone(),
                    port: *port,
                    password: password.clone(),
                    sni: sni.clone().unwrap_or_else(|| server.clone()),
                    skip_cert_verify: *skip_cert_verify,
                    alpn: alpn_bytes,
                    extra_ca_der: extra_ca_der.to_vec(),
                    idle_session_check_interval: Duration::from_secs(
                        (*idle_session_check_interval).max(5),
                    ),
                    idle_session_timeout: Duration::from_secs((*idle_session_timeout).max(10)),
                    min_idle_session: *min_idle_session,
                    udp: *udp,
                })
                .map_err(|e| ProxyError::Config(format!("AnyTLS node '{name}': {e}")))?
                .with_dns(dns.clone());
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Blackstone {
                name,
                server,
                port,
                password,
                node_id,
                device_id,
                device_name,
                cipher,
                udp,
            } => {
                let ob = BlackstoneOutbound::new(BlackstoneOutboundConfig {
                    name: name.clone(),
                    server: server.clone(),
                    port: *port,
                    password: password.clone(),
                    node_id: node_id.clone(),
                    device_id: device_id.clone(),
                    device_name: device_name.clone(),
                    cipher: cipher.clone(),
                    udp: *udp,
                    extra_ca_der: extra_ca_der.to_vec(),
                })
                .map_err(|e| ProxyError::Config(format!("Blackstone node '{name}': {e}")))?
                .with_dns(dns.clone());
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Trojan {
                name,
                server,
                port,
                password,
                tls,
                sni,
                skip_cert_verify,
                alpn,
                network: _,
                ws_opts: _,
                udp,
            } => {
                let alpn_bytes = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                let ob = TrojanOutbound::new_with_dns(
                    TrojanOutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        password: password.clone(),
                        tls: *tls,
                        sni: sni.clone(),
                        skip_cert_verify: *skip_cert_verify,
                        alpn: alpn_bytes,
                        ws_opts,
                        extra_ca_der: extra_ca_der.to_vec(),
                        udp: *udp,
                    },
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("Trojan node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Socks5 {
                name,
                server,
                port,
                username,
                password,
                tls,
                sni,
                skip_cert_verify,
                udp,
            } => {
                let ob = Socks5Outbound::new_with_dns(
                    Socks5OutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        username: username.clone(),
                        password: password.clone(),
                        tls: *tls,
                        sni: sni.clone(),
                        skip_cert_verify: *skip_cert_verify,
                        extra_ca_der: extra_ca_der.to_vec(),
                        udp: *udp,
                    },
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("SOCKS5 node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
            ProxyNodeConfig::Http {
                name,
                server,
                port,
                username,
                password,
                tls,
                sni,
                skip_cert_verify,
                headers,
            } => {
                let ob = HttpOutbound::new_with_dns(
                    HttpOutboundConfig {
                        name: name.clone(),
                        server: server.clone(),
                        port: *port,
                        username: username.clone(),
                        password: password.clone(),
                        tls: *tls,
                        sni: sni.clone(),
                        skip_cert_verify: *skip_cert_verify,
                        headers: headers.clone(),
                        extra_ca_der: extra_ca_der.to_vec(),
                    },
                    dns.clone(),
                )
                .map_err(|e| ProxyError::Config(format!("HTTP proxy node '{name}': {e}")))?;
                map.insert(name.clone(), Arc::new(ob));
            }
        }
    }

    Ok(map)
}

/// Self-contained local loopback protocol server cluster for instant live showcase,
/// latency testing, and high-throughput encryption benchmarking out-of-the-box!
pub struct DemoCluster {
    pub http_target_addr: SocketAddr,
    pub ss2022_addr: SocketAddr,
    pub ss_chacha_addr: SocketAddr,
    pub vless_pq_native_0rtt_addr: SocketAddr,
    pub vless_pq_xorpub_1rtt_addr: SocketAddr,
    pub vless_pq_random_0rtt_addr: SocketAddr,
    pub anytls_v2_addr: SocketAddr,
    pub trusted_ca_der: CertificateDer<'static>,
    shutdown_tx: watch::Sender<bool>,
    _tasks: Vec<JoinHandle<()>>,
}

#[derive(Deserialize)]
struct BytesQuery {
    #[serde(default = "default_bench_bytes")]
    n: usize,
}

fn default_bench_bytes() -> usize {
    262_144
}

impl DemoCluster {
    /// Start real local SS-2022, SS-ChaCha20, VLESS+PQ (`native.0rtt`, `xorpub.1rtt`, `random.0rtt`),
    /// AnyTLS v2, and HTTP benchmark/echo/204 servers on `127.0.0.1:0`.
    pub async fn start() -> Result<(Self, ClashConfig)> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // 1. Local HTTP 204 / Echo / Throughput Benchmark target server
        let http_listener = TcpListener::bind("127.0.0.1:0").await?;
        let http_target_addr = http_listener.local_addr()?;
        let mut http_stop = shutdown_rx.clone();
        let app = AxumRouter::new()
            .route("/generate_204", get(|| async { StatusCode::NO_CONTENT }))
            .route(
                "/echo",
                get(|| async {
                    Json(serde_json::json!({
                        "service": "rust-clash-demo-origin",
                        "ok": true,
                        "timestamp_ms": TelemetryHub::now_ms(),
                    }))
                })
                .post(|body: axum::body::Bytes| async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/octet-stream")],
                        body,
                    )
                }),
            )
            .route(
                "/bytes",
                get(|Query(q): Query<BytesQuery>| async move {
                    let size = q.n.clamp(64, 4 * 1024 * 1024);
                    let mut payload = vec![0u8; size];
                    for (idx, b) in payload.iter_mut().enumerate() {
                        *b = (idx.wrapping_mul(31).wrapping_add(17) & 0xFF) as u8;
                    }
                    (
                        StatusCode::OK,
                        [("content-type", "application/octet-stream")],
                        payload,
                    )
                        .into_response()
                }),
            );
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(http_listener, app)
                .with_graceful_shutdown(async move {
                    let _ = http_stop.changed().await;
                })
                .await;
        }));

        // 2. Shadowsocks-2022 (`2022-blake3-aes-256-gcm` requires 32-byte base64 PSK)
        let ss2022_psk = STANDARD.encode([0x42u8; 32]);
        let (ss2022_addr, t_ss2022) = spawn_ss_server(
            "127.0.0.1:0",
            "2022-blake3-aes-256-gcm",
            &ss2022_psk,
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(t_ss2022);

        // 3. Shadowsocks Legacy AEAD (`chacha20-ietf-poly1305`)
        let ss_chacha_pass = "rust-clash-chacha-secret-2026";
        let (ss_chacha_addr, t_sschacha) = spawn_ss_server(
            "127.0.0.1:0",
            "chacha20-ietf-poly1305",
            ss_chacha_pass,
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(t_sschacha);

        // 4. VLESS + PQ Encryption (`mlkem768x25519plus.native.0rtt`)
        let vless_uuid = Uuid::new_v4();
        let pq_native = generate_vless_encryption_pair(XorMode::Native, true, true)?;
        let (vless_pq_native_0rtt_addr, t_vn) = spawn_vless_server(
            VlessServerConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                allowed_uuid: vless_uuid,
                decryption: pq_native.decryption.clone(),
                tls_config: None,
            },
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(t_vn);

        // 5. VLESS + PQ Encryption (`mlkem768x25519plus.xorpub.1rtt`)
        let pq_xorpub = generate_vless_encryption_pair(XorMode::XorPub, false, true)?;
        let (vless_pq_xorpub_1rtt_addr, t_vx) = spawn_vless_server(
            VlessServerConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                allowed_uuid: vless_uuid,
                decryption: pq_xorpub.decryption.clone(),
                tls_config: None,
            },
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(t_vx);

        // 6. VLESS + PQ Encryption (`mlkem768x25519plus.random.0rtt`)
        let pq_random = generate_vless_encryption_pair(XorMode::Random, true, true)?;
        let (vless_pq_random_0rtt_addr, t_vr) = spawn_vless_server(
            VlessServerConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                allowed_uuid: vless_uuid,
                decryption: pq_random.decryption.clone(),
                tls_config: None,
            },
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(t_vr);

        // 7. AnyTLS v2 Server (TLS 1.3 + SHA-256 + dynamic padding scheme + session multiplexing)
        let (tls_server_cfg, cert_der) = generate_self_signed_server_config(
            &[
                "anytls.rust-clash.local".to_string(),
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ],
            &[b"h2".to_vec(), b"http/1.1".to_vec()],
        )?;
        let anytls_pass = "anytls-v2-flagship-key";
        let custom_scheme = PaddingScheme::parse(
            "stop=8\n0=30-100\n1=100-400\n2=400-500,c,500-1000\n3=500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000",
        )
        .map_err(|e| ProxyError::Config(format!("demo padding scheme: {e}")))?;
        let (anytls_v2_addr, t_anytls) = spawn_anytls_server(
            AnyTlsServerConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                password: anytls_pass.to_string(),
                tls_config: tls_server_cfg,
                padding_scheme: custom_scheme,
            },
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(t_anytls);

        let health_url = format!("http://{http_target_addr}/generate_204");
        let n_ss2022 = "HK-SS2022-Blake3-AES256".to_string();
        let n_sschacha = "SG-SS-ChaCha20-Poly1305".to_string();
        let n_vless_nat = "TYO-VLESS-PQ-Native-0RTT".to_string();
        let n_vless_xor = "SJC-VLESS-PQ-XorPub-1RTT".to_string();
        let n_vless_rnd = "FRA-VLESS-PQ-Random-0RTT".to_string();
        let n_anytls = "LAX-AnyTLS-v2-MuxPool".to_string();

        let all_nodes = vec![
            n_vless_nat.clone(),
            n_anytls.clone(),
            n_ss2022.clone(),
            n_vless_xor.clone(),
            n_vless_rnd.clone(),
            n_sschacha.clone(),
        ];

        let cfg = ClashConfig {
            mixed_port: 7890,
            bind_address: "127.0.0.1".to_string(),
            allow_lan: false,
            authentication: Vec::new(),
            lan_allowed_ips: Vec::new(),
            mode: RunMode::Rule,
            unified_delay: true,
            log_level: "info".to_string(),
            external_controller: "127.0.0.1:9090".to_string(),
            secret: None,
            is_ephemeral_secret: false,
            geodata_mode: false,
            mmdb_path: None,
            sniffer: Default::default(),
            hosts: HashMap::new(),
            dns: DnsConfig {
                enable: true,
                listen: "127.0.0.1:1053".to_string(),
                ipv6: false,
                enhanced_mode: "fake-ip".to_string(),
                fake_ip_range: "198.18.0.0/15".to_string(),
                fake_ip_filter: crate::config::default_fake_ip_filter(),
                default_nameserver: vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()],
                direct_nameserver: vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()],
                nameserver: vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()],
                fallback: Vec::new(),
                ..Default::default()
            },
            // Default `tun.enable` to `false` with `auto_route: true` so we NEVER falsely report
            // system TUN as active unless an OS TUN interface is genuinely attached!
            tun: TunConfig {
                enable: false,
                stack: "smoltcp".to_string(),
                device: "utun-clash0".to_string(),
                auto_route: true,
                auto_detect_interface: true,
                dns_hijack: true,
                strict_route: false,
                ipv6: false,
                inet6_address: None,
                wintun_path: None,
                mtu: 1500,
                route_exclude_address: Vec::new(),
            },
            proxies: vec![
                ProxyNodeConfig::Vless {
                    name: n_vless_nat.clone(),
                    server: "127.0.0.1".to_string(),
                    port: vless_pq_native_0rtt_addr.port(),
                    uuid: vless_uuid,
                    encryption: pq_native.encryption,
                    tls: false,
                    servername: None,
                    skip_cert_verify: false,
                    alpn: vec![],
                    flow: None,
                    reality_opts: None,
                    client_fingerprint: None,
                    network: None,
                    ws_opts: None,
                    udp: true,
                },
                ProxyNodeConfig::Anytls {
                    name: n_anytls.clone(),
                    server: "127.0.0.1".to_string(),
                    port: anytls_v2_addr.port(),
                    password: anytls_pass.to_string(),
                    sni: Some("anytls.rust-clash.local".to_string()),
                    skip_cert_verify: false,
                    alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                    idle_session_check_interval: 15,
                    idle_session_timeout: 60,
                    min_idle_session: 2,
                    udp: false,
                },
                ProxyNodeConfig::Ss {
                    name: n_ss2022.clone(),
                    server: "127.0.0.1".to_string(),
                    port: ss2022_addr.port(),
                    cipher: "2022-blake3-aes-256-gcm".to_string(),
                    password: ss2022_psk,
                    udp: true,
                },
                ProxyNodeConfig::Vless {
                    name: n_vless_xor.clone(),
                    server: "127.0.0.1".to_string(),
                    port: vless_pq_xorpub_1rtt_addr.port(),
                    uuid: vless_uuid,
                    encryption: pq_xorpub.encryption,
                    tls: false,
                    servername: None,
                    skip_cert_verify: false,
                    alpn: vec![],
                    flow: None,
                    reality_opts: None,
                    client_fingerprint: None,
                    network: None,
                    ws_opts: None,
                    udp: true,
                },
                ProxyNodeConfig::Vless {
                    name: n_vless_rnd.clone(),
                    server: "127.0.0.1".to_string(),
                    port: vless_pq_random_0rtt_addr.port(),
                    uuid: vless_uuid,
                    encryption: pq_random.encryption,
                    tls: false,
                    servername: None,
                    skip_cert_verify: false,
                    alpn: vec![],
                    flow: None,
                    reality_opts: None,
                    client_fingerprint: None,
                    network: None,
                    ws_opts: None,
                    udp: true,
                },
                ProxyNodeConfig::Ss {
                    name: n_sschacha.clone(),
                    server: "127.0.0.1".to_string(),
                    port: ss_chacha_addr.port(),
                    cipher: "chacha20-ietf-poly1305".to_string(),
                    password: ss_chacha_pass.to_string(),
                    udp: true,
                },
            ],
            proxy_groups: vec![
                ProxyGroupConfig {
                    name: "🚀 Proxy".to_string(),
                    group_type: ProxyGroupType::Select,
                    proxies: {
                        let mut p = vec!["⚡ Auto-Best".to_string(), "🛡️ Fallback-PQ".to_string()];
                        p.extend(all_nodes.clone());
                        p.push("DIRECT".to_string());
                        p
                    },
                    url: health_url.clone(),
                    interval: 60,
                    tolerance: 30,
                    strategy: None,
                },
                ProxyGroupConfig {
                    name: "⚡ Auto-Best".to_string(),
                    group_type: ProxyGroupType::UrlTest,
                    proxies: all_nodes.clone(),
                    url: health_url.clone(),
                    interval: 30,
                    tolerance: 25,
                    strategy: None,
                },
                ProxyGroupConfig {
                    name: "🛡️ Fallback-PQ".to_string(),
                    group_type: ProxyGroupType::Fallback,
                    proxies: vec![n_vless_nat, n_vless_rnd, n_vless_xor, n_anytls, n_ss2022],
                    url: health_url.clone(),
                    interval: 30,
                    tolerance: 50,
                    strategy: None,
                },
                ProxyGroupConfig {
                    name: "⚖️ Balance-MultiProto".to_string(),
                    group_type: ProxyGroupType::LoadBalance,
                    proxies: all_nodes,
                    url: health_url,
                    interval: 60,
                    tolerance: 50,
                    strategy: Some("round-robin".to_string()),
                },
            ],
            rule_providers: HashMap::new(),
            rules: vec![
                format!("DST-PORT,{},🚀 Proxy", http_target_addr.port()),
                "DOMAIN-SUFFIX,anthropic.com,🚀 Proxy".to_string(),
                "DOMAIN-SUFFIX,openai.com,🚀 Proxy".to_string(),
                "DOMAIN-SUFFIX,github.com,🚀 Proxy".to_string(),
                "DOMAIN-SUFFIX,googleapis.com,⚡ Auto-Best".to_string(),
                "DOMAIN-KEYWORD,google,⚡ Auto-Best".to_string(),
                "DOMAIN-SUFFIX,ads.example.com,REJECT".to_string(),
                "GEOIP,CLOUDFLARE,🛡️ Fallback-PQ".to_string(),
                "GEOIP,TELEGRAM,🚀 Proxy".to_string(),
                "GEOIP,CN,DIRECT".to_string(),
                "IP-CIDR,10.0.0.0/8,DIRECT".to_string(),
                "MATCH,🚀 Proxy".to_string(),
            ],
        };

        Ok((
            Self {
                http_target_addr,
                ss2022_addr,
                ss_chacha_addr,
                vless_pq_native_0rtt_addr,
                vless_pq_xorpub_1rtt_addr,
                vless_pq_random_0rtt_addr,
                anytls_v2_addr,
                trusted_ca_der: cert_der,
                shutdown_tx,
                _tasks: tasks,
            },
            cfg,
        ))
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for DemoCluster {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DemoClusterInfo {
    pub enabled: bool,
    pub http_benchmark_origin: String,
    pub endpoints: HashMap<String, String>,
}

/// Real runtime state of the `smoltcp` TUN subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunRuntimeMode {
    /// TUN subsystem is stopped.
    Disabled,
    /// In-process L3 packet channel mode (`auto-route: false`, no OS network interface attached).
    Virtual,
    /// Attached to a real OS kernel TUN interface with configured IP/MTU/routes (`auto-route: true`).
    OsTun,
}

impl TunRuntimeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Virtual => "virtual",
            Self::OsTun => "os-tun",
        }
    }
}

struct MixedService {
    listen_spec: String,
    bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl MixedService {
    async fn stop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

struct DnsService {
    listen_spec: String,
    bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl DnsService {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.udp_task.await;
        let _ = self.tcp_task.await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OsTunEffectiveInputs {
    tun_config: TunConfig,
    bypass_ips: Vec<IpAddr>,
    dns_bypass_ips: Vec<IpAddr>,
    fake_ip_net: ipnet::Ipv4Net,
    gateway_ipv4: std::net::Ipv4Addr,
    route_exclude_cidrs: Vec<ipnet::IpNet>,
    local_dns_addr: Option<SocketAddr>,
}

impl OsTunEffectiveInputs {
    fn from_config_and_dns(
        cfg: &ClashConfig,
        dns: &FakeIpDnsEngine,
        local_dns_addr: Option<SocketAddr>,
    ) -> Self {
        let bypass_ips = collect_proxy_bypass_ips(cfg);
        let dns_bypass_ips = collect_dns_bypass_ips(dns, &bypass_ips);
        let fake_ip_net = dns.fake_ip_net();
        let gateway_ipv4 = dns.gateway_ipv4();
        let route_exclude_cidrs = cfg.tun.effective_route_exclude_cidrs(fake_ip_net);
        Self {
            tun_config: cfg.tun.clone(),
            bypass_ips,
            dns_bypass_ips,
            fake_ip_net,
            gateway_ipv4,
            route_exclude_cidrs,
            local_dns_addr,
        }
    }
}

struct TunService {
    config: TunConfig,
    mode: TunRuntimeMode,
    os_inputs: Option<OsTunEffectiveInputs>,
    ipv6_enabled: Arc<std::sync::atomic::AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
    os_guard: Option<Arc<OsTunGuard>>,
}

fn evaluate_tun_transition(
    current_tun: Option<&TunService>,
    new_cfg: &ClashConfig,
    new_dns: &FakeIpDnsEngine,
    local_dns_addr: Option<SocketAddr>,
) -> (bool, bool) {
    // Keep an active virtual packet bridge (e.g. Android VpnService / macOS NEPacketTunnelProvider)
    // alive across live profile/rule/node reloads even if `mtu` differs (host VPN session owns MTU).
    let preserve_virtual_tun = matches!(
        current_tun,
        Some(t)
            if t.mode == TunRuntimeMode::Virtual
                && new_cfg.tun.enable
                && !new_cfg.tun.auto_route
    );
    if preserve_virtual_tun {
        return (true, false);
    }
    let need_tun_change = match current_tun {
        Some(t) if t.mode == TunRuntimeMode::OsTun => {
            if !new_cfg.tun.enable || !new_cfg.tun.auto_route {
                true
            } else {
                let target_os_inputs =
                    OsTunEffectiveInputs::from_config_and_dns(new_cfg, new_dns, local_dns_addr);
                t.os_inputs.as_ref() != Some(&target_os_inputs)
            }
        }
        Some(t) => !new_cfg.tun.enable || new_cfg.tun.auto_route || t.config != new_cfg.tun,
        None => new_cfg.tun.enable,
    };
    (false, need_tun_change)
}

impl TunService {
    async fn stop(mut self) {
        // Signal `spawn_userspace_tun` FIRST so it stops consuming/blocking and drops `ingress_rx`
        // immediately, preventing a 1-worker Tokio ABBA deadlock when `rx_thread` is parked in
        // `ingress_tx.blocking_send` while `os_guard.stop_now()` joins `rx_thread`.
        let _ = self.shutdown_tx.send(true);
        if let Some(guard) = self.os_guard.take() {
            let _ = tokio::task::spawn_blocking(move || guard.stop_now()).await;
        }
        let abort_handle = self.task.abort_handle();
        if tokio::time::timeout(Duration::from_secs(3), &mut self.task)
            .await
            .is_err()
        {
            abort_handle.abort();
            let _ = tokio::time::timeout(Duration::from_millis(500), self.task).await;
        }
    }
}

struct RuntimeServices {
    mixed: MixedService,
    dns: Option<DnsService>,
    tun: Option<TunService>,
}

impl RuntimeServices {
    fn snapshot_shutdown_senders(&self) -> Vec<watch::Sender<bool>> {
        let mut senders = Vec::with_capacity(3);
        senders.push(self.mixed.shutdown_tx.clone());
        if let Some(d) = &self.dns {
            senders.push(d.shutdown_tx.clone());
        }
        if let Some(t) = &self.tun {
            senders.push(t.shutdown_tx.clone());
        }
        senders
    }
}

fn mixed_listen_spec(cfg: &ClashConfig) -> String {
    let raw_host = cfg.bind_address.trim();
    let bind_host = if cfg.allow_lan || raw_host == "*" || raw_host.is_empty() {
        "0.0.0.0".to_string()
    } else if raw_host.contains(':') && !raw_host.starts_with('[') {
        format!("[{raw_host}]")
    } else {
        raw_host.to_string()
    };
    format!("{bind_host}:{}", cfg.mixed_port)
}

fn collect_proxy_bypass_ips(cfg: &ClashConfig) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for node in &cfg.proxies {
        let (srv, _) = node.server_port();
        let srv = srv.trim();
        if let Ok(ip) = srv.parse::<IpAddr>() {
            ips.push(ip);
        }
    }
    ips.sort_unstable();
    ips.dedup();
    ips
}

fn collect_dns_bypass_ips(dns: &FakeIpDnsEngine, proxy_ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for ns_ip in dns.upstream_bypass_ips() {
        if !proxy_ips.contains(&ns_ip) {
            ips.push(ns_ip);
        }
    }
    ips.sort_unstable();
    ips.dedup();
    ips
}

fn load_optional_mmdb(cfg: &ClashConfig) -> Result<Option<Arc<crate::router::mmdb::MmdbReader>>> {
    if let Some(ref p) = cfg.mmdb_path
        && !p.trim().is_empty()
    {
        let reader = crate::router::mmdb::MmdbReader::from_file(p.trim())?;
        return Ok(Some(Arc::new(reader)));
    }
    Ok(None)
}

fn canonical_ip_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    }
}

fn parse_loopback_or_unspec_port(spec: &str) -> Option<u16> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        let canon = canonical_ip_addr(addr.ip());
        if (canon.is_loopback() || canon.is_unspecified()) && addr.port() != 0 {
            return Some(addr.port());
        }
        return None;
    }
    if let Some(port_str) = trimmed.strip_prefix(':')
        && let Ok(port) = port_str.parse::<u16>()
        && port != 0
    {
        return Some(port);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && host.trim().eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_str.trim().parse::<u16>()
        && port != 0
    {
        return Some(port);
    }
    None
}

fn parse_any_listen_port(spec: &str) -> Option<u16> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return (addr.port() != 0).then_some(addr.port());
    }
    if let Some((_, port_str)) = trimmed.rsplit_once(':')
        && let Ok(port) = port_str.trim().parse::<u16>()
        && port != 0
    {
        return Some(port);
    }
    None
}

fn compute_blocked_local_ports(cfg: &ClashConfig, dns_bound: Option<SocketAddr>) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut push_unique = |p: u16| {
        if p != 0 && !ports.contains(&p) {
            ports.push(p);
        }
    };
    if let Some(ctrl_port) = parse_loopback_or_unspec_port(&cfg.external_controller) {
        push_unique(ctrl_port);
    }
    if let Some(bound) = dns_bound {
        push_unique(bound.port());
    } else if cfg.dns.enable
        && let Some(dns_port) = parse_any_listen_port(&cfg.dns.listen)
    {
        push_unique(dns_port);
    }
    ports
}

fn config_uses_geodata(cfg: &ClashConfig) -> bool {
    if cfg.geodata_mode {
        return true;
    }
    cfg.rules.iter().any(|rule| {
        let prefix = rule.split(',').next().unwrap_or("").trim();
        prefix.eq_ignore_ascii_case("GEOIP") || prefix.eq_ignore_ascii_case("GEOSITE")
    })
}

fn truncate_udp_dns_response_if_needed(req: &[u8], resp: Vec<u8>) -> Vec<u8> {
    let max_udp = crate::dns::wire::extract_edns0_udp_payload_size(req);
    if resp.len() <= max_udp {
        return resp;
    }
    if let Ok(qp) = crate::dns::wire::DnsQueryPacket::parse(req) {
        return crate::dns::wire::build_truncated_dns_header(req, &qp);
    }
    if resp.len() >= 12 {
        let mut fallback = resp[..12].to_vec();
        fallback[2] |= 0x02; // TC=1
        fallback[4..12].fill(0); // QDCOUNT=0, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        return fallback;
    }
    resp
}

async fn spawn_dynamic_dns_server(
    listen_addr: &str,
    router_slot: Arc<RwLock<Arc<Router>>>,
    shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>, JoinHandle<()>)> {
    let is_ephemeral = listen_addr
        .parse::<SocketAddr>()
        .is_ok_and(|addr| addr.port() == 0);
    let max_attempts = if is_ephemeral { 16 } else { 1 };
    let mut held_udp = Vec::new();
    let mut bound_pair = None;
    let mut last_tcp_err = None;
    for _ in 0..max_attempts {
        let candidate_udp = UdpSocket::bind(listen_addr).await.map_err(|e| {
            ProxyError::Io(std::io::Error::new(
                e.kind(),
                format!("bind DNS UDP {listen_addr}: {e}"),
            ))
        })?;
        let candidate_bound = candidate_udp.local_addr()?;
        match TcpListener::bind(candidate_bound).await {
            Ok(tcp) => {
                bound_pair = Some((Arc::new(candidate_udp), candidate_bound, tcp));
                break;
            }
            Err(e) => {
                last_tcp_err = Some((candidate_bound, e));
                held_udp.push(candidate_udp);
            }
        }
    }
    drop(held_udp);
    let (sock, bound, tcp_listener) = match bound_pair {
        Some(pair) => pair,
        None => {
            let (failed_bound, e) = last_tcp_err.expect("at least one DNS bind attempt ran");
            return Err(ProxyError::Io(std::io::Error::new(
                e.kind(),
                format!("bind DNS TCP {failed_bound}: {e}"),
            )));
        }
    };

    let inflight_udp = Arc::new(Semaphore::new(256));
    let mut udp_shutdown = shutdown.clone();
    let router_udp = Arc::clone(&router_slot);
    let udp_handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                changed = udp_shutdown.changed() => {
                    if changed.is_err() || *udp_shutdown.borrow() {
                        break;
                    }
                }
                recv_res = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = recv_res else {
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&inflight_udp).try_acquire_owned() else {
                        continue;
                    };
                    let pkt = buf[..n].to_vec();
                    let sock_clone = Arc::clone(&sock);
                    let dns_engine = Arc::clone(router_udp.read().dns());
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(resp) = dns_engine.handle_dns_packet(&pkt).await {
                            let wire_resp = truncate_udp_dns_response_if_needed(&pkt, resp);
                            let _ = sock_clone.send_to(&wire_resp, peer).await;
                        }
                    });
                }
            }
        }
    });

    let inflight_tcp = Arc::new(Semaphore::new(128));
    let mut tcp_shutdown = shutdown;
    let router_tcp = router_slot;
    let tcp_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = tcp_shutdown.changed() => {
                    if changed.is_err() || *tcp_shutdown.borrow() {
                        break;
                    }
                }
                accepted = tcp_listener.accept() => {
                    let Ok((mut stream, _peer)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&inflight_tcp).try_acquire_owned() else {
                        continue;
                    };
                    let router_conn = Arc::clone(&router_tcp);
                    tokio::spawn(async move {
                        use bytes::{BufMut, BytesMut};
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let _permit = permit;
                        let _ = stream.set_nodelay(true);
                        for _ in 0..32 {
                            let len = match tokio::time::timeout(
                                Duration::from_secs(5),
                                stream.read_u16(),
                            )
                            .await
                            {
                                Ok(Ok(l)) if (12..=8192).contains(&l) => l as usize,
                                _ => break,
                            };
                            let mut req = vec![0u8; len];
                            if !matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(5),
                                    stream.read_exact(&mut req),
                                )
                                .await,
                                Ok(Ok(_))
                            ) {
                                break;
                            }
                            let dns_engine = Arc::clone(router_conn.read().dns());
                            let Ok(resp) = dns_engine.handle_dns_packet(&req).await else {
                                break;
                            };
                            if resp.len() > u16::MAX as usize {
                                break;
                            }
                            let mut frame = BytesMut::with_capacity(2 + resp.len());
                            frame.put_u16(resp.len() as u16);
                            frame.put_slice(&resp);
                            if !matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(5),
                                    stream.write_all(&frame),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    Ok((bound, udp_handle, tcp_handle))
}

/// Summary of sockets and cached state reset during a network interface handoff.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NetworkChangeReport {
    pub closed_active_connections: usize,
    pub reset_udp_nat_sessions: usize,
    pub evicted_tls_sessions: usize,
    pub dns_cache_flushed: bool,
}

fn execute_network_change_reset(router: &Router, hub: &TelemetryHub) -> NetworkChangeReport {
    let reset_udp_nat_sessions = hub.reset_udp_nat_sessions();
    let evicted_tls_sessions = router.notify_network_change();
    let closed_active_connections = hub.close_all_connections();
    hub.push_log(
        "info",
        format!(
            "[Network] Interface handoff recovery: closed_connections={closed_active_connections}, reset_udp_nat={reset_udp_nat_sessions}, evicted_tls_pool={evicted_tls_sessions}, dns_flushed=true"
        ),
    );
    NetworkChangeReport {
        closed_active_connections,
        reset_udp_nat_sessions,
        evicted_tls_sessions,
        dns_cache_flushed: true,
    }
}

fn start_tun_service(
    cfg: &ClashConfig,
    dns: &Arc<FakeIpDnsEngine>,
    local_dns_addr: Option<SocketAddr>,
    router_slot: Arc<RwLock<Arc<Router>>>,
    hub: Arc<TelemetryHub>,
    preconnect_wake: Arc<tokio::sync::Notify>,
    state_dir: PathBuf,
) -> std::result::Result<(TunService, Option<VirtualTunHandle>), std::io::Error> {
    let (tun_stop_tx, tun_stop_rx) = watch::channel(false);
    let initial_ipv6 = if cfg.tun.auto_route {
        cfg.tun.ipv6 || cfg.tun.inet6_address.is_some()
    } else {
        cfg.tun.ipv6
    };
    let ipv6_enabled = Arc::new(std::sync::atomic::AtomicBool::new(initial_ipv6));
    // On Windows Wintun and macOS utun there is no kernel `SO_MARK` / `addDisallowedApplication`
    // exclusion, so drop any non-DNS-hijacked TCP/UDP flow originating from our own PID as a
    // last-resort loop-prevention guard (backed by in-memory `GetExtended*Table` on Windows and
    // in-memory `proc_pidinfo(PROC_PIDLISTFDS)` + `getsockname` on macOS).
    // Linux `/dev/net/tun` uses kernel `SO_MARK` (`0x1a5`) policy routing instead, avoiding
    // `/proc/<pid>/fd` scans on every TUN flow and keeping in-process `ip netns` E2E clients working.
    let drop_self_pid = cfg!(any(target_os = "windows", target_os = "macos")) && cfg.tun.auto_route;
    let (vtun, t_tun) = spawn_userspace_tun_with_options(
        cfg.tun.mtu,
        Arc::clone(&router_slot),
        Arc::clone(&hub),
        tun_stop_rx,
        Arc::clone(&ipv6_enabled),
        drop_self_pid,
    );

    if cfg.tun.auto_route {
        let os_inputs = OsTunEffectiveInputs::from_config_and_dns(cfg, dns, local_dns_addr);
        let fake_ip_net = os_inputs.fake_ip_net;
        let gw_v4 = os_inputs.gateway_ipv4;
        let tun_ipv4_cidr =
            ipnet::Ipv4Net::new(gw_v4, fake_ip_net.prefix_len()).unwrap_or(fake_ip_net);
        let tun_ipv6_cidr = cfg
            .tun
            .inet6_address
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| {
                DEFAULT_TUN_IPV6_CIDR
                    .parse()
                    .expect("valid default IPv6 CIDR")
            });
        let enable_ipv6 = cfg.tun.ipv6 || cfg.tun.inet6_address.is_some();

        let router_for_hook = Arc::clone(&router_slot);
        let hub_for_hook = Arc::clone(&hub);
        let pc_wake_for_hook = Arc::clone(&preconnect_wake);
        let net_change_hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let r = Arc::clone(&router_for_hook.read());
            let _ = execute_network_change_reset(&r, &hub_for_hook);
            pc_wake_for_hook.notify_one();
        });

        let spec = TunLaunchSpec {
            device_name: cfg.tun.device.clone(),
            mtu: cfg.tun.mtu,
            auto_route: cfg.tun.auto_route,
            strict_route: cfg.tun.strict_route,
            enable_ipv6,
            auto_detect_interface: cfg.tun.auto_detect_interface,
            dns_hijack: cfg.tun.dns_hijack,
            fake_ip_net,
            tun_ipv4_cidr,
            tun_ipv6_cidr,
            bypass_ips: os_inputs.bypass_ips.clone(),
            dns_bypass_ips: os_inputs.dns_bypass_ips.clone(),
            route_exclude_cidrs: os_inputs.route_exclude_cidrs.clone(),
            local_dns_addr: os_inputs.local_dns_addr,
            wintun_dll_path: cfg.tun.wintun_path.as_ref().map(PathBuf::from),
            state_dir,
            // Netwatch always flushes the live router's `FakeIpDnsEngine` via `network_change_hook`
            // (which reads `router_slot`), so avoid pinning a stale pre-reload `FakeIpDnsEngine`.
            dns_engine: None,
            network_change_hook: Some(net_change_hook),
        };

        match attach_os_tun_with_spec(spec, vtun) {
            Ok(guard) => {
                hub.push_log(
                    "info",
                    format!(
                        "Attached smoltcp TUN stack to OS interface '{}' (MTU {}, strict_route={})",
                        cfg.tun.device, cfg.tun.mtu, cfg.tun.strict_route
                    ),
                );
                Ok((
                    TunService {
                        config: cfg.tun.clone(),
                        mode: TunRuntimeMode::OsTun,
                        os_inputs: Some(os_inputs),
                        ipv6_enabled,
                        shutdown_tx: tun_stop_tx,
                        task: t_tun,
                        os_guard: Some(Arc::new(guard)),
                    },
                    None,
                ))
            }
            Err(err) => {
                let _ = tun_stop_tx.send(true);
                t_tun.abort();
                Err(err)
            }
        }
    } else {
        hub.push_log(
            "info",
            format!(
                "Userspace smoltcp TUN stack ({}, MTU {}) active in virtual packet mode",
                cfg.tun.stack, cfg.tun.mtu
            ),
        );
        Ok((
            TunService {
                config: cfg.tun.clone(),
                mode: TunRuntimeMode::Virtual,
                os_inputs: None,
                ipv6_enabled,
                shutdown_tx: tun_stop_tx,
                task: t_tun,
                os_guard: None,
            },
            Some(vtun),
        ))
    }
}

/// Platform-aware preconnection and DNS pre-warming policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreconnectPolicy {
    /// Desktop (`Windows`, `macOS`, `Linux`): keeps `2` warm multiplexed AnyTLS v2 sessions
    /// and proactively refreshes proxy server DNS on a 20s replenish loop.
    Desktop,
    /// Mobile (`Android`): event-driven one-shot 1-session prewarm ONLY on VPN start,
    /// manual node switch, network handoff, or screen-on; zero periodic timer (`0 Hz` idle).
    Mobile,
    /// Completely disable proactive preconnection.
    Disabled,
}

impl PreconnectPolicy {
    pub fn platform_default() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Mobile
        }
        #[cfg(not(target_os = "android"))]
        {
            Self::Desktop
        }
    }

    pub fn target_sessions(self) -> usize {
        match self {
            Self::Desktop => 2,
            Self::Mobile => 1,
            Self::Disabled => 0,
        }
    }
}

#[derive(Clone)]
struct EngineStateSnapshot {
    config: ClashConfig,
    raw_yaml: String,
    router: Arc<Router>,
    mixed_policy: MixedInboundPolicy,
    mixed_addr: SocketAddr,
    dns_addr: Option<SocketAddr>,
    tun_mode: TunRuntimeMode,
}

struct EngineState {
    snapshot: Arc<EngineStateSnapshot>,
    next_seq: u64,
    mode_seq: u64,
    unified_delay_seq: u64,
    log_level_seq: u64,
    saved_selections: HashMap<String, String>,
    selection_seqs: HashMap<String, (String, u64)>,
}

/// Atomically pairs the active loopback [`DemoCluster`] with the corresponding
/// extra trusted CA certificates so readers can never observe a torn state
/// between `demo_info()` and `extra_ca_der()`.
struct DemoSandboxState {
    cluster: Option<DemoCluster>,
    extra_ca_der: Vec<CertificateDer<'static>>,
}

impl DemoSandboxState {
    fn new(cluster: Option<DemoCluster>, extra_ca_der: Vec<CertificateDer<'static>>) -> Self {
        debug_assert_eq!(cluster.is_some(), !extra_ca_der.is_empty());
        Self {
            cluster,
            extra_ca_der,
        }
    }

    fn set_demo(&mut self, cluster: DemoCluster) -> Option<DemoCluster> {
        self.extra_ca_der = vec![cluster.trusted_ca_der.clone()];
        self.cluster.replace(cluster)
    }

    fn clear_demo(&mut self) -> Option<DemoCluster> {
        self.extra_ca_der.clear();
        self.cluster.take()
    }

    fn non_demo_extra_ca(&self) -> Vec<CertificateDer<'static>> {
        if self.cluster.is_some() {
            Vec::new()
        } else {
            self.extra_ca_der.clone()
        }
    }
}

/// Top-level `rust-clash` runtime engine managing Mixed Inbound, Fake-IP DNS,
/// `smoltcp` Userspace/OS TUN, `Router`, hot-reloadable `ClashConfig`, and `TelemetryHub`.
pub struct ProxyEngine {
    state: RwLock<EngineState>,
    config_path: Option<PathBuf>,
    router_slot: Arc<RwLock<Arc<Router>>>,
    mixed_policy: Arc<RwLock<MixedInboundPolicy>>,
    services: Arc<AsyncMutex<RuntimeServices>>,
    service_shutdown_txs: Mutex<Vec<watch::Sender<bool>>>,
    hub: Arc<TelemetryHub>,
    active_os_tun: Arc<RwLock<Option<Arc<OsTunGuard>>>>,
    last_tun_error: RwLock<Option<String>>,
    virtual_tun: Mutex<Option<VirtualTunHandle>>,
    state_dir: RwLock<PathBuf>,
    persist_fake_ip: std::sync::atomic::AtomicBool,
    profile_manager: RwLock<Option<Arc<crate::profile::ProfileManager>>>,
    geodata_manager: RwLock<Option<Arc<crate::router::geodata::GeoDataManager>>>,
    demo_sandbox: Arc<RwLock<DemoSandboxState>>,
    preconnect_policy: RwLock<PreconnectPolicy>,
    preconnect_wake: Arc<tokio::sync::Notify>,
    low_power_mode: Arc<std::sync::atomic::AtomicBool>,
    low_power_wake: Arc<tokio::sync::Notify>,
    shutting_down: std::sync::atomic::AtomicBool,
    dns_bind_fallback_disabled: std::sync::atomic::AtomicBool,
    ephemeral_secret: RwLock<Option<String>>,
    controller_discovery: RwLock<Option<(PathBuf, SocketAddr)>>,
    shutdown_tx: watch::Sender<bool>,
    _bg_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ProxyEngine {
    pub async fn start(cfg: ClashConfig) -> Result<Arc<Self>> {
        Self::start_internal(cfg, None, None, default_state_dir(), false).await
    }

    pub async fn start_with_state_dir(cfg: ClashConfig, state_dir: PathBuf) -> Result<Arc<Self>> {
        let persist = !state_dir.as_os_str().is_empty();
        Self::start_internal(cfg, None, None, state_dir, persist).await
    }

    pub async fn start_with_options(
        cfg: ClashConfig,
        state_dir: PathBuf,
        preconnect_policy: PreconnectPolicy,
        dns_seed: Option<crate::dns::PositiveDnsCacheSeed>,
        initial_selections: Option<HashMap<String, String>>,
    ) -> Result<Arc<Self>> {
        let persist = !state_dir.as_os_str().is_empty();
        Self::start_internal_with_options(
            cfg,
            None,
            None,
            state_dir,
            persist,
            preconnect_policy,
            dns_seed,
            initial_selections,
        )
        .await
    }

    pub async fn start_with_path(
        cfg: ClashConfig,
        config_path: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let persist = config_path.is_some();
        Self::start_internal(cfg, None, config_path, default_state_dir(), persist).await
    }

    pub async fn start_from_file(path: impl AsRef<Path>) -> Result<Arc<Self>> {
        let p = path.as_ref().to_path_buf();
        let cfg = ClashConfig::from_file(&p)?;
        Self::start_internal(cfg, None, Some(p), default_state_dir(), true).await
    }

    pub async fn start_demo(
        override_mixed_port: Option<u16>,
        override_controller: Option<String>,
        override_dns_listen: Option<String>,
    ) -> Result<Arc<Self>> {
        let (demo, mut cfg) = DemoCluster::start().await?;
        if let Some(mp) = override_mixed_port {
            cfg.mixed_port = mp;
        }
        if let Some(ctrl) = override_controller {
            cfg.external_controller = ctrl;
        }
        if let Some(dns_l) = override_dns_listen {
            cfg.dns.listen = dns_l;
        }
        Self::start_internal(cfg, Some(demo), None, default_state_dir(), false).await
    }

    /// Build a standalone [`Router`] + [`FakeIpDnsEngine`] + outbounds from `cfg` without binding
    /// any local inbound ports or OS TUN interfaces. Used by `rust-clash probe` and `rust-clash mcp`
    /// when querying configs offline or when no daemon controller is running.
    pub fn build_standalone_router(cfg: &ClashConfig) -> Result<Arc<Router>> {
        cfg.validate()?;
        let state_dir = default_state_dir();
        let extra_ca_der: Vec<CertificateDer<'static>> = Vec::new();
        let _geodata_mgr = crate::router::geodata::GeoDataManager::new(&state_dir, Vec::new());
        let dns_engine = Arc::new(FakeIpDnsEngine::with_extra_ca(
            &cfg.dns_with_merged_hosts(),
            &extra_ca_der,
        )?);
        let outbounds =
            build_outbounds_with_dns(&cfg.proxies, &extra_ca_der, Some(Arc::clone(&dns_engine)))?;
        // Only pin `rule_mmdb` when `cfg.mmdb_path` is explicitly configured; otherwise leave
        // `None` so `matches_geoip_dynamic` dynamically reads `LIVE_GEODATA` on every lookup.
        let mmdb = load_optional_mmdb(cfg)?;
        let router = Router::with_providers_mmdb_and_state_dir(
            cfg.mode,
            outbounds,
            &cfg.proxy_groups,
            &cfg.rules,
            &cfg.rule_providers,
            mmdb,
            Some(&state_dir),
            dns_engine,
        )?;
        router.set_unified_delay(cfg.unified_delay);
        router.set_tun_dns_hijack(cfg.tun.dns_hijack);
        router.set_sniffer(cfg.sniffer.clone());
        Ok(Arc::new(router))
    }

    async fn start_internal(
        cfg: ClashConfig,
        demo_cluster: Option<DemoCluster>,
        config_path: Option<PathBuf>,
        state_dir: PathBuf,
        persist_fake_ip: bool,
    ) -> Result<Arc<Self>> {
        Self::start_internal_with_options(
            cfg,
            demo_cluster,
            config_path,
            state_dir,
            persist_fake_ip,
            PreconnectPolicy::platform_default(),
            None,
            None,
        )
        .await
    }
}

const FAKE_IP_CACHE_FILENAME: &str = "fake_ip_cache.json";
const FAKE_IP_CHECKPOINT_DEBOUNCE: Duration = Duration::from_secs(30);

impl ProxyEngine {
    #[allow(clippy::too_many_arguments)]
    async fn start_internal_with_options(
        mut cfg: ClashConfig,
        demo_cluster: Option<DemoCluster>,
        config_path: Option<PathBuf>,
        state_dir: PathBuf,
        persist_fake_ip: bool,
        preconnect_policy: PreconnectPolicy,
        dns_seed: Option<crate::dns::PositiveDnsCacheSeed>,
        initial_selections: Option<HashMap<String, String>>,
    ) -> Result<Arc<Self>> {
        cfg.normalize_secret();
        cfg.validate()?;
        let initial_ephemeral_secret = if cfg.is_ephemeral_secret {
            cfg.secret.clone()
        } else {
            None
        };
        let canonical_cfg_path = config_path.map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        let extra_ca_der: Vec<CertificateDer<'static>> = demo_cluster
            .as_ref()
            .map(|d| vec![d.trusted_ca_der.clone()])
            .unwrap_or_default();

        let geodata_mgr = Some(Arc::new(crate::router::geodata::GeoDataManager::new(
            &state_dir,
            extra_ca_der.clone(),
        )));

        let mut policy = MixedInboundPolicy::from_config(
            cfg.allow_lan,
            &cfg.authentication,
            &cfg.lan_allowed_ips,
        )?
        .with_blocked_local_ports(compute_blocked_local_ports(&cfg, None));
        let mixed_policy = Arc::new(RwLock::new(policy.clone()));

        let dns_engine = Arc::new(FakeIpDnsEngine::with_extra_ca(
            &cfg.dns_with_merged_hosts(),
            &extra_ca_der,
        )?);
        if persist_fake_ip && !state_dir.as_os_str().is_empty() && demo_cluster.is_none() {
            let _ = dns_engine.load_from_path(&state_dir.join(FAKE_IP_CACHE_FILENAME));
        }
        if let Some(seed) = dns_seed {
            dns_engine.seed_positive_proxy_cache(seed);
        }
        let outbounds =
            build_outbounds_with_dns(&cfg.proxies, &extra_ca_der, Some(Arc::clone(&dns_engine)))?;
        // Only pin `rule_mmdb` when `cfg.mmdb_path` is explicitly configured; otherwise leave
        // `None` so online `Country.mmdb` updates in `LIVE_GEODATA` take effect immediately.
        let mmdb = load_optional_mmdb(&cfg)?;
        let initial_router = Arc::new(Router::with_providers_mmdb_and_state_dir(
            cfg.mode,
            outbounds,
            &cfg.proxy_groups,
            &cfg.rules,
            &cfg.rule_providers,
            mmdb,
            Some(&state_dir),
            Arc::clone(&dns_engine),
        )?);
        initial_router.set_unified_delay(cfg.unified_delay);
        initial_router.set_tun_dns_hijack(cfg.tun.dns_hijack);
        initial_router.set_sniffer(cfg.sniffer.clone());
        if let Some(ref sel) = initial_selections {
            initial_router.apply_saved_selections(sel);
        }
        let router_slot = Arc::new(RwLock::new(Arc::clone(&initial_router)));
        if let Some(ref gm) = geodata_mgr {
            gm.attach_router_slot(Arc::downgrade(&router_slot));
        }
        let hub = Arc::new(TelemetryHub::new());
        hub.set_log_level(&cfg.log_level);
        let preconnect_wake = Arc::new(tokio::sync::Notify::new());
        let recovered = recover_stale_network_state(&state_dir);
        if !recovered.actions_executed.is_empty() {
            hub.push_log(
                "warn",
                format!(
                    "Recovered {} stale OS network journal rule(s) from prior unclean exit",
                    recovered.actions_executed.len()
                ),
            );
        }
        for w in &recovered.warnings {
            hub.push_log("warn", format!("Stale recovery journal warning: {w}"));
        }

        // 1. Mixed HTTP / SOCKS5 Inbound
        let mixed_spec_initial = mixed_listen_spec(&cfg);
        let (mixed_stop_tx, mixed_stop_rx) = watch::channel(false);
        let (mixed_bound, mixed_task) = spawn_mixed_inbound_with_policy(
            &mixed_spec_initial,
            Arc::clone(&router_slot),
            Arc::clone(&mixed_policy),
            Arc::clone(&hub),
            mixed_stop_rx,
        )
        .await?;
        if cfg.mixed_port == 0 {
            cfg.mixed_port = mixed_bound.port();
        }
        let mut mixed_service = MixedService {
            listen_spec: mixed_listen_spec(&cfg),
            bound_addr: mixed_bound,
            shutdown_tx: mixed_stop_tx,
            task: Some(mixed_task),
        };
        hub.push_log(
            "info",
            format!("Mixed HTTP/SOCKS5 inbound listening on {mixed_bound}"),
        );

        // 2. Dynamic UDP + TCP DNS Server
        let mut dns_bind_fallback_disabled = false;
        let (dns_service, dns_bound_opt) = if cfg.dns.enable {
            let (dns_stop_tx, dns_stop_rx) = watch::channel(false);
            match spawn_dynamic_dns_server(&cfg.dns.listen, Arc::clone(&router_slot), dns_stop_rx)
                .await
            {
                Ok((bound, t_udp, t_tcp)) => {
                    cfg.dns.listen = bound.to_string();
                    hub.push_log(
                        "info",
                        format!(
                            "DNS server (UDP+TCP, mode={}) listening on {bound} (pool {})",
                            cfg.dns.enhanced_mode, cfg.dns.fake_ip_range
                        ),
                    );
                    (
                        Some(DnsService {
                            listen_spec: cfg.dns.listen.clone(),
                            bound_addr: bound,
                            shutdown_tx: dns_stop_tx,
                            udp_task: t_udp,
                            tcp_task: t_tcp,
                        }),
                        Some(bound),
                    )
                }
                Err(err) => {
                    dns_bind_fallback_disabled = true;
                    hub.push_log(
                        "warn",
                        format!(
                            "DNS listener bind skipped ({err}); Fake-IP DNS engine remains active without standalone UDP/TCP listener"
                        ),
                    );
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        policy.blocked_local_ports = compute_blocked_local_ports(&cfg, dns_bound_opt);
        *mixed_policy.write() = policy.clone();

        // 3. Userspace / OS `smoltcp` TUN stack
        let mut virtual_tun_opt = None;
        let mut initial_os_tun = None;
        let (tun_service, initial_tun_mode) = if cfg.tun.enable {
            match start_tun_service(
                &cfg,
                &dns_engine,
                dns_bound_opt,
                Arc::clone(&router_slot),
                Arc::clone(&hub),
                Arc::clone(&preconnect_wake),
                state_dir.clone(),
            ) {
                Ok((svc, vtun_opt)) => {
                    let m = svc.mode;
                    initial_os_tun = svc.os_guard.clone();
                    virtual_tun_opt = vtun_opt;
                    (Some(svc), m)
                }
                Err(err) => {
                    mixed_service.stop().await;
                    if let Some(d) = dns_service {
                        d.stop().await;
                    }
                    let msg = format!(
                        "failed to initialize TUN '{}' (auto-route={}): {err}",
                        cfg.tun.device, cfg.tun.auto_route
                    );
                    return Err(ProxyError::Io(std::io::Error::new(err.kind(), msg)));
                }
            }
        } else {
            (None, TunRuntimeMode::Disabled)
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let low_power_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let low_power_wake = Arc::new(tokio::sync::Notify::new());
        let mut bg_tasks = Vec::new();

        // 4. 1Hz Telemetry sampler task (parks at true 0 Hz when in low-power mode & completely idle)
        let hub_tick = Arc::clone(&hub);
        let lp_tick = Arc::clone(&low_power_mode);
        let lp_wake_tick = Arc::clone(&low_power_wake);
        let mut tick_stop = shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_was_nonzero = true;
            loop {
                if lp_tick.load(std::sync::atomic::Ordering::SeqCst)
                    && !last_was_nonzero
                    && !hub_tick.has_unsampled_traffic()
                {
                    let wake_lp = lp_wake_tick.notified();
                    let wake_act = hub_tick.activity_notified();
                    tokio::pin!(wake_lp);
                    tokio::pin!(wake_act);
                    wake_lp.as_mut().enable();
                    wake_act.as_mut().enable();
                    if lp_tick.load(std::sync::atomic::Ordering::SeqCst)
                        && !last_was_nonzero
                        && !hub_tick.has_unsampled_traffic()
                    {
                        hub_tick.set_telemetry_parked(true);
                        tokio::select! {
                            changed = tick_stop.changed() => {
                                hub_tick.set_telemetry_parked(false);
                                if changed.is_err() || *tick_stop.borrow() {
                                    break;
                                }
                            }
                            _ = &mut wake_lp => {}
                            _ = &mut wake_act => {}
                        }
                        hub_tick.set_telemetry_parked(false);
                        interval.reset_immediately();
                        continue;
                    }
                }

                tokio::select! {
                    changed = tick_stop.changed() => {
                        if changed.is_err() || *tick_stop.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        if lp_tick.load(std::sync::atomic::Ordering::SeqCst)
                            && !last_was_nonzero
                            && !hub_tick.has_unsampled_traffic()
                        {
                            continue;
                        }
                        let pt = hub_tick.sample_tick();
                        last_was_nonzero = pt.up > 0 || pt.down > 0;
                    }
                }
            }
        }));

        // 5. Initial & periodic automatic proxy-group health check task (parks at 0 Hz in low-power mode)
        let router_bg = Arc::clone(&router_slot);
        let hub_bg = Arc::clone(&hub);
        let lp_bg = Arc::clone(&low_power_mode);
        let lp_wake_bg = Arc::clone(&low_power_wake);
        let pc_wake_bg = Arc::clone(&preconnect_wake);
        let mut bg_stop = shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            let r0 = Arc::clone(&router_bg.read());
            let prev_eff = r0.effective_primary_outbound().effective_outbound;
            r0.refresh_auto_groups(Duration::from_secs(3)).await;
            if r0.effective_primary_outbound().effective_outbound != prev_eff {
                pc_wake_bg.notify_one();
            }
            hub_bg.push_log(
                "info",
                "Initial URLTest / Fallback / LoadBalance latency probe completed",
            );

            let mut interval = tokio::time::interval(Duration::from_secs(15));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                if lp_bg.load(std::sync::atomic::Ordering::SeqCst) {
                    let wake_lp = lp_wake_bg.notified();
                    tokio::pin!(wake_lp);
                    wake_lp.as_mut().enable();
                    if lp_bg.load(std::sync::atomic::Ordering::SeqCst) {
                        tokio::select! {
                            changed = bg_stop.changed() => {
                                if changed.is_err() || *bg_stop.borrow() {
                                    break;
                                }
                            }
                            _ = &mut wake_lp => {}
                        }
                        let r = Arc::clone(&router_bg.read());
                        r.refresh_due_auto_groups(Duration::from_secs(4), false)
                            .await;
                        interval.reset();
                        continue;
                    }
                }

                tokio::select! {
                    changed = bg_stop.changed() => {
                        if changed.is_err() || *bg_stop.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        if lp_bg.load(std::sync::atomic::Ordering::SeqCst) {
                            continue;
                        }
                        let r = Arc::clone(&router_bg.read());
                        let before = r.effective_primary_outbound().effective_outbound;
                        r.refresh_due_auto_groups(Duration::from_secs(4), false).await;
                        if r.effective_primary_outbound().effective_outbound != before {
                            pc_wake_bg.notify_one();
                        }
                    }
                }
            }
        }));

        if let Some(d) = &demo_cluster {
            hub.push_log(
                "info",
                format!(
                    "Demo multi-protocol cluster active (SS-2022={}, VLESS+PQ-0RTT={}, AnyTLS-v2={}, Origin={})",
                    d.ss2022_addr,
                    d.vless_pq_native_0rtt_addr,
                    d.anytls_v2_addr,
                    d.http_target_addr
                ),
            );
        }

        let raw_yaml = cfg.to_disk_yaml_string()?;
        let initial_saved = initial_selections.unwrap_or_default();
        let initial_snapshot = Arc::new(EngineStateSnapshot {
            config: cfg,
            raw_yaml,
            router: Arc::clone(&initial_router),
            mixed_policy: policy,
            mixed_addr: mixed_bound,
            dns_addr: dns_bound_opt,
            tun_mode: initial_tun_mode,
        });
        let runtime_services = RuntimeServices {
            mixed: mixed_service,
            dns: dns_service,
            tun: tun_service,
        };
        let initial_shutdown_txs = runtime_services.snapshot_shutdown_senders();
        let engine = Arc::new(Self {
            state: RwLock::new(EngineState {
                snapshot: initial_snapshot,
                next_seq: 0,
                mode_seq: 0,
                unified_delay_seq: 0,
                log_level_seq: 0,
                saved_selections: initial_saved,
                selection_seqs: HashMap::new(),
            }),
            config_path: canonical_cfg_path,
            router_slot,
            mixed_policy,
            services: Arc::new(AsyncMutex::new(runtime_services)),
            service_shutdown_txs: Mutex::new(initial_shutdown_txs),
            hub,
            active_os_tun: Arc::new(RwLock::new(initial_os_tun)),
            last_tun_error: RwLock::new(None),
            virtual_tun: Mutex::new(virtual_tun_opt),
            state_dir: RwLock::new(state_dir),
            persist_fake_ip: std::sync::atomic::AtomicBool::new(persist_fake_ip),
            profile_manager: RwLock::new(None),
            geodata_manager: RwLock::new(geodata_mgr),
            demo_sandbox: Arc::new(RwLock::new(DemoSandboxState::new(
                demo_cluster,
                extra_ca_der,
            ))),
            preconnect_policy: RwLock::new(preconnect_policy),
            preconnect_wake,
            low_power_mode,
            low_power_wake,
            shutting_down: std::sync::atomic::AtomicBool::new(false),
            dns_bind_fallback_disabled: std::sync::atomic::AtomicBool::new(
                dns_bind_fallback_disabled,
            ),
            ephemeral_secret: RwLock::new(initial_ephemeral_secret),
            controller_discovery: RwLock::new(None),
            shutdown_tx,
            _bg_tasks: Mutex::new(bg_tasks),
        });
        Self::spawn_http_rule_providers_task(&engine);
        Self::spawn_preconnect_task(&engine);
        Self::spawn_fake_ip_checkpoint_task(&engine);
        Ok(engine)
    }

    /// Persist runtime loopback controller discovery metadata at
    /// `state_dir/rust-clash.controller.json`, automatically re-syncing on
    /// config/profile reloads and cleaning up (PID-guarded) on engine shutdown.
    pub fn publish_controller_discovery(
        &self,
        state_dir: PathBuf,
        bound_addr: SocketAddr,
    ) -> std::io::Result<()> {
        if state_dir.as_os_str().is_empty() {
            return Ok(());
        }
        let Some(addr) = crate::platform::recovery::normalize_loopback_controller_addr(bound_addr)
        else {
            return Ok(());
        };
        *self.controller_discovery.write() = Some((state_dir.clone(), bound_addr));
        let ep = crate::platform::recovery::ControllerRuntimeEndpoint {
            pid: std::process::id(),
            addr,
            secret: self.config_snapshot().secret,
        };
        crate::platform::recovery::write_controller_discovery(&state_dir, &ep)
    }

    /// Re-sync the runtime controller discovery file if one was published for this engine
    /// (for example after a YAML reload or profile switch rotates the active Bearer secret).
    pub fn sync_controller_discovery(&self) {
        let Some((state_dir, bound_addr)) = self.controller_discovery.read().clone() else {
            return;
        };
        let Some(addr) = crate::platform::recovery::normalize_loopback_controller_addr(bound_addr)
        else {
            return;
        };
        let ep = crate::platform::recovery::ControllerRuntimeEndpoint {
            pid: std::process::id(),
            addr,
            secret: self.config_snapshot().secret,
        };
        if let Err(err) = crate::platform::recovery::write_controller_discovery(&state_dir, &ep) {
            tracing::warn!(
                error = %err,
                "Failed synchronizing runtime controller discovery metadata"
            );
        }
    }

    /// Remove the runtime controller discovery file owned by this process PID, if present.
    pub fn cleanup_controller_discovery(&self) {
        if let Some((state_dir, _)) = self.controller_discovery.write().take() {
            crate::platform::recovery::cleanup_controller_discovery(&state_dir, std::process::id());
        }
    }

    fn state_snapshot(&self) -> Arc<EngineStateSnapshot> {
        Arc::clone(&self.state.read().snapshot)
    }

    pub fn config_snapshot(&self) -> ClashConfig {
        self.state_snapshot().config.clone()
    }

    pub fn mixed_policy_snapshot(&self) -> MixedInboundPolicy {
        self.state_snapshot().mixed_policy.clone()
    }

    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    pub fn raw_yaml(&self) -> String {
        self.state_snapshot().raw_yaml.clone()
    }

    pub fn redacted_yaml(&self) -> String {
        self.state_snapshot()
            .config
            .redacted()
            .to_yaml_string()
            .unwrap_or_default()
    }

    pub fn router(&self) -> Arc<Router> {
        Arc::clone(&self.state_snapshot().router)
    }

    pub fn router_slot(&self) -> &Arc<RwLock<Arc<Router>>> {
        &self.router_slot
    }

    pub fn hub(&self) -> &Arc<TelemetryHub> {
        &self.hub
    }

    pub fn mixed_addr(&self) -> SocketAddr {
        self.state_snapshot().mixed_addr
    }

    pub fn dns_addr(&self) -> Option<SocketAddr> {
        self.state_snapshot().dns_addr
    }

    pub fn extra_ca_der(&self) -> Vec<CertificateDer<'static>> {
        self.demo_sandbox.read().extra_ca_der.clone()
    }

    pub fn tun_mode(&self) -> TunRuntimeMode {
        self.state_snapshot().tun_mode
    }

    pub fn is_tun_active(&self) -> bool {
        self.tun_mode() == TunRuntimeMode::OsTun
    }

    pub fn is_virtual_tun_active(&self) -> bool {
        self.tun_mode() == TunRuntimeMode::Virtual
    }

    pub fn last_tun_error(&self) -> Option<String> {
        self.last_tun_error.read().clone()
    }

    /// Return real-time OS TUN driver, adapter, route, DNS, privilege, and loop-protection status.
    pub fn tun_health(&self) -> TunHealthSnapshot {
        if let Some(guard) = self.active_os_tun.read().clone()
            && let Some(mut snap) = guard.health()
        {
            if snap.last_error.is_none() {
                snap.last_error = self.last_tun_error();
            }
            return snap;
        }
        let state_snap = self.state_snapshot();
        let mut snap =
            preflight_system_tun(state_snap.config.tun.wintun_path.as_deref().map(Path::new));
        snap.last_error = self.last_tun_error();
        if state_snap.tun_mode == TunRuntimeMode::Virtual {
            snap.device_name = Some(format!("{} (virtual)", state_snap.config.tun.device));
        }
        snap
    }

    pub fn take_virtual_tun_handle(&self) -> Option<VirtualTunHandle> {
        self.virtual_tun.lock().take()
    }

    /// Perform full session recovery across an OS network handoff (e.g. Android Wi-Fi <-> Cellular,
    /// macOS `NEPacketTunnelProvider.wake()`, or desktop default-gateway change):
    /// synchronously resets UDP NAT tables, evicts pooled AnyTLS/TLS sockets, flushes DNS caches,
    /// aborts in-flight TCP streams, and triggers primary outbound pre-warming on the new link.
    pub fn notify_network_change(&self) -> NetworkChangeReport {
        let report = execute_network_change_reset(&self.router(), &self.hub);
        self.trigger_preconnect();
        report
    }

    pub fn preconnect_policy(&self) -> PreconnectPolicy {
        *self.preconnect_policy.read()
    }

    pub fn set_preconnect_policy(&self, policy: PreconnectPolicy) {
        let mut guard = self.preconnect_policy.write();
        if *guard != policy {
            *guard = policy;
            drop(guard);
            self.trigger_preconnect();
        }
    }

    pub fn trigger_preconnect(&self) {
        self.preconnect_wake.notify_one();
    }

    pub fn set_unified_delay(&self, enabled: bool) {
        let router = {
            let mut st = self.state.write();
            let mut next_snap = (*st.snapshot).clone();
            next_snap.config.unified_delay = enabled;
            if let Ok(y) = next_snap.config.to_disk_yaml_string() {
                next_snap.raw_yaml = y;
            }
            let router = Arc::clone(&next_snap.router);
            st.next_seq = st.next_seq.wrapping_add(1);
            st.unified_delay_seq = st.next_seq;
            st.snapshot = Arc::new(next_snap);
            router
        };
        router.set_unified_delay(enabled);
        self.hub
            .push_log("info", format!("Updated unified-delay to {enabled}"));
    }

    pub fn set_mode(&self, mode: RunMode) {
        let (router, prev_mode) = {
            let mut st = self.state.write();
            let prev_mode = st.snapshot.config.mode;
            let mut next_snap = (*st.snapshot).clone();
            next_snap.config.mode = mode;
            if let Ok(y) = next_snap.config.to_disk_yaml_string() {
                next_snap.raw_yaml = y;
            }
            let router = Arc::clone(&next_snap.router);
            st.next_seq = st.next_seq.wrapping_add(1);
            st.mode_seq = st.next_seq;
            st.snapshot = Arc::new(next_snap);
            (router, prev_mode)
        };
        router.set_mode(mode);
        let migrated = if prev_mode != mode {
            let _ = self.hub.reset_udp_nat_sessions();
            self.hub.close_all_connections()
        } else {
            0
        };
        self.trigger_preconnect();
        if !self.is_demo_sandbox()
            && let Some(mgr) = self.profile_manager()
            && let Err(err) = mgr.save_active_mode(mode)
        {
            tracing::warn!(mode = mode.as_str(), error = %err, "Failed to persist active routing mode");
            self.hub.push_log(
                "warn",
                format!("Failed to persist routing mode '{}': {err}", mode.as_str()),
            );
        }
        self.hub.push_log(
            "info",
            format!(
                "Switched routing mode to '{}' (migrated {migrated} active connection(s))",
                mode.as_str()
            ),
        );
    }

    pub fn select_group_and_persist(&self, group_name: &str, proxy_name: &str) -> Result<()> {
        let (prev_eff, new_eff) = {
            let mut st = self.state.write();
            let router = Arc::clone(&st.snapshot.router);
            let prev_eff = router.effective_outbound_for_group(group_name);
            router.select_group(group_name, proxy_name)?;
            let new_eff = router.effective_outbound_for_group(group_name);
            st.next_seq = st.next_seq.wrapping_add(1);
            let seq = st.next_seq;
            st.saved_selections
                .insert(group_name.to_string(), proxy_name.to_string());
            st.selection_seqs
                .insert(group_name.to_string(), (proxy_name.to_string(), seq));
            (prev_eff, new_eff)
        };
        if !self.is_demo_sandbox()
            && let Some(mgr) = self.profile_manager()
            && let Err(err) = mgr.save_group_selection(group_name, proxy_name)
        {
            tracing::warn!(
                group = group_name,
                proxy = proxy_name,
                error = %err,
                "Failed to persist proxy group selection"
            );
            self.hub.push_log(
                "warn",
                format!("Failed to persist selection '{proxy_name}' in '{group_name}': {err}"),
            );
        }
        let closed_stale = if let Some(ref target_eff) = new_eff
            && prev_eff.as_deref() != Some(target_eff.as_str())
        {
            self.hub.close_connections_for_group(group_name, target_eff)
        } else {
            0
        };
        if prev_eff != new_eff {
            self.trigger_preconnect();
        }
        self.hub.push_log(
            "info",
            format!(
                "Selected outbound '{proxy_name}' in group '{group_name}' (migrated {closed_stale} active connection(s))"
            ),
        );
        Ok(())
    }

    fn spawn_preconnect_task(engine: &Arc<Self>) {
        let weak_eng = Arc::downgrade(engine);
        let mut stop_rx = engine.shutdown_tx.subscribe();
        let lp = Arc::clone(&engine.low_power_mode);
        let lp_wake = Arc::clone(&engine.low_power_wake);
        let pc_wake = Arc::clone(&engine.preconnect_wake);

        let handle = tokio::spawn(async move {
            let mut pending_immediate = true;
            let mut interval = tokio::time::interval(Duration::from_secs(20));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;

            loop {
                let Some(eng) = weak_eng.upgrade() else {
                    break;
                };
                let policy = eng.preconnect_policy();
                let is_lp = lp.load(std::sync::atomic::Ordering::SeqCst);
                drop(eng);

                if is_lp || policy == PreconnectPolicy::Disabled {
                    let wake_lp = lp_wake.notified();
                    tokio::pin!(wake_lp);
                    wake_lp.as_mut().enable();
                    let wake_pc = pc_wake.notified();
                    tokio::pin!(wake_pc);
                    wake_pc.as_mut().enable();
                    let still_parked = weak_eng.upgrade().is_none_or(|e| {
                        lp.load(std::sync::atomic::Ordering::SeqCst)
                            || e.preconnect_policy() == PreconnectPolicy::Disabled
                    });
                    if still_parked {
                        tokio::select! {
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = &mut wake_lp => {
                                pending_immediate = true;
                            }
                            _ = &mut wake_pc => {
                                pending_immediate = true;
                            }
                        }
                        interval.reset();
                        continue;
                    }
                }

                if pending_immediate {
                    pending_immediate = false;
                    if let Some(eng) = weak_eng.upgrade()
                        && !lp.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        let target = eng.preconnect_policy().target_sessions();
                        if target > 0 {
                            let router = eng.router();
                            let _ = tokio::time::timeout(
                                Duration::from_secs(6),
                                router.preconnect_primary(target),
                            )
                            .await;
                        }
                    }
                }

                let Some(eng) = weak_eng.upgrade() else {
                    break;
                };
                let policy = eng.preconnect_policy();
                drop(eng);

                match policy {
                    PreconnectPolicy::Disabled => {
                        continue;
                    }
                    PreconnectPolicy::Mobile => {
                        tokio::select! {
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = pc_wake.notified() => {
                                pending_immediate = true;
                            }
                        }
                    }
                    PreconnectPolicy::Desktop => {
                        tokio::select! {
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = pc_wake.notified() => {
                                pending_immediate = true;
                                interval.reset();
                            }
                            _ = interval.tick() => {
                                if !lp.load(std::sync::atomic::Ordering::SeqCst)
                                    && let Some(eng) = weak_eng.upgrade()
                                {
                                    let router = eng.router();
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(6),
                                        router.preconnect_primary(2),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
        });
        engine._bg_tasks.lock().push(handle);
    }

    fn spawn_http_rule_providers_task(engine: &Arc<Self>) {
        let weak_eng = Arc::downgrade(engine);
        let mut stop_rx = engine.shutdown_tx.subscribe();
        let lp = Arc::clone(&engine.low_power_mode);
        let lp_wake = Arc::clone(&engine.low_power_wake);

        let handle = tokio::spawn(async move {
            // Initial check shortly after startup if any `http` rule-provider is configured
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }

            let mut interval = tokio::time::interval(Duration::from_secs(300));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                if lp.load(std::sync::atomic::Ordering::SeqCst) {
                    let wake = lp_wake.notified();
                    tokio::pin!(wake);
                    wake.as_mut().enable();
                    if lp.load(std::sync::atomic::Ordering::SeqCst) {
                        tokio::select! {
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = &mut wake => {}
                        }
                        interval.reset();
                        continue;
                    }
                }

                if let Some(eng) = weak_eng.upgrade()
                    && !lp.load(std::sync::atomic::Ordering::SeqCst)
                {
                    let cfg = eng.config_snapshot();
                    let has_http = cfg
                        .rule_providers
                        .values()
                        .any(|p| p.provider_type.trim().eq_ignore_ascii_case("http"));
                    if has_http {
                        let fallback_proxy = eng.router().fallback_proxy_outbound();
                        let extra_ca = eng.extra_ca_der();
                        let state_dir = eng.state_dir();
                        let updated = crate::router::ruleset::refresh_http_rule_providers(
                            &cfg.rule_providers,
                            &state_dir,
                            &extra_ca,
                            fallback_proxy.as_ref(),
                            false,
                        )
                        .await;
                        if updated > 0
                            && eng
                                .apply_serialized_config_transition(None, |snap| {
                                    (snap.config.clone(), None)
                                })
                                .await
                                .is_ok()
                        {
                            eng.hub.push_log(
                                "info",
                                format!(
                                    "Refreshed {updated} HTTP rule-provider(s) and hot-reloaded router"
                                ),
                            );
                        }
                    }
                } else if weak_eng.strong_count() == 0 {
                    break;
                }

                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {}
                }
            }
        });
        engine._bg_tasks.lock().push(handle);
    }

    fn spawn_fake_ip_checkpoint_task(engine: &Arc<Self>) {
        let weak_eng = Arc::downgrade(engine);
        let mut stop_rx = engine.shutdown_tx.subscribe();

        let handle = tokio::spawn(async move {
            loop {
                let (weak_router, notify, should_wait) = {
                    let Some(eng) = weak_eng.upgrade() else {
                        break;
                    };
                    let router = eng.router();
                    let notify = router.dns().assignment_notify();
                    let dirty_and_enabled = eng
                        .persist_fake_ip
                        .load(std::sync::atomic::Ordering::Acquire)
                        && !eng.is_demo_sandbox()
                        && router.dns().has_unpersisted_entries();
                    (Arc::downgrade(&router), notify, !dirty_and_enabled)
                };

                if should_wait {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    let skip_wait = weak_eng.upgrade().is_some_and(|eng| {
                        let cur_router = eng.router();
                        let same_router = weak_router
                            .upgrade()
                            .is_some_and(|prev| Arc::ptr_eq(&prev, &cur_router));
                        !same_router
                            || (eng
                                .persist_fake_ip
                                .load(std::sync::atomic::Ordering::Acquire)
                                && !eng.is_demo_sandbox()
                                && cur_router.dns().has_unpersisted_entries())
                    });

                    if !skip_wait {
                        tokio::select! {
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            _ = &mut notified => {}
                        }
                    }

                    // If woken purely by a config-reload router swap (`notify_waiters()`) and the
                    // new router has no unpersisted Fake-IP entries, re-bind immediately at 0 Hz.
                    let rebound_clean = weak_eng.upgrade().is_some_and(|eng| {
                        let cur_router = eng.router();
                        let same_router = weak_router
                            .upgrade()
                            .is_some_and(|prev| Arc::ptr_eq(&prev, &cur_router));
                        !same_router && !cur_router.dns().has_unpersisted_entries()
                    });
                    if rebound_clean {
                        continue;
                    }
                }

                drop(notify);

                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    _ = tokio::time::sleep(FAKE_IP_CHECKPOINT_DEBOUNCE) => {}
                }

                if let Some(eng) = weak_eng.upgrade() {
                    if eng
                        .persist_fake_ip
                        .load(std::sync::atomic::Ordering::Acquire)
                        && eng.router().dns().has_unpersisted_entries()
                    {
                        eng.persist_fake_ip_cache();
                    }
                } else {
                    break;
                }
            }
        });
        engine._bg_tasks.lock().push(handle);
    }

    pub fn is_demo_sandbox(&self) -> bool {
        self.demo_sandbox.read().cluster.is_some()
    }

    fn persist_fake_ip_cache(&self) {
        if !self
            .persist_fake_ip
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let dir = self.state_dir();
        if !dir.as_os_str().is_empty() && !self.is_demo_sandbox() {
            let _ = self
                .router()
                .dns()
                .save_to_path(&dir.join(FAKE_IP_CACHE_FILENAME));
        }
    }

    pub fn flush_dns(&self) {
        let router = self.router();
        router.dns().flush_cache();
        router.bump_epoch();
        if self
            .persist_fake_ip
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let dir = self.state_dir();
            if !dir.as_os_str().is_empty() {
                let _ = std::fs::remove_file(dir.join(FAKE_IP_CACHE_FILENAME));
            }
        }
    }

    pub fn set_low_power_mode(&self, enabled: bool) {
        let _ = self.hub.reap_idle_sessions();
        crate::dns::upstream::reap_expired_dns_upstream_pools();
        if enabled {
            self.persist_fake_ip_cache();
        }
        let router = self.router();
        router.set_low_power_mode(enabled);
        let prev = self
            .low_power_mode
            .swap(enabled, std::sync::atomic::Ordering::SeqCst);
        if prev != enabled {
            self.low_power_wake.notify_waiters();
            if prev && !enabled {
                crate::platform::socket_protect::clear_recent_failed_addrs();
                router.dns().clear_transient_failure_state();
                self.trigger_preconnect();
            }
        }
    }

    pub fn is_low_power_mode(&self) -> bool {
        self.low_power_mode
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn set_log_level(&self, level: String) {
        {
            let mut st = self.state.write();
            let mut next_snap = (*st.snapshot).clone();
            next_snap.config.log_level = level.clone();
            if let Ok(y) = next_snap.config.to_disk_yaml_string() {
                next_snap.raw_yaml = y;
            }
            st.next_seq = st.next_seq.wrapping_add(1);
            st.log_level_seq = st.next_seq;
            st.snapshot = Arc::new(next_snap);
        }
        self.hub
            .push_log("info", format!("Updated log-level to '{level}'"));
        self.hub.set_log_level(&level);
    }

    pub async fn set_allow_lan(&self, allow: bool) -> Result<()> {
        self.apply_config_patch(Some(allow), None, None, None, None, None)
            .await
    }

    pub async fn set_mixed_port(&self, mixed_port: u16) -> Result<()> {
        if mixed_port == 0 {
            return Err(ProxyError::Config(
                "mixed-port must be between 1 and 65535".into(),
            ));
        }
        self.apply_config_patch(None, Some(mixed_port), None, None, None, None)
            .await
    }

    pub async fn set_ipv6(&self, ipv6: bool) -> Result<()> {
        self.apply_config_patch(None, None, Some(ipv6), None, None, None)
            .await
    }

    pub async fn apply_config_patch(
        &self,
        allow_lan: Option<bool>,
        mixed_port: Option<u16>,
        ipv6: Option<bool>,
        tun_enable: Option<bool>,
        tun_strict_route: Option<bool>,
        tun_ipv6: Option<bool>,
    ) -> Result<()> {
        self.apply_config_patch_with_tun_exclude(
            allow_lan,
            mixed_port,
            ipv6,
            tun_enable,
            tun_strict_route,
            tun_ipv6,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn apply_config_patch_with_tun_exclude(
        &self,
        allow_lan: Option<bool>,
        mixed_port: Option<u16>,
        ipv6: Option<bool>,
        tun_enable: Option<bool>,
        tun_strict_route: Option<bool>,
        tun_ipv6: Option<bool>,
        tun_route_exclude_address: Option<Vec<String>>,
    ) -> Result<()> {
        if mixed_port == Some(0) {
            return Err(ProxyError::Config(
                "mixed-port must be between 1 and 65535".into(),
            ));
        }
        if allow_lan.is_none()
            && mixed_port.is_none()
            && ipv6.is_none()
            && tun_enable.is_none()
            && tun_strict_route.is_none()
            && tun_ipv6.is_none()
            && tun_route_exclude_address.is_none()
        {
            return Ok(());
        }

        let tun_exclude_updated = tun_route_exclude_address.is_some();
        let post = self
            .apply_serialized_config_transition(None, move |snap| {
                let mut cfg = snap.config.clone();
                if cfg.mixed_port == 0 {
                    cfg.mixed_port = snap.mixed_addr.port();
                }
                if let Some(allow) = allow_lan {
                    cfg.allow_lan = allow;
                }
                if let Some(mp) = mixed_port {
                    cfg.mixed_port = mp;
                }
                if let Some(v6) = ipv6 {
                    cfg.dns.ipv6 = v6;
                }
                if let Some(en) = tun_enable {
                    cfg.tun.enable = en;
                }
                if let Some(sr) = tun_strict_route {
                    cfg.tun.strict_route = sr;
                }
                if let Some(tv6) = tun_ipv6 {
                    cfg.tun.ipv6 = tv6;
                }
                if let Some(excludes) = tun_route_exclude_address {
                    cfg.tun.route_exclude_address = excludes;
                    cfg.sanitize_tun_route_exclude_address();
                }
                (cfg, None)
            })
            .await?;

        let snap = &post.committed_snapshot;
        if let Some(allow) = allow_lan {
            self.hub
                .push_log("info", format!("Updated allow-lan to {allow}"));
        }
        if mixed_port.is_some() {
            self.hub.push_log(
                "info",
                format!("Updated mixed-port to {}", snap.mixed_addr.port()),
            );
        }
        if let Some(v6) = ipv6 {
            self.hub
                .push_log("info", format!("Updated DNS ipv6 to {v6}"));
        }
        if tun_enable.is_some()
            || tun_strict_route.is_some()
            || tun_ipv6.is_some()
            || tun_exclude_updated
        {
            self.hub.push_log(
                "info",
                format!(
                    "TUN runtime updated: enable={}, strict-route={}, ipv6={}, route-exclude-address={}, mode={}",
                    snap.config.tun.enable,
                    snap.config.tun.strict_route,
                    snap.config.tun.ipv6,
                    snap.config.tun.route_exclude_address.len(),
                    snap.tun_mode.as_str()
                ),
            );
        }

        if !post.was_demo_active
            && let Some(mgr) = self.profile_manager()
        {
            let cur_sel = snap.router.manual_selections_snapshot();
            if let Err(err) = mgr.persist_active_yaml(&snap.config, None, Some(&cur_sel)) {
                tracing::warn!(error = %err, "Failed to persist config patch to active profile");
            }
        }
        Ok(())
    }

    pub async fn set_tun_active(&self, enabled: bool) -> Result<()> {
        self.update_tun_options(Some(enabled), None, None).await
    }

    pub async fn update_tun_options(
        &self,
        enabled: Option<bool>,
        strict_route: Option<bool>,
        ipv6: Option<bool>,
    ) -> Result<()> {
        self.apply_config_patch(None, None, None, enabled, strict_route, ipv6)
            .await
    }

    pub fn state_dir(&self) -> PathBuf {
        self.state_dir.read().clone()
    }

    pub fn set_state_dir_for_test(&self, dir: PathBuf) {
        let persist = !dir.as_os_str().is_empty();
        self.persist_fake_ip
            .store(persist, std::sync::atomic::Ordering::Release);
        *self.state_dir.write() = dir;
        if persist && self.router().dns().has_unpersisted_entries() {
            self.router().dns().assignment_notify().notify_waiters();
        }
    }

    pub fn profile_manager(&self) -> Option<Arc<crate::profile::ProfileManager>> {
        self.profile_manager.read().clone()
    }

    pub fn ensure_profile_manager(self: &Arc<Self>) -> Result<Arc<crate::profile::ProfileManager>> {
        if let Some(existing) = self.profile_manager() {
            return Ok(existing);
        }
        let ca_for_profiles = self.demo_sandbox.read().non_demo_extra_ca();
        let mgr = crate::profile::ProfileManager::open_or_init_with_ca(
            &self.state_dir(),
            ca_for_profiles,
        )?;
        if !self.is_demo_sandbox() {
            let snap = self.state_snapshot();
            if !snap.config.proxies.is_empty()
                && let Ok((disk_cfg, _)) = mgr.load_active_config()
                && disk_cfg.proxies.is_empty()
            {
                let live_sel = snap.router.manual_selections_snapshot();
                if let Err(err) = mgr.persist_active_yaml(&snap.config, None, Some(&live_sel)) {
                    tracing::warn!(error = %err, "Failed to persist initial active profile YAML");
                    self.hub.push_log(
                        "warn",
                        format!("Failed to persist initial active profile YAML: {err}"),
                    );
                }
            }
        }
        self.attach_profile_manager(Arc::clone(&mgr));
        Ok(mgr)
    }

    pub fn geodata_manager(&self) -> Option<Arc<crate::router::geodata::GeoDataManager>> {
        if let Some(existing) = self.geodata_manager.read().clone() {
            return Some(existing);
        }
        let ca = self.demo_sandbox.read().non_demo_extra_ca();
        let created = Arc::new(crate::router::geodata::GeoDataManager::new(
            self.state_dir(),
            ca,
        ));
        created.attach_router_slot(Arc::downgrade(&self.router_slot));
        *self.geodata_manager.write() = Some(Arc::clone(&created));
        Some(created)
    }

    pub fn geodata_status(&self) -> crate::router::geodata::GeoDataStatus {
        match self.geodata_manager() {
            Some(gm) => gm.status(),
            None => crate::router::geodata::GeoDataManager::builtin_status(),
        }
    }

    pub async fn update_geodata(&self) -> Result<crate::router::geodata::GeoDataStatus> {
        let gm = self
            .geodata_manager()
            .ok_or_else(|| ProxyError::Config("GeoDataManager unavailable".into()))?;
        let status = gm.update_default_mirrors().await?;
        self.hub.push_log(
            "info",
            format!(
                "[GeoData] Updated split-tunneling rule databases (source={}, cn_domains={}, intl_domains={}, cn_cidrs={}, mmdb={})",
                status.source_label,
                status.geosite_cn_entries,
                status.geosite_non_cn_entries,
                status.geoip_cn_ranges,
                status.mmdb_present
            ),
        );
        Ok(status)
    }

    /// Attach a persistent `ProfileManager`, apply its saved proxy selections, and spawn its periodic background subscription & GeoData auto-refresh loop.
    pub fn attach_profile_manager(self: &Arc<Self>, mgr: Arc<crate::profile::ProfileManager>) {
        let already_attached = self.profile_manager.read().is_some();
        mgr.attach_router_slot(Arc::downgrade(&self.router_slot));
        let new_dir = mgr.state_dir();
        if *self.state_dir.read() != new_dir {
            *self.state_dir.write() = new_dir.clone();
            let ca = self.demo_sandbox.read().non_demo_extra_ca();
            let gm = Arc::new(crate::router::geodata::GeoDataManager::new(&new_dir, ca));
            gm.attach_router_slot(Arc::downgrade(&self.router_slot));
            *self.geodata_manager.write() = Some(gm);
        }
        if !new_dir.as_os_str().is_empty() && !self.is_demo_sandbox() {
            self.persist_fake_ip
                .store(true, std::sync::atomic::Ordering::Release);
            if self.router().dns().has_unpersisted_entries() {
                self.router().dns().assignment_notify().notify_waiters();
            }
        }
        *self.profile_manager.write() = Some(Arc::clone(&mgr));
        if !self.is_demo_sandbox() {
            let prof_sel = mgr.active_selected_groups();
            if !prof_sel.is_empty() {
                let changed_eff = {
                    let mut st = self.state.write();
                    let router = Arc::clone(&st.snapshot.router);
                    let prev_eff = router.effective_primary_outbound().effective_outbound;
                    router.apply_saved_selections(&prof_sel);
                    st.next_seq = st.next_seq.wrapping_add(1);
                    let seq = st.next_seq;
                    for (k, v) in prof_sel {
                        st.saved_selections.insert(k.clone(), v.clone());
                        st.selection_seqs.insert(k, (v, seq));
                    }
                    router.effective_primary_outbound().effective_outbound != prev_eff
                };
                if changed_eff {
                    self.trigger_preconnect();
                }
            }
        }
        if already_attached {
            return;
        }
        let weak_eng = Arc::downgrade(self);
        let lp = Arc::clone(&self.low_power_mode);
        let lp_wake = Arc::clone(&self.low_power_wake);
        let mut stop_rx = self.shutdown_tx.subscribe();

        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            let mut ticks: u64 = 0;
            loop {
                while lp.load(std::sync::atomic::Ordering::SeqCst) {
                    let wake = lp_wake.notified();
                    tokio::pin!(wake);
                    wake.as_mut().enable();
                    if !lp.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                return;
                            }
                        }
                        _ = &mut wake => {
                            interval.reset();
                        }
                    }
                }

                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        ticks = ticks.wrapping_add(1);
                        let Some(eng) = weak_eng.upgrade() else {
                            break;
                        };
                        if !eng.is_low_power_mode() {
                            let due_ids = mgr.due_auto_update_ids();
                            for id in due_ids {
                                match mgr.refresh_subscription_with_report(&id).await {
                                    Ok((meta, cfg, is_active, rule_rep)) => {
                                        let safe_name =
                                            crate::config::uri::redact_sensitive_text(&meta.name);
                                        let cfg_mode = cfg.mode;
                                        eng.hub.push_log(
                                            "info",
                                            format!(
                                                "Auto-updated subscription profile '{safe_name}' ({} nodes)",
                                                meta.proxy_count
                                            ),
                                        );
                                        if let Some(ref rep) = rule_rep
                                            && let Some(warn_msg) = rep.warning_summary(cfg_mode)
                                        {
                                            eng.hub.push_log(
                                                "warn",
                                                format!("[Profile '{safe_name}'] {warn_msg}"),
                                            );
                                        }
                                        if is_active
                                            && !eng.is_demo_sandbox()
                                            && let Err(err) = eng
                                                .activate_profile_config_with_selections(
                                                    cfg,
                                                    Some(&meta.selected_groups),
                                                )
                                                .await
                                        {
                                            tracing::warn!(
                                                profile_id = %id,
                                                profile_name = %safe_name,
                                                error = %err,
                                                "Failed to activate auto-updated subscription profile"
                                            );
                                            eng.hub.push_log(
                                                "warn",
                                                format!(
                                                    "Auto-updated subscription '{safe_name}' could not be activated live: {err}"
                                                ),
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        eng.hub.push_log(
                                            "warn",
                                            format!("Subscription auto-update failed for '{id}': {err}"),
                                        );
                                    }
                                }
                            }
                            // Refresh GeoData every 6 hours, or 30s after first boot when never downloaded and GeoData rules are active
                            let should_check_geodata = ticks.is_multiple_of(720) || ticks == 1;
                            if should_check_geodata
                                && !eng.is_demo_sandbox()
                                && !eng.state_dir().as_os_str().is_empty()
                                && let Some(gm) = eng.geodata_manager()
                            {
                                let prev_updated_ms = gm.status().last_updated_ms;
                                let eligible = if prev_updated_ms > 0 {
                                    ticks.is_multiple_of(720)
                                } else {
                                    config_uses_geodata(&eng.config_snapshot())
                                };
                                if eligible {
                                    let _ = gm.refresh_if_expired().await;
                                    let new_status = gm.status();
                                    if new_status.last_updated_ms > prev_updated_ms {
                                        eng.hub.push_log(
                                            "info",
                                            format!(
                                                "[GeoData] Auto-refreshed split-tunneling rule databases (source={})",
                                                new_status.source_label
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        self._bg_tasks.lock().push(handle);
    }

    /// Activate a `ClashConfig` from `ProfileManager`, cleanly exiting Demo Sandbox if active and
    /// preserving the active Control API session (`external_controller`, `secret`), LAN/inbound
    /// access policy (`allow_lan`, `bind_address`, `lan_allowed_ips`, `authentication`), and bound
    /// Mixed/DNS/TUN settings so desktop/web clients and OS System Proxy never lose security or connectivity.
    pub async fn activate_profile_config(&self, new_cfg: ClashConfig) -> Result<()> {
        let sel = self.profile_manager().map(|m| m.active_selected_groups());
        self.activate_profile_config_with_selections(new_cfg, sel.as_ref())
            .await
    }

    async fn activate_profile_config_locked(
        &self,
        services: &mut RuntimeServices,
        new_cfg: ClashConfig,
        explicit_selections: Option<&HashMap<String, String>>,
    ) -> Result<(TransitionPostCommit, Option<DemoCluster>)> {
        let fallback_ephemeral = self.ephemeral_secret.read().clone();
        let post = self
            .transition_config_locked(
                services,
                explicit_selections,
                true,
                Some(&[]),
                move |snap| {
                    let mut target_cfg = new_cfg;
                    target_cfg.normalize_secret();
                    let prev = &snap.config;
                    target_cfg.external_controller = prev.external_controller.clone();
                    if prev.secret.as_ref().is_some_and(|s| !s.trim().is_empty())
                        || target_cfg
                            .secret
                            .as_ref()
                            .is_none_or(|s| s.trim().is_empty())
                    {
                        if prev.secret.is_some() {
                            target_cfg.secret = prev.secret.clone();
                            target_cfg.is_ephemeral_secret = prev.is_ephemeral_secret;
                        } else if let Some(eph) = fallback_ephemeral {
                            target_cfg.secret = Some(eph);
                            target_cfg.is_ephemeral_secret = true;
                        }
                    }
                    target_cfg.allow_lan = prev.allow_lan;
                    target_cfg.bind_address = prev.bind_address.clone();
                    target_cfg.lan_allowed_ips = prev.lan_allowed_ips.clone();
                    target_cfg.authentication = prev.authentication.clone();
                    target_cfg.mixed_port = snap.mixed_addr.port();
                    if target_cfg.dns.enable
                        && let Some(bound_dns) = snap.dns_addr
                    {
                        target_cfg.dns.listen = bound_dns.to_string();
                    }
                    if prev.tun.enable {
                        if !prev.tun.ipv6 {
                            target_cfg.dns.ipv6 = false;
                        } else if !prev.tun.auto_route {
                            target_cfg.dns.ipv6 = true;
                        }
                    }
                    target_cfg.tun = prev.tun.clone();
                    (target_cfg, None)
                },
            )
            .await?;

        let old_demo = self.demo_sandbox.write().clear_demo();
        Ok((post, old_demo))
    }

    fn finish_profile_activation_post_commit(
        &self,
        post: TransitionPostCommit,
        old_demo: Option<DemoCluster>,
    ) {
        self.finish_transition_post_commit(&post);
        if let Some(d) = old_demo {
            d.shutdown();
            if !self.state_dir().as_os_str().is_empty() {
                self.persist_fake_ip
                    .store(true, std::sync::atomic::Ordering::Release);
                if self.router().dns().has_unpersisted_entries() {
                    self.router().dns().assignment_notify().notify_waiters();
                }
            }
            self.hub.push_log(
                "info",
                "Exited Demo Sandbox and activated real user profile",
            );
        }
    }

    pub async fn activate_profile_config_with_selections(
        &self,
        new_cfg: ClashConfig,
        explicit_selections: Option<&HashMap<String, String>>,
    ) -> Result<()> {
        let mut services = self.services.lock().await;
        let (post, old_demo) = self
            .activate_profile_config_locked(&mut services, new_cfg, explicit_selections)
            .await?;
        drop(services);
        self.finish_profile_activation_post_commit(post, old_demo);
        Ok(())
    }

    /// Toggle the built-in self-contained Multi-Protocol Demo Sandbox cluster at runtime!
    /// When disabled (`enable = false`), cleanly shuts down all loopback demo servers and
    /// restores the user's active `ProfileManager` profile (or clean Starter profile).
    pub async fn set_demo_sandbox(&self, enable: bool) -> Result<()> {
        let mut services = self.services.lock().await;
        if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "proxy engine is shutting down",
            )));
        }

        if enable {
            if self.is_demo_sandbox() {
                return Ok(());
            }
            let (demo, mut demo_cfg) = DemoCluster::start().await?;
            let demo_ca = vec![demo.trusted_ca_der.clone()];
            let post = match self
                .transition_config_locked(&mut services, None, true, Some(&demo_ca), move |snap| {
                    let prev = &snap.config;
                    demo_cfg.external_controller = prev.external_controller.clone();
                    demo_cfg.secret = prev.secret.clone();
                    demo_cfg.is_ephemeral_secret = prev.is_ephemeral_secret;
                    demo_cfg.allow_lan = prev.allow_lan;
                    demo_cfg.bind_address = prev.bind_address.clone();
                    demo_cfg.lan_allowed_ips = prev.lan_allowed_ips.clone();
                    demo_cfg.authentication = prev.authentication.clone();
                    demo_cfg.mixed_port = snap.mixed_addr.port();
                    if let Some(bound_dns) = snap.dns_addr {
                        demo_cfg.dns.listen = bound_dns.to_string();
                    }
                    if prev.tun.enable && !prev.tun.ipv6 {
                        demo_cfg.dns.ipv6 = false;
                    }
                    demo_cfg.tun = prev.tun.clone();
                    (demo_cfg, None)
                })
                .await
            {
                Ok(post) => post,
                Err(err) => {
                    demo.shutdown();
                    return Err(err);
                }
            };

            let (shutting_down, replaced_demo) = {
                let mut ds = self.demo_sandbox.write();
                if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                    (true, Some(demo))
                } else {
                    (false, ds.set_demo(demo))
                }
            };
            drop(services);
            if let Some(d) = replaced_demo {
                d.shutdown();
            }
            if shutting_down {
                return Err(ProxyError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "proxy engine is shutting down",
                )));
            }
            self.finish_transition_post_commit(&post);
            self.hub.push_log(
                "info",
                "Enabled built-in Multi-Protocol Demo Sandbox cluster",
            );
            Ok(())
        } else {
            if !self.is_demo_sandbox() {
                return Ok(());
            }
            let (target_cfg, saved_sel) = if let Some(mgr) = self.profile_manager() {
                let (cfg, _) = mgr.load_active_config()?;
                let sel = crate::profile::default_selected_groups_for_config(
                    &cfg,
                    &mgr.active_selected_groups(),
                );
                (cfg, Some(sel))
            } else {
                (
                    ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml())?,
                    None,
                )
            };
            let (post, old_demo) = self
                .activate_profile_config_locked(&mut services, target_cfg, saved_sel.as_ref())
                .await?;
            drop(services);
            self.finish_profile_activation_post_commit(post, old_demo);
            Ok(())
        }
    }

    pub fn demo_info(&self) -> DemoClusterInfo {
        match &self.demo_sandbox.read().cluster {
            Some(d) => {
                let mut endpoints = HashMap::new();
                endpoints.insert("SS-2022 (BLAKE3-AES256)".into(), d.ss2022_addr.to_string());
                endpoints.insert("SS-AEAD (ChaCha20)".into(), d.ss_chacha_addr.to_string());
                endpoints.insert(
                    "VLESS+PQ (native.0rtt)".into(),
                    d.vless_pq_native_0rtt_addr.to_string(),
                );
                endpoints.insert(
                    "VLESS+PQ (xorpub.1rtt)".into(),
                    d.vless_pq_xorpub_1rtt_addr.to_string(),
                );
                endpoints.insert(
                    "VLESS+PQ (random.0rtt)".into(),
                    d.vless_pq_random_0rtt_addr.to_string(),
                );
                endpoints.insert(
                    "AnyTLS v2 (TLS1.3 Mux)".into(),
                    d.anytls_v2_addr.to_string(),
                );
                DemoClusterInfo {
                    enabled: true,
                    http_benchmark_origin: format!("http://{}", d.http_target_addr),
                    endpoints,
                }
            }
            None => DemoClusterInfo {
                enabled: false,
                http_benchmark_origin: String::new(),
                endpoints: HashMap::new(),
            },
        }
    }

    pub async fn reload_from_config_path(&self, requested_path: &str) -> Result<()> {
        let Some(allowed_path) = &self.config_path else {
            return Err(ProxyError::Routing(
                "reloading by filesystem path is disabled when started without --config".into(),
            ));
        };
        let req_canon = std::fs::canonicalize(requested_path).map_err(|e| {
            ProxyError::Routing(format!(
                "refusing inaccessible or invalid config path '{requested_path}': {e}"
            ))
        })?;
        let allowed_canon =
            std::fs::canonicalize(allowed_path).unwrap_or_else(|_| allowed_path.clone());
        if req_canon != allowed_canon {
            return Err(ProxyError::Routing(format!(
                "refusing arbitrary file read '{requested_path}'; only configured path '{}' is allowed",
                allowed_canon.display()
            )));
        }
        let yaml_text = std::fs::read_to_string(&req_canon).map_err(|e| {
            ProxyError::Config(format!("failed reading '{}': {e}", req_canon.display()))
        })?;
        self.reload_yaml(&yaml_text).await
    }

    pub async fn reload_yaml(&self, yaml_text: &str) -> Result<()> {
        let parsed_cfg = ClashConfig::from_yaml_str_unchecked(yaml_text).map_err(|e| {
            ProxyError::Config(crate::config::uri::redact_sensitive_text(&e.to_string()))
        })?;
        let had_redacted = yaml_text.contains(REDACTED_SECRET);
        let fallback_ephemeral = self.ephemeral_secret.read().clone();
        let raw_text = yaml_text.to_string();
        let post = self
            .apply_serialized_config_transition(None, move |snap| {
                let mut new_cfg = parsed_cfg;
                new_cfg.restore_redacted_from(&snap.config);
                new_cfg.normalize_secret();
                if new_cfg.secret.is_none() {
                    let preserved_ephemeral = if snap.config.is_ephemeral_secret {
                        snap.config.secret.clone()
                    } else {
                        fallback_ephemeral
                    };
                    if let Some(eph_secret) = preserved_ephemeral {
                        new_cfg.secret = Some(eph_secret);
                        new_cfg.is_ephemeral_secret = true;
                    }
                }
                let raw_override = if had_redacted || new_cfg.is_ephemeral_secret {
                    None
                } else {
                    Some(raw_text)
                };
                (new_cfg, raw_override)
            })
            .await
            .map_err(|e| match e {
                ProxyError::Config(msg) => {
                    ProxyError::Config(crate::config::uri::redact_sensitive_text(&msg))
                }
                other => other,
            })?;
        if !post.was_demo_active
            && let Some(mgr) = self.profile_manager()
        {
            let snap = &post.committed_snapshot;
            let cur_sel = snap.router.manual_selections_snapshot();
            if let Err(err) = mgr.persist_active_yaml(&snap.config, None, Some(&cur_sel)) {
                tracing::warn!(error = %err, "Failed to persist hot-reloaded YAML to active profile");
                self.hub.push_log(
                    "warn",
                    format!(
                        "Hot-reloaded YAML applied in memory, but failed to persist to profile: {err}"
                    ),
                );
            }
        }
        self.hub
            .push_log("info", "Hot-reloaded YAML configuration successfully");
        Ok(())
    }

    async fn restore_stopped_tun(
        &self,
        services: &mut RuntimeServices,
        pending_new_tun: Option<(TunService, Option<VirtualTunHandle>)>,
        stopped_old_tun_cfg: Option<TunConfig>,
    ) {
        if let Some((new_tun, _)) = pending_new_tun {
            new_tun.stop().await;
        }
        if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            *self.active_os_tun.write() = None;
            *self.virtual_tun.lock() = None;
            return;
        }
        if let Some(prev_tun_cfg) = stopped_old_tun_cfg {
            let snap = self.state_snapshot();
            let mut prev_cfg = snap.config.clone();
            prev_cfg.tun = prev_tun_cfg;
            let local_dns = services.dns.as_ref().map(|d| d.bound_addr);
            if let Ok((restored, vtun)) = start_tun_service(
                &prev_cfg,
                snap.router.dns(),
                local_dns,
                Arc::clone(&self.router_slot),
                Arc::clone(&self.hub),
                Arc::clone(&self.preconnect_wake),
                self.state_dir(),
            ) {
                if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                    restored.stop().await;
                    *self.active_os_tun.write() = None;
                    *self.virtual_tun.lock() = None;
                    return;
                }
                let restored_mode = restored.mode;
                *self.active_os_tun.write() = restored.os_guard.clone();
                *self.virtual_tun.lock() = vtun;
                services.tun = Some(restored);
                let mut st = self.state.write();
                let mut next_snap = (*st.snapshot).clone();
                next_snap.tun_mode = restored_mode;
                st.snapshot = Arc::new(next_snap);
            } else {
                *self.active_os_tun.write() = None;
                let mut st = self.state.write();
                let mut next_snap = (*st.snapshot).clone();
                next_snap.tun_mode = TunRuntimeMode::Disabled;
                next_snap.config.tun.enable = false;
                if let Ok(y) = next_snap.config.to_disk_yaml_string() {
                    next_snap.raw_yaml = y;
                }
                st.snapshot = Arc::new(next_snap);
            }
        }
    }

    async fn rollback_failed_transition(
        &self,
        services: &mut RuntimeServices,
        rollback: TransitionRollbackState,
    ) {
        if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some((new_tun, _)) = rollback.pending_new_tun {
                new_tun.stop().await;
            }
            if let Some(cur_tun) = services.tun.take() {
                cur_tun.stop().await;
            }
            if let Some(cur_dns) = services.dns.take() {
                cur_dns.stop().await;
            }
            services.mixed.stop().await;
            *self.active_os_tun.write() = None;
            *self.virtual_tun.lock() = None;
            return;
        }

        if rollback.dns_needs_restore {
            if let Some(cur_dns) = services.dns.take() {
                cur_dns.stop().await;
            }
            if let Some(prev_spec) = rollback.prev_dns_spec {
                let (rb_tx, rb_rx) = watch::channel(false);
                if let Ok((rb_bound, rb_udp, rb_tcp)) =
                    spawn_dynamic_dns_server(&prev_spec, Arc::clone(&self.router_slot), rb_rx).await
                {
                    services.dns = Some(DnsService {
                        listen_spec: prev_spec,
                        bound_addr: rb_bound,
                        shutdown_tx: rb_tx,
                        udp_task: rb_udp,
                        tcp_task: rb_tcp,
                    });
                }
            }
        }

        if rollback.mixed_needs_restore {
            services.mixed.stop().await;

            let (rb_tx, rb_rx) = watch::channel(false);
            if let Ok((rb_bound, rb_task)) = spawn_mixed_inbound_with_policy(
                &rollback.prev_mixed_spec,
                Arc::clone(&self.router_slot),
                Arc::clone(&self.mixed_policy),
                Arc::clone(&self.hub),
                rb_rx,
            )
            .await
            {
                services.mixed = MixedService {
                    listen_spec: rollback.prev_mixed_spec,
                    bound_addr: rb_bound,
                    shutdown_tx: rb_tx,
                    task: Some(rb_task),
                };
            } else {
                let (rb_tx2, rb_rx2) = watch::channel(false);
                if let Ok((rb_bound, rb_task)) = spawn_mixed_inbound_with_policy(
                    &rollback.prev_mixed_fallback_spec,
                    Arc::clone(&self.router_slot),
                    Arc::clone(&self.mixed_policy),
                    Arc::clone(&self.hub),
                    rb_rx2,
                )
                .await
                {
                    services.mixed = MixedService {
                        listen_spec: rollback.prev_mixed_fallback_spec,
                        bound_addr: rb_bound,
                        shutdown_tx: rb_tx2,
                        task: Some(rb_task),
                    };
                }
            }
        }

        self.restore_stopped_tun(
            services,
            rollback.pending_new_tun,
            rollback.stopped_old_tun_cfg,
        )
        .await;
        *self.service_shutdown_txs.lock() = services.snapshot_shutdown_senders();
    }

    async fn apply_serialized_config_transition<F>(
        &self,
        explicit_selections: Option<&HashMap<String, String>>,
        build_fn: F,
    ) -> Result<TransitionPostCommit>
    where
        F: FnOnce(&EngineStateSnapshot) -> (ClashConfig, Option<String>),
    {
        self.transition_config_with(explicit_selections, false, build_fn)
            .await
    }

    async fn transition_config_with<F>(
        &self,
        explicit_selections: Option<&HashMap<String, String>>,
        is_profile_transition: bool,
        build_fn: F,
    ) -> Result<TransitionPostCommit>
    where
        F: FnOnce(&EngineStateSnapshot) -> (ClashConfig, Option<String>),
    {
        let mut services = self.services.lock().await;
        let post = self
            .transition_config_locked(
                &mut services,
                explicit_selections,
                is_profile_transition,
                None,
                build_fn,
            )
            .await?;
        drop(services);
        self.finish_transition_post_commit(&post);
        Ok(post)
    }

    async fn transition_config_locked<F>(
        &self,
        services: &mut RuntimeServices,
        explicit_selections: Option<&HashMap<String, String>>,
        is_profile_transition: bool,
        extra_ca_override: Option<&[CertificateDer<'static>]>,
        build_fn: F,
    ) -> Result<TransitionPostCommit>
    where
        F: FnOnce(&EngineStateSnapshot) -> (ClashConfig, Option<String>),
    {
        if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "proxy engine is shutting down",
            )));
        }

        let (base_snapshot, start_seq, base_saved_selections) = {
            let st = self.state.read();
            (
                Arc::clone(&st.snapshot),
                st.next_seq,
                st.saved_selections.clone(),
            )
        };
        let (mut new_cfg, raw_yaml_override) = build_fn(&base_snapshot);
        new_cfg.normalize_secret();

        // 1. Validate config, pre-flight YAML serialization, and construct new Policy + DNS + Outbounds + MMDB + Router BEFORE touching live listeners!
        new_cfg.validate()?;
        if raw_yaml_override.is_none() {
            let _ = new_cfg.to_disk_yaml_string()?;
        }
        let prev_had_concrete = !base_snapshot.config.proxies.is_empty();
        let prev_router = Arc::clone(&base_snapshot.router);
        let extra_ca = match extra_ca_override {
            Some(slice) => slice.to_vec(),
            None => self.extra_ca_der(),
        };
        let mut new_policy = MixedInboundPolicy::from_config(
            new_cfg.allow_lan,
            &new_cfg.authentication,
            &new_cfg.lan_allowed_ips,
        )?
        .with_blocked_local_ports(compute_blocked_local_ports(&new_cfg, None));
        let new_dns = Arc::new(FakeIpDnsEngine::with_extra_ca(
            &new_cfg.dns_with_merged_hosts(),
            &extra_ca,
        )?);
        new_dns.import_entries_from(prev_router.dns());
        self.persist_fake_ip_cache();
        let new_outbounds =
            build_outbounds_with_dns(&new_cfg.proxies, &extra_ca, Some(Arc::clone(&new_dns)))?;
        // Only pin `rule_mmdb` when `new_cfg.mmdb_path` is explicitly configured; otherwise leave
        // `None` so online `Country.mmdb` updates in `LIVE_GEODATA` take effect immediately.
        let mmdb = load_optional_mmdb(&new_cfg)?;
        let cur_state_dir = self.state_dir();
        let new_router = Arc::new(Router::with_providers_mmdb_and_state_dir(
            new_cfg.mode,
            new_outbounds,
            &new_cfg.proxy_groups,
            &new_cfg.rules,
            &new_cfg.rule_providers,
            mmdb,
            Some(&cur_state_dir),
            Arc::clone(&new_dns),
        )?);
        new_router.set_unified_delay(new_cfg.unified_delay);
        new_router.set_tun_dns_hijack(new_cfg.tun.dns_hijack);
        new_router.set_sniffer(new_cfg.sniffer.clone());
        new_router.set_low_power_mode(self.is_low_power_mode());
        new_router.import_delays_from(&prev_router);

        let carried_selections = if is_profile_transition {
            match explicit_selections {
                Some(explicit) => {
                    crate::profile::default_selected_groups_for_config(&new_cfg, explicit)
                }
                None => {
                    crate::profile::default_selected_groups_for_config(&new_cfg, &HashMap::new())
                }
            }
        } else {
            let mut carried = prev_router.manual_selections_snapshot();
            for (k, v) in &base_saved_selections {
                carried.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if !prev_had_concrete && !new_cfg.proxies.is_empty() {
                carried.retain(|_, v| v != "DIRECT");
            }
            if let Some(explicit) = explicit_selections {
                for (k, v) in explicit {
                    carried.insert(k.clone(), v.clone());
                }
            }
            carried
        };
        new_router.apply_saved_selections(&carried_selections);

        let target_mixed_spec = mixed_listen_spec(&new_cfg);
        let need_mixed_rebind = services.mixed.listen_spec != target_mixed_spec;
        let need_dns_change = match &services.dns {
            Some(d) => !new_cfg.dns.enable || d.listen_spec != new_cfg.dns.listen,
            None => new_cfg.dns.enable,
        };

        let mut rollback = TransitionRollbackState {
            prev_mixed_spec: services.mixed.listen_spec.clone(),
            prev_mixed_fallback_spec: services.mixed.bound_addr.to_string(),
            mixed_needs_restore: false,
            prev_dns_spec: services.dns.as_ref().map(|d| d.listen_spec.clone()),
            dns_needs_restore: false,
            pending_new_tun: None,
            stopped_old_tun_cfg: None,
        };

        // 2. Rebind or toggle UDP+TCP DNS Server FIRST if `dns.enable` or `dns.listen` changed
        // so any subsequent OS TUN launch (`start_tun_service`) receives the newly bound `local_dns`!
        if need_dns_change {
            if !new_cfg.dns.enable {
                if let Some(old_dns) = services.dns.take() {
                    old_dns.stop().await;
                    rollback.dns_needs_restore = true;
                    self.hub.push_log("info", "Stopped DNS server");
                }
            } else {
                let startup_dns_fallback = self
                    .dns_bind_fallback_disabled
                    .load(std::sync::atomic::Ordering::SeqCst);
                let allow_dns_port_conflict_fallback = is_profile_transition
                    || (startup_dns_fallback
                        && new_cfg.dns.listen == base_snapshot.config.dns.listen);
                let target_dns_port = parse_any_listen_port(&new_cfg.dns.listen).unwrap_or(0);
                let same_dns_port = target_dns_port != 0
                    && services
                        .dns
                        .as_ref()
                        .is_some_and(|d| d.bound_addr.port() == target_dns_port);

                if !same_dns_port {
                    let (d_tx, d_rx) = watch::channel(false);
                    match spawn_dynamic_dns_server(
                        &new_cfg.dns.listen,
                        Arc::clone(&self.router_slot),
                        d_rx,
                    )
                    .await
                    {
                        Ok((bound, t_udp, t_tcp)) => {
                            new_cfg.dns.listen = bound.to_string();
                            if let Some(old_dns) = services.dns.take() {
                                old_dns.stop().await;
                            }
                            services.dns = Some(DnsService {
                                listen_spec: new_cfg.dns.listen.clone(),
                                bound_addr: bound,
                                shutdown_tx: d_tx,
                                udp_task: t_udp,
                                tcp_task: t_tcp,
                            });
                            rollback.dns_needs_restore = true;
                            self.hub
                                .push_log("info", format!("Rebound UDP+TCP DNS to {bound}"));
                        }
                        Err(err) => {
                            let is_port_conflict = matches!(
                                &err,
                                ProxyError::Io(io_e)
                                    if matches!(
                                        io_e.kind(),
                                        std::io::ErrorKind::AddrInUse
                                            | std::io::ErrorKind::PermissionDenied
                                    )
                            );
                            if allow_dns_port_conflict_fallback && is_port_conflict {
                                if let Some(old_dns) = services.dns.take() {
                                    old_dns.stop().await;
                                    rollback.dns_needs_restore = true;
                                }
                                tracing::warn!(
                                    listen = %new_cfg.dns.listen,
                                    error = %err,
                                    "DNS standalone UDP/TCP listener bind skipped due to port conflict; keeping Fake-IP DNS engine active"
                                );
                                self.hub.push_log(
                                    "warn",
                                    format!(
                                        "DNS listener bind skipped ({err}); Fake-IP DNS engine remains active"
                                    ),
                                );
                            } else {
                                self.rollback_failed_transition(services, rollback).await;
                                return Err(err);
                            }
                        }
                    }
                } else {
                    if let Some(old_dns) = services.dns.take() {
                        old_dns.stop().await;
                        rollback.dns_needs_restore = true;
                    }
                    let (d_tx, d_rx) = watch::channel(false);
                    match spawn_dynamic_dns_server(
                        &new_cfg.dns.listen,
                        Arc::clone(&self.router_slot),
                        d_rx,
                    )
                    .await
                    {
                        Ok((bound, t_udp, t_tcp)) => {
                            new_cfg.dns.listen = bound.to_string();
                            services.dns = Some(DnsService {
                                listen_spec: new_cfg.dns.listen.clone(),
                                bound_addr: bound,
                                shutdown_tx: d_tx,
                                udp_task: t_udp,
                                tcp_task: t_tcp,
                            });
                            rollback.dns_needs_restore = true;
                        }
                        Err(err) => {
                            let is_port_conflict = matches!(
                                &err,
                                ProxyError::Io(io_e)
                                    if matches!(
                                        io_e.kind(),
                                        std::io::ErrorKind::AddrInUse
                                            | std::io::ErrorKind::PermissionDenied
                                    )
                            );
                            if allow_dns_port_conflict_fallback && is_port_conflict {
                                tracing::warn!(
                                    listen = %new_cfg.dns.listen,
                                    error = %err,
                                    "DNS standalone UDP/TCP listener bind skipped due to port conflict; keeping Fake-IP DNS engine active"
                                );
                                self.hub.push_log(
                                    "warn",
                                    format!(
                                        "DNS listener bind skipped ({err}); Fake-IP DNS engine remains active"
                                    ),
                                );
                            } else {
                                self.rollback_failed_transition(services, rollback).await;
                                return Err(err);
                            }
                        }
                    }
                }
            }
        }

        // 3. Rebind Mixed Inbound if port / bind-address / allow-lan changed
        if need_mixed_rebind {
            let same_port =
                new_cfg.mixed_port != 0 && services.mixed.bound_addr.port() == new_cfg.mixed_port;
            if !same_port {
                let (m_tx, m_rx) = watch::channel(false);
                match spawn_mixed_inbound_with_policy(
                    &target_mixed_spec,
                    Arc::clone(&self.router_slot),
                    Arc::clone(&self.mixed_policy),
                    Arc::clone(&self.hub),
                    m_rx,
                )
                .await
                {
                    Ok((bound, task)) => {
                        if new_cfg.mixed_port == 0 {
                            new_cfg.mixed_port = bound.port();
                        }
                        let new_svc = MixedService {
                            listen_spec: mixed_listen_spec(&new_cfg),
                            bound_addr: bound,
                            shutdown_tx: m_tx,
                            task: Some(task),
                        };
                        let mut old_svc = std::mem::replace(&mut services.mixed, new_svc);
                        old_svc.stop().await;
                        rollback.mixed_needs_restore = true;
                    }
                    Err(err) => {
                        self.rollback_failed_transition(services, rollback).await;
                        return Err(err);
                    }
                }
            } else {
                services.mixed.stop().await;
                rollback.mixed_needs_restore = true;

                let (m_tx, m_rx) = watch::channel(false);
                match spawn_mixed_inbound_with_policy(
                    &target_mixed_spec,
                    Arc::clone(&self.router_slot),
                    Arc::clone(&self.mixed_policy),
                    Arc::clone(&self.hub),
                    m_rx,
                )
                .await
                {
                    Ok((bound, task)) => {
                        services.mixed = MixedService {
                            listen_spec: mixed_listen_spec(&new_cfg),
                            bound_addr: bound,
                            shutdown_tx: m_tx,
                            task: Some(task),
                        };
                    }
                    Err(err) => {
                        self.rollback_failed_transition(services, rollback).await;
                        return Err(err);
                    }
                }
            }
            self.hub.push_log(
                "info",
                format!(
                    "Rebound Mixed HTTP/SOCKS5 inbound to {}",
                    services.mixed.bound_addr
                ),
            );
        }

        // 4. Evaluate TUN transition AFTER step 2 DNS rebind so `local_dns_addr` reflects the
        // newly bound DNS listener, and apply with full rollback record (`stopped_old_tun_cfg`).
        let post_rebind_dns_addr = services.dns.as_ref().map(|d| d.bound_addr);
        let (preserve_virtual_tun, need_tun_change) = evaluate_tun_transition(
            services.tun.as_ref(),
            &new_cfg,
            &new_dns,
            post_rebind_dns_addr,
        );
        if need_tun_change {
            if let Some(old_tun) = services.tun.take() {
                rollback.stopped_old_tun_cfg = Some(old_tun.config.clone());
                old_tun.stop().await;
                *self.active_os_tun.write() = None;
                *self.virtual_tun.lock() = None;
                let mut st = self.state.write();
                let mut next_snap = (*st.snapshot).clone();
                next_snap.tun_mode = TunRuntimeMode::Disabled;
                st.snapshot = Arc::new(next_snap);
            }
            if new_cfg.tun.enable {
                let local_dns = post_rebind_dns_addr;
                match start_tun_service(
                    &new_cfg,
                    &new_dns,
                    local_dns,
                    Arc::clone(&self.router_slot),
                    Arc::clone(&self.hub),
                    Arc::clone(&self.preconnect_wake),
                    self.state_dir(),
                ) {
                    Ok(started) => {
                        *self.last_tun_error.write() = None;
                        rollback.pending_new_tun = Some(started);
                    }
                    Err(err) => {
                        let msg = format!(
                            "failed to enable TUN '{}' (auto-route={}): {err}",
                            new_cfg.tun.device, new_cfg.tun.auto_route
                        );
                        *self.last_tun_error.write() = Some(msg.clone());
                        self.rollback_failed_transition(services, rollback).await;
                        self.hub.push_log("error", &msg);
                        return Err(ProxyError::Io(std::io::Error::new(err.kind(), msg)));
                    }
                }
            } else {
                *self.last_tun_error.write() = None;
            }
        }

        // Pre-commit YAML serialization BEFORE mutating live locks or services so `to_disk_yaml_string` can NEVER fail mid-commit!
        let mut yaml_to_store = match raw_yaml_override {
            Some(raw) => raw,
            None => match new_cfg.to_disk_yaml_string() {
                Ok(yaml) => yaml,
                Err(err) => {
                    self.rollback_failed_transition(services, rollback).await;
                    return Err(err);
                }
            },
        };

        // Abort before committing a new `OsTunGuard` or swapping live state if `shutdown()` started mid-transition!
        if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some((new_tun_svc, _)) = rollback.pending_new_tun.take() {
                new_tun_svc.stop().await;
            }
            if let Some(cur_tun) = services.tun.take() {
                cur_tun.stop().await;
            }
            if let Some(cur_dns) = services.dns.take() {
                cur_dns.stop().await;
            }
            services.mixed.stop().await;
            *self.active_os_tun.write() = None;
            *self.virtual_tun.lock() = None;
            return Err(ProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "proxy engine is shutting down",
            )));
        }

        // 5. Commit TUN + Policy + Router + Runtime Addresses + Config Snapshot atomically
        if preserve_virtual_tun && let Some(existing_tun) = services.tun.as_mut() {
            let running_mtu = existing_tun.config.mtu;
            if running_mtu != new_cfg.tun.mtu {
                tracing::info!(
                    running_mtu,
                    requested_mtu = new_cfg.tun.mtu,
                    "Preserving active virtual TUN handle across config transition; MTU change takes effect on next host VPN session reconnect"
                );
                self.hub.push_log(
                    "info",
                    format!(
                        "Preserved active virtual TUN packet bridge (running MTU {running_mtu}; requested MTU {} takes effect on next VPN reconnect)",
                        new_cfg.tun.mtu
                    ),
                );
            }
            existing_tun
                .ipv6_enabled
                .store(new_cfg.tun.ipv6, std::sync::atomic::Ordering::Relaxed);
            existing_tun.config = new_cfg.tun.clone();
            existing_tun.config.mtu = running_mtu;
        }
        if let Some((new_tun_svc, vtun_opt)) = rollback.pending_new_tun.take() {
            *self.virtual_tun.lock() = vtun_opt;
            *self.active_os_tun.write() = new_tun_svc.os_guard.clone();
            services.tun = Some(new_tun_svc);
        }
        *self.service_shutdown_txs.lock() = services.snapshot_shutdown_senders();
        *self.ephemeral_secret.write() = if new_cfg.is_ephemeral_secret {
            new_cfg.secret.clone()
        } else {
            None
        };

        let prev_mixed_port = base_snapshot.mixed_addr.port();
        let final_mixed_addr = services.mixed.bound_addr;
        let final_dns_addr = services.dns.as_ref().map(|d| d.bound_addr);
        let final_tun_mode = services
            .tun
            .as_ref()
            .map(|t| t.mode)
            .unwrap_or(TunRuntimeMode::Disabled);

        new_policy.blocked_local_ports = compute_blocked_local_ports(&new_cfg, final_dns_addr);
        let valid_outbound_names: Vec<String> = new_cfg
            .proxies
            .iter()
            .map(|p| p.name().to_string())
            .collect();

        let (final_log_level, committed_snapshot) = {
            let mut st = self.state.write();
            let mut scalar_overridden = false;
            if st.mode_seq > start_seq {
                let latest_mode = st.snapshot.config.mode;
                new_cfg.mode = latest_mode;
                new_router.set_mode(latest_mode);
                scalar_overridden = true;
            }
            if st.unified_delay_seq > start_seq {
                let latest_ud = st.snapshot.config.unified_delay;
                new_cfg.unified_delay = latest_ud;
                new_router.set_unified_delay(latest_ud);
                scalar_overridden = true;
            }
            if st.log_level_seq > start_seq {
                new_cfg.log_level = st.snapshot.config.log_level.clone();
                scalar_overridden = true;
            }
            let mut concurrent_selections: Vec<(&str, &str, u64)> = st
                .selection_seqs
                .iter()
                .filter_map(|(g, (p, seq))| {
                    (*seq > start_seq).then_some((g.as_str(), p.as_str(), *seq))
                })
                .collect();
            concurrent_selections.sort_by_key(|(_, _, seq)| *seq);
            for (group, proxy, _) in concurrent_selections {
                let _ = new_router.select_group(group, proxy);
            }
            if scalar_overridden && let Ok(updated_yaml) = new_cfg.to_disk_yaml_string() {
                yaml_to_store = updated_yaml;
            }

            let log_level = new_cfg.log_level.clone();
            *self.mixed_policy.write() = new_policy.clone();
            *self.router_slot.write() = Arc::clone(&new_router);
            st.saved_selections = new_router.manual_selections_snapshot();
            st.next_seq = st.next_seq.wrapping_add(1);
            let next_snap = Arc::new(EngineStateSnapshot {
                config: new_cfg,
                raw_yaml: yaml_to_store,
                router: Arc::clone(&new_router),
                mixed_policy: new_policy,
                mixed_addr: final_mixed_addr,
                dns_addr: final_dns_addr,
                tun_mode: final_tun_mode,
            });
            st.snapshot = Arc::clone(&next_snap);
            (log_level, next_snap)
        };
        self.hub.set_log_level(&final_log_level);
        let was_demo_active = self.is_demo_sandbox();

        Ok(TransitionPostCommit {
            prev_router,
            new_router,
            prev_mixed_port,
            final_mixed_addr,
            is_profile_transition,
            valid_outbound_names,
            committed_snapshot,
            was_demo_active,
        })
    }

    fn finish_transition_post_commit(&self, post: &TransitionPostCommit) {
        post.prev_router.dns().assignment_notify().notify_waiters();
        self.sync_controller_discovery();

        let valid_ob_set: std::collections::HashSet<&str> = post
            .valid_outbound_names
            .iter()
            .map(String::as_str)
            .collect();
        let closed_missing = self.hub.close_connections_missing_outbounds(&valid_ob_set);
        if closed_missing > 0 || post.is_profile_transition {
            let _ = self.hub.reset_udp_nat_sessions();
        }

        if post.final_mixed_addr.port() != post.prev_mixed_port
            && !self.shutting_down.load(std::sync::atomic::Ordering::SeqCst)
        {
            let state_dir = self.state_dir();
            if !state_dir.as_os_str().is_empty() {
                let sp = crate::platform::sysproxy::query_sysproxy_status(&state_dir);
                if sp.enabled {
                    let host = sp.host.as_deref().unwrap_or("127.0.0.1");
                    if let Err(err) = crate::platform::sysproxy::enable_system_proxy(
                        host,
                        post.final_mixed_addr.port(),
                        &sp.bypass,
                        &state_dir,
                    ) {
                        tracing::warn!(
                            port = post.final_mixed_addr.port(),
                            error = %err,
                            "Failed to synchronize OS System Proxy port after mixed-port rebind"
                        );
                    }
                }
            }
        }

        if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.trigger_preconnect();

        let pc_wake = Arc::clone(&self.preconnect_wake);
        let new_router = Arc::clone(&post.new_router);
        tokio::spawn(async move {
            let before = new_router.effective_primary_outbound().effective_outbound;
            new_router.refresh_auto_groups(Duration::from_secs(3)).await;
            if new_router.effective_primary_outbound().effective_outbound != before {
                pc_wake.notify_one();
            }
        });
    }

    pub async fn import_unified_live(
        self: &Arc<Self>,
        raw_input: &str,
        profile_name_hint: Option<&str>,
        deduplicate: bool,
        auto_select: bool,
    ) -> Result<crate::profile::NodeMutationReport> {
        self.import_unified_live_with_options(
            raw_input,
            profile_name_hint,
            deduplicate,
            auto_select,
            None,
        )
        .await
    }

    pub async fn import_unified_live_with_options(
        self: &Arc<Self>,
        raw_input: &str,
        profile_name_hint: Option<&str>,
        deduplicate: bool,
        auto_select: bool,
        auto_update_interval_secs: Option<u64>,
    ) -> Result<crate::profile::NodeMutationReport> {
        let mgr = self.ensure_profile_manager()?;
        let prev_snap = mgr.snapshot();
        let prev_active_id = prev_snap.active_profile_id;
        let prev_ids: std::collections::HashSet<String> =
            prev_snap.profiles.into_iter().map(|p| p.id).collect();
        let checkpoint = mgr.capture_checkpoint();
        let report = match mgr
            .import_unified_input_with_options(
                raw_input,
                profile_name_hint,
                deduplicate,
                auto_select,
                auto_update_interval_secs,
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                mgr.restore_checkpoint(checkpoint);
                return Err(err);
            }
        };
        let after_snap = mgr.snapshot();
        let created_inactive_profile = after_snap.active_profile_id == prev_active_id
            && after_snap
                .profiles
                .iter()
                .any(|p| !prev_ids.contains(&p.id));
        if !created_inactive_profile
            && let Err(err) = self
                .activate_profile_config_with_selections(
                    report.config.clone(),
                    Some(&report.selected_groups),
                )
                .await
        {
            mgr.restore_checkpoint(checkpoint);
            return Err(err);
        }
        let eff = self.router().effective_primary_outbound();
        self.hub.push_log(
            "info",
            format!(
                "Imported {} node(s) ({} skipped duplicate, {} skipped unsupported), active outbound: {} ({})",
                report.added_nodes.len(),
                report.skipped_duplicates,
                report.skipped_unsupported.len(),
                eff.effective_outbound,
                eff.effective_protocol
            ),
        );
        if let Some(ref rule_rep) = report.rule_sanitization
            && let Some(warn_msg) = rule_rep.warning_summary(self.config_snapshot().mode)
        {
            self.hub.push_log("warn", warn_msg);
        }
        Ok(report)
    }

    pub async fn upsert_node_live(
        self: &Arc<Self>,
        original_name: Option<&str>,
        node: ProxyNodeConfig,
        auto_select: bool,
    ) -> Result<crate::profile::NodeMutationReport> {
        let mgr = self.ensure_profile_manager()?;
        let checkpoint = mgr.capture_checkpoint();
        let report = match mgr.upsert_node_in_active(original_name, node, auto_select) {
            Ok(r) => r,
            Err(err) => {
                mgr.restore_checkpoint(checkpoint);
                return Err(err);
            }
        };
        if let Err(err) = self
            .activate_profile_config_with_selections(
                report.config.clone(),
                Some(&report.selected_groups),
            )
            .await
        {
            mgr.restore_checkpoint(checkpoint);
            return Err(err);
        }
        let action = if original_name.is_some() {
            "Updated"
        } else {
            "Added"
        };
        let node_label = report
            .updated_node
            .as_deref()
            .or_else(|| report.added_nodes.first().map(String::as_str))
            .unwrap_or("node");
        self.hub
            .push_log("info", format!("{action} proxy node '{node_label}'"));
        Ok(report)
    }

    pub async fn delete_node_live(
        self: &Arc<Self>,
        target_name: &str,
    ) -> Result<crate::profile::NodeMutationReport> {
        let mgr = self.ensure_profile_manager()?;
        let checkpoint = mgr.capture_checkpoint();
        let report = match mgr.delete_node_from_active(target_name) {
            Ok(r) => r,
            Err(err) => {
                mgr.restore_checkpoint(checkpoint);
                return Err(err);
            }
        };
        if let Err(err) = self
            .activate_profile_config_with_selections(
                report.config.clone(),
                Some(&report.selected_groups),
            )
            .await
        {
            mgr.restore_checkpoint(checkpoint);
            return Err(err);
        }
        self.hub.push_log(
            "info",
            format!("Deleted proxy node '{}'", target_name.trim()),
        );
        Ok(report)
    }

    pub async fn deduplicate_nodes_live(
        self: &Arc<Self>,
    ) -> Result<crate::profile::NodeMutationReport> {
        let mgr = self.ensure_profile_manager()?;
        let checkpoint = mgr.capture_checkpoint();
        let report = match mgr.deduplicate_active_nodes() {
            Ok(r) => r,
            Err(err) => {
                mgr.restore_checkpoint(checkpoint);
                return Err(err);
            }
        };
        if let Err(err) = self
            .activate_profile_config_with_selections(
                report.config.clone(),
                Some(&report.selected_groups),
            )
            .await
        {
            mgr.restore_checkpoint(checkpoint);
            return Err(err);
        }
        self.hub.push_log(
            "info",
            format!(
                "Deduplicated active profile: removed {} duplicate node(s)",
                report.removed_nodes.len()
            ),
        );
        Ok(report)
    }

    /// Import `ss://`, `vless://`, `anytls://` share links or Base64 subscription into the live engine
    /// and persist to the active profile.
    pub async fn import_uris_live(
        self: &Arc<Self>,
        raw_uris: &str,
    ) -> Result<Vec<ProxyNodeConfig>> {
        let report = self.import_unified_live(raw_uris, None, true, true).await?;
        let added_set: std::collections::HashSet<&str> =
            report.added_nodes.iter().map(String::as_str).collect();
        let mut out: Vec<ProxyNodeConfig> = report
            .config
            .proxies
            .iter()
            .filter(|n| added_set.contains(n.name()))
            .cloned()
            .collect();
        if out.is_empty() {
            out = report.config.proxies;
        }
        Ok(out)
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    fn begin_shutdown_signals(&self) -> (bool, Option<Arc<OsTunGuard>>) {
        let already_shutting_down = self
            .shutting_down
            .swap(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        // Signal all active runtime services (including `tun.shutdown_tx`) BEFORE stopping `os_guard`
        // so `spawn_userspace_tun` wakes immediately and drops `ingress_rx` without deadlocking `rx_thread`.
        for tx in self.service_shutdown_txs.lock().drain(..) {
            let _ = tx.send(true);
        }
        for handle in self._bg_tasks.lock().drain(..) {
            handle.abort();
        }
        if !already_shutting_down {
            self.persist_fake_ip_cache();
        }
        self.cleanup_controller_discovery();
        *self.virtual_tun.lock() = None;
        let detached_os_tun = self.active_os_tun.write().take();
        let _ = self.hub.reset_udp_nat_sessions();
        let _ = self.router().shutdown_cleanup();
        let _ = self.hub.close_all_connections();
        let old_demo = self.demo_sandbox.write().clear_demo();
        if let Some(d) = old_demo {
            d.shutdown();
        }
        if !already_shutting_down {
            let state_dir = self.state_dir();
            if crate::platform::sysproxy::query_sysproxy_status(&state_dir).enabled {
                let _ = crate::platform::sysproxy::disable_system_proxy(&state_dir);
            }
        }
        (already_shutting_down, detached_os_tun)
    }

    pub async fn shutdown_async(&self) {
        let (_already, detached_os_tun) = self.begin_shutdown_signals();
        if let Some(os_guard) = detached_os_tun {
            let _ = tokio::task::spawn_blocking(move || os_guard.stop_now()).await;
        }
        if let Ok(mut guard) =
            tokio::time::timeout(Duration::from_secs(5), self.services.lock()).await
        {
            if let Some(t) = guard.tun.take() {
                t.stop().await;
            }
            if let Some(d) = guard.dns.take() {
                d.stop().await;
            }
            guard.mixed.stop().await;
            let late_demo = self.demo_sandbox.write().clear_demo();
            drop(guard);
            if let Some(d) = late_demo {
                d.shutdown();
            }
        }
        let late_guard = self.active_os_tun.write().take();
        if let Some(late_guard) = late_guard {
            let _ = tokio::task::spawn_blocking(move || late_guard.stop_now()).await;
        }
    }

    pub fn shutdown(&self) {
        let (already_shutting_down, detached_os_tun) = self.begin_shutdown_signals();
        if let Some(os_guard) = detached_os_tun {
            os_guard.stop_now();
        }
        if let Ok(mut guard) = self.services.try_lock() {
            let _ = guard.mixed.shutdown_tx.send(true);
            let _ = guard.mixed.task.take();
            if let Some(mut t) = guard.tun.take() {
                let _ = t.shutdown_tx.send(true);
                if let Some(os_g) = t.os_guard.take() {
                    os_g.stop_now();
                }
            }
            if let Some(d) = guard.dns.take() {
                let _ = d.shutdown_tx.send(true);
            }
            let late_demo = self.demo_sandbox.write().clear_demo();
            drop(guard);
            if let Some(d) = late_demo {
                d.shutdown();
            }
            if let Some(late_guard) = self.active_os_tun.write().take() {
                late_guard.stop_now();
            }
            return;
        }
        if already_shutting_down {
            return;
        }

        if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
            let services_arc = Arc::clone(&self.services);
            let active_os_tun_arc = Arc::clone(&self.active_os_tun);
            let demo_sandbox_arc = Arc::clone(&self.demo_sandbox);
            rt_handle.spawn(async move {
                if let Ok(mut guard) =
                    tokio::time::timeout(Duration::from_secs(5), services_arc.lock()).await
                {
                    if let Some(t) = guard.tun.take() {
                        t.stop().await;
                    }
                    if let Some(d) = guard.dns.take() {
                        d.stop().await;
                    }
                    guard.mixed.stop().await;
                    let late_demo = demo_sandbox_arc.write().clear_demo();
                    drop(guard);
                    if let Some(d) = late_demo {
                        d.shutdown();
                    }
                }
                let late_guard = active_os_tun_arc.write().take();
                if let Some(late_guard) = late_guard {
                    let _ = tokio::task::spawn_blocking(move || late_guard.stop_now()).await;
                }
            });
        } else {
            let deadline = std::time::Instant::now() + Duration::from_millis(1500);
            loop {
                if let Ok(mut guard) = self.services.try_lock() {
                    let _ = guard.mixed.shutdown_tx.send(true);
                    let _ = guard.mixed.task.take();
                    if let Some(mut t) = guard.tun.take() {
                        let _ = t.shutdown_tx.send(true);
                        if let Some(os_g) = t.os_guard.take() {
                            os_g.stop_now();
                        }
                    }
                    if let Some(d) = guard.dns.take() {
                        let _ = d.shutdown_tx.send(true);
                    }
                    let late_demo = self.demo_sandbox.write().clear_demo();
                    drop(guard);
                    if let Some(d) = late_demo {
                        d.shutdown();
                    }
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if let Some(late_guard) = self.active_os_tun.write().take() {
                late_guard.stop_now();
            }
        }
    }
}

struct TransitionRollbackState {
    prev_mixed_spec: String,
    prev_mixed_fallback_spec: String,
    mixed_needs_restore: bool,
    prev_dns_spec: Option<String>,
    dns_needs_restore: bool,
    pending_new_tun: Option<(TunService, Option<VirtualTunHandle>)>,
    stopped_old_tun_cfg: Option<TunConfig>,
}

struct TransitionPostCommit {
    prev_router: Arc<Router>,
    new_router: Arc<Router>,
    prev_mixed_port: u16,
    final_mixed_addr: SocketAddr,
    is_profile_transition: bool,
    valid_outbound_names: Vec<String>,
    committed_snapshot: Arc<EngineStateSnapshot>,
    was_demo_active: bool,
}

impl Drop for ProxyEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_blocked_local_ports_collects_loopback_controller_and_dns_ports() {
        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.external_controller = "127.0.0.1:9090".to_string();
        cfg.dns.enable = true;
        cfg.dns.listen = "127.0.0.1:1053".to_string();
        assert_eq!(compute_blocked_local_ports(&cfg, None), vec![9090, 1053]);

        let bound_dns: SocketAddr = "127.0.0.1:15353".parse().expect("valid addr");
        assert_eq!(
            compute_blocked_local_ports(&cfg, Some(bound_dns)),
            vec![9090, 15353]
        );

        cfg.external_controller = "192.168.1.10:9090".to_string();
        cfg.dns.enable = false;
        assert!(compute_blocked_local_ports(&cfg, None).is_empty());

        cfg.external_controller = "0.0.0.0:9091".to_string();
        assert_eq!(compute_blocked_local_ports(&cfg, None), vec![9091]);
        cfg.external_controller = "localhost:9092".to_string();
        assert_eq!(compute_blocked_local_ports(&cfg, None), vec![9092]);
    }

    #[test]
    fn config_uses_geodata_detects_geodata_mode_and_geo_rules() {
        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.geodata_mode = false;
        cfg.rules = vec!["MATCH,DIRECT".to_string()];
        assert!(!config_uses_geodata(&cfg));

        cfg.rules = vec![
            "DOMAIN-SUFFIX,example.com,DIRECT".to_string(),
            "GEOIP,CN,DIRECT".to_string(),
        ];
        assert!(config_uses_geodata(&cfg));

        cfg.rules = vec!["geosite,cn,DIRECT".to_string()];
        assert!(config_uses_geodata(&cfg));

        cfg.rules.clear();
        cfg.geodata_mode = true;
        assert!(config_uses_geodata(&cfg));
    }

    #[tokio::test]
    async fn set_low_power_mode_reaps_idle_sessions_and_shutdown_aborts_bg_tasks() {
        struct CountingResetter(Arc<std::sync::atomic::AtomicUsize>);
        impl crate::tracker::SessionResetter for CountingResetter {
            fn reset_sessions(&self) -> usize {
                0
            }

            fn reap_idle_sessions(&self) -> usize {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                1
            }
        }

        let temp_dir =
            std::env::temp_dir().join(format!("rustclash-engine-test-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = false;
        cfg.tun.enable = false;

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");

        assert!(
            !engine._bg_tasks.lock().is_empty(),
            "background tasks (including Fake-IP checkpoint) must be tracked in _bg_tasks"
        );

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let resetter: Arc<dyn crate::tracker::SessionResetter> =
            Arc::new(CountingResetter(Arc::clone(&calls)));
        engine
            .hub()
            .register_session_resetter(Arc::downgrade(&resetter));

        engine.set_low_power_mode(true);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        engine.set_low_power_mode(false);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        engine.shutdown();
        assert!(engine._bg_tasks.lock().is_empty());
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_aborts_inflight_transition_and_stops_services_deterministically() {
        let temp_dir =
            std::env::temp_dir().join(format!("rustclash-shutdown-test-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = true;
        cfg.dns.listen = "127.0.0.1:0".to_string();
        cfg.tun.enable = true;
        cfg.tun.auto_route = false;

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");

        let mixed_addr = engine.mixed_addr();
        let vtun = engine
            .take_virtual_tun_handle()
            .expect("virtual tun handle");
        assert!(!vtun.ingress_tx.is_closed());

        let services_arc = Arc::clone(&engine.services);
        let lock_holder = tokio::spawn(async move {
            let _guard = services_arc.lock().await;
            tokio::time::sleep(Duration::from_millis(40)).await;
        });
        tokio::task::yield_now().await;

        let eng_for_reload = Arc::clone(&engine);
        let reload_task = tokio::spawn(async move {
            eng_for_reload
                .reload_yaml(
                    "mixed-port: 0\nmode: global\ndns:\n  enable: false\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
                )
                .await
        });
        tokio::task::yield_now().await;

        engine.shutdown_async().await;
        lock_holder.await.expect("lock holder task");
        let reload_res = reload_task.await.expect("reload task join");
        assert!(
            reload_res.is_err(),
            "in-flight reload queued behind shutdown must abort cleanly"
        );
        assert!(
            vtun.ingress_tx.is_closed(),
            "virtual TUN task must stop deterministically during shutdown"
        );
        {
            let guard = engine.services.lock().await;
            assert!(guard.tun.is_none());
            assert!(guard.dns.is_none());
            assert!(guard.mixed.task.is_none());
        }
        assert!(tokio::net::TcpStream::connect(mixed_addr).await.is_err());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn ephemeral_secret_preserved_on_reload_without_disk_leak_and_whitespace_secret_normalized()
     {
        let temp_dir =
            std::env::temp_dir().join(format!("rustclash-ephemeral-sec-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let prof_mgr = crate::profile::ProfileManager::open_or_init(&temp_dir).expect("prof mgr");

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = false;
        cfg.tun.enable = false;
        let eph = cfg.ensure_ephemeral_secret();
        assert!(cfg.is_ephemeral_secret);
        assert!(!eph.is_empty());

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");
        engine.attach_profile_manager(Arc::clone(&prof_mgr));

        engine
            .reload_yaml(
                "mixed-port: 0\nmode: global\nsecret: \"   \"\ndns:\n  enable: false\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
            )
            .await
            .expect("reload whitespace secret");
        let snap1 = engine.config_snapshot();
        assert_eq!(snap1.secret.as_deref(), Some(eph.as_str()));
        assert!(snap1.is_ephemeral_secret);

        let disk_path = temp_dir
            .join("profiles")
            .join(format!("{}.yaml", prof_mgr.active_profile_id()));
        let disk_yaml = std::fs::read_to_string(&disk_path).expect("read persisted profile yaml");
        assert!(
            !disk_yaml.contains(&eph),
            "ephemeral secret must NEVER be written into <active_id>.yaml on disk"
        );

        engine
            .reload_yaml(&format!(
                "mixed-port: 0\nmode: rule\nsecret: \"{REDACTED_SECRET}\"\ndns:\n  enable: false\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n"
            ))
            .await
            .expect("reload redacted secret");
        let snap2 = engine.config_snapshot();
        assert_eq!(snap2.secret.as_deref(), Some(eph.as_str()));
        assert!(snap2.is_ephemeral_secret);
        let disk_yaml2 =
            std::fs::read_to_string(&disk_path).expect("read persisted profile yaml after redact");
        assert!(!disk_yaml2.contains(&eph));

        engine.shutdown_async().await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn dns_disabled_profile_never_poisons_subsequent_dns_enabled_profiles() {
        let temp_dir = std::env::temp_dir().join(format!("rustclash-dns-prof-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = true;
        cfg.dns.listen = "127.0.0.1:0".to_string();
        cfg.tun.enable = false;

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");
        assert!(engine.dns_addr().is_some());

        let mut prof_disabled =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        prof_disabled.dns.enable = false;
        engine
            .activate_profile_config_with_selections(prof_disabled, None)
            .await
            .expect("activate dns=false profile");
        assert!(!engine.config_snapshot().dns.enable);
        assert!(engine.dns_addr().is_none());

        let mut prof_enabled =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        prof_enabled.dns.enable = true;
        prof_enabled.dns.listen = "127.0.0.1:0".to_string();
        engine
            .activate_profile_config_with_selections(prof_enabled.clone(), None)
            .await
            .expect("activate dns=true profile after dns=false");
        assert!(
            engine.config_snapshot().dns.enable,
            "switching away from dns.enable=false must NOT poison subsequent dns.enable=true profiles"
        );
        assert!(engine.dns_addr().is_some());
        engine.shutdown_async().await;

        // Also verify startup DNS bind conflict sets `dns_bind_fallback_disabled` without
        // disabling `FakeIpDnsEngine` (`cfg.dns.enable`), and binds cleanly once a free port is used.
        let occupied = UdpSocket::bind("127.0.0.1:0").await.expect("bind occupied");
        let occupied_addr = occupied.local_addr().expect("occupied local addr");
        let mut conflict_cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        conflict_cfg.mixed_port = 0;
        conflict_cfg.dns.enable = true;
        conflict_cfg.dns.listen = occupied_addr.to_string();
        conflict_cfg.tun.enable = false;

        let engine2 = ProxyEngine::start_with_options(
            conflict_cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine with occupied dns port");
        assert!(
            engine2
                .dns_bind_fallback_disabled
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        assert!(engine2.dns_addr().is_none());
        assert!(engine2.config_snapshot().dns.enable);

        engine2
            .activate_profile_config_with_selections(prof_enabled, None)
            .await
            .expect("activate profile with free dns port");
        assert!(engine2.config_snapshot().dns.enable);
        assert!(engine2.dns_addr().is_some());

        engine2.shutdown_async().await;
        drop(occupied);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn virtual_tun_handle_preserved_across_mtu_change_without_orphaning() {
        let temp_dir = std::env::temp_dir().join(format!("rustclash-vtun-mtu-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = false;
        cfg.tun.enable = true;
        cfg.tun.auto_route = false;
        cfg.tun.mtu = 1500;

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");

        let vtun = engine
            .take_virtual_tun_handle()
            .expect("initial virtual tun handle");
        assert!(!vtun.ingress_tx.is_closed());
        assert!(engine.is_virtual_tun_active());

        engine
            .reload_yaml(
                "mixed-port: 0\nmode: rule\ndns:\n  enable: false\ntun:\n  enable: true\n  auto-route: false\n  mtu: 1380\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
            )
            .await
            .expect("reload yaml with changed virtual tun mtu");

        assert!(
            !vtun.ingress_tx.is_closed(),
            "existing VirtualTunHandle must stay alive across MTU changes instead of being orphaned"
        );
        assert!(engine.is_virtual_tun_active());
        assert!(engine.take_virtual_tun_handle().is_none());

        engine.shutdown_async().await;
        assert!(vtun.ingress_tx.is_closed());
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn shutdown_tears_down_os_tun_synchronously_even_inside_tokio_runtime() {
        struct SlowStopMockTunSession {
            stopped: Arc<std::sync::atomic::AtomicBool>,
        }
        impl crate::platform::tun::SystemTunSession for SlowStopMockTunSession {
            fn health(&self) -> crate::platform::tun::TunHealthSnapshot {
                crate::platform::tun::TunHealthSnapshot::default()
            }
            fn stop(&mut self) {
                std::thread::sleep(Duration::from_millis(60));
                self.stopped
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let temp_dir = std::env::temp_dir().join(format!("rustclash-sync-stop-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = false;
        cfg.tun.enable = false;

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");

        let stopped_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mock_guard = Arc::new(OsTunGuard::from_test_session(Box::new(
            SlowStopMockTunSession {
                stopped: Arc::clone(&stopped_flag),
            },
        )));
        *engine.active_os_tun.write() = Some(mock_guard);

        engine.shutdown();
        assert!(
            stopped_flag.load(std::sync::atomic::Ordering::SeqCst),
            "ProxyEngine::shutdown() must synchronously finish OsTunGuard::stop_now() before returning"
        );
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_demo_sandbox_and_profile_switches_preserve_atomic_state_and_cleanup() {
        async fn wait_port_closed(addr: SocketAddr) {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                if tokio::net::TcpStream::connect(addr).await.is_err() {
                    return;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "leaked DemoCluster HTTP listener still accepting connections on {addr}"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }

        fn parse_origin_addr(origin: &str) -> SocketAddr {
            origin
                .strip_prefix("http://")
                .expect("http:// prefix on demo origin")
                .parse()
                .expect("valid SocketAddr in demo origin")
        }

        let temp_dir = std::env::temp_dir().join(format!("rustclash-demo-race-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let prof_mgr = crate::profile::ProfileManager::open_or_init(&temp_dir).expect("prof mgr");

        let mut start_cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        start_cfg.mixed_port = 0;
        start_cfg.dns.enable = false;
        start_cfg.tun.enable = false;

        let engine = ProxyEngine::start_with_options(
            start_cfg.clone(),
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");
        engine.attach_profile_manager(Arc::clone(&prof_mgr));

        let mut valid_profile = start_cfg.clone();
        valid_profile.mode = RunMode::Global;
        valid_profile.rules = vec!["MATCH,DIRECT".to_string()];

        let mut invalid_profile = start_cfg.clone();
        invalid_profile.dns.enhanced_mode = "not-a-valid-dns-mode".to_string();
        assert!(invalid_profile.validate().is_err());

        // Phase 1: Rollback-free failure path when Demo is disabled and when Demo is enabled.
        assert!(!engine.demo_info().enabled);
        assert!(engine.extra_ca_der().is_empty());
        assert!(
            engine
                .activate_profile_config(invalid_profile.clone())
                .await
                .is_err()
        );
        assert!(!engine.demo_info().enabled);
        assert!(engine.extra_ca_der().is_empty());

        engine.set_demo_sandbox(true).await.expect("enable demo");
        let orig_demo_info = engine.demo_info();
        let orig_demo_ca = engine.extra_ca_der();
        assert!(orig_demo_info.enabled);
        assert_eq!(orig_demo_ca.len(), 1);
        let orig_origin_addr = parse_origin_addr(&orig_demo_info.http_benchmark_origin);
        assert!(
            tokio::net::TcpStream::connect(orig_origin_addr)
                .await
                .is_ok(),
            "demo HTTP origin must be listening while demo is active"
        );

        // Invalid profile switch must fail WITHOUT mutating demo_cluster or extra_ca_der.
        assert!(
            engine
                .activate_profile_config(invalid_profile.clone())
                .await
                .is_err(),
            "invalid profile must fail activation"
        );
        assert!(engine.demo_info().enabled);
        assert_eq!(
            engine.demo_info().http_benchmark_origin,
            orig_demo_info.http_benchmark_origin
        );
        assert_eq!(engine.extra_ca_der(), orig_demo_ca);
        assert!(
            tokio::net::TcpStream::connect(orig_origin_addr)
                .await
                .is_ok(),
            "failed profile switch must leave active DemoCluster running"
        );

        // Disabling demo must cleanly shut down the old DemoCluster and clear extra_ca_der.
        engine.set_demo_sandbox(false).await.expect("disable demo");
        assert!(!engine.demo_info().enabled);
        assert!(engine.extra_ca_der().is_empty());
        wait_port_closed(orig_origin_addr).await;

        // Phase 2: Concurrent idempotent set_demo_sandbox(true) calls must only keep one cluster.
        let (r1, r2, r3, r4) = tokio::join!(
            engine.set_demo_sandbox(true),
            engine.set_demo_sandbox(true),
            engine.set_demo_sandbox(true),
            engine.set_demo_sandbox(true),
        );
        r1.expect("concurrent enable 1");
        r2.expect("concurrent enable 2");
        r3.expect("concurrent enable 3");
        r4.expect("concurrent enable 4");
        assert!(engine.demo_info().enabled);
        assert_eq!(engine.extra_ca_der().len(), 1);
        let phase2_origin_addr = parse_origin_addr(&engine.demo_info().http_benchmark_origin);
        assert!(
            tokio::net::TcpStream::connect(phase2_origin_addr)
                .await
                .is_ok()
        );

        // Phase 3: Heavy concurrent stress test racing demo on/off, valid/invalid profiles, and reload_yaml.
        let seen_demo_addrs = Arc::new(Mutex::new(std::collections::HashSet::from([
            phase2_origin_addr,
        ])));
        let stop_observer = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observations = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let obs_engine = Arc::clone(&engine);
        let obs_seen = Arc::clone(&seen_demo_addrs);
        let obs_stop = Arc::clone(&stop_observer);
        let obs_count = Arc::clone(&observations);
        let observer = tokio::spawn(async move {
            while !obs_stop.load(std::sync::atomic::Ordering::Acquire) {
                // 1. Direct atomic invariant check under the engine's internal lock.
                {
                    let ds = obs_engine.demo_sandbox.read();
                    assert_eq!(
                        ds.cluster.is_some(),
                        !ds.extra_ca_der.is_empty(),
                        "demo_sandbox cluster and extra_ca_der must never diverge"
                    );
                    if let Some(ref d) = ds.cluster {
                        assert_eq!(ds.extra_ca_der.len(), 1);
                        assert_eq!(ds.extra_ca_der[0], d.trusted_ca_der);
                        obs_seen.lock().insert(d.http_target_addr);
                    }
                }
                // 2. Public API consistency check (seqlock style so genuine cross-call transitions don't false-fail).
                let before = obs_engine.demo_info();
                let ca = obs_engine.extra_ca_der();
                let after = obs_engine.demo_info();
                if before.enabled == after.enabled
                    && before.http_benchmark_origin == after.http_benchmark_origin
                {
                    assert_eq!(
                        before.enabled,
                        !ca.is_empty(),
                        "public demo_info().enabled must match !extra_ca_der().is_empty()"
                    );
                }
                obs_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });

        let mixed_port = engine.mixed_addr().port();
        let reload_yaml_text = format!(
            "mixed-port: {mixed_port}\nmode: rule\ndns:\n  enable: false\ntun:\n  enable: false\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n"
        );

        let e1 = Arc::clone(&engine);
        let s1 = Arc::clone(&seen_demo_addrs);
        let task_enable = async move {
            for _ in 0..6 {
                e1.set_demo_sandbox(true)
                    .await
                    .expect("stress set_demo_sandbox(true)");
                let info = e1.demo_info();
                if info.enabled && !info.http_benchmark_origin.is_empty() {
                    s1.lock()
                        .insert(parse_origin_addr(&info.http_benchmark_origin));
                }
            }
        };

        let e2 = Arc::clone(&engine);
        let task_disable = async move {
            for _ in 0..6 {
                e2.set_demo_sandbox(false)
                    .await
                    .expect("stress set_demo_sandbox(false)");
            }
        };

        let e3 = Arc::clone(&engine);
        let vp = valid_profile.clone();
        let ip = invalid_profile.clone();
        let task_profiles = async move {
            for idx in 0..6 {
                if idx % 2 == 0 {
                    e3.activate_profile_config(vp.clone())
                        .await
                        .expect("stress valid profile activation");
                } else {
                    assert!(
                        e3.activate_profile_config(ip.clone()).await.is_err(),
                        "stress invalid profile must fail cleanly"
                    );
                }
            }
        };

        let e4 = Arc::clone(&engine);
        let yaml_clone = reload_yaml_text.clone();
        let task_reload = async move {
            for _ in 0..6 {
                e4.reload_yaml(&yaml_clone)
                    .await
                    .expect("stress reload_yaml");
            }
        };

        tokio::join!(task_enable, task_disable, task_profiles, task_reload);

        stop_observer.store(true, std::sync::atomic::Ordering::Release);
        observer.await.expect("observer task must not panic");
        assert!(
            observations.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "observer task must execute invariant checks during stress loop"
        );

        // Quiescent post-stress consistency check.
        let post_info = engine.demo_info();
        let post_ca = engine.extra_ca_der();
        assert_eq!(post_info.enabled, !post_ca.is_empty());
        if post_info.enabled {
            seen_demo_addrs
                .lock()
                .insert(parse_origin_addr(&post_info.http_benchmark_origin));
        }

        // Verify persisted user profile YAML on disk was never polluted by Demo nodes.
        let disk_path = temp_dir
            .join("profiles")
            .join(format!("{}.yaml", prof_mgr.active_profile_id()));
        if let Ok(disk_yaml) = std::fs::read_to_string(&disk_path) {
            assert!(
                !disk_yaml.contains("HK-SS2022-Blake3-AES256"),
                "persisted user profile YAML must never be overwritten with Demo Sandbox config"
            );
        }

        // Activate a clean real profile and verify EVERY historical demo cluster has been shut down.
        engine
            .activate_profile_config(valid_profile.clone())
            .await
            .expect("final clean profile activation");
        assert!(!engine.demo_info().enabled);
        assert!(engine.extra_ca_der().is_empty());
        assert_eq!(engine.config_snapshot().mode, RunMode::Global);

        let all_seen: Vec<SocketAddr> = seen_demo_addrs.lock().iter().copied().collect();
        for addr in all_seen {
            wait_port_closed(addr).await;
        }

        // Verify shutdown_async while demo is enabled clears BOTH demo_cluster and extra_ca_der.
        engine
            .set_demo_sandbox(true)
            .await
            .expect("re-enable demo before shutdown");
        let final_demo_info = engine.demo_info();
        assert!(final_demo_info.enabled);
        assert_eq!(engine.extra_ca_der().len(), 1);
        let final_demo_addr = parse_origin_addr(&final_demo_info.http_benchmark_origin);

        engine.shutdown_async().await;
        assert!(!engine.demo_info().enabled);
        assert!(
            engine.extra_ca_der().is_empty(),
            "shutdown_async must clear demo extra_ca_der atomically with demo_cluster"
        );
        wait_port_closed(final_demo_addr).await;

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_demo_enable_and_shutdown_never_leaks_cluster_or_ca() {
        let temp_dir =
            std::env::temp_dir().join(format!("rustclash-demo-shutdown-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).expect("starter yaml");
        cfg.mixed_port = 0;
        cfg.dns.enable = false;
        cfg.tun.enable = false;

        let engine = ProxyEngine::start_with_options(
            cfg,
            temp_dir.clone(),
            PreconnectPolicy::Disabled,
            None,
            None,
        )
        .await
        .expect("start engine");

        let services_arc = Arc::clone(&engine.services);
        let lock_holder = tokio::spawn(async move {
            let _guard = services_arc.lock().await;
            tokio::time::sleep(Duration::from_millis(40)).await;
        });
        tokio::task::yield_now().await;

        let eng_for_demo = Arc::clone(&engine);
        let demo_task = tokio::spawn(async move { eng_for_demo.set_demo_sandbox(true).await });
        tokio::task::yield_now().await;

        engine.shutdown_async().await;
        lock_holder.await.expect("lock holder");
        let demo_res = demo_task.await.expect("demo task join");
        assert!(
            demo_res.is_err(),
            "set_demo_sandbox(true) queued behind shutdown must abort cleanly"
        );
        assert!(!engine.demo_info().enabled);
        assert!(engine.extra_ca_der().is_empty());
        assert!(engine.set_demo_sandbox(true).await.is_err());
        assert!(!engine.demo_info().enabled);
        assert!(engine.extra_ca_der().is_empty());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn os_tun_effective_inputs_detect_all_bypass_dns_fakeip_and_local_dns_changes() {
        let base_yaml = r#"
mixed-port: 0
mode: rule
dns:
  enable: true
  listen: "127.0.0.1:5353"
  enhanced-mode: fake-ip
  fake-ip-range: "198.18.0.1/16"
  nameserver:
    - "1.1.1.1:53"
tun:
  enable: true
  auto-route: true
  strict-route: true
  mtu: 1500
  route-exclude-address:
    - "192.168.0.0/16"
proxies:
  - name: "Node-A"
    type: socks5
    server: "203.0.113.10"
    port: 1080
  - name: "Node-B"
    type: socks5
    server: "198.51.100.20"
    port: 1080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Node-A", "Node-B", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
        let base_cfg = ClashConfig::from_yaml_str(base_yaml).unwrap();
        let base_dns = FakeIpDnsEngine::new(&base_cfg.dns_with_merged_hosts()).unwrap();
        let dns_addr_1: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let base_inputs =
            OsTunEffectiveInputs::from_config_and_dns(&base_cfg, &base_dns, Some(dns_addr_1));

        // Verify bypass IPs are sorted and deduped deterministically.
        assert_eq!(
            base_inputs.bypass_ips,
            vec![
                "198.51.100.20".parse::<IpAddr>().unwrap(),
                "203.0.113.10".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(
            base_inputs
                .dns_bypass_ips
                .contains(&"1.1.1.1".parse::<IpAddr>().unwrap())
        );
        let mut sorted_dns = base_inputs.dns_bypass_ips.clone();
        sorted_dns.sort_unstable();
        sorted_dns.dedup();
        assert_eq!(base_inputs.dns_bypass_ips, sorted_dns);

        let (tx, _rx) = watch::channel(false);
        let dummy_os_tun = TunService {
            config: base_cfg.tun.clone(),
            mode: TunRuntimeMode::OsTun,
            os_inputs: Some(base_inputs.clone()),
            ipv6_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            shutdown_tx: tx,
            task: tokio::spawn(async {}),
            os_guard: None,
        };

        // 1. Reordering proxies with identical IP set and changing only rules must NOT restart OS TUN.
        let mut reordered_cfg = base_cfg.clone();
        reordered_cfg.proxies.reverse();
        reordered_cfg.rules = vec![
            "DOMAIN-SUFFIX,example.com,DIRECT".into(),
            "MATCH,PROXY".into(),
        ];
        let reordered_dns = FakeIpDnsEngine::new(&reordered_cfg.dns_with_merged_hosts()).unwrap();
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_os_tun),
                &reordered_cfg,
                &reordered_dns,
                Some(dns_addr_1),
            ),
            (false, false),
            "reordering proxies or changing rules alone should not flap OS TUN"
        );

        // 2. Changing proxy server IP (identical `cfg.tun`) MUST trigger OS TUN restart.
        let mut proxy_ip_cfg = base_cfg.clone();
        if let ProxyNodeConfig::Socks5 { ref mut server, .. } = proxy_ip_cfg.proxies[0] {
            *server = "203.0.113.99".to_string();
        }
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_os_tun),
                &proxy_ip_cfg,
                &base_dns,
                Some(dns_addr_1),
            ),
            (false, true),
            "proxy server IP change must trigger OS TUN restart"
        );

        // 3. Changing upstream DNS IP (identical `cfg.tun`) MUST trigger OS TUN restart.
        let mut dns_up_cfg = base_cfg.clone();
        dns_up_cfg.dns.nameserver = vec!["9.9.9.9:53".to_string()];
        let dns_up_engine = FakeIpDnsEngine::new(&dns_up_cfg.dns_with_merged_hosts()).unwrap();
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_os_tun),
                &dns_up_cfg,
                &dns_up_engine,
                Some(dns_addr_1),
            ),
            (false, true),
            "upstream DNS bypass IP change must trigger OS TUN restart"
        );

        // 4. Changing `dns.fake-ip-range` (identical `cfg.tun`) MUST trigger OS TUN restart.
        let mut fakeip_cfg = base_cfg.clone();
        fakeip_cfg.dns.fake_ip_range = "198.19.0.1/16".to_string();
        let fakeip_engine = FakeIpDnsEngine::new(&fakeip_cfg.dns_with_merged_hosts()).unwrap();
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_os_tun),
                &fakeip_cfg,
                &fakeip_engine,
                Some(dns_addr_1),
            ),
            (false, true),
            "fake-ip-range change must trigger OS TUN restart"
        );

        // 5. Post-rebind `local_dns_addr` change (identical `cfg.tun`) MUST trigger OS TUN restart.
        let dns_addr_2: SocketAddr = "127.0.0.1:5354".parse().unwrap();
        assert_eq!(
            evaluate_tun_transition(Some(&dummy_os_tun), &base_cfg, &base_dns, Some(dns_addr_2),),
            (false, true),
            "rebound local_dns_addr must trigger OS TUN restart"
        );

        // 6. Disabling TUN or switching `auto_route` off triggers TUN transition.
        let mut disabled_cfg = base_cfg.clone();
        disabled_cfg.tun.enable = false;
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_os_tun),
                &disabled_cfg,
                &base_dns,
                Some(dns_addr_1),
            ),
            (false, true)
        );
        let mut virtual_target_cfg = base_cfg.clone();
        virtual_target_cfg.tun.auto_route = false;
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_os_tun),
                &virtual_target_cfg,
                &base_dns,
                Some(dns_addr_1),
            ),
            (false, true)
        );

        // 7. Active Virtual TUN is preserved across config transitions even when MTU/proxies change.
        let (vtx, _vrx) = watch::channel(false);
        let dummy_vtun = TunService {
            config: virtual_target_cfg.tun.clone(),
            mode: TunRuntimeMode::Virtual,
            os_inputs: None,
            ipv6_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            shutdown_tx: vtx,
            task: tokio::spawn(async {}),
            os_guard: None,
        };
        let mut virtual_mtu_cfg = virtual_target_cfg.clone();
        virtual_mtu_cfg.tun.mtu = 1400;
        assert_eq!(
            evaluate_tun_transition(
                Some(&dummy_vtun),
                &virtual_mtu_cfg,
                &base_dns,
                Some(dns_addr_2),
            ),
            (true, false),
            "virtual TUN bridge must be preserved across reloads"
        );
    }

    #[tokio::test]
    async fn spawn_dynamic_dns_server_truncates_oversized_udp_with_tc1_and_handles_tcp_io_errors() {
        use bytes::{BufMut, BytesMut};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Unit-verify helper for standard 512B query, EDNS0 OPT query, and unparseable fallback.
        let plain_q = crate::dns::wire::build_dns_query(0x1234, "big.example.com", 16); // TXT
        let oversized_600 = vec![0xAB; 600];
        let tc_plain = truncate_udp_dns_response_if_needed(&plain_q, oversized_600.clone());
        assert!(tc_plain.len() <= 512);
        let flags_plain = u16::from_be_bytes([tc_plain[2], tc_plain[3]]);
        assert_ne!(
            flags_plain & 0x0200,
            0,
            "non-EDNS0 >512B reply must set TC=1"
        );

        // Build query with EDNS0 OPT advertising 1024-byte UDP payload.
        let mut edns_q = plain_q.clone();
        edns_q[10] = 0;
        edns_q[11] = 1; // ARCOUNT = 1
        edns_q.push(0); // root owner
        edns_q.extend_from_slice(&41u16.to_be_bytes()); // OPT
        edns_q.extend_from_slice(&1024u16.to_be_bytes()); // UDP payload size 1024
        edns_q.extend_from_slice(&0u32.to_be_bytes()); // ext RCODE + flags
        edns_q.extend_from_slice(&0u16.to_be_bytes()); // RDLEN = 0

        let passthrough = truncate_udp_dns_response_if_needed(&edns_q, oversized_600);
        assert_eq!(
            passthrough.len(),
            600,
            "600B reply fits within advertised 1024B EDNS0 UDP limit"
        );
        let oversized_1100 = vec![0xCD; 1100];
        let tc_edns = truncate_udp_dns_response_if_needed(&edns_q, oversized_1100);
        assert!(tc_edns.len() <= 512);
        assert_ne!(
            u16::from_be_bytes([tc_edns[2], tc_edns[3]]) & 0x0200,
            0,
            ">1024B reply must set TC=1"
        );

        // Unparseable query fallback still sets TC=1 and zeroes section counts safely.
        let mut raw_resp = vec![0u8; 600];
        raw_resp[0] = 0x42;
        raw_resp[1] = 0x43;
        raw_resp[5] = 1;
        raw_resp[7] = 5;
        let tc_fallback = truncate_udp_dns_response_if_needed(&[0u8; 4], raw_resp);
        assert_eq!(tc_fallback.len(), 12);
        assert_ne!(tc_fallback[2] & 0x02, 0);
        assert_eq!(&tc_fallback[4..12], &[0u8; 8]);

        // 2. Live UDP + TCP integration test against `spawn_dynamic_dns_server`:
        // Mock upstream returns an oversized >600-byte TXT response on UDP/TCP.
        let upstream_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_udp.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = upstream_udp.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                if let Ok(qp) = crate::dns::wire::DnsQueryPacket::parse(&buf[..n]) {
                    let mut resp = BytesMut::with_capacity(700);
                    resp.put_u16(qp.id);
                    resp.put_u16(0x8180); // QR=1, RD=1, RA=1, NOERROR
                    resp.put_u16(1); // QDCOUNT = 1
                    resp.put_u16(4); // ANCOUNT = 4 TXT records (>600 bytes total)
                    resp.put_u16(0);
                    resp.put_u16(0);
                    resp.put_slice(&buf[12..qp.question.end_offset]);
                    for _ in 0..4 {
                        resp.put_u16(0xC00C); // pointer to question name
                        resp.put_u16(16); // TXT
                        resp.put_u16(1); // IN
                        resp.put_u32(60); // TTL
                        let txt_chunk = [b'x'; 160];
                        resp.put_u16((1 + txt_chunk.len()) as u16);
                        resp.put_u8(txt_chunk.len() as u8);
                        resp.put_slice(&txt_chunk);
                    }
                    let _ = upstream_udp.send_to(&resp, peer).await;
                }
            }
        });

        let mut cfg = ClashConfig::from_yaml_str(
            r#"
mixed-port: 0
mode: rule
dns:
  enable: true
  listen: "127.0.0.1:0"
  enhanced-mode: redir-host
  nameserver: []
proxies: []
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        cfg.dns.nameserver = vec![upstream_addr.to_string()];
        let dns_engine = Arc::new(FakeIpDnsEngine::new(&cfg.dns).unwrap());
        let router = Arc::new(
            Router::with_providers_mmdb_and_state_dir(
                cfg.mode,
                HashMap::new(),
                &cfg.proxy_groups,
                &cfg.rules,
                &cfg.rule_providers,
                None,
                None,
                Arc::clone(&dns_engine),
            )
            .unwrap(),
        );
        let router_slot = Arc::new(RwLock::new(router));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (dns_addr, udp_task, tcp_task) =
            spawn_dynamic_dns_server("127.0.0.1:0", Arc::clone(&router_slot), stop_rx)
                .await
                .unwrap();

        // UDP query without EDNS0 receives TC=1 truncated header (<= 512B) instead of >600B reply.
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.send_to(&plain_q, dns_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            rn <= 512,
            "UDP reply without EDNS0 must be truncated to <=512B, got {rn}"
        );
        let rflags = u16::from_be_bytes([rbuf[2], rbuf[3]]);
        assert_ne!(rflags & 0x0200, 0, "UDP truncated reply must have TC=1 set");

        // TCP client disconnects mid-body (framing length=64, only 5 bytes sent): server must exit
        // cleanly without feeding zero-filled partial packet into `handle_dns_packet`!
        let queries_before_eof = dns_engine.total_queries();
        {
            let mut trunc_tcp = tokio::net::TcpStream::connect(dns_addr).await.unwrap();
            let mut partial = Vec::new();
            partial.extend_from_slice(&64u16.to_be_bytes());
            partial.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00]);
            trunc_tcp.write_all(&partial).await.unwrap();
            trunc_tcp.shutdown().await.unwrap();
            let mut drain = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(2), trunc_tcp.read(&mut drain))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                n, 0,
                "truncated TCP DNS frame must receive EOF without bogus reply"
            );
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            dns_engine.total_queries(),
            queries_before_eof,
            "premature EOF during TCP read_exact must NOT invoke handle_dns_packet"
        );

        // Valid TCP fallback query succeeds and delivers the full >600B untruncated TXT reply!
        let mut ok_tcp = tokio::net::TcpStream::connect(dns_addr).await.unwrap();
        let mut tcp_frame = BytesMut::with_capacity(2 + plain_q.len());
        tcp_frame.put_u16(plain_q.len() as u16);
        tcp_frame.put_slice(&plain_q);
        ok_tcp.write_all(&tcp_frame).await.unwrap();
        let resp_len = tokio::time::timeout(Duration::from_secs(3), ok_tcp.read_u16())
            .await
            .unwrap()
            .unwrap() as usize;
        assert!(
            resp_len > 600,
            "TCP DNS fallback must deliver full >600B reply, got {resp_len}"
        );
        let mut tcp_resp = vec![0u8; resp_len];
        tokio::time::timeout(Duration::from_secs(3), ok_tcp.read_exact(&mut tcp_resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([tcp_resp[0], tcp_resp[1]]), 0x1234);
        assert_eq!(
            u16::from_be_bytes([tcp_resp[2], tcp_resp[3]]) & 0x0200,
            0,
            "TCP reply should not have TC=1"
        );

        let _ = stop_tx.send(true);
        let _ = udp_task.await;
        let _ = tcp_task.await;
        upstream_task.abort();
    }
}
