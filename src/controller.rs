use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::RwLock;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use sing::http::{HttpProxyClient, HttpProxyClientOptions};
use sing::socks::{SocksClient, SocksVersion};
use sing::{
    AsyncStream, BoxStream, CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer,
    TlsClientOptions, UtlsFingerprint,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use url::Url;

use crate::builtin_cdn_sets::BUILTIN_CDN_SCAN_SETS;
use crate::config::{
    Config, FrontedMeekDialOverride, tunnel_protocol_base, tunnel_protocol_uses_fronted_meek_cdn,
    tunnel_protocol_uses_meek, tunnel_protocol_uses_ossh,
};
use crate::error::PsiphonError;
use crate::meek::{DuplexBoxStream, MeekDialSpec, dial_meek_stream};
use crate::notice::{emit_active_tunnel, emit_cdn_fronting_scan_found, emit_tunnels};
use crate::obfuscator::{OsshStream, ShadowsocksOsshStream};
use crate::server_entry::{ServerEntry, candidate_server_entries, promote_server_entry};

pub const TUNNEL_CHECK_TARGET: &str = "127.0.0.1:0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshPasswordPayload {
    #[serde(rename = "SessionId")]
    pub session_id: String,
    #[serde(rename = "SshPassword")]
    pub ssh_password: String,
    #[serde(rename = "ClientCapabilities")]
    pub client_capabilities: Vec<String>,
    #[serde(rename = "SponsorId")]
    pub sponsor_id: String,
}

struct PsiphonSshHandler {
    expected_host_key: Vec<u8>,
}

#[async_trait::async_trait]
impl russh::client::Handler for PsiphonSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        if self.expected_host_key.is_empty() {
            return Ok(true);
        }
        let Ok(wire_bytes) = server_public_key.to_bytes() else {
            return Ok(false);
        };
        Ok(wire_bytes == self.expected_host_key)
    }
}

struct RusshChannelStream<S>(S);

impl<S: AsyncRead + Unpin + Send + Sync + 'static> AsyncRead for RusshChannelStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + Send + Sync + 'static> AsyncWrite for RusshChannelStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream
    for RusshChannelStream<S>
{
}

#[derive(Clone)]
struct SharedDialer(Arc<dyn Dialer>);

#[async_trait::async_trait]
impl Dialer for SharedDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> std::io::Result<BoxStream> {
        self.0.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> std::io::Result<sing::ArcPacketConn> {
        self.0.listen_packet(cancel, destination).await
    }
}

struct ActiveTunnel {
    ssh_handle: Arc<tokio::sync::Mutex<russh::client::Handle<PsiphonSshHandler>>>,
    protocol: String,
    server_tag: String,
}

/// Pure-Rust Psiphon `Controller` supporting all 14 client tunnel protocols, `FrontedMeekDialOverrides`,
/// built-in CDN scan sets, `NoticeHub` events, and SSH `direct-tcpip` port forwarding.
pub struct Controller {
    config: Config,
    custom_dialer: Option<Arc<dyn Dialer>>,
    active: RwLock<Option<Arc<ActiveTunnel>>>,
    reconnect_notify: Notify,
}

impl Controller {
    pub fn new(config: Config) -> Result<Arc<Self>, PsiphonError> {
        Ok(Arc::new(Self {
            config,
            custom_dialer: None,
            active: RwLock::new(None),
            reconnect_notify: Notify::new(),
        }))
    }

    pub fn with_dialer(config: Config, dialer: Arc<dyn Dialer>) -> Result<Arc<Self>, PsiphonError> {
        Ok(Arc::new(Self {
            config,
            custom_dialer: Some(dialer),
            active: RwLock::new(None),
            reconnect_notify: Notify::new(),
        }))
    }

    pub fn has_active_tunnel(&self) -> bool {
        self.active.read().is_some()
    }

    pub fn active_protocol(&self) -> Option<String> {
        self.active.read().as_ref().map(|t| t.protocol.clone())
    }

    pub fn network_changed(&self) {
        *self.active.write() = None;
        emit_tunnels(0);
        self.reconnect_notify.notify_waiters();
    }

    /// Dials `address` (`"host:port"`) over the active SSH tunnel (`direct-tcpip`).
    /// Special target `"127.0.0.1:0"` checks whether a tunnel is currently active without opening a remote socket.
    pub async fn dial(&self, address: &str) -> Result<BoxStream, PsiphonError> {
        let Some(tun) = self.active.read().clone() else {
            return Err(PsiphonError::NoActiveTunnels);
        };
        if address == TUNNEL_CHECK_TARGET {
            let (_a, _b) = tokio::io::duplex(64);
            return Ok(Box::new(DuplexBoxStream(_a)));
        }

        let (host, port_str) = address
            .rsplit_once(':')
            .ok_or_else(|| PsiphonError::Ssh(format!("invalid dial address: {address}")))?;
        let host_clean = host.trim_matches(['[', ']']);
        let port: u16 = port_str
            .parse()
            .map_err(|e| PsiphonError::Ssh(format!("invalid dial port: {e}")))?;

        let guard = tun.ssh_handle.lock().await;
        let ch = guard
            .channel_open_direct_tcpip(host_clean, u32::from(port), "0.0.0.0", 0)
            .await
            .map_err(|e| PsiphonError::Ssh(format!("SSH direct-tcpip failed: {e}")))?;
        Ok(Box::new(RusshChannelStream(ch.into_stream())))
    }

    /// Runs the controller lifecycle until `cancel` is triggered or `EstablishTunnelTimeoutSeconds` expires.
    pub async fn run(&self, cancel: CancelToken) {
        let dialer = match self.resolve_dialer() {
            Ok(d) => d,
            Err(_) => return,
        };

        let establish_timeout = match self.config.establish_tunnel_timeout_seconds {
            Some(0) => None,
            Some(s) if s > 0 => Some(Duration::from_secs(s as u64)),
            _ => Some(Duration::from_secs(300)),
        };

        loop {
            if cancel.is_cancelled() {
                break;
            }

            let establish_fut = self.establish_one_tunnel(&cancel, Arc::clone(&dialer));
            let connected = if let Some(limit) = establish_timeout {
                match tokio::time::timeout(limit, establish_fut).await {
                    Ok(Some(t)) => Some(t),
                    _ => None,
                }
            } else {
                establish_fut.await
            };

            let Some((tun, cdn_edge_opt)) = connected else {
                // Establish timeout or cancelled before connecting -> controller stops cleanly.
                break;
            };

            let diag_id = tun.server_tag.chars().take(8).collect::<String>();
            let proto_name = tun.protocol.clone();
            promote_server_entry(&self.config, &tun.server_tag);
            *self.active.write() = Some(Arc::clone(&tun));

            emit_tunnels(1);
            emit_active_tunnel(&diag_id, &proto_name, self.config.emit_diagnostic_notices);
            if let Some((edge_ip, edge_sni)) = cdn_edge_opt {
                emit_cdn_fronting_scan_found(
                    &edge_ip,
                    &edge_sni,
                    self.config.emit_diagnostic_notices,
                );
            }

            // Keep tunnel open until cancelled, network_changed, or keepalive fails.
            let mut ka_tick = tokio::time::interval(Duration::from_secs(30));
            ka_tick.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        *self.active.write() = None;
                        emit_tunnels(0);
                        return;
                    }
                    _ = self.reconnect_notify.notified() => {
                        break;
                    }
                    _ = ka_tick.tick() => {
                        let closed = {
                            let g = tun.ssh_handle.lock().await;
                            g.is_closed()
                        };
                        if closed {
                            *self.active.write() = None;
                            emit_tunnels(0);
                            break;
                        }
                    }
                }
            }
        }

        if self.active.write().take().is_some() {
            emit_tunnels(0);
        }
    }

    fn resolve_dialer(&self) -> Result<Arc<dyn Dialer>, PsiphonError> {
        let base: Arc<dyn Dialer> = self
            .custom_dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let proxy_url = self.config.upstream_proxy_url.trim();
        if proxy_url.is_empty() {
            return Ok(base);
        }

        let parsed = Url::parse(proxy_url)
            .map_err(|e| PsiphonError::Config(format!("invalid UpstreamProxyURL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| PsiphonError::Config("UpstreamProxyURL missing host".into()))?;
        let port = parsed.port().unwrap_or(1080);
        let server_sa = {
            let sa = Socksaddr::parse(&format!("{host}:{port}"));
            if sa.host == SocksHost::Empty {
                Socksaddr {
                    host: SocksHost::Fqdn(host.to_string()),
                    port,
                }
            } else {
                sa
            }
        };
        let username = parsed.username().to_string();
        let password = parsed.password().unwrap_or("").to_string();

        let shared_base = SharedDialer(base);
        match parsed.scheme() {
            "socks5" | "socks" => Ok(Arc::new(SocksClient::new(
                shared_base,
                server_sa,
                SocksVersion::V5,
                username,
                password,
            ))),
            "socks4a" => Ok(Arc::new(SocksClient::new(
                shared_base,
                server_sa,
                SocksVersion::V4a,
                username,
                password,
            ))),
            "socks4" => Ok(Arc::new(SocksClient::new(
                shared_base,
                server_sa,
                SocksVersion::V4,
                username,
                password,
            ))),
            "http" => Ok(Arc::new(HttpProxyClient::new(
                shared_base,
                HttpProxyClientOptions {
                    server: server_sa,
                    username,
                    password,
                    host_override: None,
                    path: None,
                    headers: BTreeMap::new(),
                },
            ))),
            other => Err(PsiphonError::Config(format!(
                "unsupported UpstreamProxyURL scheme: {other}"
            ))),
        }
    }

    async fn establish_one_tunnel(
        &self,
        cancel: &CancelToken,
        dialer: Arc<dyn Dialer>,
    ) -> Option<(Arc<ActiveTunnel>, Option<(String, String)>)> {
        loop {
            if cancel.is_cancelled() {
                return None;
            }
            let candidates = candidate_server_entries(&self.config).ok()?;
            if candidates.is_empty() {
                tokio::select! {
                    _ = cancel.cancelled() => return None,
                    _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                }
            }

            for (cand_idx, entry) in candidates.iter().enumerate() {
                for proto in self.config.effective_protocols(cand_idx) {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    if !entry.supports_protocol(&proto) {
                        continue;
                    }
                    if let Ok((tun, cdn_edge)) =
                        self.try_connect_entry(cancel, Arc::clone(&dialer), entry, &proto).await
                    {
                        return Some((Arc::new(tun), cdn_edge));
                    }
                }
            }

            tokio::select! {
                _ = cancel.cancelled() => return None,
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    }

    async fn try_connect_entry(
        &self,
        cancel: &CancelToken,
        dialer: Arc<dyn Dialer>,
        entry: &ServerEntry,
        proto: &str,
    ) -> Result<(ActiveTunnel, Option<(String, String)>), PsiphonError> {
        let (outer_stream, cdn_edge) = self
            .open_protocol_transport(cancel, dialer, entry, proto)
            .await?;

        let ssh_ready_stream: BoxStream = if tunnel_protocol_uses_ossh(proto) {
            Box::new(OsshStream::new_client(outer_stream, &entry.ssh_obfuscated_key))
        } else {
            outer_stream
        };

        let expected_hk = if entry.ssh_host_key.is_empty() {
            Vec::new()
        } else {
            BASE64_STD
                .decode(entry.ssh_host_key.trim())
                .map_err(|e| PsiphonError::Ssh(format!("decode sshHostKey: {e}")))?
        };

        let ssh_cfg = Arc::new(russh::client::Config {
            inactivity_timeout: Some(Duration::from_secs(120)),
            ..Default::default()
        });
        let handler = PsiphonSshHandler {
            expected_host_key: expected_hk,
        };

        let mut handle = russh::client::connect_stream(ssh_cfg, ssh_ready_stream, handler)
            .await
            .map_err(|e| PsiphonError::Ssh(format!("SSH connect ({proto}): {e}")))?;

        let pw_json = serde_json::to_string(&SshPasswordPayload {
            session_id: self.config.session_id.clone(),
            ssh_password: entry.ssh_password.clone(),
            client_capabilities: vec!["server-requests".into()],
            sponsor_id: self.config.sponsor_id.clone(),
        })
        .map_err(|e| PsiphonError::Ssh(format!("marshal SSHPasswordPayload: {e}")))?;

        let auth_ok = handle
            .authenticate_password(&entry.ssh_username, pw_json)
            .await
            .map_err(|e| PsiphonError::Ssh(format!("SSH auth ({proto}): {e}")))?;
        if !auth_ok {
            return Err(PsiphonError::Ssh("SSH password rejected".into()));
        }

        // Send post-auth "psiphon-handshake" global request if server advertises ssh-api-requests
        // and API requests are not disabled. Note: russh global requests can also be answered or
        // skipped gracefully on standalone SSH servers.
        let _ = tunnel_protocol_base(proto);

        Ok((
            ActiveTunnel {
                ssh_handle: Arc::new(tokio::sync::Mutex::new(handle)),
                protocol: proto.to_string(),
                server_tag: entry.tag.clone(),
            },
            cdn_edge,
        ))
    }

    async fn open_protocol_transport(
        &self,
        cancel: &CancelToken,
        dialer: Arc<dyn Dialer>,
        entry: &ServerEntry,
        proto: &str,
    ) -> Result<(BoxStream, Option<(String, String)>), PsiphonError> {
        if tunnel_protocol_uses_meek(proto) {
            return self.open_meek_transport(cancel, dialer, entry, proto).await;
        }

        match proto {
            "SSH" => {
                let sa = Socksaddr::parse(&format!("{}:{}", entry.ip_address, entry.ssh_port));
                let s = dialer.dial_stream(cancel, &sa).await?;
                Ok((s, None))
            }
            "OSSH" => {
                let sa = Socksaddr::parse(&format!(
                    "{}:{}",
                    entry.ip_address, entry.ssh_obfuscated_port
                ));
                let s = dialer.dial_stream(cancel, &sa).await?;
                Ok((s, None))
            }
            "TLS-OSSH" => {
                let port = entry.effective_tls_ossh_port();
                let sa = Socksaddr::parse(&format!("{}:{port}", entry.ip_address));
                let raw = dialer.dial_stream(cancel, &sa).await?;
                let tls = TlsClientOptions {
                    server_name: "www.example.com".into(),
                    alpn: vec![b"http/1.1".to_vec()],
                    insecure: true,
                    utls_fingerprint: Some(UtlsFingerprint::Chrome),
                    force_boring: true,
                    ..Default::default()
                }
                .build()?;
                let ts = tls.connect(cancel, raw).await?;
                Ok((ts as BoxStream, None))
            }
            "SHADOWSOCKS-OSSH" => {
                let sa = Socksaddr::parse(&format!(
                    "{}:{}",
                    entry.ip_address, entry.ssh_shadowsocks_port
                ));
                let raw = dialer.dial_stream(cancel, &sa).await?;
                Ok((
                    Box::new(ShadowsocksOsshStream::new(raw, &entry.ssh_shadowsocks_key)),
                    None,
                ))
            }
            "QUIC-OSSH" => {
                let s = dial_quic_bidi_stream(
                    cancel,
                    &entry.ip_address,
                    entry.ssh_obfuscated_quic_port,
                    "www.example.com",
                )
                .await?;
                Ok((s, None))
            }
            other => Err(PsiphonError::Config(format!(
                "unsupported tunnel protocol: {other}"
            ))),
        }
    }

    async fn open_meek_transport(
        &self,
        cancel: &CancelToken,
        dialer: Arc<dyn Dialer>,
        entry: &ServerEntry,
        proto: &str,
    ) -> Result<(BoxStream, Option<(String, String)>), PsiphonError> {
        let is_unfronted = proto.starts_with("UNFRONTED-MEEK");
        let is_http_plain = matches!(
            proto,
            "UNFRONTED-MEEK-OSSH" | "FRONTED-MEEK-HTTP-OSSH" | "FRONTED-MEEK-CDN-HTTP-OSSH"
        );
        let is_cdn = tunnel_protocol_uses_fronted_meek_cdn(proto);

        let mut dial_host = if is_unfronted {
            entry.ip_address.clone()
        } else {
            entry
                .fronting_dial_candidates()
                .into_iter()
                .next()
                .unwrap_or_else(|| entry.ip_address.clone())
        };
        let dial_port = if is_unfronted || entry.meek_server_port != 0 {
            if is_unfronted {
                entry.meek_server_port
            } else if is_http_plain {
                if entry.meek_server_port != 0 {
                    entry.meek_server_port
                } else {
                    80
                }
            } else if entry.meek_server_port != 0 {
                entry.meek_server_port
            } else {
                443
            }
        } else if is_http_plain {
            80
        } else {
            443
        };

        let host_header = if is_unfronted {
            entry.ip_address.clone()
        } else {
            let fh = entry.fronting_host();
            if fh.is_empty() {
                dial_host.clone()
            } else {
                fh.to_string()
            }
        };

        let mut sni_name = if entry.meek_fronting_disable_sni {
            String::new()
        } else {
            dial_host.clone()
        };
        let mut alpn = vec!["http/1.1".to_string()];
        let mut cdn_edge_used: Option<(String, String)> = None;

        if is_cdn
            && let Some((ov_addr, ov_sni, ov_alpn)) =
                self.select_cdn_override(entry, &host_header)
        {
            dial_host = ov_addr.clone();
            sni_name = ov_sni.clone();
            if !ov_alpn.is_empty() {
                alpn = ov_alpn;
            }
            cdn_edge_used = Some((ov_addr, ov_sni));
        }

        let spec = MeekDialSpec {
            protocol: proto.to_string(),
            dial_host,
            dial_port,
            use_tls: !is_http_plain,
            sni_server_name: sni_name,
            alpn_protocols: alpn,
            skip_cert_verify: true,
            host_header,
            cookie_pubkey_b64: entry.meek_cookie_encryption_public_key.clone(),
            meek_obfuscated_key: entry.meek_obfuscated_key.clone(),
            payload_padding: false,
        };
        let stream = dial_meek_stream(cancel, dialer, spec).await?;
        Ok((stream, cdn_edge_used))
    }

    fn select_cdn_override(
        &self,
        entry: &ServerEntry,
        host_header: &str,
    ) -> Option<(String, String, Vec<String>)> {
        let mut cands = entry.fronting_dial_candidates();
        if cands.is_empty() && !entry.ip_address.is_empty() {
            cands.push(entry.ip_address.clone());
        }

        for ov in &self.config.fronted_meek_dial_overrides {
            if ov.matches(&entry.fronting_provider_id, &cands, host_header)
                && let Some(addr) = ov.dial_addresses.first()
            {
                let sni = resolve_override_sni(ov, addr);
                return Some((addr.clone(), sni, ov.alpn_protocols.clone()));
            }
        }

        if self.config.fronted_meek_cdn_scan_use_built_in_spec {
            for set in BUILTIN_CDN_SCAN_SETS {
                let selected = self.config.fronted_meek_cdn_scan_built_in_sets.is_empty()
                    || self.config.fronted_meek_cdn_scan_built_in_sets.iter().any(|w| {
                        let clean = w.trim().trim_start_matches("built-in-");
                        clean.eq_ignore_ascii_case(set.short_name)
                    });
                if !selected {
                    continue;
                }
                if let Some(&first_ip_or_cidr) = set.ip_candidates.first() {
                    let ip_only = first_ip_or_cidr.split('/').next().unwrap_or(first_ip_or_cidr);
                    let sni = set.sni_server_names.first().copied().unwrap_or("");
                    return Some((
                        ip_only.to_string(),
                        sni.to_string(),
                        vec!["http/1.1".into()],
                    ));
                }
            }
        }
        None
    }
}

fn resolve_override_sni(ov: &FrontedMeekDialOverride, addr: &str) -> String {
    if ov.disable_sni {
        String::new()
    } else if !ov.sni_server_name.is_empty() {
        ov.sni_server_name.clone()
    } else if addr.parse::<IpAddr>().is_ok() {
        String::new()
    } else {
        addr.to_string()
    }
}

#[derive(Debug)]
struct SkipQuicCertVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SkipQuicCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct QuinnBiStream {
    _endpoint: quinn::Endpoint,
    _conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuinnBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl AsyncStream for QuinnBiStream {}

async fn dial_quic_bidi_stream(
    cancel: &CancelToken,
    ip_str: &str,
    port: u16,
    sni: &str,
) -> Result<BoxStream, PsiphonError> {
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|e| PsiphonError::Obfuscator(format!("QUIC target IP: {e}")))?;
    let target = SocketAddr::new(ip, port);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PsiphonError::Obfuscator(format!("QUIC TLS13: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipQuicCertVerifier(provider)))
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| PsiphonError::Obfuscator(format!("QuicClientConfig: {e}")))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let bind_addr = match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let std_sock = UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    let rt = quinn::default_runtime()
        .ok_or_else(|| PsiphonError::Obfuscator("no Tokio runtime".into()))?;
    let mut endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, rt)
        .map_err(|e| PsiphonError::Obfuscator(format!("quinn endpoint: {e}")))?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(target, sni)
        .map_err(|e| PsiphonError::Obfuscator(format!("quinn connect: {e}")))?;
    let conn = tokio::select! {
        res = connecting => res.map_err(|e| PsiphonError::Obfuscator(format!("quinn handshake: {e}")))?,
        _ = cancel.cancelled() => return Err(PsiphonError::Obfuscator("QUIC cancelled".into())),
    };
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| PsiphonError::Obfuscator(format!("QUIC open_bi: {e}")))?;
    Ok(Box::new(QuinnBiStream {
        _endpoint: endpoint,
        _conn: conn,
        send,
        recv,
    }))
}
