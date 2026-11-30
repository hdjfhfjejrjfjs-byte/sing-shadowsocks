use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::Mutex;
use sing::{
    ArcPacketConn, AsyncPacketConn, BoxStream, CancelToken, PacketBuf, Socksaddr,
};
use sing_shadowsocks::{
    MethodOptions, ObfsFallbackHandle, ObfsFallbackRecorder, ServiceOptions, ShadowsocksHandler,
    ShadowsocksMethod, ShadowsocksMultiService, ShadowsocksRelayService, ShadowsocksService,
    normalize_method_name,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

struct EchoHandler<U = ()> {
    recorded_users: Mutex<Vec<Option<U>>>,
    auth_handle: Option<ObfsFallbackHandle>,
}

impl<U> EchoHandler<U> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            recorded_users: Mutex::new(Vec::new()),
            auth_handle: None,
        })
    }

    fn with_auth_handle(handle: ObfsFallbackHandle) -> Arc<Self> {
        Arc::new(Self {
            recorded_users: Mutex::new(Vec::new()),
            auth_handle: Some(handle),
        })
    }
}

#[async_trait]
impl<U: Clone + Send + Sync + 'static> ShadowsocksHandler<U> for EchoHandler<U> {
    async fn on_tcp_stream(
        &self,
        _cancel: CancelToken,
        mut stream: BoxStream,
        _source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    ) -> io::Result<()> {
        if let Some(h) = &self.auth_handle {
            h.mark_authenticated();
        }
        self.recorded_users.lock().push(user);
        let prefix = format!("[dst={destination}]");
        stream.write_all(prefix.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
        let _ = stream.shutdown().await;
        Ok(())
    }

    async fn on_udp_session(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        _source: Socksaddr,
        _destination: Socksaddr,
        user: Option<U>,
    ) {
        self.recorded_users.lock().push(user);
        loop {
            let mut pkt = PacketBuf::with_size(65535);
            let dst = tokio::select! {
                _ = cancel.cancelled() => break,
                res = conn.read_packet(&mut pkt) => match res {
                    Ok(d) => d,
                    Err(_) => break,
                }
            };
            let mut reply = format!("[udp={dst}]").into_bytes();
            reply.extend_from_slice(pkt.bytes());
            if conn.write_packet(PacketBuf::from(reply), &dst).await.is_err() {
                break;
            }
        }
    }
}

/// High-MTU in-memory packet link to verify Hiddify's `wholepacket` (> 16 KiB) UDP datagram support
/// without hitting macOS kernel `net.inet.udp.maxdgram = 9216`.
struct MemPacketEnd {
    local: Socksaddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<(PacketBuf, Socksaddr)>>,
    tx: mpsc::Sender<(PacketBuf, Socksaddr)>,
}

fn mem_packet_pair() -> (ArcPacketConn, ArcPacketConn) {
    let (tx_a, rx_b) = mpsc::channel(32);
    let (tx_b, rx_a) = mpsc::channel(32);
    let a = Arc::new(MemPacketEnd {
        local: Socksaddr::parse("127.0.0.1:40001"),
        rx: tokio::sync::Mutex::new(rx_a),
        tx: tx_a,
    });
    let b = Arc::new(MemPacketEnd {
        local: Socksaddr::parse("127.0.0.1:40002"),
        rx: tokio::sync::Mutex::new(rx_b),
        tx: tx_b,
    });
    (a, b)
}

#[async_trait]
impl AsyncPacketConn for MemPacketEnd {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        let (pkt, src) = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))?;
        buf.extend(pkt.len()).copy_from_slice(pkt.bytes());
        Ok(src)
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        self.tx
            .send((packet, self.local.clone()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }
}

#[test]
fn test_h_method_xray_alias_normalization() {
    assert_eq!(normalize_method_name("AEAD_AES_128_GCM"), "aes-128-gcm");
    assert_eq!(normalize_method_name("aead_aes_256_gcm"), "aes-256-gcm");
    assert_eq!(
        normalize_method_name("chacha20-poly1305"),
        "chacha20-ietf-poly1305"
    );
    assert_eq!(
        normalize_method_name("AEAD_CHACHA20_POLY1305"),
        "chacha20-ietf-poly1305"
    );
    assert_eq!(
        normalize_method_name("xchacha20-poly1305"),
        "xchacha20-ietf-poly1305"
    );
    assert_eq!(
        normalize_method_name("aead_xchacha20_poly1305"),
        "xchacha20-ietf-poly1305"
    );
    assert_eq!(normalize_method_name("plain"), "none");
    assert_eq!(normalize_method_name(""), "none");
}

#[tokio::test]
async fn test_h_aead_tcp_wholepacket_udp_and_multiservice() {
    let cancel = CancelToken::new();
    for cipher_name in [
        "aead_aes_256_gcm",
        "chacha20-poly1305",
        "xchacha20-poly1305",
        "plain",
    ] {
        let handler = EchoHandler::<()>::new();
        let svc = ShadowsocksService::new(
            cipher_name,
            ServiceOptions {
                password: "hiddify-secret-password".to_string(),
                parent_cancel: cancel.child(),
                ..Default::default()
            },
            handler,
        )
        .unwrap();

        let method = ShadowsocksMethod::new(
            cipher_name,
            MethodOptions {
                password: "hiddify-secret-password".to_string(),
                ..Default::default()
            },
        )
        .unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(131072);
        let svc_clone = Arc::clone(&svc);
        let s_cancel = cancel.child();
        let srv_task = tokio::spawn(async move {
            svc_clone
                .new_connection(
                    s_cancel,
                    Box::new(s_raw),
                    Socksaddr::parse("127.0.0.1:51000"),
                )
                .await
        });

        let dst = Socksaddr::from_host_port("quic.hiddify.com", 443);
        let mut client_stream = method
            .dial_stream(&cancel, Box::new(c_raw), dst)
            .await
            .unwrap();
        client_stream.write_all(b"hello-shadowsocks").await.unwrap();
        client_stream.flush().await.unwrap();

        let expected = b"[dst=quic.hiddify.com:443]hello-shadowsocks";
        let mut got = vec![0u8; expected.len()];
        client_stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        drop(client_stream);
        srv_task.await.unwrap().unwrap();

        // Test `wholepacket` 28 KiB UDP datagram (> 16 KiB legacy cap!)
        let (c_pkt_raw, s_pkt_raw) = mem_packet_pair();
        let svc_udp = Arc::clone(&svc);
        let s_pkt_listener = Arc::clone(&s_pkt_raw);
        let udp_srv_task = tokio::spawn(async move {
            let mut raw_in = PacketBuf::with_size(65535);
            let src = s_pkt_raw.read_packet(&mut raw_in).await.unwrap();
            svc_udp.new_packet(s_pkt_listener, raw_in, src).await.unwrap();
        });

        let client_pkt = method
            .wrap_packet_conn(c_pkt_raw, Socksaddr::parse("127.0.0.1:40002"))
            .unwrap();
        let big_payload: Vec<u8> = (0..28_000).map(|i| (i % 251) as u8).collect();
        let udp_dst = Socksaddr::from_host_port("h3.example.org", 8443);
        client_pkt
            .write_packet(PacketBuf::from(big_payload.clone()), &udp_dst)
            .await
            .unwrap();

        let mut rx_buf = PacketBuf::with_size(65535);
        let echoed_origin = client_pkt.read_packet(&mut rx_buf).await.unwrap();
        assert_eq!(echoed_origin, udp_dst);
        assert!(rx_buf.bytes().starts_with(b"[udp=h3.example.org:8443]"));
        assert_eq!(&rx_buf.bytes()[25..], big_payload.as_slice());
        udp_srv_task.await.unwrap();
    }

    // Traditional AEAD MultiService trial decryption
    let multi_handler = EchoHandler::<String>::new();
    let multi = ShadowsocksMultiService::new(
        "aes-128-gcm",
        ServiceOptions {
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        Arc::clone(&multi_handler) as Arc<dyn ShadowsocksHandler<String>>,
    )
    .unwrap();
    multi
        .update_users_with_passwords(
            &["alice".to_string(), "bob".to_string()],
            &["pass-alice".to_string(), "pass-bob".to_string()],
        )
        .unwrap();

    let bob_method = ShadowsocksMethod::new(
        "aes-128-gcm",
        MethodOptions {
            password: "pass-bob".to_string(),
            ..Default::default()
        },
    )
    .unwrap();

    let (c_raw, s_raw) = tokio::io::duplex(65536);
    let multi_c = Arc::clone(&multi);
    let sc = cancel.child();
    let st = tokio::spawn(async move {
        multi_c
            .new_connection(sc, Box::new(s_raw), Socksaddr::parse("127.0.0.1:52000"))
            .await
    });
    let mut bob_conn = bob_method
        .dial_stream(&cancel, Box::new(c_raw), Socksaddr::parse("1.1.1.1:80"))
        .await
        .unwrap();
    bob_conn.write_all(b"multi-bob").await.unwrap();
    bob_conn.flush().await.unwrap();
    let mut resp = vec![0u8; b"[dst=1.1.1.1:80]multi-bob".len()];
    bob_conn.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"[dst=1.1.1.1:80]multi-bob");
    drop(bob_conn);
    st.await.unwrap().unwrap();
    assert_eq!(
        multi_handler.recorded_users.lock().as_slice(),
        &[Some("bob".to_string())]
    );
    cancel.cancel();
}

#[tokio::test]
async fn test_h_ss2022_concurrent_read_write_udp_and_replay_rejection() {
    let cancel = CancelToken::new();
    let key16 = BASE64_STD.encode([0x11u8; 16]);
    let key32 = BASE64_STD.encode([0x22u8; 32]);

    for (cipher_name, psk) in [
        ("2022-blake3-aes-128-gcm", key16.as_str()),
        ("2022-blake3-aes-256-gcm", key32.as_str()),
        ("2022-blake3-chacha20-poly1305", key32.as_str()),
    ] {
        let handler = EchoHandler::<()>::new();
        let svc = ShadowsocksService::new(
            cipher_name,
            ServiceOptions {
                password: psk.to_string(),
                parent_cancel: cancel.child(),
                ..Default::default()
            },
            handler,
        )
        .unwrap();

        let method = ShadowsocksMethod::new(
            cipher_name,
            MethodOptions {
                password: psk.to_string(),
                ..Default::default()
            },
        )
        .unwrap();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = tcp_listener.local_addr().unwrap();
        let svc_tcp = Arc::clone(&svc);
        let sc = cancel.child();
        let accept_task = tokio::spawn(async move {
            let (sock, peer) = tcp_listener.accept().await.unwrap();
            svc_tcp
                .new_connection(sc, Box::new(sock), Socksaddr::from_socket_addr(peer))
                .await
        });

        let raw_tcp = TcpStream::connect(srv_addr).await.unwrap();
        let stream = method
            .dial_stream(
                &cancel,
                Box::new(raw_tcp),
                Socksaddr::from_host_port("server-first.example", 443),
            )
            .await
            .unwrap();

        // Verify `h_outbound_2022.go`: server immediately receives handshake and writes `[dst=...]`
        // BEFORE client writes any payload, and concurrent reader validates `request_salt` without race!
        let (mut rd, mut wr) = tokio::io::split(stream);
        let read_first = tokio::spawn(async move {
            let expected_greeting = b"[dst=server-first.example:443]";
            let mut g = vec![0u8; expected_greeting.len()];
            rd.read_exact(&mut g).await.unwrap();
            assert_eq!(&g, expected_greeting);
            let mut tail = vec![0u8; 11];
            rd.read_exact(&mut tail).await.unwrap();
            tail
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        wr.write_all(b"eager-check").await.unwrap();
        wr.flush().await.unwrap();
        wr.shutdown().await.unwrap();

        let echoed = read_first.await.unwrap();
        assert_eq!(&echoed, b"eager-check");
        accept_task.await.unwrap().unwrap();

        // Real UDP socket E2E (port 53 exercises DNS padding on both client & server!)
        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_udp_addr = Socksaddr::from_socket_addr(srv_udp.local_addr().unwrap());
        let svc_u = Arc::clone(&svc);
        let srv_udp_loop = Arc::clone(&srv_udp);
        let uc = cancel.child();
        tokio::spawn(async move {
            loop {
                let mut pkt = PacketBuf::with_size(65535);
                let src = tokio::select! {
                    _ = uc.cancelled() => break,
                    res = srv_udp_loop.read_packet(&mut pkt) => match res {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                let _ = svc_u
                    .new_packet(Arc::clone(&srv_udp_loop) as ArcPacketConn, pkt, src)
                    .await;
            }
        });

        let cli_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let ss_udp = method.wrap_packet_conn(cli_udp, srv_udp_addr).unwrap();
        let dns_dst = Socksaddr::parse("8.8.8.8:53");
        ss_udp
            .write_packet(PacketBuf::from(b"dns-query".to_vec()), &dns_dst)
            .await
            .unwrap();
        let mut resp_pkt = PacketBuf::with_size(65535);
        let from = ss_udp.read_packet(&mut resp_pkt).await.unwrap();
        assert_eq!(from, dns_dst);
        assert_eq!(resp_pkt.bytes(), b"[udp=8.8.8.8:53]dns-query");
    }

    // Verify SS2022 salt replay rejection
    let handler = EchoHandler::<()>::new();
    let svc = ShadowsocksService::new(
        "2022-blake3-aes-128-gcm",
        ServiceOptions {
            password: key16.clone(),
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        handler,
    )
    .unwrap();
    let method = ShadowsocksMethod::new(
        "2022-blake3-aes-128-gcm",
        MethodOptions {
            password: key16,
            ..Default::default()
        },
    )
    .unwrap();
    let (c_capture, mut s_capture) = tokio::io::duplex(8192);
    let _c_stream = method
        .dial_stream(&cancel, Box::new(c_capture), Socksaddr::parse("9.9.9.9:443"))
        .await
        .unwrap();
    drop(_c_stream);
    let mut captured_wire = Vec::new();
    s_capture.read_to_end(&mut captured_wire).await.unwrap();

    // First connection succeeds (half-close client write side while keeping read side open)
    let (mut replay1_w, replay1_r) = tokio::io::duplex(8192);
    replay1_w.write_all(&captured_wire).await.unwrap();
    replay1_w.shutdown().await.unwrap();
    svc.new_connection(
        cancel.child(),
        Box::new(replay1_r),
        Socksaddr::parse("127.0.0.1:60001"),
    )
    .await
    .unwrap();
    drop(replay1_w);

    // Second connection with identical salt MUST fail with PermissionDenied!
    let (mut replay2_w, replay2_r) = tokio::io::duplex(8192);
    replay2_w.write_all(&captured_wire).await.unwrap();
    drop(replay2_w);
    let err = svc
        .new_connection(
            cancel.child(),
            Box::new(replay2_r),
            Socksaddr::parse("127.0.0.1:60002"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    cancel.cancel();
}

#[tokio::test]
async fn test_h_ss2022_eih_multiservice_and_relay_service() {
    let cancel = CancelToken::new();
    let i_psk = BASE64_STD.encode([0xAAu8; 16]);
    let u_alice = BASE64_STD.encode([0xBBu8; 16]);
    let u_charlie = BASE64_STD.encode([0xCCu8; 16]);

    // 1. EIH MultiService (TCP + UDP + hot user update)
    let multi_handler = EchoHandler::<String>::new();
    let multi = ShadowsocksMultiService::new(
        "2022-blake3-aes-128-gcm",
        ServiceOptions {
            password: i_psk.clone(),
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        Arc::clone(&multi_handler) as Arc<dyn ShadowsocksHandler<String>>,
    )
    .unwrap();
    multi
        .update_users_with_passwords(&["alice".to_string()], std::slice::from_ref(&u_alice))
        .unwrap();
    // Hot update adding charlie
    multi
        .update_users_with_passwords(
            &["alice".to_string(), "charlie".to_string()],
            &[u_alice, u_charlie.clone()],
        )
        .unwrap();

    let charlie_client = ShadowsocksMethod::new(
        "2022-blake3-aes-128-gcm",
        MethodOptions {
            password: format!("{i_psk}:{u_charlie}"),
            ..Default::default()
        },
    )
    .unwrap();

    let (c_raw, s_raw) = tokio::io::duplex(65536);
    let m_srv = Arc::clone(&multi);
    let mc = cancel.child();
    let mt = tokio::spawn(async move {
        m_srv
            .new_connection(mc, Box::new(s_raw), Socksaddr::parse("127.0.0.1:53000"))
            .await
    });
    let mut c_conn = charlie_client
        .dial_stream(&cancel, Box::new(c_raw), Socksaddr::parse("example.com:8443"))
        .await
        .unwrap();
    c_conn.write_all(b"eih-tcp").await.unwrap();
    c_conn.flush().await.unwrap();
    let expected = b"[dst=example.com:8443]eih-tcp";
    let mut got = vec![0u8; expected.len()];
    c_conn.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, expected);
    drop(c_conn);
    mt.await.unwrap().unwrap();

    // EIH MultiService UDP
    let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_udp_addr = Socksaddr::from_socket_addr(srv_udp.local_addr().unwrap());
    let m_udp = Arc::clone(&multi);
    let srv_udp_loop = Arc::clone(&srv_udp);
    let muc = cancel.child();
    tokio::spawn(async move {
        loop {
            let mut pkt = PacketBuf::with_size(65535);
            let src = tokio::select! {
                _ = muc.cancelled() => break,
                res = srv_udp_loop.read_packet(&mut pkt) => match res {
                    Ok(s) => s,
                    Err(_) => break,
                }
            };
            let _ = m_udp
                .new_packet(Arc::clone(&srv_udp_loop) as ArcPacketConn, pkt, src)
                .await;
        }
    });

    let cli_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let charlie_udp = charlie_client
        .wrap_packet_conn(cli_udp, srv_udp_addr)
        .unwrap();
    let target = Socksaddr::parse("1.0.0.1:53");
    charlie_udp
        .write_packet(PacketBuf::from(b"eih-udp".to_vec()), &target)
        .await
        .unwrap();
    let mut u_resp = PacketBuf::with_size(65535);
    let u_from = charlie_udp.read_packet(&mut u_resp).await.unwrap();
    assert_eq!(u_from, target);
    assert_eq!(u_resp.bytes(), b"[udp=1.0.0.1:53]eih-udp");

    // 2. EIH Zero-Decrypt RelayService -> Downstream Single-User SS2022 Service!
    let downstream_handler = EchoHandler::<()>::new();
    let downstream_svc = ShadowsocksService::new(
        "2022-blake3-aes-128-gcm",
        ServiceOptions {
            password: u_charlie.clone(),
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        downstream_handler,
    )
    .unwrap();

    let ds_tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ds_tcp_addr = Socksaddr::from_socket_addr(ds_tcp_listener.local_addr().unwrap());
    let ds_svc_tcp = Arc::clone(&downstream_svc);
    let dsc = cancel.child();
    tokio::spawn(async move {
        while let Ok((sock, peer)) = ds_tcp_listener.accept().await {
            let s = Arc::clone(&ds_svc_tcp);
            let c = dsc.child();
            tokio::spawn(async move {
                let _ = s
                    .new_connection(c, Box::new(sock), Socksaddr::from_socket_addr(peer))
                    .await;
            });
        }
    });

    let ds_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let ds_udp_addr = Socksaddr::from_socket_addr(ds_udp.local_addr().unwrap());
    let ds_svc_udp = Arc::clone(&downstream_svc);
    let ds_udp_loop = Arc::clone(&ds_udp);
    let dsuc = cancel.child();
    tokio::spawn(async move {
        loop {
            let mut pkt = PacketBuf::with_size(65535);
            let src = tokio::select! {
                _ = dsuc.cancelled() => break,
                res = ds_udp_loop.read_packet(&mut pkt) => match res {
                    Ok(s) => s,
                    Err(_) => break,
                }
            };
            let _ = ds_svc_udp
                .new_packet(Arc::clone(&ds_udp_loop) as ArcPacketConn, pkt, src)
                .await;
        }
    });

    struct RelayForwardHandler {
        udp_target: Socksaddr,
    }

    #[async_trait]
    impl ShadowsocksHandler<String> for RelayForwardHandler {
        async fn on_tcp_stream(
            &self,
            cancel: CancelToken,
            mut stream: BoxStream,
            _source: Socksaddr,
            destination: Socksaddr,
            _user: Option<String>,
        ) -> io::Result<()> {
            let mut out = TcpStream::connect(destination.socket_addr().unwrap()).await?;
            let _ = sing::copy_bidirectional_relay(&mut stream, &mut out, &cancel).await;
            Ok(())
        }

        async fn on_udp_session(
            &self,
            cancel: CancelToken,
            conn: ArcPacketConn,
            _source: Socksaddr,
            _destination: Socksaddr,
            _user: Option<String>,
        ) {
            let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let up_rx = Arc::clone(&upstream);
            let conn_tx = Arc::clone(&conn);
            let c2 = cancel.child();
            let target = self.udp_target.clone();
            tokio::spawn(async move {
                loop {
                    let mut buf = PacketBuf::with_size(65535);
                    let res = tokio::select! {
                        _ = c2.cancelled() => break,
                        r = up_rx.read_packet(&mut buf) => r,
                    };
                    if res.is_err() {
                        break;
                    }
                    if conn_tx.write_packet(buf, &target).await.is_err() {
                        break;
                    }
                }
            });
            loop {
                let mut pkt = PacketBuf::with_size(65535);
                let res = tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = conn.read_packet(&mut pkt) => r,
                };
                if res.is_err() {
                    break;
                }
                if upstream.write_packet(pkt, &self.udp_target).await.is_err() {
                    break;
                }
            }
        }
    }

    let relay_svc = ShadowsocksRelayService::new(
        "2022-blake3-aes-128-gcm",
        ServiceOptions {
            password: i_psk,
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        Arc::new(RelayForwardHandler {
            udp_target: ds_udp_addr,
        }),
    )
    .unwrap();
    relay_svc
        .update_users_with_passwords(&["charlie".to_string()], &[u_charlie], &[ds_tcp_addr])
        .unwrap();

    // Relay TCP E2E
    let (rc_raw, rs_raw) = tokio::io::duplex(65536);
    let r_svc = Arc::clone(&relay_svc);
    let rc = cancel.child();
    let rt = tokio::spawn(async move {
        r_svc
            .new_connection(rc, Box::new(rs_raw), Socksaddr::parse("127.0.0.1:54000"))
            .await
    });
    let mut relayed_conn = charlie_client
        .dial_stream(&cancel, Box::new(rc_raw), Socksaddr::parse("relay.final:443"))
        .await
        .unwrap();
    relayed_conn.write_all(b"through-relay").await.unwrap();
    relayed_conn.flush().await.unwrap();
    let expected_relay = b"[dst=relay.final:443]through-relay";
    let mut got_relay = vec![0u8; expected_relay.len()];
    relayed_conn.read_exact(&mut got_relay).await.unwrap();
    assert_eq!(&got_relay, expected_relay);
    drop(relayed_conn);
    rt.await.unwrap().unwrap();

    // Relay UDP E2E
    let relay_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_udp_addr = Socksaddr::from_socket_addr(relay_udp.local_addr().unwrap());
    let r_svc_u = Arc::clone(&relay_svc);
    let relay_udp_loop = Arc::clone(&relay_udp);
    let ruc = cancel.child();
    tokio::spawn(async move {
        loop {
            let mut pkt = PacketBuf::with_size(65535);
            let src = tokio::select! {
                _ = ruc.cancelled() => break,
                res = relay_udp_loop.read_packet(&mut pkt) => match res {
                    Ok(s) => s,
                    Err(_) => break,
                }
            };
            let _ = r_svc_u
                .new_packet(Arc::clone(&relay_udp_loop) as ArcPacketConn, pkt, src)
                .await;
        }
    });

    let cli_relay_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let charlie_relayed_udp = charlie_client
        .wrap_packet_conn(cli_relay_udp, relay_udp_addr)
        .unwrap();
    let final_udp_dst = Socksaddr::parse("9.9.9.9:53");
    charlie_relayed_udp
        .write_packet(PacketBuf::from(b"relayed-udp-payload".to_vec()), &final_udp_dst)
        .await
        .unwrap();
    let mut r_pkt = PacketBuf::with_size(65535);
    let r_from = charlie_relayed_udp.read_packet(&mut r_pkt).await.unwrap();
    assert_eq!(r_from, final_udp_dst);
    assert_eq!(r_pkt.bytes(), b"[udp=9.9.9.9:53]relayed-udp-payload");

    cancel.cancel();
}

#[tokio::test]
async fn test_h_legacy_stream_ciphers_cfb_unaligned_and_obfs_fallback_recorder() {
    let cancel = CancelToken::new();

    for cipher_name in ["aes-256-cfb", "aes-128-ctr", "chacha20-ietf", "xchacha20"] {
        let handler = EchoHandler::<()>::new();
        let svc = ShadowsocksService::new(
            cipher_name,
            ServiceOptions {
                password: "legacy-stream-pass".to_string(),
                parent_cancel: cancel.child(),
                ..Default::default()
            },
            handler,
        )
        .unwrap();
        let method = ShadowsocksMethod::new(
            cipher_name,
            MethodOptions {
                password: "legacy-stream-pass".to_string(),
                ..Default::default()
            },
        )
        .unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(32768);
        let svc_c = Arc::clone(&svc);
        let sc = cancel.child();
        let st = tokio::spawn(async move {
            svc_c
                .new_connection(sc, Box::new(s_raw), Socksaddr::parse("127.0.0.1:55000"))
                .await
        });

        let mut cli = method
            .dial_stream(&cancel, Box::new(c_raw), Socksaddr::parse("cfb.test:8080"))
            .await
            .unwrap();
        // Deliberately unaligned writes (3, 7, 19 bytes) to verify byte-granularity StatefulCfb!
        cli.write_all(b"abc").await.unwrap();
        cli.flush().await.unwrap();
        cli.write_all(b"-123456").await.unwrap();
        cli.flush().await.unwrap();
        cli.write_all(b"-unaligned-cfb-tail").await.unwrap();
        cli.flush().await.unwrap();

        let expected = b"[dst=cfb.test:8080]abc-123456-unaligned-cfb-tail";
        let mut got = vec![0u8; expected.len()];
        cli.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, expected);
        drop(cli);
        st.await.unwrap().unwrap();
    }

    // Verify Hiddify `ObfsFallbackRecorder` (`h_obfs.go`):
    // Case A: Active probe / wrong password fails AEAD auth -> full probe bytes replayed to decoy!
    let (mut probe_client, probe_server) = tokio::io::duplex(16384);
    let (wrapped_probe, fallback_handle) = ObfsFallbackRecorder::wrap(Box::new(probe_server));
    let svc = ShadowsocksService::new(
        "aes-128-gcm",
        ServiceOptions {
            password: "real-server-password".to_string(),
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        EchoHandler::<()>::with_auth_handle(fallback_handle.clone()),
    )
    .unwrap();

    let http_probe = b"GET /index.html HTTP/1.1\r\nHost: decoy.example.com\r\nUser-Agent: Probe/1.0\r\n\r\n";
    probe_client.write_all(http_probe).await.unwrap();

    let auth_err = svc
        .new_connection(
            cancel.child(),
            wrapped_probe,
            Socksaddr::parse("198.51.100.9:43210"),
        )
        .await;
    assert!(auth_err.is_err());
    assert!(!fallback_handle.is_authenticated());

    let mut replay_stream = fallback_handle
        .take_fallback_stream()
        .expect("must recover fallback CachedStream on auth failure");
    let mut decoy_received = vec![0u8; http_probe.len()];
    replay_stream.read_exact(&mut decoy_received).await.unwrap();
    assert_eq!(decoy_received.as_slice(), http_probe);

    // Live bidirectional decoy response still works over the recovered raw stream!
    replay_stream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .await
        .unwrap();
    replay_stream.flush().await.unwrap();
    let mut probe_resp = vec![0u8; 19];
    probe_client.read_exact(&mut probe_resp).await.unwrap();
    assert_eq!(&probe_resp, b"HTTP/1.1 200 OK\r\n\r\n");

    // Case B: Authenticated Shadowsocks client -> `take_fallback_stream()` returns `None`!
    let (good_c, good_s) = tokio::io::duplex(16384);
    let (wrapped_good, good_handle) = ObfsFallbackRecorder::wrap(Box::new(good_s));
    let good_svc = ShadowsocksService::new(
        "aes-128-gcm",
        ServiceOptions {
            password: "real-server-password".to_string(),
            parent_cancel: cancel.child(),
            ..Default::default()
        },
        EchoHandler::<()>::with_auth_handle(good_handle.clone()),
    )
    .unwrap();
    let good_method = ShadowsocksMethod::new(
        "aes-128-gcm",
        MethodOptions {
            password: "real-server-password".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    let gst = tokio::spawn({
        let c = cancel.child();
        async move {
            good_svc
                .new_connection(c, wrapped_good, Socksaddr::parse("127.0.0.1:56000"))
                .await
        }
    });
    let mut g_cli = good_method
        .dial_stream(&cancel, Box::new(good_c), Socksaddr::parse("ok.test:443"))
        .await
        .unwrap();
    g_cli.write_all(b"ok").await.unwrap();
    g_cli.flush().await.unwrap();
    let mut g_out = vec![0u8; b"[dst=ok.test:443]ok".len()];
    g_cli.read_exact(&mut g_out).await.unwrap();
    drop(g_cli);
    gst.await.unwrap().unwrap();
    assert!(good_handle.is_authenticated());
    assert!(good_handle.take_fallback_stream().is_none());

    cancel.cancel();
}
