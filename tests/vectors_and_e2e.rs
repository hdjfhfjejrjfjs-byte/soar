use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde_json::Value;
use sing::{CancelToken, Dialer, Socksaddr, SystemDialer};
use soar::session_core::decode_pn;
use soar::wire::{
    RCODE_REFUSED, TYPE_TXT, append_answer, append_query, append_varint, b32_append, b32_decode,
    client_finish, parse_answer, parse_one_frame, parse_query, parse_zone, read_varint,
    server_hello_with, zone_max_payload, HDR_LEN,
};
use soar::{Client, Config, PacketCipher, Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[test]
fn verify_official_soar_wire_vectors() {
    let raw = std::fs::read_to_string("testdata/vectors.json").expect("read testdata/vectors.json");
    let root: Value = serde_json::from_str(&raw).expect("parse vectors.json");

    // 1. Varints
    for item in root["varint"].as_array().unwrap() {
        let val = item["value"].as_u64().unwrap();
        let want_hex = item["encoded"].as_str().unwrap();
        let mut enc = Vec::new();
        append_varint(&mut enc, val);
        assert_eq!(hex::encode(&enc), want_hex);
        let (got, n) = read_varint(&enc).unwrap();
        assert_eq!((got, n), (val, enc.len()));
    }

    // 2. Base32
    for item in root["base32"].as_array().unwrap() {
        let data = hex::decode(item["data"].as_str().unwrap()).unwrap();
        let want_enc = item["encoded"].as_str().unwrap();
        let mut enc = Vec::new();
        b32_append(&mut enc, &data);
        assert_eq!(std::str::from_utf8(&enc).unwrap(), want_enc);
        let dec = b32_decode(&enc).unwrap();
        assert_eq!(dec, data);
    }

    // 3. Name capacity
    for item in root["name_capacity"].as_array().unwrap() {
        let z_str = item["zone"].as_str().unwrap();
        let max_len = item["max_name_length"].as_i64().unwrap() as isize;
        let want = item["max_payload"].as_i64().unwrap() as isize;
        let (_, z_text) = parse_zone(z_str.as_bytes()).unwrap();
        assert_eq!(zone_max_payload(z_text.len(), max_len), want);
    }

    // 4. Packet number reconstruction
    for item in root["packet_number"].as_array().unwrap() {
        let largest = item["largest"].as_u64().unwrap();
        let have = item["have_largest"].as_bool().unwrap();
        let trunc = item["truncated"].as_u64().unwrap() as u16;
        let want = item["pn"].as_u64().unwrap();
        assert_eq!(decode_pn(largest, have, trunc), want);
    }

    // 5. Bad frames rejected
    for item in root["bad_frames"].as_array().unwrap() {
        let enc = hex::decode(item["encoded"].as_str().unwrap()).unwrap();
        let mut pos = 0;
        let mut failed = false;
        while pos < enc.len() {
            match parse_one_frame(&enc[pos..]) {
                Ok(step) => {
                    if step.is_padding_end {
                        break;
                    }
                    pos += step.consumed;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed, "expected bad frame '{}' to fail", item["name"]);
    }

    // 6. Handshake & session ciphers + bad_packets rejection
    let hs = &root["handshake"];
    let seed = hex::decode(hs["server_seed"].as_str().unwrap()).unwrap();
    let srv_eph: [u8; 32] = hex::decode(hs["server_ephemeral_private"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let cli_eph_priv: [u8; 32] = hex::decode(hs["client_ephemeral_private"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let cli_eph_pub = hex::decode(hs["client_ephemeral_public"].as_str().unwrap()).unwrap();
    let srv_pub = hex::decode(hs["server_public_key"].as_str().unwrap()).unwrap();
    let sid = hs["sid"].as_u64().unwrap() as u16;
    let want_reply = hex::decode(hs["hello_reply"].as_str().unwrap()).unwrap();

    let (reply, up_s, down_s) = server_hello_with(&seed, &srv_eph, &cli_eph_pub, sid).unwrap();
    assert_eq!(reply, want_reply);

    let (got_sid, up_c, down_c) = client_finish(&srv_pub, &cli_eph_priv, &reply).unwrap();
    assert_eq!(got_sid, sid);
    assert_eq!(up_s, up_c);
    assert_eq!(down_s, down_c);

    let up_cipher = PacketCipher::from_material(&up_c);
    let down_cipher = PacketCipher::from_material(&down_c);

    for bad in root["bad_packets"].as_array().unwrap() {
        let dir = bad["direction"].as_str().unwrap();
        let largest = bad["largest_received"].as_u64().unwrap();
        let payload = hex::decode(bad["payload"].as_str().unwrap()).unwrap();
        if dir == "up" {
            assert!(
                up_cipher
                    .open_up(&payload, |t| decode_pn(largest, true, t))
                    .is_err(),
                "bad up packet '{}' should fail auth",
                bad["name"]
            );
        } else {
            let up_pn = bad["up_pn"].as_u64().unwrap();
            assert!(
                down_cipher
                    .open_down(&payload, up_pn, |t| decode_pn(largest, true, t))
                    .is_err(),
                "bad down packet '{}' should fail auth",
                bad["name"]
            );
        }
    }

    // 7. DNS query & answer vectors
    let (z_wire, _) = parse_zone(b"t.example.com").unwrap();
    for item in root["dns"].as_array().unwrap() {
        if item["build"].as_bool() == Some(true) && item["kind"].as_str() == Some("query") {
            let txn = item["txn"].as_u64().unwrap() as u16;
            let qtype = item["qtype"].as_u64().unwrap() as u16;
            let edns = item["edns_size"].as_u64().unwrap() as u16;
            let payload = hex::decode(item["payload"].as_str().unwrap()).unwrap();
            let want_msg = hex::decode(item["message"].as_str().unwrap()).unwrap();
            let built = append_query(txn, &payload, &z_wire, qtype, edns);
            assert_eq!(built, want_msg);
            let parsed = parse_query(&built, &z_wire).unwrap();
            assert_eq!(parsed.payload.unwrap(), payload);
        }
    }
}

/// Recursive DNS forwarder mock supporting UDP, RFC 7766 TCP/53, and optional TXT->REFUSED simulation.
async fn spawn_mock_recursive_resolver(
    auth_server_addr: SocketAddr,
    refuse_txt: Arc<AtomicBool>,
    drop_udp: Arc<AtomicBool>,
) -> SocketAddr {
    let udp_in = Arc::new(
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap(),
    );
    let listen_addr = udp_in.local_addr().unwrap();
    let tcp_in = TcpListener::bind(listen_addr).await.unwrap();

    // UDP forwarder
    let udp_clone = Arc::clone(&udp_in);
    let refuse_udp = Arc::clone(&refuse_txt);
    let drop_u = Arc::clone(&drop_udp);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, client_sa)) = udp_clone.recv_from(&mut buf).await {
            if drop_u.load(Ordering::Acquire) {
                continue;
            }
            let pkt = buf[..n].to_vec();
            let udp_reply_sock = Arc::clone(&udp_clone);
            let r_txt = Arc::clone(&refuse_udp);
            tokio::spawn(async move {
                if r_txt.load(Ordering::Acquire)
                    && let Ok(q) = parse_query(&pkt, b"\x01t\x07example\x03com")
                    && q.qtype == TYPE_TXT
                {
                    let question = &pkt[HDR_LEN..q.question_end];
                    let refused = append_answer(
                        q.txn,
                        q.rd,
                        q.qtype,
                        q.has_opt,
                        question,
                        RCODE_REFUSED,
                        None,
                    );
                    let _ = udp_reply_sock.send_to(&refused, client_sa).await;
                    return;
                }
                let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let _ = up.send_to(&pkt, auth_server_addr).await;
                let mut rbuf = [0u8; 4096];
                if let Ok(Ok((rn, _))) =
                    tokio::time::timeout(Duration::from_secs(3), up.recv_from(&mut rbuf)).await
                {
                    let _ = udp_reply_sock.send_to(&rbuf[..rn], client_sa).await;
                }
            });
        }
    });

    // TCP/53 RFC 7766 forwarder
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_in.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = tokio::io::split(stream);
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
                tokio::spawn(async move {
                    while let Some(ans) = rx.recv().await {
                        let mut framed = Vec::with_capacity(2 + ans.len());
                        framed.extend_from_slice(&(ans.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&ans);
                        if wr.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                });
                let mut hdr = [0u8; 2];
                while rd.read_exact(&mut hdr).await.is_ok() {
                    let len = u16::from_be_bytes(hdr) as usize;
                    let mut qpkt = vec![0u8; len];
                    if rd.read_exact(&mut qpkt).await.is_err() {
                        break;
                    }
                    let tx_ans = tx.clone();
                    tokio::spawn(async move {
                        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let _ = up.send_to(&qpkt, auth_server_addr).await;
                        let mut rbuf = [0u8; 4096];
                        if let Ok(Ok((rn, _))) =
                            tokio::time::timeout(Duration::from_secs(3), up.recv_from(&mut rbuf))
                                .await
                        {
                            let _ = tx_ans.send(rbuf[..rn].to_vec()).await;
                        }
                    });
                }
            });
        }
    });

    let _ = parse_answer;
    listen_addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soar_e2e_multiplexed_streams_aaaa_fallback_and_tcp_fallback() {
    // 1. Start echo TCP target on 127.0.0.1
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Start authoritative Soar Server with custom SystemDialer (allowing localhost echo in test)
    let seed = [0x42u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk: [u8; 32] = sk.verifying_key().to_bytes();

    let sys_dialer = Arc::new(SystemDialer::default());
    let srv_cancel = CancelToken::new();
    let srv_pc = sys_dialer
        .listen_packet(
            &srv_cancel,
            &Socksaddr::from_socket_addr("127.0.0.1:0".parse().unwrap()),
        )
        .await
        .unwrap();
    let auth_port = srv_pc.local_addr().unwrap().port;
    let auth_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), auth_port);

    let srv_cfg = ServerConfig {
        zone: "t.example.com".to_string(),
        private_key: seed.to_vec(),
        dialer: Some(sys_dialer.clone()),
        max_hold: Duration::from_millis(120),
        ..ServerConfig::default()
    };
    let srv_cancel_run = srv_cancel.clone();
    tokio::spawn(async move {
        let _ = Server::serve(srv_cancel_run, srv_pc, srv_cfg).await;
    });

    // 3. Subtest A: UDP + TXT refused -> automatic AAAA fallback + large payload roundtrip!
    let refuse_txt = Arc::new(AtomicBool::new(true));
    let drop_udp = Arc::new(AtomicBool::new(false));
    let resolver_a = spawn_mock_recursive_resolver(auth_addr, refuse_txt, drop_udp).await;

    let client_a = Client::new(Config {
        zone: "t.example.com".to_string(),
        server_key: pk,
        resolvers: vec![resolver_a.to_string()],
        hold: Duration::from_millis(100),
        tcp: "off".to_string(),
        ..Config::default()
    })
    .await
    .unwrap();

    let cancel = CancelToken::new();
    let mut stream = tokio::time::timeout(
        Duration::from_secs(6),
        client_a.dial_addr_stream(&cancel, &echo_addr.to_string()),
    )
    .await
    .expect("dial timed out")
    .expect("dial failed");

    stream.wait_opened(&cancel).await.unwrap();

    let payload: Vec<u8> = (0..12_000).map(|i| (i * 17 + 3) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut echoed))
        .await
        .expect("read_exact timed out")
        .expect("read_exact failed");
    assert_eq!(echoed, payload);

    let stats_a = client_a.path_stats();
    assert_eq!(stats_a.len(), 1);
    assert!(stats_a[0].verified);
    assert_eq!(stats_a[0].record_type, "AAAA");
    drop(stream);
    client_a.close().await.unwrap();

    // 4. Subtest B: UDP black-holed + `tcp = "auto"` -> automatic TCP/53 sibling fallback!
    let refuse_txt_b = Arc::new(AtomicBool::new(false));
    let drop_udp_b = Arc::new(AtomicBool::new(true));
    let resolver_b = spawn_mock_recursive_resolver(auth_addr, refuse_txt_b, drop_udp_b).await;

    let client_b = Client::new(Config {
        zone: "t.example.com".to_string(),
        server_key: pk,
        resolvers: vec![resolver_b.to_string()],
        hold: Duration::from_millis(100),
        tcp: "auto".to_string(),
        ..Config::default()
    })
    .await
    .unwrap();

    let mut s_tcp = tokio::time::timeout(
        Duration::from_secs(8),
        client_b.dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr)),
    )
    .await
    .expect("tcp fallback dial timed out")
    .expect("tcp fallback dial failed");

    s_tcp.write_all(b"hello-through-soar-tcp53").await.unwrap();
    s_tcp.flush().await.unwrap();
    let mut buf_b = [0u8; 24];
    tokio::time::timeout(Duration::from_secs(5), s_tcp.read_exact(&mut buf_b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf_b, b"hello-through-soar-tcp53");
    assert!(
        client_b
            .path_stats()
            .iter()
            .any(|st| st.transport == "tcp" && st.verified)
    );
    drop(s_tcp);
    client_b.close().await.unwrap();

    srv_cancel.cancel();
}
