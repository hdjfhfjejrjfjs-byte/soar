use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use parking_lot::Mutex;
use rand::RngCore;
use sing::{
    ArcPacketConn, CancelToken, Dialer, PacketBuf, Socksaddr, SystemDialer,
    copy_bidirectional_relay,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use crate::conn::{PacketCipher, SessionHandle, SoarStream};
use crate::session_core::{
    Ctrl, ERR_CLOSED, MAX_STREAMS_CAP, RangeSet, RESET_UNREACHABLE, SessionEvent, StreamConfig,
};
use crate::wire::{
     capacity, FR_OPENED, FR_RESET, HDR_LEN, MIN_PLAIN, PUB_LEN, RCODE_NX_DOMAIN, RCODE_OK,
    RCODE_REFUSED, TAG_LEN, TYPE_AAAA, TYPE_TXT, append_answer, append_no_data, parse_query,
    parse_zone, server_hello, unknown_session_msg,
};

const MAX_RRL_PREFIXES: usize = 1 << 16;

#[derive(Clone)]
pub struct ServerConfig {
    pub zone: String,
    pub private_key: Vec<u8>,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub max_hold: Duration,
    pub loss_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_sessions: usize,
    pub max_total_streams: usize,
    pub allow_ports: Vec<u16>,
    pub max_bytes_per_prefix: usize,
    pub stream_window: u64,
    pub send_buffer: usize,
    pub max_streams: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            zone: String::new(),
            private_key: Vec::new(),
            dialer: None,
            max_hold: Duration::from_millis(1500),
            loss_timeout: Duration::from_secs(3),
            idle_timeout: Duration::from_secs(120),
            max_sessions: 8192,
            max_total_streams: 16_384,
            allow_ports: vec![80, 443],
            max_bytes_per_prefix: 8 << 20,
            stream_window: 64 << 10,
            send_buffer: 256 << 10,
            max_streams: 128,
        }
    }
}

impl ServerConfig {
    pub fn apply_defaults(&mut self) {
        if self.max_bytes_per_prefix == 0 {
            self.max_bytes_per_prefix = 8 << 20;
        }
        if self.max_sessions == 0 || self.max_sessions > (1 << 15) {
            self.max_sessions = 8192;
        }
        if self.max_total_streams == 0 {
            self.max_total_streams = 16_384;
        }
        if self.max_hold.is_zero() {
            self.max_hold = Duration::from_millis(1500);
        }
        if self.loss_timeout.is_zero() {
            self.loss_timeout = Duration::from_secs(3);
        }
        if self.idle_timeout.is_zero() {
            self.idle_timeout = Duration::from_secs(120);
        }
        if self.stream_window == 0 {
            self.stream_window = 64 << 10;
        }
        if self.send_buffer == 0 {
            self.send_buffer = 256 << 10;
        }
        if self.max_streams == 0 {
            self.max_streams = 128;
        }
        self.max_streams = self.max_streams.min(MAX_STREAMS_CAP);
        if self.allow_ports.is_empty() {
            self.allow_ports = vec![80, 443];
        }
    }
}

struct TokenBucket {
    rate: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate: f64) -> Self {
        Self {
            rate,
            tokens: rate,
            last: Instant::now(),
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.rate);
        self.last = now;
        if self.tokens < 1.0 {
            false
        } else {
            self.tokens -= 1.0;
            true
        }
    }
}

struct ByteBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl ByteBucket {
    fn new(rate: f64, now: Instant) -> Self {
        Self {
            rate,
            burst: rate / 4.0,
            tokens: rate / 4.0,
            last: now,
        }
    }

    fn take(&mut self, now: Instant, bytes: usize) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last = now;
        let want = bytes as f64;
        if self.tokens < want {
            false
        } else {
            self.tokens -= want;
            true
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PrefixKey {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl PrefixKey {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let o = v4.octets();
                    Self::V4([o[0], o[1], o[2]])
                } else {
                    let o = v6.octets();
                    Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
                }
            }
        }
    }
}

struct RrlState {
    map: HashMap<PrefixKey, ByteBucket>,
    overflow: Option<ByteBucket>,
}

struct HeldQuery {
    id: u64,
    txn: u16,
    rd: bool,
    qtype: u16,
    has_opt: bool,
    question: Vec<u8>,
    qsize: usize,
    addr: Socksaddr,
    up_pn: u64,
    limit: usize,
    at: Instant,
    deadline: Instant,
}

struct SendItem {
    msg: Vec<u8>,
    addr: Socksaddr,
    qsize: usize,
}

struct SrvSessionMeta {
    held: VecDeque<HeldQuery>,
    next_hq_id: u64,
    last_seen: Instant,
    abandoned: RangeSet,
}

struct SrvSession {
    sid: u16,
    created: Instant,
    used: AtomicBool,
    handle: Arc<SessionHandle>,
    meta: Mutex<SrvSessionMeta>,
    flush_notify: Arc<Notify>,
    cancel: CancelToken,
}

struct HelloEntry {
    reply: Vec<u8>,
    at: Instant,
    sid: u16,
}

struct ServerTable {
    sessions: HashMap<u16, Arc<SrvSession>>,
    hellos: HashMap<[u8; PUB_LEN], HelloEntry>,
}

/// Pure-Rust authoritative Soar DNS tunnel server.
pub struct Server {
    cfg: ServerConfig,
    signing_key: SigningKey,
    zone_wire: Vec<u8>,
    pc: ArcPacketConn,
    dialer: Arc<dyn Dialer>,
    enforce_default_policy: bool,
    table: Mutex<ServerTable>,
    sign_tokens: Mutex<TokenBucket>,
    rrl: Mutex<RrlState>,
    total_streams: AtomicI64,
    started_monotonic: Instant,
    cancel: CancelToken,
}

impl Server {
    pub async fn serve(
        cancel: CancelToken,
        pc: ArcPacketConn,
        mut cfg: ServerConfig,
    ) -> io::Result<()> {
        cfg.apply_defaults();
        if cfg.private_key.len() != 32 && cfg.private_key.len() != 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "soar: server needs a 32-byte seed or 64-byte Ed25519 private key",
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&cfg.private_key[..32]);
        let signing_key = SigningKey::from_bytes(&seed);

        let (zone_wire, _) = parse_zone(cfg.zone.as_bytes()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("soar: invalid server zone '{}': {e:?}", cfg.zone),
            )
        })?;

        let enforce_default_policy = cfg.dialer.is_none();
        let dialer: Arc<dyn Dialer> = cfg
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));

        let srv = Arc::new(Self {
            cfg,
            signing_key,
            zone_wire,
            pc,
            dialer,
            enforce_default_policy,
            table: Mutex::new(ServerTable {
                sessions: HashMap::new(),
                hellos: HashMap::new(),
            }),
            sign_tokens: Mutex::new(TokenBucket::new(200.0)),
            rrl: Mutex::new(RrlState {
                map: HashMap::new(),
                overflow: None,
            }),
            total_streams: AtomicI64::new(0),
            started_monotonic: Instant::now(),
            cancel: cancel.child(),
        });

        let sweep_srv = Arc::clone(&srv);
        let sweep_task = tokio::spawn(async move {
            sweep_srv.sweep_loop().await;
        });

        let mut buf = PacketBuf::new_packet();
        let res = loop {
            buf.reset();
            let recv_res = tokio::select! {
                _ = srv.cancel.cancelled() => break Ok(()),
                r = srv.pc.read_packet(&mut buf) => r,
            };
            match recv_res {
                Ok(peer) => {
                    let pkt = buf.as_slice().to_vec();
                    let s_clone = Arc::clone(&srv);
                    tokio::spawn(async move {
                        s_clone.handle_packet(&pkt, peer).await;
                    });
                }
                Err(e) => {
                    if srv.cancel.is_cancelled() {
                        break Ok(());
                    }
                    break Err(e);
                }
            }
        };

        srv.cancel.cancel();
        let all_sessions: Vec<Arc<SrvSession>> =
            srv.table.lock().sessions.values().cloned().collect();
        for ss in all_sessions {
            ss.cancel.cancel();
            ss.handle.close(ERR_CLOSED, None);
        }
        let _ = sweep_task.await;
        res
    }

    fn now_ns(&self, now: Instant) -> i64 {
        now.saturating_duration_since(self.started_monotonic)
            .as_nanos() as i64
    }

    async fn write_item(&self, item: SendItem) {
        let amp = item.msg.len().saturating_sub(item.qsize);
        if amp > 0
            && let Some(ip) = item.addr.ip()
            && !self.allow_amplification(ip, amp)
        {
            return;
        }
        let pbuf = PacketBuf::from_vec(item.msg);
        let _ = self.pc.write_packet(pbuf, &item.addr).await;
    }

    async fn send_items(&self, items: Vec<SendItem>) {
        for it in items {
            self.write_item(it).await;
        }
    }

    fn allow_amplification(&self, ip: IpAddr, amp: usize) -> bool {
        let key = PrefixKey::from_ip(ip);
        let now = Instant::now();
        let rate = self.cfg.max_bytes_per_prefix as f64;
        let mut rrl = self.rrl.lock();
        if let Some(bucket) = rrl.map.get_mut(&key) {
            return bucket.take(now, amp);
        }
        if rrl.map.len() >= MAX_RRL_PREFIXES {
            let ov = rrl
                .overflow
                .get_or_insert_with(|| ByteBucket::new(rate, now));
            return ov.take(now, amp);
        }
        let mut b = ByteBucket::new(rate, now);
        let allowed = b.take(now, amp);
        rrl.map.insert(key, b);
        allowed
    }

    async fn handle_packet(self: &Arc<Self>, msg: &[u8], addr: Socksaddr) {
        let Ok(q) = parse_query(msg, &self.zone_wire) else {
            return;
        };
        let question = &msg[HDR_LEN..q.question_end];
        let qsize = msg.len();

        if !q.in_zone {
            let out = append_answer(
                q.txn,
                q.rd,
                q.qtype,
                q.has_opt,
                question,
                RCODE_REFUSED,
                None,
            );
            self.write_item(SendItem {
                msg: out,
                addr,
                qsize,
            })
            .await;
            return;
        }

        let Some(payload) = q.payload.as_deref() else {
            self.send_no_data(&q, question, addr, qsize).await;
            return;
        };
        if (q.qtype != TYPE_TXT && q.qtype != TYPE_AAAA) || payload.len() < 2 {
            self.send_no_data(&q, question, addr, qsize).await;
            return;
        }

        let sid = u16::from_be_bytes([payload[0], payload[1]]);
        if sid == 0 {
            self.handle_hello(&q, question, &payload[2..], addr, qsize)
                .await;
            return;
        }

        let ss_opt = self.table.lock().sessions.get(&sid).cloned();
        let Some(ss) = ss_opt else {
            self.reply_unknown(&q, question, addr, qsize).await;
            return;
        };

        if payload.len() < 4 + MIN_PLAIN + TAG_LEN {
            self.send_no_data(&q, question, addr, qsize).await;
            return;
        }

        self.on_session_query(&ss, &q, question, payload, addr, qsize)
            .await;
    }

    async fn send_no_data(
        &self,
        q: &crate::wire::ParsedQuery,
        question: &[u8],
        addr: Socksaddr,
        qsize: usize,
    ) {
        let out = append_no_data(
            q.txn,
            q.rd,
            q.qtype,
            q.apex,
            q.has_opt,
            question,
            &self.zone_wire,
        );
        self.write_item(SendItem {
            msg: out,
            addr,
            qsize,
        })
        .await;
    }

    async fn reply_unknown(
        &self,
        q: &crate::wire::ParsedQuery,
        question: &[u8],
        addr: Socksaddr,
        qsize: usize,
    ) {
        let allow_sign = self.sign_tokens.lock().take(Instant::now());
        if !allow_sign {
            self.send_no_data(q, question, addr, qsize).await;
            return;
        }
        let sig = self.signing_key.sign(&unknown_session_msg(question));
        let out = append_answer(
            q.txn,
            q.rd,
            q.qtype,
            q.has_opt,
            question,
            RCODE_NX_DOMAIN,
            Some(&sig.to_bytes()),
        );
        self.write_item(SendItem {
            msg: out,
            addr,
            qsize,
        })
        .await;
    }

    async fn handle_hello(
        self: &Arc<Self>,
        q: &crate::wire::ParsedQuery,
        question: &[u8],
        eph: &[u8],
        addr: Socksaddr,
        qsize: usize,
    ) {
        if eph.len() < PUB_LEN {
            self.send_no_data(q, question, addr, qsize).await;
            return;
        }
        let mut client_key = [0u8; PUB_LEN];
        client_key.copy_from_slice(&eph[..PUB_LEN]);

        let cached_opt = self
            .table
            .lock()
            .hellos
            .get(&client_key)
            .map(|h| h.reply.clone());
        if let Some(cached) = cached_opt {
            let out = append_answer(
                q.txn,
                q.rd,
                q.qtype,
                q.has_opt,
                question,
                RCODE_OK,
                Some(&cached),
            );
            self.write_item(SendItem {
                msg: out,
                addr,
                qsize,
            })
            .await;
            return;
        }

        let mut chosen_sid = 0u16;
        let mut reply_bytes = Vec::new();
        let mut up_mat = [0u8; 76];
        let mut down_mat = [0u8; 76];
        let mut victim_to_close: Option<Arc<SrvSession>> = None;

        enum HelloStep {
            Cached(Vec<u8>),
            Refused,
            RetrySid,
            Created(Arc<SrvSession>),
        }

        for attempt in 0..=8 {
            let mut b = [0u8; 2];
            rand::thread_rng().fill_bytes(&mut b);
            let cand_sid = u16::from_be_bytes(b);
            if cand_sid == 0 {
                continue;
            }
            let Ok((rep, up, down)) = server_hello(&self.cfg.private_key, &client_key, cand_sid)
            else {
                self.send_no_data(q, question, addr, qsize).await;
                return;
            };

            let step = {
                let mut tbl = self.table.lock();
                if let Some(existing) = tbl.hellos.get(&client_key) {
                    HelloStep::Cached(existing.reply.clone())
                } else if tbl.sessions.len() >= self.cfg.max_sessions {
                    let oldest_unused = tbl
                        .sessions
                        .values()
                        .filter(|s| !s.used.load(Ordering::Acquire))
                        .min_by_key(|s| s.created)
                        .map(|s| s.sid);
                    if let Some(vsid) = oldest_unused {
                        victim_to_close = tbl.sessions.remove(&vsid);
                        tbl.hellos.retain(|_, h| h.sid != vsid);
                        if !tbl.sessions.contains_key(&cand_sid) {
                            chosen_sid = cand_sid;
                            reply_bytes = rep;
                            up_mat = up;
                            down_mat = down;
                            let now = Instant::now();
                            let flush_notify = Arc::new(Notify::new());
                            let scfg = StreamConfig {
                                stream_window: self.cfg.stream_window,
                                send_buffer: self.cfg.send_buffer,
                                max_streams: self.cfg.max_streams,
                            };
                            let handle = SessionHandle::new(
                                false,
                                scfg,
                                PacketCipher::from_material(&down_mat),
                                PacketCipher::from_material(&up_mat),
                                chosen_sid,
                                Arc::clone(&flush_notify),
                            );
                            let ss = Arc::new(SrvSession {
                                sid: chosen_sid,
                                created: now,
                                used: AtomicBool::new(false),
                                handle,
                                meta: Mutex::new(SrvSessionMeta {
                                    held: VecDeque::new(),
                                    next_hq_id: 1,
                                    last_seen: now,
                                    abandoned: RangeSet::new(),
                                }),
                                flush_notify: Arc::clone(&flush_notify),
                                cancel: self.cancel.child(),
                            });
                            tbl.sessions.insert(chosen_sid, Arc::clone(&ss));
                            tbl.hellos.insert(
                                client_key,
                                HelloEntry {
                                    reply: reply_bytes.clone(),
                                    at: now,
                                    sid: chosen_sid,
                                },
                            );
                            HelloStep::Created(ss)
                        } else {
                            HelloStep::RetrySid
                        }
                    } else {
                        HelloStep::Refused
                    }
                } else if !tbl.sessions.contains_key(&cand_sid) {
                    chosen_sid = cand_sid;
                    reply_bytes = rep;
                    up_mat = up;
                    down_mat = down;
                    let now = Instant::now();
                    let flush_notify = Arc::new(Notify::new());
                    let scfg = StreamConfig {
                        stream_window: self.cfg.stream_window,
                        send_buffer: self.cfg.send_buffer,
                        max_streams: self.cfg.max_streams,
                    };
                    let handle = SessionHandle::new(
                        false,
                        scfg,
                        PacketCipher::from_material(&down_mat),
                        PacketCipher::from_material(&up_mat),
                        chosen_sid,
                        Arc::clone(&flush_notify),
                    );
                    let ss = Arc::new(SrvSession {
                        sid: chosen_sid,
                        created: now,
                        used: AtomicBool::new(false),
                        handle,
                        meta: Mutex::new(SrvSessionMeta {
                            held: VecDeque::new(),
                            next_hq_id: 1,
                            last_seen: now,
                            abandoned: RangeSet::new(),
                        }),
                        flush_notify: Arc::clone(&flush_notify),
                        cancel: self.cancel.child(),
                    });
                    tbl.sessions.insert(chosen_sid, Arc::clone(&ss));
                    tbl.hellos.insert(
                        client_key,
                        HelloEntry {
                            reply: reply_bytes.clone(),
                            at: now,
                            sid: chosen_sid,
                        },
                    );
                    HelloStep::Created(ss)
                } else {
                    HelloStep::RetrySid
                }
            };

            match step {
                HelloStep::Cached(rep_cached) => {
                    let out = append_answer(
                        q.txn,
                        q.rd,
                        q.qtype,
                        q.has_opt,
                        question,
                        RCODE_OK,
                        Some(&rep_cached),
                    );
                    self.write_item(SendItem {
                        msg: out,
                        addr,
                        qsize,
                    })
                    .await;
                    return;
                }
                HelloStep::Refused => {
                    let out = append_answer(
                        q.txn,
                        q.rd,
                        q.qtype,
                        q.has_opt,
                        question,
                        RCODE_REFUSED,
                        None,
                    );
                    self.write_item(SendItem {
                        msg: out,
                        addr,
                        qsize,
                    })
                    .await;
                    return;
                }
                HelloStep::Created(ss) => {
                    let srv_clone = Arc::clone(self);
                    tokio::spawn(async move {
                        srv_clone.session_flush_worker(ss).await;
                    });
                    break;
                }
                HelloStep::RetrySid => {
                    if attempt == 8 {
                        let out = append_answer(
                            q.txn,
                            q.rd,
                            q.qtype,
                            q.has_opt,
                            question,
                            RCODE_REFUSED,
                            None,
                        );
                        self.write_item(SendItem {
                            msg: out,
                            addr,
                            qsize,
                        })
                        .await;
                        return;
                    }
                }
            }
        }

        if let Some(v) = victim_to_close {
            v.cancel.cancel();
            v.handle.close(ERR_CLOSED, None);
        }
        let _ = (chosen_sid, up_mat, down_mat);
        if !reply_bytes.is_empty() {
            let out = append_answer(
                q.txn,
                q.rd,
                q.qtype,
                q.has_opt,
                question,
                RCODE_OK,
                Some(&reply_bytes),
            );
            self.write_item(SendItem {
                msg: out,
                addr,
                qsize,
            })
            .await;
        }
    }

    async fn session_flush_worker(self: Arc<Self>, ss: Arc<SrvSession>) {
        while !ss.cancel.is_cancelled() && !self.cancel.is_cancelled() {
            let next_wait = {
                let now = Instant::now();
                let meta = ss.meta.lock();
                meta.held
                    .iter()
                    .map(|hq| hq.deadline)
                    .min()
                    .map(|d| d.saturating_duration_since(now))
            };

            match next_wait {
                Some(dur) => {
                    tokio::select! {
                        _ = ss.cancel.cancelled() => break,
                        _ = self.cancel.cancelled() => break,
                        _ = ss.flush_notify.notified() => {}
                        _ = tokio::time::sleep(dur) => {}
                    }
                }
                None => {
                    tokio::select! {
                        _ = ss.cancel.cancelled() => break,
                        _ = self.cancel.cancelled() => break,
                        _ = ss.flush_notify.notified() => {}
                    }
                }
            }

            let items = self.drain_and_expire_session(&ss, Instant::now());
            if !items.is_empty() {
                self.send_items(items).await;
            }
        }
    }

    fn drain_and_expire_session(&self, ss: &Arc<SrvSession>, now: Instant) -> Vec<SendItem> {
        let now_ns = self.now_ns(now);
        let mut meta = ss.meta.lock();
        let mut st = ss.handle.state.lock();
        let mut out = Vec::new();

        // 1. Answer held queries while there is data queued
        out.extend(Self::drain_locked(&ss.handle, &mut st, &mut meta, now, now_ns));

        // 2. Answer any remaining held queries whose hold deadline has expired
        let mut expired_indices = Vec::new();
        for (idx, hq) in meta.held.iter().enumerate() {
            if now >= hq.deadline {
                expired_indices.push(idx);
            }
        }
        for idx in expired_indices.into_iter().rev() {
            if let Some(hq) = meta.held.remove(idx) {
                let (it, _) = Self::answer_hq_locked(&ss.handle, &mut st, &hq, now, now_ns);
                out.push(it);
            }
        }

        out
    }

    async fn on_session_query(
        self: &Arc<Self>,
        ss: &Arc<SrvSession>,
        q: &crate::wire::ParsedQuery,
        question: &[u8],
        payload: &[u8],
        addr: Socksaddr,
        qsize: usize,
    ) {
        let now = Instant::now();
        let now_ns = self.now_ns(now);

        let mut new_streams = Vec::new();
        let items_opt = {
            let mut meta = ss.meta.lock();
            let mut st = ss.handle.state.lock();

            let open_res = ss
                .handle
                .open
                .open_up(payload, |trunc| SessionHandle::decode_trunc_pn(&st.core, trunc));
            match open_res {
                Ok((up_pn, plain)) if !plain.is_empty() => {
                    let limit_class = usize::from(plain[0] & 0x0F);
                    let hold_class = u64::from(plain[0] >> 4);
                    st.core.rx_data = false;

                    let max_total = self.cfg.max_total_streams as i64;
                    let mut reserve_slot = || loop {
                        let cur = self.total_streams.load(Ordering::Acquire);
                        if cur >= max_total {
                            return false;
                        }
                        if self
                            .total_streams
                            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            return true;
                        }
                    };

                    let (fresh, recv_res) =
                        st.core
                            .receive(up_pn, &plain[1..], now_ns, &mut reserve_slot);
                    match recv_res {
                        Ok(events) => {
                            for ev in &events {
                                match *ev {
                                    SessionEvent::StreamCreated(id) => {
                                        st.core.stream_set_serving(id, true);
                                        new_streams.push(id);
                                    }
                                    SessionEvent::StreamRemoved(_) | SessionEvent::SlotReturn => {
                                        self.total_streams.fetch_sub(1, Ordering::AcqRel);
                                    }
                                    SessionEvent::LostUnknown(lost_up) => {
                                        meta.held.retain(|h| h.up_pn != lost_up);
                                        meta.abandoned.add(lost_up, lost_up + 1);
                                        if meta.abandoned.len() > 256 {
                                            let drop_n = meta.abandoned.len() - 256;
                                            meta.abandoned.spans.drain(..drop_n);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            ss.handle.dispatch_events(&mut st, &events);
                        }
                        Err(msg) => {
                            st.custom_close_reason = Some(msg);
                            let mut c_ev = Vec::new();
                            st.core.close_locked(ERR_CLOSED, 0, &mut c_ev);
                            for ev in &c_ev {
                                if matches!(ev, SessionEvent::StreamRemoved(_)) {
                                    self.total_streams.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            ss.handle.dispatch_events(&mut st, &c_ev);
                        }
                    }

                    if fresh {
                        meta.last_seen = now;
                        ss.used.store(true, Ordering::Release);
                    }

                    let hq_id = meta.next_hq_id;
                    meta.next_hq_id += 1;
                    let limit = (512 + 48 * limit_class).min(q.edns);
                    let hold = Duration::from_millis(hold_class * 100).min(self.cfg.max_hold);
                    let hq = HeldQuery {
                        id: hq_id,
                        txn: q.txn,
                        rd: q.rd,
                        qtype: q.qtype,
                        has_opt: q.has_opt,
                        question: question.to_vec(),
                        qsize,
                        addr: addr.clone(),
                        up_pn,
                        limit,
                        at: now,
                        deadline: now + hold,
                    };

                    let mut out = Vec::new();
                    if meta.abandoned.contains(up_pn) {
                        out.push(Self::empty_answer_locked(&ss.handle, &mut st, &hq));
                    } else if st.core.closed || hold.is_zero() || st.core.rx_data {
                        let (it, _) = Self::answer_hq_locked(&ss.handle, &mut st, &hq, now, now_ns);
                        out.push(it);
                    } else {
                        meta.held.push_back(hq);
                        while meta.held.len() > 128 {
                            if let Some(oldest) = meta.held.pop_front() {
                                let (it, _) = Self::answer_hq_locked(
                                    &ss.handle, &mut st, &oldest, now, now_ns,
                                );
                                out.push(it);
                            }
                        }
                    }
                    out.extend(Self::drain_locked(&ss.handle, &mut st, &mut meta, now, now_ns));
                    Some(out)
                }
                _ => None,
            }
        };

        let Some(items) = items_opt else {
            self.send_no_data(q, question, addr, qsize).await;
            return;
        };

        for id in new_streams {
            let srv_clone = Arc::clone(self);
            let ss_clone = Arc::clone(ss);
            tokio::spawn(async move {
                srv_clone.serve_stream(ss_clone, id).await;
            });
        }

        ss.flush_notify.notify_one();
        self.send_items(items).await;
    }

    fn answer_hq_locked(
        handle: &SessionHandle,
        st: &mut crate::conn::SharedSessionState,
        hq: &HeldQuery,
        now: Instant,
        now_ns: i64,
    ) -> (SendItem, Option<(u64, usize)>) {
        let _ = hq.id;
        let cap = capacity(hq.question.len(), hq.qtype, hq.has_opt, hq.limit as i64);
        let budget = (cap - 2 - (TAG_LEN as i64)).max(0) as usize;
        let held_units = (now.saturating_duration_since(hq.at).as_millis() / 10).min(255) as u8;
        let prefix = [held_units, 0];
        let mut built = st
            .core
            .build(&prefix, budget.saturating_sub(2), now_ns, hq.up_pn);
        if let Some(q_backlog) = st.core.pending_bytes().checked_div(budget) {
            built.bytes[1] = q_backlog.min(255) as u8;
        }
        let payload = handle.seal.seal_down(built.pn, hq.up_pn, &built.bytes);
        let msg = append_answer(
            hq.txn,
            hq.rd,
            hq.qtype,
            hq.has_opt,
            &hq.question,
            RCODE_OK,
            Some(&payload),
        );
        let pkt_info = if built.has_pkt {
            Some((built.pn, built.stream_count))
        } else {
            None
        };
        (
            SendItem {
                msg,
                addr: hq.addr.clone(),
                qsize: hq.qsize,
            },
            pkt_info,
        )
    }

    fn empty_answer_locked(
        handle: &SessionHandle,
        st: &mut crate::conn::SharedSessionState,
        hq: &HeldQuery,
    ) -> SendItem {
        let pn = st.core.next_pn;
        st.core.next_pn += 1;
        let plain = vec![0u8; 2 + MIN_PLAIN];
        let payload = handle.seal.seal_down(pn, hq.up_pn, &plain);
        let msg = append_answer(
            hq.txn,
            hq.rd,
            hq.qtype,
            hq.has_opt,
            &hq.question,
            RCODE_OK,
            Some(&payload),
        );
        SendItem {
            msg,
            addr: hq.addr.clone(),
            qsize: hq.qsize,
        }
    }

    fn drain_locked(
        handle: &SessionHandle,
        st: &mut crate::conn::SharedSessionState,
        meta: &mut SrvSessionMeta,
        now: Instant,
        now_ns: i64,
    ) -> Vec<SendItem> {
        let mut out = Vec::new();
        while !meta.held.is_empty() && st.core.has_data() {
            let Some(hq) = meta.held.pop_front() else {
                break;
            };
            let (it, pkt_info) = Self::answer_hq_locked(handle, st, &hq, now, now_ns);
            out.push(it);
            if let Some((pn, stream_count)) = pkt_info
                && stream_count > 0
                && !st.core.has_data()
                && !meta.held.is_empty()
                && st.core.requeue(pn)
                && let Some(hq2) = meta.held.pop_front()
            {
                let (it2, _) = Self::answer_hq_locked(handle, st, &hq2, now, now_ns);
                out.push(it2);
            }
        }
        out
    }

    async fn serve_stream(self: Arc<Self>, ss: Arc<SrvSession>, id: u64) {
        let mut stream = SoarStream::new(Arc::clone(&ss.handle), id);
        let addr_res = tokio::time::timeout(Duration::from_secs(30), read_dest_addr(&mut stream)).await;
        let Ok(Ok(dest_str)) = addr_res else {
            self.fail_stream_unreachable(&ss, id);
            self.finish_stream_serving(&ss, id);
            return;
        };

        let dst = Socksaddr::parse(&dest_str);
        if dst.port == 0 {
            self.fail_stream_unreachable(&ss, id);
            self.finish_stream_serving(&ss, id);
            return;
        }

        if self.enforce_default_policy {
            if !self.cfg.allow_ports.contains(&dst.port) {
                self.fail_stream_unreachable(&ss, id);
                self.finish_stream_serving(&ss, id);
                return;
            }
            if let Some(ip) = dst.ip()
                && !is_public_ip(ip)
            {
                self.fail_stream_unreachable(&ss, id);
                self.finish_stream_serving(&ss, id);
                return;
            }
        }

        let dial_cancel = ss.cancel.child();
        let up_res = tokio::time::timeout(
            Duration::from_secs(30),
            self.dialer.dial_stream(&dial_cancel, &dst),
        )
        .await;

        let mut upstream = match up_res {
            Ok(Ok(u)) => u,
            _ => {
                self.fail_stream_unreachable(&ss, id);
                self.finish_stream_serving(&ss, id);
                return;
            }
        };

        {
            let mut st = ss.handle.state.lock();
            let mut ev = Vec::new();
            st.core.queue_ctrl(
                Ctrl {
                    typ: FR_OPENED,
                    id,
                    val: 0,
                },
                &mut ev,
            );
            ss.handle.dispatch_events(&mut st, &ev);
        }
        ss.flush_notify.notify_one();

        let _ = copy_bidirectional_relay(&mut stream, &mut upstream, &ss.cancel).await;
        let _ = upstream.shutdown().await;
        stream.close_stream();
        self.finish_stream_serving(&ss, id);
    }

    fn fail_stream_unreachable(&self, ss: &Arc<SrvSession>, id: u64) {
        {
            let mut st = ss.handle.state.lock();
            let mut ev = Vec::new();
            st.core.queue_ctrl(
                Ctrl {
                    typ: FR_RESET,
                    id,
                    val: RESET_UNREACHABLE,
                },
                &mut ev,
            );
            if let Some(sc) = st.core.streams.get_mut(&id) {
                sc.abort(crate::session_core::ERR_UNREACHABLE, &mut ev);
            }
            st.core.maybe_remove(id, &mut ev);
            for e in &ev {
                if matches!(e, SessionEvent::StreamRemoved(_)) {
                    self.total_streams.fetch_sub(1, Ordering::AcqRel);
                }
            }
            ss.handle.dispatch_events(&mut st, &ev);
        }
        ss.flush_notify.notify_one();
    }

    fn finish_stream_serving(&self, ss: &Arc<SrvSession>, id: u64) {
        {
            let mut st = ss.handle.state.lock();
            st.core.stream_set_serving(id, false);
            let mut ev = Vec::new();
            st.core.maybe_remove(id, &mut ev);
            for e in &ev {
                if matches!(e, SessionEvent::StreamRemoved(_)) {
                    self.total_streams.fetch_sub(1, Ordering::AcqRel);
                }
            }
            ss.handle.dispatch_events(&mut st, &ev);
        }
        ss.flush_notify.notify_one();
    }

    async fn sweep_loop(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while !self.cancel.is_cancelled() {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }
            let now = Instant::now();
            let now_ns = self.now_ns(now);
            let loss_ns = self.cfg.loss_timeout.as_nanos() as i64;

            let sessions: Vec<Arc<SrvSession>> = {
                let mut tbl = self.table.lock();
                let ServerTable { sessions, hellos } = &mut *tbl;
                hellos.retain(|_, h| {
                    now.saturating_duration_since(h.at) <= Duration::from_secs(60)
                        && sessions.contains_key(&h.sid)
                });
                sessions.values().cloned().collect()
            };

            self.rrl.lock().map.retain(|_, b| {
                now.saturating_duration_since(b.last) <= Duration::from_secs(30)
            });

            let mut out_items = Vec::new();
            let mut idle_sessions = Vec::new();

            for ss in sessions {
                let idle = {
                    let mut meta = ss.meta.lock();
                    let mut st = ss.handle.state.lock();
                    let mut ev = Vec::new();
                    st.core.declare_lost_before(now_ns, loss_ns, &mut ev);
                    let is_idle = now.saturating_duration_since(meta.last_seen)
                        > self.cfg.idle_timeout
                        || st.core.closed
                        || (!ss.used.load(Ordering::Acquire)
                            && now.saturating_duration_since(ss.created)
                                > Duration::from_secs(15));
                    out_items.extend(Self::drain_locked(
                        &ss.handle, &mut st, &mut meta, now, now_ns,
                    ));
                    if is_idle {
                        st.core.close_locked(ERR_CLOSED, 0, &mut ev);
                    }
                    for e in &ev {
                        if matches!(e, SessionEvent::StreamRemoved(_)) {
                            self.total_streams.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    ss.handle.dispatch_events(&mut st, &ev);
                    is_idle
                };
                if idle {
                    idle_sessions.push(ss);
                }
            }

            if !out_items.is_empty() {
                self.send_items(out_items).await;
            }
            if !idle_sessions.is_empty() {
                let mut tbl = self.table.lock();
                for ss in idle_sessions {
                    ss.cancel.cancel();
                    if tbl
                        .sessions
                        .get(&ss.sid)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &ss))
                    {
                        tbl.sessions.remove(&ss.sid);
                        tbl.hellos.retain(|_, h| h.sid != ss.sid);
                    }
                }
            }
        }
    }
}

async fn read_dest_addr(stream: &mut SoarStream) -> io::Result<String> {
    let mut len_b = [0u8; 1];
    stream.read_exact(&mut len_b).await?;
    let n = usize::from(len_b[0]);
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "soar: empty destination",
        ));
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await?;
    String::from_utf8(buf).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "soar: non-utf8 destination"))
}

/// SSRF filter refusing loopback, private, link-local, CGNAT, documentation, NAT64-local, 6to4-local, and Teredo IPs.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            is_public_v6(v6)
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    if v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
    {
        return false;
    }
    let o = v4.octets();
    // 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24,
    // 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 240.0.0.0/4
    if o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 240
    {
        return false;
    }
    true
}

fn is_public_v6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || v6.is_unique_local() {
        return false;
    }
    let s = v6.segments();
    // fe80::/10 link-local, fec0::/10 site-local
    if (s[0] & 0xFFC0) == 0xFE80 || (s[0] & 0xFFC0) == 0xFEC0 {
        return false;
    }
    // ::/96 deprecated v4-compat, ::ffff:0:0:0/96 SIIT
    if s[0..6] == [0, 0, 0, 0, 0, 0] || (s[0..5] == [0, 0, 0, 0, 0xFFFF] && s[5] == 0) {
        return false;
    }
    // 64:ff9b::/96 well-known NAT64 -> inspect embedded IPv4
    if s[0..6] == [0x0064, 0xFF9B, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_public_v4(v4);
    }
    // 64:ff9b:1::/48 local NAT64, 100::/64 discard, 2001::/32 Teredo, 2001:db8::/32 docs,
    // 2001:2::/48 benchmarking, 2001:10::/28 & 2001:20::/28 ORCHID, 3fff::/20 docs
    if (s[0] == 0x0064 && s[1] == 0xFF9B && s[2] == 1)
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0])
        || (s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0DB8 || (s[1] == 2 && s[2] == 0)))
        || (s[0] == 0x2001 && ((s[1] & 0xFFF0) == 0x0010 || (s[1] & 0xFFF0) == 0x0020))
        || (s[0] == 0x3FFF && (s[1] & 0xF000) == 0)
    {
        return false;
    }
    // 2002::/16 6to4 -> inspect embedded IPv4
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return is_public_v4(v4);
    }
    // Global unicast 2000::/3
    (s[0] & 0xE000) == 0x2000
}
