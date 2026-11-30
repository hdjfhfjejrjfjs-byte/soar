use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sing::{
    ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr, SystemDialer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use crate::conn::{PacketCipher, SessionHandle, SoarStream};
use crate::discover::{Discovery, parse_resolver_addr};
use crate::session_core::{ERR_CLOSED, MAX_STREAMS_CAP, StreamConfig};
use crate::wire::{
    FR_PADDING, HDR_LEN, MAX_NAME, MIN_PLAIN, PUB_LEN, RCODE_NX_DOMAIN, RCODE_OK, RCODE_REFUSED,
    RCODE_SERV_FAIL, SIG_LEN, TAG_LEN, TYPE_AAAA, TYPE_TXT, append_query, client_finish,
    parse_answer, parse_zone, skip_name, unknown_session_msg, zone_max_payload,
};

const MAX_INFLIGHT_CAP: usize = 1024;
const MAX_PENDING: usize = 60_000;
const LIMIT_CLASSES: usize = 16;
const OUTCOME_WINDOW: usize = 20;
const LATE_GRACE: Duration = Duration::from_secs(3);
const HELLO_RETRY: Duration = Duration::from_secs(1);
const MAX_HELLO_PATHS: usize = 16;
const UNUSED_SESSION_IDLE: Duration = Duration::from_secs(10);
const FRESH_SESSION_GRACE: Duration = Duration::from_secs(1);
const DEAD_SESSION_AFTER: Duration = Duration::from_secs(15);
const TRIAL_SAMPLES: usize = 16;
const EARN_TRIAL: usize = 8;

pub type StreamOnlyFn = Arc<dyn Fn(&str) -> bool + Send + Sync + 'static>;

/// Parse a 32-byte Ed25519 public key from standard/URL base64 (with or without padding) or hex.
pub fn parse_public_key(value: &str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("public_key is required".to_string());
    }
    for enc in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        if let Ok(bytes) = enc.decode(trimmed)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Ok(arr);
        }
    }
    if let Ok(bytes) = hex::decode(trimmed)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ok(arr);
    }
    Err("public_key: expected 32-byte Ed25519 key in base64 or hex".to_string())
}

#[derive(Clone)]
pub struct Config {
    pub zone: String,
    pub server_key: [u8; 32],
    pub resolvers: Vec<String>,
    pub discovery: Discovery,
    pub safe_qname: usize,
    pub max_qname: usize,
    pub hold: Duration,
    pub max_inflight: usize,
    pub max_path_window: usize,
    pub max_answer: usize,
    pub stream_window: u64,
    pub send_buffer: usize,
    pub max_streams: usize,
    pub session_idle: Duration,
    /// `"auto"`, `"on"`, `"only"`, or `"off"`.
    pub tcp: String,
    pub stream_only: Option<StreamOnlyFn>,
    pub packet_conn: Option<ArcPacketConn>,
    pub dialer: Option<Arc<dyn Dialer>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            zone: String::new(),
            server_key: [0u8; 32],
            resolvers: Vec::new(),
            discovery: Discovery::default(),
            safe_qname: 101,
            max_qname: MAX_NAME,
            hold: Duration::from_millis(500),
            max_inflight: 128,
            max_path_window: 32,
            max_answer: 1232,
            stream_window: 256 << 10,
            send_buffer: 64 << 10,
            max_streams: 64,
            session_idle: Duration::from_secs(90),
            tcp: "auto".to_string(),
            stream_only: None,
            packet_conn: None,
            dialer: None,
        }
    }
}

impl Config {
    pub fn apply_defaults(&mut self) {
        if self.safe_qname == 0 {
            self.safe_qname = 101;
        }
        if self.max_qname == 0 {
            self.max_qname = MAX_NAME;
        }
        self.max_qname = self.max_qname.min(MAX_NAME);
        self.safe_qname = self.safe_qname.min(self.max_qname);
        if self.hold.is_zero() {
            self.hold = Duration::from_millis(500);
        }
        if self.max_inflight == 0 {
            self.max_inflight = 128;
        }
        self.max_inflight = self.max_inflight.min(MAX_INFLIGHT_CAP);
        if self.max_path_window == 0 {
            self.max_path_window = 32;
        }
        if self.stream_window == 0 {
            self.stream_window = 256 << 10;
        }
        if self.send_buffer == 0 {
            self.send_buffer = 64 << 10;
        }
        if self.max_streams == 0 {
            self.max_streams = 64;
        }
        self.max_streams = self.max_streams.min(MAX_STREAMS_CAP);
        if self.session_idle.is_zero() {
            self.session_idle = Duration::from_secs(90);
        }
        self.tcp = self.tcp.trim().to_ascii_lowercase();
        if self.tcp.is_empty() {
            self.tcp = "auto".to_string();
        }
        self.discovery.apply_defaults();
    }

    pub fn max_limit_class(&self) -> usize {
        if self.max_answer == 0 {
            return LIMIT_CLASSES - 1;
        }
        self.max_answer
            .saturating_sub(512)
            .div_euclid(48)
            .min(LIMIT_CLASSES - 1)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PathStat {
    pub resolver: String,
    pub transport: String,
    pub verified: bool,
    pub suspended: bool,
    pub candidate: bool,
    pub rtt_ms: u64,
    pub loss: f64,
    pub inflight: usize,
    pub window: f64,
    pub name_len: usize,
    pub answer_limit: usize,
    pub record_type: String,
    pub successes: usize,
    pub last_success_unix_ms: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct Outcomes {
    lost: [bool; 32],
    i: usize,
    n: usize,
}

impl Outcomes {
    fn lost_count(&self) -> usize {
        self.lost[..self.n].iter().filter(|&&b| b).count()
    }

    fn record(&mut self, lost: bool) {
        self.lost[self.i] = lost;
        self.i = (self.i + 1) % self.lost.len();
        self.n = (self.n + 1).min(self.lost.len());
    }
}

fn worse(a: &Outcomes, b: &Outcomes) -> bool {
    if a.n == 0 || b.n == 0 {
        return false;
    }
    let ka = a.lost_count() as f64;
    let kb = b.lost_count() as f64;
    let na = a.n as f64;
    let nb = b.n as f64;
    let gap = ka / na - kb / nb;
    let pool = (ka + kb) / (na + nb);
    let se = (pool * (1.0 - pool) * (1.0 / na + 1.0 / nb)).sqrt();
    gap > (3.0 * se).max(0.25)
}

fn blatant(a: &Outcomes, b: &Outcomes) -> bool {
    (a.n == 8 || a.n == 16 || a.n == 24)
        && b.n >= 4
        && a.lost_count() * 8 >= a.n * 7
        && b.lost_count() == 0
}

struct TcpLink {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
    up: Arc<AtomicBool>,
    cancel: CancelToken,
}

impl TcpLink {
    fn send(&self, msg: Vec<u8>) {
        let _ = self.tx.try_send(msg);
    }

    fn stop(&self) {
        self.cancel.cancel();
    }
}

struct PathState {
    id: u64,
    addr: SocketAddr,
    tcp: Option<Arc<TcpLink>>,
    sibling: bool,
    candidate: bool,
    created: Instant,
    qtype: u16,
    srtt: Duration,
    rttvar: Duration,
    has_rtt: bool,
    cwnd: f64,
    ssthresh: f64,
    inflight: usize,
    outcomes: [bool; OUTCOME_WINDOW],
    out_idx: usize,
    out_n: usize,
    last_cut: Option<Instant>,
    consec: usize,
    suspended_until: Option<Instant>,
    dead: bool,
    name_len: usize,
    probe_fails: usize,
    probing: bool,
    successes: usize,
    size_ok: usize,
    size_ceil: usize,
    max_class: usize,
    test_class: usize,
    size_blocked_until: Option<Instant>,
    size_since: usize,
    size_fails: usize,
    test_win: Outcomes,
    base_win: Outcomes,
    alt: usize,
    last_hello: Option<Instant>,
    verified: bool,
    last_success: Option<Instant>,
    last_success_wall: Option<SystemTime>,
    next_seq: u64,
    max_answered: u64,
    max_poll_answered: u64,
}

impl PathState {
    fn new(
        id: u64,
        addr: SocketAddr,
        tcp: Option<Arc<TcpLink>>,
        max_win: usize,
        safe_qname: usize,
        max_class: usize,
    ) -> Self {
        Self {
            id,
            addr,
            tcp,
            sibling: false,
            candidate: false,
            created: Instant::now(),
            qtype: TYPE_TXT,
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            has_rtt: false,
            cwnd: 4.0,
            ssthresh: max_win as f64,
            inflight: 0,
            outcomes: [false; OUTCOME_WINDOW],
            out_idx: 0,
            out_n: 0,
            last_cut: None,
            consec: 0,
            suspended_until: None,
            dead: false,
            name_len: safe_qname,
            probe_fails: 0,
            probing: false,
            successes: 0,
            size_ok: 0,
            size_ceil: max_class + 1,
            max_class,
            test_class: 0,
            size_blocked_until: None,
            size_since: 0,
            size_fails: 0,
            test_win: Outcomes::default(),
            base_win: Outcomes::default(),
            alt: 0,
            last_hello: None,
            verified: false,
            last_success: None,
            last_success_wall: None,
            next_seq: 0,
            max_answered: 0,
            max_poll_answered: 0,
        }
    }

    fn usable(&self, now: Instant) -> bool {
        !self.dead
            && self.suspended_until.is_none_or(|t| t <= now)
            && self.tcp.as_ref().is_none_or(|l| l.up.load(Ordering::Acquire))
    }

    fn healthy(&self, now: Instant) -> bool {
        self.verified && self.usable(now) && self.consec < 5
    }

    fn rto(&self) -> Duration {
        if !self.has_rtt {
            return Duration::from_secs(1);
        }
        (self.srtt + (self.rttvar * 4).max(Duration::from_millis(50)))
            .clamp(Duration::from_millis(200), Duration::from_secs(3))
    }

    fn loss_rate(&self) -> f64 {
        if self.out_n == 0 {
            return 0.0;
        }
        let lost = self.outcomes[..self.out_n].iter().filter(|&&b| b).count();
        lost as f64 / self.out_n as f64
    }

    fn record(&mut self, lost: bool) {
        self.outcomes[self.out_idx] = lost;
        self.out_idx = (self.out_idx + 1) % OUTCOME_WINDOW;
        self.out_n = (self.out_n + 1).min(OUTCOME_WINDOW);
    }

    fn on_success(&mut self, now: Instant, rtt: Duration, max_win: usize) {
        self.record(false);
        self.consec = 0;
        self.verified = true;
        self.last_success = Some(now);
        self.last_success_wall = Some(SystemTime::now());
        self.successes += 1;
        if !rtt.is_zero() {
            if !self.has_rtt {
                self.srtt = rtt;
                self.rttvar = rtt / 2;
                self.has_rtt = true;
            } else {
                let diff = self.srtt.abs_diff(rtt);
                self.rttvar = (self.rttvar * 3 + diff) / 4;
                self.srtt = (self.srtt * 7 + rtt) / 8;
            }
        }
        if self.cwnd < self.ssthresh {
            self.cwnd += 1.0;
        } else {
            self.cwnd += 1.0 / self.cwnd;
        }
        self.cwnd = self.cwnd.min(max_win as f64);
    }

    fn on_loss(&mut self, now: Instant) {
        self.record(true);
        self.consec += 1;
        if self.consec >= 3
            && self
                .last_cut
                .is_none_or(|t| now.saturating_duration_since(t) > self.rto())
        {
            self.cwnd = (self.cwnd * 0.7).max(1.0);
            self.ssthresh = self.cwnd.max(2.0);
            self.last_cut = Some(now);
        }
        if self.consec >= 5
            && self
                .last_success
                .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_secs(2))
        {
            let shift = (self.consec - 5).min(4) as u32;
            let backoff = Duration::from_secs(1u64 << shift).min(Duration::from_secs(15));
            self.suspended_until = Some(now + backoff);
            self.cwnd = 1.0;
        }
    }

    fn next_class(&mut self) -> usize {
        self.alt += 1;
        if self.test_class > 0 {
            if self.alt.is_multiple_of(2) {
                self.test_class
            } else {
                self.size_ok
            }
        } else if self.size_ok > 0 && self.alt.is_multiple_of(4) {
            0
        } else {
            self.size_ok
        }
    }

    fn size_failed(&mut self, class: usize, back: usize, now: Instant) {
        self.size_ceil = self.size_ceil.min(class.max(1));
        self.size_ok = back.min(self.size_ceil - 1);
        self.test_class = 0;
        self.size_since = 0;
        self.test_win = Outcomes::default();
        self.base_win = Outcomes::default();
        let shift = (2 * self.size_fails.min(4)) as u32;
        let backoff = (Duration::from_secs(10) * (1u32 << shift)).min(Duration::from_secs(1800));
        self.size_blocked_until = Some(now + backoff);
        self.size_fails += 1;
    }

    fn size_truncated(&mut self, class: usize, now: Instant) {
        if class > 0 {
            let back = self.size_ok.min(class - 1);
            self.size_failed(class, back, now);
        }
    }

    fn size_outcome(&mut self, class: usize, lost: bool, now: Instant) {
        if self.test_class > 0 {
            if class == self.test_class {
                self.test_win.record(lost);
            } else if class == self.size_ok {
                self.base_win.record(lost);
            } else {
                return;
            }
            let full = self.test_win.n >= 2 * TRIAL_SAMPLES && self.base_win.n >= 2 * TRIAL_SAMPLES;
            if blatant(&self.test_win, &self.base_win)
                || (full && worse(&self.test_win, &self.base_win))
            {
                self.size_failed(self.test_class, self.size_ok, now);
            } else if full {
                self.size_ok = self.test_class;
                self.test_class = 0;
                self.size_since = 0;
                self.size_fails = 0;
                self.test_win = Outcomes::default();
                self.base_win = Outcomes::default();
            }
            return;
        }

        if self.size_ok > 0 && (class == self.size_ok || class == 0) {
            if class == 0 {
                self.base_win.record(lost);
            } else {
                self.test_win.record(lost);
            }
            let full = self.test_win.n >= 32 && self.base_win.n >= 8;
            if blatant(&self.test_win, &self.base_win)
                || (full && worse(&self.test_win, &self.base_win))
            {
                self.size_failed(self.size_ok, 0, now);
                return;
            }
            if full {
                self.test_win = Outcomes::default();
                self.base_win = Outcomes::default();
            }
        }

        if class == self.size_ok && !lost {
            self.size_since += 1;
        }
        if self.test_class == 0
            && self.size_since >= EARN_TRIAL
            && self.size_blocked_until.is_none_or(|t| now > t)
            && self.size_ok + 1 < self.size_ceil
        {
            let candidate = if self.size_ceil > self.max_class {
                self.max_class
            } else {
                (self.size_ok + self.size_ceil) / 2
            };
            if candidate > self.size_ok {
                self.test_class = candidate;
                self.test_win = Outcomes::default();
                self.base_win = Outcomes::default();
            }
        }
    }
}

struct ClientSessionSlot {
    eph_priv: [u8; 32],
    eph_pub: [u8; 32],
    ready: Arc<Notify>,
    established: bool,
    handle: Option<Arc<SessionHandle>>,
    backlog: usize,
    first_hello: Option<Instant>,
    last_auth: Instant,
    unanswered_since: Option<Instant>,
}

impl ClientSessionSlot {
    fn new() -> Self {
        let mut eph_priv = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_priv);
        let eph_pub = x25519_dalek::x25519(eph_priv, x25519_dalek::X25519_BASEPOINT_BYTES);
        Self {
            eph_priv,
            eph_pub,
            ready: Arc::new(Notify::new()),
            established: false,
            handle: None,
            backlog: 0,
            first_hello: None,
            last_auth: Instant::now(),
            unanswered_since: None,
        }
    }

    fn is_closed(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| h.is_closed())
    }

    fn busy(&self) -> bool {
        let Some(h) = &self.handle else {
            return false;
        };
        let st = h.state.lock();
        let s = st.core.stats();
        s.streams > 0 || s.ctrl_q > 0 || st.core.data_in_flight()
    }

    fn want_queries(&self) -> usize {
        let Some(h) = &self.handle else {
            return 0;
        };
        let st = h.state.lock();
        let s = st.core.stats();
        if s.streams == 0 {
            if s.to_ack > 0 || st.core.data_in_flight() {
                1
            } else {
                0
            }
        } else {
            2 + self.backlog
        }
    }

    fn retire_if_idle(&mut self, now: Instant, mut limit: Duration) {
        let Some(h) = &self.handle else {
            return;
        };
        let mut st = h.state.lock();
        let mut since = self.last_auth;
        if !st.used {
            limit = limit.min(UNUSED_SESSION_IDLE);
            if let Some(fh) = self.first_hello
                && now.saturating_duration_since(self.last_auth) >= FRESH_SESSION_GRACE
            {
                since = fh;
            }
        }
        let s = st.core.stats();
        let busy = s.streams > 0 || s.ctrl_q > 0 || st.core.data_in_flight();
        if !st.core.closed && now.saturating_duration_since(since) >= limit && !busy {
            st.custom_close_reason = Some("soar: session idle".to_string());
            let mut ev = Vec::new();
            st.core.close_locked(ERR_CLOSED, 0, &mut ev);
            h.dispatch_events(&mut st, &ev);
        }
    }
}

struct PendingQuery {
    path_id: u64,
    sess: Arc<Mutex<ClientSessionSlot>>,
    question: Vec<u8>,
    sent: Instant,
    deadline: Instant,
    pn: u64,
    hello: bool,
    probe: bool,
    expired: bool,
    seq: u64,
    scout: bool,
    poll: bool,
    err_rcode: i16,
    err_tc: bool,
    class: usize,
}

struct ClientInner {
    paths: Vec<PathState>,
    next_path_id: u64,
    next_tcp_id: u64,
    pending: HashMap<u16, PendingQuery>,
    sess: Option<Arc<Mutex<ClientSessionSlot>>>,
    cands: Vec<SocketAddr>,
    cand_idx: usize,
    last_cand: Option<Instant>,
    cached_verified: usize,
    started_monotonic: Instant,
}

/// Pure-Rust async Soar DNS tunnel client implementing [`sing::Dialer`].
pub struct Client {
    cfg: Config,
    server_vk: VerifyingKey,
    zone_wire: Vec<u8>,
    zone_text_len: usize,
    pc: ArcPacketConn,
    dialer: Arc<dyn Dialer>,
    inner: Mutex<ClientInner>,
    wake: Arc<Notify>,
    cancel: CancelToken,
}

impl Client {
    pub async fn new(mut cfg: Config) -> io::Result<Arc<Self>> {
        cfg.apply_defaults();
        let server_vk = VerifyingKey::from_bytes(&cfg.server_key).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("soar: invalid Ed25519 server key: {e}"),
            )
        })?;
        let (zone_wire, zone_text) = parse_zone(cfg.zone.as_bytes()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("soar: invalid zone '{}': {e:?}", cfg.zone),
            )
        })?;
        if zone_max_payload(zone_text.len(), cfg.safe_qname as isize) < (2 + PUB_LEN) as isize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "soar: SafeQName too short to carry a handshake under this zone",
            ));
        }
        if cfg.resolvers.is_empty() && !cfg.discovery.enabled {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "soar: no resolvers configured and discovery is disabled",
            ));
        }

        let dialer: Arc<dyn Dialer> = cfg
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let cancel = CancelToken::new();
        let pc = match cfg.packet_conn.clone() {
            Some(c) => c,
            None => dialer.listen_packet(&cancel, &Socksaddr::empty()).await?,
        };

        let cands = if cfg.discovery.enabled {
            cfg.discovery.candidate_list()
        } else {
            Vec::new()
        };

        let client = Arc::new(Self {
            cfg: cfg.clone(),
            server_vk,
            zone_wire,
            zone_text_len: zone_text.len(),
            pc,
            dialer,
            inner: Mutex::new(ClientInner {
                paths: Vec::new(),
                next_path_id: 1,
                next_tcp_id: 1,
                pending: HashMap::new(),
                sess: None,
                cands,
                cand_idx: 0,
                last_cand: None,
                cached_verified: 0,
                started_monotonic: Instant::now(),
            }),
            wake: Arc::new(Notify::new()),
            cancel,
        });

        {
            let mut inner = client.inner.lock();
            for r in &cfg.resolvers {
                if let Ok(sa) = parse_resolver_addr(r) {
                    client.add_path_locked(&mut inner, sa, r, false);
                }
            }
            if inner.paths.is_empty() && !cfg.discovery.enabled {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "soar: no usable resolvers",
                ));
            }
        }

        let c_read = Arc::clone(&client);
        tokio::spawn(async move {
            c_read.read_loop().await;
        });

        let c_run = Arc::clone(&client);
        tokio::spawn(async move {
            c_run.run_loop().await;
        });

        Ok(client)
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn max_length(&self) -> usize {
        64 << 10
    }

    pub fn is_streamable(&self) -> bool {
        false
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(90)
    }

    pub fn established(&self) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let slot_opt = self.inner.lock().sess.clone();
        let Some(slot_arc) = slot_opt else {
            return false;
        };
        let slot = slot_arc.lock();
        slot.established && !slot.is_closed()
    }

    pub fn path_stats(&self) -> Vec<PathStat> {
        let now = Instant::now();
        let inner = self.inner.lock();
        inner
            .paths
            .iter()
            .map(|p| PathStat {
                resolver: p.addr.to_string(),
                transport: if p.tcp.is_some() { "tcp" } else { "udp" }.to_string(),
                verified: p.verified,
                suspended: p.suspended_until.is_some_and(|t| t > now),
                candidate: p.candidate,
                rtt_ms: if p.has_rtt { p.srtt.as_millis() as u64 } else { 0 },
                loss: p.loss_rate(),
                inflight: p.inflight,
                window: p.cwnd,
                name_len: p.name_len,
                answer_limit: if p.verified { 512 + 48 * p.size_ok } else { 0 },
                record_type: if p.qtype == TYPE_AAAA { "AAAA" } else { "TXT" }.to_string(),
                successes: p.successes,
                last_success_unix_ms: p.last_success_wall.and_then(|w| {
                    w.duration_since(SystemTime::UNIX_EPOCH)
                        .ok()
                        .map(|d| d.as_millis() as u64)
                }),
            })
            .collect()
    }

    pub async fn close(&self) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        self.cancel.cancel();
        let (sess_opt, tcp_links) = {
            let inner = self.inner.lock();
            let links: Vec<Arc<TcpLink>> =
                inner.paths.iter().filter_map(|p| p.tcp.clone()).collect();
            (inner.sess.clone(), links)
        };
        for l in tcp_links {
            l.stop();
        }
        if let Some(slot_arc) = sess_opt {
            let slot = slot_arc.lock();
            if let Some(h) = &slot.handle {
                h.close(ERR_CLOSED, Some("soar: client closed".to_string()));
            }
            slot.ready.notify_waiters();
        }
        self.wake.notify_waiters();
        self.pc.close().await
    }

    /// Open a multiplexed [`SoarStream`] to `addr` (`"host:port"`).
    pub async fn dial_soar_stream(
        self: &Arc<Self>,
        cancel: &CancelToken,
        addr: &str,
    ) -> io::Result<SoarStream> {
        if addr.is_empty() || addr.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "soar: destination address must be 1..=255 bytes",
            ));
        }
        loop {
            let handle = self.ensure_session(cancel).await?;
            let open_res = {
                let mut st = handle.state.lock();
                let mut ev = Vec::new();
                match st.core.open_stream(&mut ev) {
                    Ok(id) => {
                        st.used = true;
                        let mut init = Vec::with_capacity(1 + addr.len());
                        init.push(addr.len() as u8);
                        init.extend_from_slice(addr.as_bytes());
                        st.core.stream_append_initial(id, &init);
                        handle.dispatch_events(&mut st, &ev);
                        Ok(id)
                    }
                    Err(ek) => {
                        let idle = st
                            .custom_close_reason
                            .as_deref()
                            .is_some_and(|s| s == "soar: session idle");
                        Err((ek, idle, st.custom_close_reason.clone()))
                    }
                }
            };
            match open_res {
                Ok(id) => {
                    self.wake.notify_one();
                    return Ok(SoarStream::new(handle, id));
                }
                Err((_, true, _)) => continue,
                Err((254, _, _)) => {
                    return Err(io::Error::other("soar: session max_streams reached"));
                }
                Err((ek, _, reason)) => {
                    return Err(crate::conn::err_kind_to_io(ek, reason.as_deref()));
                }
            }
        }
    }

    async fn ensure_session(
        self: &Arc<Self>,
        cancel: &CancelToken,
    ) -> io::Result<Arc<SessionHandle>> {
        let (slot_arc, ready_notify) = {
            let mut inner = self.inner.lock();
            if let Some(existing) = &inner.sess {
                let mut sl = existing.lock();
                if sl.established {
                    sl.retire_if_idle(Instant::now(), self.cfg.session_idle);
                }
                if sl.is_closed() {
                    drop(sl);
                    inner.sess = None;
                }
            }
            let slot_arc = match &inner.sess {
                Some(s) => Arc::clone(s),
                None => {
                    let s = Arc::new(Mutex::new(ClientSessionSlot::new()));
                    inner.sess = Some(Arc::clone(&s));
                    for p in &mut inner.paths {
                        p.last_hello = None;
                    }
                    s
                }
            };
            let ready = Arc::clone(&slot_arc.lock().ready);
            (slot_arc, ready)
        };

        self.wake.notify_one();

        loop {
            let notified = ready_notify.notified();
            {
                let sl = slot_arc.lock();
                if sl.established {
                    if let Some(h) = &sl.handle {
                        return Ok(Arc::clone(h));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "soar: session closed",
                    ));
                }
            }
            if self.cancel.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "soar: client closed",
                ));
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "soar: session handshake cancelled"));
                }
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "soar: client closed"));
                }
                _ = notified => {}
            }
        }
    }

    fn add_path_locked(
        self: &Arc<Self>,
        inner: &mut ClientInner,
        addr: SocketAddr,
        raw_spec: &str,
        candidate: bool,
    ) {
        if inner.paths.iter().any(|p| p.addr == addr) {
            return;
        }
        let max_win = self.cfg.max_path_window;
        let safe_q = self.cfg.safe_qname;
        let max_cls = self.cfg.max_limit_class();
        let stream_only = self
            .cfg
            .stream_only
            .as_ref()
            .is_some_and(|f| f(raw_spec));

        if self.cfg.tcp == "only" || stream_only {
            let pid = inner.next_path_id;
            inner.next_path_id += 1;
            let link = self.spawn_tcp_link(inner, addr);
            let mut p = PathState::new(pid, addr, Some(link), max_win, safe_q, max_cls);
            p.candidate = candidate;
            inner.paths.push(p);
            return;
        }

        let pid = inner.next_path_id;
        inner.next_path_id += 1;
        let mut p = PathState::new(pid, addr, None, max_win, safe_q, max_cls);
        p.candidate = candidate;
        if self.cfg.tcp == "on" {
            p.sibling = true;
            inner.paths.push(p);
            let tpid = inner.next_path_id;
            inner.next_path_id += 1;
            let link = self.spawn_tcp_link(inner, addr);
            let mut tp = PathState::new(tpid, addr, Some(link), max_win, safe_q, max_cls);
            tp.candidate = candidate;
            inner.paths.push(tp);
        } else {
            inner.paths.push(p);
        }
    }

    fn spawn_tcp_link(
        self: &Arc<Self>,
        inner: &mut ClientInner,
        addr: SocketAddr,
    ) -> Arc<TcpLink> {
        let link_id = inner.next_tcp_id;
        inner.next_tcp_id += 1;
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let up = Arc::new(AtomicBool::new(false));
        let link_cancel = self.cancel.child();
        let link = Arc::new(TcpLink {
            id: link_id,
            tx,
            up: Arc::clone(&up),
            cancel: link_cancel.clone(),
        });

        let client = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            while !link_cancel.is_cancelled() {
                let dial_cancel = link_cancel.child();
                let dst = Socksaddr::from_socket_addr(addr);
                let dial_res = tokio::time::timeout(
                    Duration::from_secs(10),
                    client.dialer.dial_stream(&dial_cancel, &dst),
                )
                .await;
                let stream = match dial_res {
                    Ok(Ok(s)) => s,
                    _ => {
                        tokio::select! {
                            _ = link_cancel.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };
                backoff = Duration::from_secs(1);
                up.store(true, Ordering::Release);
                client.wake.notify_one();

                let (mut rd, mut wr) = tokio::io::split(stream);
                let conn_done = CancelToken::new();
                let conn_done_r = conn_done.clone();
                let c_ans = Arc::clone(&client);
                let lc_r = link_cancel.clone();
                let reader_task = tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let r_hdr = tokio::select! {
                            _ = lc_r.cancelled() => break,
                            res = tokio::time::timeout(Duration::from_secs(30), rd.read_exact(&mut hdr)) => res,
                        };
                        let Ok(Ok(_)) = r_hdr else {
                            break;
                        };
                        let len = u16::from_be_bytes(hdr) as usize;
                        let Ok(Ok(_)) =
                            tokio::time::timeout(Duration::from_secs(30), rd.read_exact(&mut buf[..len])).await
                        else {
                            break;
                        };
                        c_ans.on_answer(&buf[..len]);
                    }
                    conn_done_r.cancel();
                });

                loop {
                    tokio::select! {
                        _ = link_cancel.cancelled() => break,
                        _ = conn_done.cancelled() => break,
                        msg_opt = rx.recv() => {
                            let Some(msg) = msg_opt else { break; };
                            let mut framed = Vec::with_capacity(2 + msg.len());
                            framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&msg);
                            let w_res = tokio::time::timeout(Duration::from_secs(5), async {
                                wr.write_all(&framed).await?;
                                wr.flush().await
                            }).await;
                            if !matches!(w_res, Ok(Ok(()))) {
                                break;
                            }
                        }
                    }
                }
                conn_done.cancel();
                let _ = reader_task.await;
                up.store(false, Ordering::Release);
                client.on_tcp_link_down(link_id);
            }
        });

        link
    }

    fn on_tcp_link_down(&self, link_id: u64) {
        {
            let now = Instant::now();
            let mut inner = self.inner.lock();
            let matching_paths: Vec<u64> = inner
                .paths
                .iter()
                .filter(|p| p.tcp.as_ref().is_some_and(|l| l.id == link_id))
                .map(|p| p.id)
                .collect();
            for q in inner.pending.values_mut() {
                if !q.expired && q.deadline > now && matching_paths.contains(&q.path_id) {
                    q.deadline = now;
                }
            }
        }
        self.wake.notify_one();
    }

    async fn read_loop(self: Arc<Self>) {
        let mut buf = PacketBuf::new_packet();
        while !self.cancel.is_cancelled() {
            buf.reset();
            let recv_res = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = self.pc.read_packet(&mut buf) => res,
            };
            match recv_res {
                Ok(_) => self.on_answer(buf.as_slice()),
                Err(_) => {
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    async fn run_loop(self: Arc<Self>) {
        while !self.cancel.is_cancelled() {
            let mut udp_out: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
            let next_sleep = {
                let now = Instant::now();
                let mut inner = self.inner.lock();
                let now_ns = now.saturating_duration_since(inner.started_monotonic).as_nanos() as i64;
                self.expire_locked(&mut inner, now);
                self.check_liveness_locked(&inner, now);
                self.discover_locked(&mut inner, now);
                self.add_tcp_siblings_locked(&mut inner);
                self.fill_locked(&mut inner, now, now_ns, &mut udp_out);
                self.next_deadline_locked(&inner, now)
            };

            for (pkt, dst) in udp_out {
                let pbuf = PacketBuf::from_vec(pkt);
                let saddr = Socksaddr::from_socket_addr(dst);
                let _ = self.pc.write_packet(pbuf, &saddr).await;
            }

            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(next_sleep) => {}
            }
        }
    }

    fn next_deadline_locked(&self, inner: &ClientInner, now: Instant) -> Duration {
        let mut next = now + Duration::from_secs(1);
        for q in inner.pending.values() {
            let d = if q.expired {
                q.deadline + LATE_GRACE
            } else {
                q.deadline
            };
            if d < next {
                next = d;
            }
        }
        for p in &inner.paths {
            if let Some(s) = p.suspended_until
                && s > now
                && s < next
            {
                next = s;
            }
        }
        if self.wants_candidate_locked(inner, now)
            && let Some(lc) = inner.last_cand
        {
            let t = lc + self.cfg.discovery.pace;
            if t < next {
                next = t;
            }
        }
        next.saturating_duration_since(now)
            .max(Duration::from_millis(1))
    }

    fn wants_candidate_locked(&self, inner: &ClientInner, now: Instant) -> bool {
        if !self.cfg.discovery.enabled || inner.cand_idx >= inner.cands.len() {
            return false;
        }
        let mut healthy = 0usize;
        let mut probing = 0usize;
        for p in &inner.paths {
            if p.healthy(now) {
                healthy += 1;
            } else if !p.verified && p.candidate {
                probing += 1;
            }
        }
        healthy < self.cfg.discovery.want && probing < self.cfg.discovery.concurrency
    }

    fn discover_locked(self: &Arc<Self>, inner: &mut ClientInner, now: Instant) {
        if !self.cfg.discovery.enabled {
            return;
        }
        let mut verified = 0usize;
        let mut healthy = 0usize;
        let mut probing = 0usize;
        inner.paths.retain(|p| {
            if p.verified {
                verified += 1;
                if p.healthy(now) {
                    healthy += 1;
                }
                true
            } else if p.candidate
                && ((p.out_n >= 3 && p.inflight == 0)
                    || (p.tcp.is_some()
                        && now.saturating_duration_since(p.created) > Duration::from_secs(10)))
            {
                if let Some(l) = &p.tcp {
                    l.stop();
                }
                false
            } else {
                if p.candidate {
                    probing += 1;
                }
                true
            }
        });

        if verified != inner.cached_verified {
            inner.cached_verified = verified;
            if let Some(cache) = &self.cfg.discovery.cache {
                let mut seen = std::collections::HashSet::new();
                let mut good = Vec::new();
                for p in &inner.paths {
                    if p.verified {
                        let s = p.addr.to_string();
                        if seen.insert(s.clone()) {
                            good.push(s);
                        }
                    }
                }
                cache.store(&good);
            }
        }

        if healthy < self.cfg.discovery.want
            && probing < self.cfg.discovery.concurrency
            && inner.cand_idx < inner.cands.len()
            && inner
                .last_cand
                .is_none_or(|lc| now.saturating_duration_since(lc) >= self.cfg.discovery.pace)
        {
            let sa = inner.cands[inner.cand_idx];
            inner.cand_idx += 1;
            inner.last_cand = Some(now);
            let spec = sa.to_string();
            self.add_path_locked(inner, sa, &spec, true);
        }
    }

    fn add_tcp_siblings_locked(self: &Arc<Self>, inner: &mut ClientInner) {
        if self.cfg.tcp != "auto" {
            return;
        }
        let mut to_spawn: Vec<(SocketAddr, bool)> = Vec::new();
        for p in &mut inner.paths {
            if p.tcp.is_none() && !p.sibling && !p.verified && p.out_n >= 2 {
                p.sibling = true;
                to_spawn.push((p.addr, p.candidate));
            }
        }
        let max_win = self.cfg.max_path_window;
        let safe_q = self.cfg.safe_qname;
        let max_cls = self.cfg.max_limit_class();
        for (addr, cand) in to_spawn {
            let pid = inner.next_path_id;
            inner.next_path_id += 1;
            let link = self.spawn_tcp_link(inner, addr);
            let mut tp = PathState::new(pid, addr, Some(link), max_win, safe_q, max_cls);
            tp.candidate = cand;
            inner.paths.push(tp);
        }
    }

    fn expire_locked(&self, inner: &mut ClientInner, now: Instant) {
        let mut remove_txns = Vec::new();
        let mut fail_txns = Vec::new();

        for (&txn, q) in &inner.pending {
            if q.expired {
                if now > q.deadline + LATE_GRACE {
                    remove_txns.push(txn);
                }
                continue;
            }
            let early = inner
                .paths
                .iter()
                .find(|p| p.id == q.path_id)
                .is_some_and(|p| {
                    let answered = if q.poll {
                        p.max_poll_answered
                    } else {
                        p.max_answered
                    };
                    p.has_rtt
                        && answered >= q.seq + 4
                        && now.saturating_duration_since(q.sent) > p.srtt + p.rttvar * 2
                });
            if now < q.deadline && !early {
                continue;
            }
            fail_txns.push((txn, now >= q.deadline));
        }

        for txn in remove_txns {
            inner.pending.remove(&txn);
        }
        for (txn, trusted) in fail_txns {
            let (path_id, probe, err_tc, err_rcode, class, hello, pn, sess) = {
                let Some(q) = inner.pending.get_mut(&txn) else {
                    continue;
                };
                q.expired = true;
                (
                    q.path_id,
                    q.probe,
                    q.err_tc,
                    q.err_rcode,
                    q.class,
                    q.hello,
                    q.pn,
                    Arc::clone(&q.sess),
                )
            };
            if err_tc
                && trusted
                && let Some(p) = inner.paths.iter_mut().find(|p| p.id == path_id)
            {
                p.size_truncated(class, now);
            }
            self.fail_query_locked(
                inner,
                path_id,
                probe,
                class,
                hello,
                pn,
                &sess,
                now,
                trusted && err_rcode == i16::from(RCODE_REFUSED),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_query_locked(
        &self,
        inner: &mut ClientInner,
        path_id: u64,
        probe: bool,
        class: usize,
        hello: bool,
        pn: u64,
        sess_arc: &Arc<Mutex<ClientSessionSlot>>,
        now: Instant,
        refused: bool,
    ) {
        if let Some(idx) = inner.paths.iter().position(|p| p.id == path_id) {
            {
                let p = &mut inner.paths[idx];
                p.inflight = p.inflight.saturating_sub(1);
                if probe {
                    p.probing = false;
                    p.probe_fails += 1;
                }
                if p.name_len > self.cfg.safe_qname && p.consec >= 2 {
                    p.name_len = self.cfg.safe_qname;
                    p.probe_fails = 2;
                }
                if refused && p.qtype == TYPE_TXT {
                    p.qtype = TYPE_AAAA;
                    p.out_n = 0;
                    p.consec = 0;
                    p.suspended_until = None;
                } else {
                    if refused {
                        p.consec += 2;
                    }
                    p.on_loss(now);
                    p.size_outcome(class, true, now);
                }
            }
            let any_usable = inner.paths.iter().any(|o| o.verified && o.usable(now));
            if !any_usable && inner.paths[idx].suspended_until.is_some_and(|t| t > now) {
                inner.paths[idx].suspended_until = None;
            }
        }

        if hello {
            return;
        }
        let handle_opt = sess_arc.lock().handle.clone();
        if let Some(h) = handle_opt {
            let mut st = h.state.lock();
            let mut ev = Vec::new();
            st.core.declare_lost(pn, &mut ev);
            st.core.lost_q.push(pn);
            h.dispatch_events(&mut st, &ev);
        }
    }

    fn check_liveness_locked(&self, inner: &ClientInner, now: Instant) {
        let Some(slot_arc) = &inner.sess else {
            return;
        };
        let slot = slot_arc.lock();
        if !slot.established {
            return;
        }
        if let Some(unans) = slot.unanswered_since
            && now.saturating_duration_since(unans) >= DEAD_SESSION_AFTER
            && let Some(h) = &slot.handle
        {
            h.close(
                ERR_CLOSED,
                Some("soar: no authenticated answers; session presumed lost".to_string()),
            );
        }
    }

    fn live_queries_locked(inner: &ClientInner) -> usize {
        inner.pending.values().filter(|q| !q.expired).count()
    }

    fn new_txn_locked(inner: &ClientInner) -> u16 {
        let mut rng = rand::thread_rng();
        loop {
            let mut b = [0u8; 2];
            rng.fill_bytes(&mut b);
            let t = u16::from_be_bytes(b);
            if !inner.pending.contains_key(&t) {
                return t;
            }
        }
    }

    fn pick_path_locked(inner: &ClientInner, now: Instant, exclude_id: Option<u64>) -> Option<usize> {
        let mut best: Option<(usize, f64)> = None;
        for (idx, p) in inner.paths.iter().enumerate() {
            if exclude_id == Some(p.id) {
                continue;
            }
            if !p.usable(now) || (p.inflight as f64) >= p.cwnd || (!p.verified && p.inflight > 0) {
                continue;
            }
            let rtt = if p.has_rtt { p.srtt } else { p.rto() };
            let score = rtt.as_secs_f64() * (1.0 + (p.inflight as f64) / p.cwnd)
                / (1.0 - p.loss_rate().min(0.9));
            if best.is_none_or(|(_, bs)| score < bs) {
                best = Some((idx, score));
            }
        }
        best.map(|(i, _)| i)
    }

    fn fill_locked(
        &self,
        inner: &mut ClientInner,
        now: Instant,
        now_ns: i64,
        udp_out: &mut Vec<(Vec<u8>, SocketAddr)>,
    ) {
        let Some(slot_arc) = inner.sess.clone() else {
            return;
        };
        if inner.pending.len() >= MAX_PENDING {
            return;
        }
        let (established, closed, busy) = {
            let sl = slot_arc.lock();
            (sl.established, sl.is_closed(), sl.busy())
        };
        if !established {
            self.send_hellos_locked(inner, &slot_arc, now, udp_out);
            return;
        }
        if closed {
            return;
        }

        if busy {
            for idx in 0..inner.paths.len() {
                if Self::live_queries_locked(inner) >= self.cfg.max_inflight
                    || inner.pending.len() >= MAX_PENDING
                {
                    break;
                }
                let p = &inner.paths[idx];
                if !p.verified && p.inflight == 0 && p.usable(now) {
                    self.send_data_locked(inner, &slot_arc, idx, now, now_ns, false, udp_out);
                }
            }
        }

        loop {
            let mut inflight = 0usize;
            let mut polls = 0usize;
            for q in inner.pending.values() {
                if !q.expired {
                    inflight += 1;
                    if !q.scout {
                        polls += 1;
                    }
                }
            }
            if inflight >= self.cfg.max_inflight || inner.pending.len() >= MAX_PENDING {
                return;
            }
            let need = {
                let sl = slot_arc.lock();
                let want = sl.want_queries();
                let has_data = sl
                    .handle
                    .as_ref()
                    .is_some_and(|h| h.state.lock().core.has_data());
                has_data || polls < want
            };
            if !need {
                return;
            }
            let Some(path_idx) = Self::pick_path_locked(inner, now, None) else {
                return;
            };
            self.send_data_locked(inner, &slot_arc, path_idx, now, now_ns, true, udp_out);
        }
    }

    fn send_hellos_locked(
        &self,
        inner: &mut ClientInner,
        slot_arc: &Arc<Mutex<ClientSessionSlot>>,
        now: Instant,
        udp_out: &mut Vec<(Vec<u8>, SocketAddr)>,
    ) {
        let eph_pub = {
            let mut sl = slot_arc.lock();
            if sl.first_hello.is_none() {
                sl.first_hello = Some(now);
            }
            sl.eph_pub
        };
        let mut payload = Vec::with_capacity(2 + PUB_LEN);
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&eph_pub);

        let mut indices: Vec<usize> = (0..inner.paths.len()).collect();
        indices.sort_by_key(|&i| inner.paths[i].last_hello);

        let mut sent = 0usize;
        for idx in indices {
            if sent >= MAX_HELLO_PATHS
                || Self::live_queries_locked(inner) >= self.cfg.max_inflight
                || inner.pending.len() >= MAX_PENDING
            {
                break;
            }
            let eligible = {
                let p = &inner.paths[idx];
                p.usable(now)
                    && p.inflight == 0
                    && p.last_hello
                        .is_none_or(|lh| now.saturating_duration_since(lh) >= HELLO_RETRY)
            };
            if !eligible {
                continue;
            }
            inner.paths[idx].last_hello = Some(now);
            self.enqueue_query_locked(
                inner,
                idx,
                Arc::clone(slot_arc),
                &payload,
                0,
                true,
                false,
                true,
                false,
                0,
                now,
                Duration::from_secs(1),
                udp_out,
            );
            sent += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_data_locked(
        &self,
        inner: &mut ClientInner,
        slot_arc: &Arc<Mutex<ClientSessionSlot>>,
        path_idx: usize,
        now: Instant,
        now_ns: i64,
        allow_dup: bool,
        udp_out: &mut Vec<(Vec<u8>, SocketAddr)>,
    ) {
        if inner.pending.len() >= MAX_PENDING {
            return;
        }
        let (path_id, verified, rto, probe, budget, class) = {
            let p = &mut inner.paths[path_idx];
            let mut name_len = p.name_len;
            let mut probe = false;
            if !p.probing
                && p.successes >= 3
                && p.name_len < self.cfg.max_qname
                && p.probe_fails < 2
            {
                name_len = self.cfg.max_qname;
                probe = true;
                p.probing = true;
            }
            let max_pl = zone_max_payload(self.zone_text_len, name_len as isize).max(0) as usize;
            let mut budget = max_pl.saturating_sub(4 + TAG_LEN + 1);
            if !p.verified {
                budget = MIN_PLAIN;
            } else {
                budget = budget.max(MIN_PLAIN);
            }
            let class = p.next_class();
            (p.id, p.verified, p.rto(), probe, budget, class)
        };

        let hold_class = ((self.cfg.hold.as_millis() / 100) as usize).min(15) as u8;
        let hdr = (hold_class << 4) | (class as u8);

        let handle_opt = {
            let mut sl = slot_arc.lock();
            if sl.unanswered_since.is_none() {
                sl.unanswered_since = Some(now);
            }
            sl.handle.clone()
        };
        let Some(handle) = handle_opt else {
            return;
        };

        let (pn, payload, has_data_frame, dup) = {
            let mut st = handle.state.lock();
            let mut built = st.core.build(&[hdr], budget, now_ns, 0);
            if probe {
                while built.bytes.len() < 1 + budget {
                    built.bytes.push(FR_PADDING);
                }
            }
            let dup = allow_dup
                && built.has_pkt
                && built.stream_count > 0
                && verified
                && !st.core.has_data();
            let sealed = handle.seal.seal_up(handle.sid, built.pn, &built.bytes);
            (built.pn, sealed, built.data, dup)
        };

        let mut timeout = rto;
        if !has_data_frame {
            timeout += self.cfg.hold;
        }
        self.enqueue_query_locked(
            inner,
            path_idx,
            Arc::clone(slot_arc),
            &payload,
            pn,
            false,
            probe,
            !verified,
            !has_data_frame,
            class,
            now,
            timeout,
            udp_out,
        );

        if dup {
            let mut p2_opt = Self::pick_path_locked(inner, now, Some(path_id));
            if p2_opt.is_none_or(|i| !inner.paths[i].verified) {
                p2_opt = Self::pick_path_locked(inner, now, None);
            }
            if let Some(p2_idx) = p2_opt
                && inner.paths[p2_idx].verified
                && Self::live_queries_locked(inner) < self.cfg.max_inflight
            {
                let requeued = handle.state.lock().core.requeue(pn);
                if requeued {
                    self.send_data_locked(inner, slot_arc, p2_idx, now, now_ns, false, udp_out);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_query_locked(
        &self,
        inner: &mut ClientInner,
        path_idx: usize,
        sess: Arc<Mutex<ClientSessionSlot>>,
        payload: &[u8],
        pn: u64,
        hello: bool,
        probe: bool,
        scout: bool,
        poll: bool,
        class: usize,
        now: Instant,
        timeout: Duration,
        udp_out: &mut Vec<(Vec<u8>, SocketAddr)>,
    ) {
        let txn = Self::new_txn_locked(inner);
        let qtype = inner.paths[path_idx].qtype;
        let msg = append_query(txn, payload, &self.zone_wire, qtype, 1232);
        let Ok(end) = skip_name(&msg, HDR_LEN) else {
            return;
        };
        let question = msg[HDR_LEN..end + 4].to_vec();
        let (path_id, seq, addr, tcp_opt) = {
            let p = &mut inner.paths[path_idx];
            let s = p.next_seq;
            p.next_seq += 1;
            p.inflight += 1;
            (p.id, s, p.addr, p.tcp.clone())
        };
        inner.pending.insert(
            txn,
            PendingQuery {
                path_id,
                sess,
                question,
                sent: now,
                deadline: now + timeout,
                pn,
                hello,
                probe,
                expired: false,
                seq,
                scout,
                poll,
                err_rcode: -1,
                err_tc: false,
                class,
            },
        );
        if let Some(tcp) = tcp_opt {
            tcp.send(msg);
        } else {
            udp_out.push((msg, addr));
        }
    }

    fn on_answer(&self, msg: &[u8]) {
        let Ok(ans) = parse_answer(msg) else {
            return;
        };
        let ans_q = &msg[HDR_LEN..ans.question_end];
        let now = Instant::now();
        {
            let mut inner = self.inner.lock();
            let now_ns = now.saturating_duration_since(inner.started_monotonic).as_nanos() as i64;
            let Some(q_check) = inner.pending.get(&ans.txn) else {
                return;
            };
            if !ans_q.eq_ignore_ascii_case(&q_check.question) {
                return;
            }

            if ans.tc || ans.rcode != RCODE_OK || !ans.has_txt {
                if ans.rcode == RCODE_NX_DOMAIN {
                    let (hello, late, question_copy, sess_arc, path_id, probe, class, pn) = {
                        let q = &inner.pending[&ans.txn];
                        (
                            q.hello,
                            q.expired,
                            q.question.clone(),
                            Arc::clone(&q.sess),
                            q.path_id,
                            q.probe,
                            q.class,
                            q.pn,
                        )
                    };
                    if !hello && ans.txt.len() == SIG_LEN {
                        let sig = Signature::from_slice(&ans.txt).ok();
                        let established_handle = {
                            let sl = sess_arc.lock();
                            if sl.established {
                                sl.handle.clone()
                            } else {
                                None
                            }
                        };
                        if let (Some(sig), Some(h)) = (sig, established_handle)
                            && self
                                .server_vk
                                .verify(&unknown_session_msg(&question_copy), &sig)
                                .is_ok()
                        {
                            h.close(
                                ERR_CLOSED,
                                Some("soar: server lost the session".to_string()),
                            );
                            if !late {
                                inner.pending.remove(&ans.txn);
                                self.fail_query_locked(
                                    &mut inner, path_id, probe, class, false, pn, &sess_arc, now,
                                    false,
                                );
                            }
                        }
                    }
                    self.wake.notify_one();
                    return;
                }
                if let Some(q) = inner.pending.get_mut(&ans.txn)
                    && !q.expired
                    && q.err_rcode < 0
                {
                    q.err_tc = ans.tc;
                    q.err_rcode = i16::from(if ans.tc { RCODE_SERV_FAIL } else { ans.rcode });
                }
                self.wake.notify_one();
                return;
            }

            if inner.pending[&ans.txn].hello {
                self.on_hello_locked(&mut inner, ans.txn, &ans.txt, now);
                self.wake.notify_one();
                return;
            }

            let (q_pn, sess_arc, path_id, late, sent_at, seq, poll, probe, class) = {
                let q = &inner.pending[&ans.txn];
                (
                    q.pn,
                    Arc::clone(&q.sess),
                    q.path_id,
                    q.expired,
                    q.sent,
                    q.seq,
                    q.poll,
                    q.probe,
                    q.class,
                )
            };

            let handle_opt = sess_arc.lock().handle.clone();
            let Some(handle) = handle_opt else {
                return;
            };

            let open_res = {
                let st = handle.state.lock();
                handle
                    .open
                    .open_down(&ans.txt, q_pn, |trunc| SessionHandle::decode_trunc_pn(&st.core, trunc))
            };
            let Ok((down_pn, plain)) = open_res else {
                return;
            };
            if plain.len() < 2 {
                return;
            }

            inner.pending.remove(&ans.txn);
            let other_out = inner.pending.values().any(|o| {
                !o.expired && !o.hello && Arc::ptr_eq(&o.sess, &sess_arc)
            });

            let held = Duration::from_millis(u64::from(plain[0]) * 10);
            {
                let mut sl = sess_arc.lock();
                sl.last_auth = now;
                sl.unanswered_since = if other_out { Some(now) } else { None };
                sl.backlog = usize::from(plain[1]);
            }

            {
                let mut st = handle.state.lock();
                let mut reject_all = || false;
                let (_, res) = st.core.receive(down_pn, &plain[2..], now_ns, &mut reject_all);
                let mut ev = match res {
                    Ok(events) => events,
                    Err(msg) => {
                        st.custom_close_reason = Some(msg);
                        let mut c_ev = Vec::new();
                        st.core.close_locked(ERR_CLOSED, 0, &mut c_ev);
                        c_ev
                    }
                };
                if st.core.sent.contains_key(&q_pn) {
                    st.core.acked(q_pn, &mut ev);
                }
                handle.dispatch_events(&mut st, &ev);
            }

            if let Some(p) = inner.paths.iter_mut().find(|p| p.id == path_id) {
                p.max_answered = p.max_answered.max(seq + 1);
                if poll {
                    p.max_poll_answered = p.max_poll_answered.max(seq + 1);
                }
                if !late {
                    p.inflight = p.inflight.saturating_sub(1);
                    if probe {
                        p.probing = false;
                        p.name_len = self.cfg.max_qname;
                    }
                    let rtt = now
                        .saturating_duration_since(sent_at)
                        .saturating_sub(held);
                    p.on_success(now, rtt, self.cfg.max_path_window);
                    p.size_outcome(class, false, now);
                }
            }
        }
        self.wake.notify_one();
    }

    fn on_hello_locked(&self, inner: &mut ClientInner, txn: u16, reply: &[u8], now: Instant) {
        let (sess_arc, path_id, late, sent_at) = {
            let q = &inner.pending[&txn];
            (Arc::clone(&q.sess), q.path_id, q.expired, q.sent)
        };
        let eph_priv = sess_arc.lock().eph_priv;
        let Ok((sid, up_mat, down_mat)) = client_finish(&self.cfg.server_key, &eph_priv, reply)
        else {
            return;
        };
        inner.pending.remove(&txn);
        if !late
            && let Some(p) = inner.paths.iter_mut().find(|p| p.id == path_id)
        {
            p.inflight = p.inflight.saturating_sub(1);
            p.on_success(
                now,
                now.saturating_duration_since(sent_at),
                self.cfg.max_path_window,
            );
        }

        let mut sl = sess_arc.lock();
        if sl.established {
            return;
        }
        let scfg = StreamConfig {
            stream_window: self.cfg.stream_window,
            send_buffer: self.cfg.send_buffer,
            max_streams: self.cfg.max_streams,
        };
        let handle = SessionHandle::new(
            true,
            scfg,
            PacketCipher::from_material(&up_mat),
            PacketCipher::from_material(&down_mat),
            sid,
            Arc::clone(&self.wake),
        );
        sl.handle = Some(handle);
        sl.established = true;
        sl.last_auth = now;
        sl.ready.notify_waiters();
    }
}

#[async_trait]
impl Dialer for Client {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let addr_str = destination.to_string();
        if addr_str.is_empty() || addr_str.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "soar: destination address must be 1..=255 bytes",
            ));
        }
        // Reconstruct temporary Arc facade or call internal helper:
        // Wait — Dialer takes `&self`, so let's make `dial_addr_stream(&self, ...)` work on `&self`!
        self.dial_addr_stream(cancel, &addr_str)
            .await
            .map(|s| Box::new(s) as BoxStream)
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP is not supported by soar",
        ))
    }
}

impl Client {
    pub async fn dial_addr_stream(
        &self,
        cancel: &CancelToken,
        addr: &str,
    ) -> io::Result<SoarStream> {
        if addr.is_empty() || addr.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "soar: destination address must be 1..=255 bytes",
            ));
        }
        loop {
            let handle = self.ensure_session_ref(cancel).await?;
            let open_res = {
                let mut st = handle.state.lock();
                let mut ev = Vec::new();
                match st.core.open_stream(&mut ev) {
                    Ok(id) => {
                        st.used = true;
                        let mut init = Vec::with_capacity(1 + addr.len());
                        init.push(addr.len() as u8);
                        init.extend_from_slice(addr.as_bytes());
                        st.core.stream_append_initial(id, &init);
                        handle.dispatch_events(&mut st, &ev);
                        Ok(id)
                    }
                    Err(ek) => {
                        let idle = st
                            .custom_close_reason
                            .as_deref()
                            .is_some_and(|s| s == "soar: session idle");
                        Err((ek, idle, st.custom_close_reason.clone()))
                    }
                }
            };
            match open_res {
                Ok(id) => {
                    self.wake.notify_one();
                    return Ok(SoarStream::new(handle, id));
                }
                Err((_, true, _)) => continue,
                Err((254, _, _)) => {
                    return Err(io::Error::other("soar: session max_streams reached"));
                }
                Err((ek, _, reason)) => {
                    return Err(crate::conn::err_kind_to_io(ek, reason.as_deref()));
                }
            }
        }
    }

    async fn ensure_session_ref(&self, cancel: &CancelToken) -> io::Result<Arc<SessionHandle>> {
        let (slot_arc, ready_notify) = {
            let mut inner = self.inner.lock();
            if let Some(existing) = &inner.sess {
                let mut sl = existing.lock();
                if sl.established {
                    sl.retire_if_idle(Instant::now(), self.cfg.session_idle);
                }
                if sl.is_closed() {
                    drop(sl);
                    inner.sess = None;
                }
            }
            let slot_arc = match &inner.sess {
                Some(s) => Arc::clone(s),
                None => {
                    let s = Arc::new(Mutex::new(ClientSessionSlot::new()));
                    inner.sess = Some(Arc::clone(&s));
                    for p in &mut inner.paths {
                        p.last_hello = None;
                    }
                    s
                }
            };
            let ready = Arc::clone(&slot_arc.lock().ready);
            (slot_arc, ready)
        };

        self.wake.notify_one();

        loop {
            let notified = ready_notify.notified();
            {
                let sl = slot_arc.lock();
                if sl.established {
                    if let Some(h) = &sl.handle {
                        return Ok(Arc::clone(h));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "soar: session closed",
                    ));
                }
            }
            if self.cancel.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "soar: client closed",
                ));
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "soar: session handshake cancelled"));
                }
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "soar: client closed"));
                }
                _ = notified => {}
            }
        }
    }
}
