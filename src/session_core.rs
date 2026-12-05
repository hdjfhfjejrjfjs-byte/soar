use std::collections::{BTreeMap, HashMap};

use crate::wire::{
    append_ack, append_lost, append_stream, append_varint, parse_one_frame, stream_header_len,
    varint_len, SoarError, FR_ACK, FR_CLOSE, FR_LOST, FR_MAX_STREAM, FR_OPENED, FR_PADDING,
    FR_PING, FR_RESET, FR_STREAM, MAX_ACK_RANGES, MAX_LOST_PER_PKT, MIN_PLAIN,
};

pub const INITIAL_WINDOW: u64 = 32 << 10;
pub const MAX_CTRL_QUEUE: usize = 1024;
pub const MAX_STREAMS_CAP: usize = MAX_CTRL_QUEUE / 4;
pub const REPLAY_WINDOW: u64 = 1 << 14;
pub const RESET_UNREACHABLE: u64 = 1;
pub const MAX_GAPS: usize = 1024;
pub const MAX_PIECES: usize = 4096;
/// Maximum waiting bytes for a stream to be prioritized as a small handshake/request (`d7c81ce`).
pub const SMALL_SEND: usize = 4 << 10;
/// Large transfers take priority every `BULK_SHARE`-th data packet so they never starve (`d7c81ce`).
pub const BULK_SHARE: usize = 4;

pub const ERR_NONE: u8 = 0;
pub const ERR_STREAM_RESET: u8 = 1;
pub const ERR_UNREACHABLE: u8 = 2;
pub const ERR_CLOSED: u8 = 3;
pub const ERR_NET_CLOSED: u8 = 4;
pub const ERR_CTRL_OVERFLOW: u8 = 5;
pub const ERR_PEER_CLOSED: u8 = 6;
pub const ERR_CUSTOM: u8 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub lo: u64,
    pub hi: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeSet {
    pub spans: Vec<Span>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self { spans: Vec::new() }
    }

    pub fn add(&mut self, mut lo: u64, mut hi: u64) {
        if lo >= hi {
            return;
        }
        let mut i = 0;
        while i < self.spans.len() && self.spans[i].hi < lo {
            i += 1;
        }
        let mut j = i;
        while j < self.spans.len() && self.spans[j].lo <= hi {
            lo = lo.min(self.spans[j].lo);
            hi = hi.max(self.spans[j].hi);
            j += 1;
        }
        if i == j {
            self.spans.insert(i, Span { lo, hi });
        } else {
            self.spans[i] = Span { lo, hi };
            if j > i + 1 {
                self.spans.drain(i + 1..j);
            }
        }
    }

    pub fn remove(&mut self, lo: u64, hi: u64) {
        if lo >= hi || self.spans.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(self.spans.len());
        for r in &self.spans {
            if r.hi <= lo || r.lo >= hi {
                out.push(*r);
                continue;
            }
            if r.lo < lo {
                out.push(Span { lo: r.lo, hi: lo });
            }
            if r.hi > hi {
                out.push(Span { lo: hi, hi: r.hi });
            }
        }
        self.spans = out;
    }

    pub fn contains(&self, v: u64) -> bool {
        for r in &self.spans {
            if v < r.lo {
                return false;
            }
            if v < r.hi {
                return true;
            }
        }
        false
    }

    pub fn covered_from(&self, v: u64) -> u64 {
        for r in &self.spans {
            if r.lo <= v && v < r.hi {
                return r.hi;
            }
        }
        v
    }

    pub fn trim_below(&mut self, v: u64) {
        if v > 0 {
            self.remove(0, v);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn clear(&mut self) {
        self.spans.clear();
    }

    pub fn as_tuples(&self) -> Vec<(u64, u64)> {
        self.spans.iter().map(|s| (s.lo, s.hi)).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ctrl {
    pub typ: u8,
    pub id: u64,
    pub val: u64,
}

impl Ctrl {
    pub fn append_to(&self, b: &mut Vec<u8>) {
        b.push(self.typ);
        if self.typ == FR_CLOSE {
            append_varint(b, self.val);
        } else {
            append_varint(b, self.id);
            append_varint(b, self.val);
        }
    }

    pub fn encoded_len(&self) -> usize {
        if self.typ == FR_CLOSE {
            1 + varint_len(self.val)
        } else {
            1 + varint_len(self.id) + varint_len(self.val)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentRange {
    pub id: u64,
    pub lo: u64,
    pub hi: u64,
    pub fin: bool,
}

#[derive(Clone, Debug)]
pub struct SentPkt {
    pub pn: u64,
    pub at_ns: i64,
    pub streams: Vec<SentRange>,
    pub ctrls: Vec<Ctrl>,
    pub ack: RangeSet,
    pub lost: Vec<u64>,
    pub reply_to: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct StreamConfig {
    pub stream_window: u64,
    pub send_buffer: usize,
    pub max_streams: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    StreamCreated(u64),
    StreamOpened(u64),
    StreamReadReady(u64),
    StreamWriteReady(u64),
    StreamKilled(u64),
    StreamAborted { id: u64, err_kind: u8 },
    StreamRemoved(u64),
    SlotReturn,
    LostUnknown(u64),
    SessionClosed { err_kind: u8, code: u64 },
}

pub struct StreamCore {
    pub id: u64,
    // Send side
    pub sbuf: Vec<u8>,
    pub sbase: u64,
    pub spending: RangeSet,
    pub sacked: RangeSet,
    pub smax: u64,
    pub sfin: bool,
    pub sfin_sent: bool,
    pub sfin_acked: bool,
    pub saborted: bool,
    pub scap: usize,
    // Receive side
    pub rbuf: Vec<u8>,
    pub rread: u64,
    pub rooo: BTreeMap<u64, Vec<u8>>,
    pub rgot: RangeSet,
    pub rfin: bool,
    pub rfin_off: u64,
    pub rhigh: u64,
    pub rwin: u64,
    pub rmax: u64,
    pub rclosed: bool,
    // Lifecycle
    pub reset: bool,
    pub reset_err: u8,
    pub dead_closed: bool,
    pub opened_closed: bool,
    pub serving: bool,
}

impl StreamCore {
    pub fn new(id: u64, cfg: StreamConfig) -> Self {
        Self {
            id,
            sbuf: Vec::new(),
            sbase: 0,
            spending: RangeSet::new(),
            sacked: RangeSet::new(),
            smax: INITIAL_WINDOW,
            sfin: false,
            sfin_sent: false,
            sfin_acked: false,
            saborted: false,
            scap: cfg.send_buffer,
            rbuf: Vec::new(),
            rread: 0,
            rooo: BTreeMap::new(),
            rgot: RangeSet::new(),
            rfin: false,
            rfin_off: 0,
            rhigh: 0,
            rwin: cfg.stream_window,
            rmax: INITIAL_WINDOW,
            rclosed: false,
            reset: false,
            reset_err: ERR_NONE,
            dead_closed: false,
            opened_closed: false,
            serving: false,
        }
    }

    #[inline]
    pub fn rcontig(&self) -> u64 {
        self.rread + self.rbuf.len() as u64
    }

    #[inline]
    pub fn send_end(&self) -> u64 {
        self.sbase + self.sbuf.len() as u64
    }

    pub fn wants_send(&self) -> bool {
        if self.reset || self.saborted {
            return false;
        }
        if let Some(first) = self.spending.spans.first()
            && first.lo < self.smax
        {
            return true;
        }
        self.sfin && !self.sfin_sent && !self.sfin_acked && self.spending.is_empty()
    }

    /// Bytes currently permitted to leave by the peer's stream flow-control window (`d7c81ce`).
    pub fn sendable(&self) -> usize {
        let mut n = 0usize;
        for r in &self.spending.spans {
            if r.lo < self.smax {
                n += (r.hi.min(self.smax) - r.lo) as usize;
            }
        }
        n
    }

    /// Reports whether any byte of this stream has already left (`d7c81ce`).
    pub fn begun(&self) -> bool {
        self.sbase > 0 || self.spending.is_empty() || self.spending.spans[0].lo > 0
    }

    /// Reports a client stream whose app closed its sending side before the peer sent a single byte (`d7c81ce`).
    pub fn abandoned(&self, client: bool) -> bool {
        client && self.sfin && self.rhigh == 0 && !self.rfin && !self.reset
    }

    pub fn done_sending(&self) -> bool {
        self.reset
            || self.saborted
            || (self.sfin && self.sfin_acked && self.sbuf.is_empty() && self.spending.is_empty())
    }

    pub fn done_receiving(&self) -> bool {
        self.reset || self.rclosed || (self.rfin && self.rread == self.rfin_off)
    }

    pub fn on_data(
        &mut self,
        off: u64,
        data: &[u8],
        fin: bool,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), &'static str> {
        let end = off.saturating_add(data.len() as u64);
        if end > self.rmax {
            return Err("soar: peer exceeded stream flow control");
        }
        if self.rfin && end > self.rfin_off {
            return Err("soar: stream data beyond its final size");
        }
        if fin {
            if (self.rfin && self.rfin_off != end) || end < self.rhigh {
                return Err("soar: inconsistent stream FIN");
            }
            self.rfin = true;
            self.rfin_off = end;
        }
        if end > self.rhigh {
            self.rhigh = end;
        }
        if self.rclosed || self.reset {
            events.push(SessionEvent::StreamReadReady(self.id));
            return Ok(());
        }
        let c = self.rcontig();
        if end <= c {
            if fin {
                events.push(SessionEvent::StreamReadReady(self.id));
            }
            return Ok(());
        }
        if off > c {
            let mut novel = RangeSet {
                spans: vec![Span { lo: off, hi: end }],
            };
            for g in &self.rgot.spans {
                novel.remove(g.lo, g.hi);
            }
            for n in &novel.spans {
                let slice_lo = (n.lo - off) as usize;
                let slice_hi = (n.hi - off) as usize;
                self.rooo.insert(n.lo, data[slice_lo..slice_hi].to_vec());
                self.rgot.add(n.lo, n.hi);
            }
            if self.rgot.len() > MAX_GAPS || self.rooo.len() > MAX_PIECES {
                return Err("soar: stream reassembly too fragmented");
            }
            return Ok(());
        }
        let start_idx = (c - off) as usize;
        self.rbuf.extend_from_slice(&data[start_idx..]);
        while !self.rgot.is_empty() && self.rgot.spans[0].lo <= self.rcontig() {
            let mut cur = self.rcontig();
            let g = self.rgot.spans[0];
            let mut o = g.lo;
            while o < g.hi {
                let Some(d) = self.rooo.remove(&o) else {
                    break;
                };
                if d.is_empty() {
                    break;
                }
                let e = o + d.len() as u64;
                if e > cur {
                    let skip = (cur.max(o) - o) as usize;
                    self.rbuf.extend_from_slice(&d[skip..]);
                    cur = e;
                }
                o = e;
            }
            self.rgot.spans.remove(0);
        }
        if !self.rgot.is_empty() {
            let cur = self.rcontig();
            self.rgot.trim_below(cur);
        }
        events.push(SessionEvent::StreamReadReady(self.id));
        Ok(())
    }

    pub fn on_acked(
        &mut self,
        lo: u64,
        hi: u64,
        fin: bool,
        events: &mut Vec<SessionEvent>,
    ) {
        if self.reset || self.saborted {
            return;
        }
        self.sacked.add(lo, hi);
        self.spending.remove(lo, hi);
        let base = self.sacked.covered_from(self.sbase);
        if base > self.sbase {
            let drop_n = (base - self.sbase) as usize;
            if drop_n >= self.sbuf.len() {
                self.sbuf.clear();
            } else {
                self.sbuf.drain(..drop_n);
            }
            self.sbase = base;
            self.sacked.trim_below(base);
            events.push(SessionEvent::StreamWriteReady(self.id));
        }
        if fin {
            self.sfin_acked = true;
        }
    }

    pub fn on_lost(&mut self, lo: u64, hi: u64, fin: bool) {
        if self.reset || self.saborted {
            return;
        }
        let lo = lo.max(self.sbase);
        if lo < hi {
            self.spending.add(lo, hi);
            for a in &self.sacked.spans {
                self.spending.remove(a.lo, a.hi);
            }
        }
        if fin && !self.sfin_acked {
            self.sfin_sent = false;
        }
    }

    pub fn abort(&mut self, err_kind: u8, events: &mut Vec<SessionEvent>) {
        let was_reset = self.reset;
        self.reset = true;
        self.reset_err = err_kind;
        self.sbuf.clear();
        self.spending.clear();
        self.sacked.clear();
        self.rooo.clear();
        self.rgot.clear();
        self.dead_closed = true;
        if !was_reset {
            events.push(SessionEvent::StreamAborted {
                id: self.id,
                err_kind,
            });
        } else {
            events.push(SessionEvent::StreamKilled(self.id));
        }
    }

    pub fn kill(&mut self, events: &mut Vec<SessionEvent>) {
        self.dead_closed = true;
        events.push(SessionEvent::StreamKilled(self.id));
    }
}

pub fn decode_pn(largest: u64, have: bool, trunc: u16) -> u64 {
    let expected = if have { largest + 1 } else { 0 };
    const WIN: u64 = 1 << 16;
    const HWIN: u64 = 1 << 15;
    const MASK: u64 = WIN - 1;
    let cand = (expected & !MASK) | (trunc as u64);
    if cand + HWIN <= expected && cand < (1u64 << 62) - WIN {
        cand + WIN
    } else if cand > expected + HWIN && cand >= WIN {
        cand - WIN
    } else {
        cand
    }
}

pub struct BuildResult {
    pub pn: u64,
    pub bytes: Vec<u8>,
    pub data: bool,
    pub has_pkt: bool,
    pub stream_count: usize,
}

pub struct ReadResult {
    pub data: Vec<u8>,
    /// 0=ok, 1=eof, 2=reset, 3=closed, 4=wait
    pub status: u8,
    pub err_kind: u8,
    pub grant: bool,
    pub wake_read: bool,
    pub events: Vec<SessionEvent>,
}

pub struct WriteResult {
    pub written: usize,
    /// 0=ok, 2=reset, 3=closed, 4=wait
    pub status: u8,
    pub err_kind: u8,
    pub wake_write: bool,
}

pub struct SessionStats {
    pub streams: usize,
    pub sent: usize,
    pub ctrl_q: usize,
    pub lost_q: usize,
    pub to_ack: usize,
    pub largest_recv: u64,
    pub have_recv: bool,
    pub rx_data: bool,
    pub closed: bool,
    pub next_pn: u64,
}

pub struct SessionCore {
    pub cfg: StreamConfig,
    pub client: bool,
    pub next_pn: u64,
    pub sent: HashMap<u64, SentPkt>,
    pub ack_rtt_ns: i64,

    pub recvd: RangeSet,
    pub largest_recv: u64,
    pub have_recv: bool,
    pub to_ack: RangeSet,
    pub lost_q: Vec<u64>,
    pub reply_of: HashMap<u64, u64>,
    pub rx_data: bool,

    pub streams: HashMap<u64, StreamCore>,
    pub peer_next: u64,
    pub peer_gaps: RangeSet,
    pub next_stream_id: u64,
    pub rr: Vec<u64>,
    pub bulk_turn: usize,
    pub ctrl_q: Vec<Ctrl>,

    pub closed: bool,
    pub close_err_kind: u8,
    pub close_code: u64,
}

impl SessionCore {
    pub fn new(client: bool, cfg: StreamConfig) -> Self {
        Self {
            cfg,
            client,
            next_pn: 0,
            sent: HashMap::new(),
            ack_rtt_ns: 0,
            recvd: RangeSet::new(),
            largest_recv: 0,
            have_recv: false,
            to_ack: RangeSet::new(),
            lost_q: Vec::new(),
            reply_of: HashMap::new(),
            rx_data: false,
            streams: HashMap::new(),
            peer_next: 0,
            peer_gaps: RangeSet::new(),
            next_stream_id: 0,
            rr: Vec::new(),
            bulk_turn: 0,
            ctrl_q: Vec::new(),
            closed: false,
            close_err_kind: ERR_NONE,
            close_code: 0,
        }
    }

    pub fn queue_ctrl(&mut self, c: Ctrl, events: &mut Vec<SessionEvent>) {
        if c.typ == FR_MAX_STREAM {
            for q in &mut self.ctrl_q {
                if q.typ == FR_MAX_STREAM && q.id == c.id {
                    if c.val > q.val {
                        q.val = c.val;
                    }
                    return;
                }
            }
        }
        if self.ctrl_q.contains(&c) {
            return;
        }
        if self.ctrl_q.len() >= MAX_CTRL_QUEUE {
            self.close_locked(ERR_CTRL_OVERFLOW, 0, events);
            return;
        }
        self.ctrl_q.push(c);
    }

    pub fn close_locked(&mut self, err_kind: u8, code: u64, events: &mut Vec<SessionEvent>) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.close_err_kind = err_kind;
        self.close_code = code;
        let ids: Vec<u64> = self.streams.keys().copied().collect();
        for id in ids {
            if let Some(mut st) = self.streams.remove(&id) {
                st.abort(err_kind, events);
                events.push(SessionEvent::StreamRemoved(id));
            }
        }
        self.rr.clear();
        events.push(SessionEvent::SessionClosed { err_kind, code });
    }

    pub fn open_stream(&mut self, events: &mut Vec<SessionEvent>) -> Result<u64, u8> {
        if self.closed {
            return Err(self.close_err_kind);
        }
        if self.streams.len() >= self.cfg.max_streams && !self.drop_abandoned(events) {
            return Err(254); // too many streams
        }
        let id = self.next_stream_id;
        self.next_stream_id += 1;
        let mut st = StreamCore::new(id, self.cfg);
        if st.rwin > st.rmax {
            st.rmax = st.rwin;
            self.queue_ctrl(
                Ctrl {
                    typ: FR_MAX_STREAM,
                    id,
                    val: st.rmax,
                },
                events,
            );
        }
        if self.closed {
            return Err(self.close_err_kind);
        }
        self.streams.insert(id, st);
        self.rr.push(id);
        Ok(id)
    }

    pub fn maybe_remove(&mut self, id: u64, events: &mut Vec<SessionEvent>) {
        let should_reset_and_remove = match self.streams.get(&id) {
            Some(st) => {
                if st.serving || !st.done_sending() || !st.done_receiving() {
                    return;
                }
                st.rclosed && !st.rfin && !st.reset
            }
            None => return,
        };
        if should_reset_and_remove {
            self.queue_ctrl(
                Ctrl {
                    typ: FR_RESET,
                    id,
                    val: 0,
                },
                events,
            );
            if !self.streams.contains_key(&id) {
                return;
            }
        }
        self.streams.remove(&id);
        if let Some(pos) = self.rr.iter().position(|&x| x == id) {
            self.rr.remove(pos);
        }
        events.push(SessionEvent::StreamRemoved(id));
    }

    pub fn peer_stream<F>(
        &mut self,
        id: u64,
        accept_reserve: &mut F,
        events: &mut Vec<SessionEvent>,
    ) -> bool
    where
        F: FnMut() -> bool,
    {
        if self.streams.contains_key(&id) {
            return true;
        }
        if self.closed {
            return false;
        }
        if self.client || id >= self.peer_next.saturating_add(self.cfg.max_streams as u64) {
            return false;
        }
        if id < self.peer_next {
            if !self.peer_gaps.contains(id) {
                return false;
            }
            self.peer_gaps.remove(id, id + 1);
        } else {
            self.peer_gaps.add(self.peer_next, id);
            self.peer_next = id + 1;
            let span = (2 * self.cfg.max_streams as u64).min(self.peer_next);
            let floor = self.peer_next - span;
            if floor > 0 {
                self.peer_gaps.trim_below(floor);
            }
        }
        if self.streams.len() >= self.cfg.max_streams {
            self.queue_ctrl(
                Ctrl {
                    typ: FR_RESET,
                    id,
                    val: 0,
                },
                events,
            );
            return false;
        }
        if !accept_reserve() {
            self.queue_ctrl(
                Ctrl {
                    typ: FR_RESET,
                    id,
                    val: 0,
                },
                events,
            );
            return false;
        }
        let mut st = StreamCore::new(id, self.cfg);
        if st.rwin > st.rmax {
            st.rmax = st.rwin;
            self.queue_ctrl(
                Ctrl {
                    typ: FR_MAX_STREAM,
                    id,
                    val: st.rmax,
                },
                events,
            );
        }
        if self.closed {
            events.push(SessionEvent::SlotReturn);
            return false;
        }
        self.streams.insert(id, st);
        self.rr.push(id);
        events.push(SessionEvent::StreamCreated(id));
        true
    }

    pub fn receive<F>(
        &mut self,
        pn: u64,
        frames: &[u8],
        now_ns: i64,
        accept_reserve: &mut F,
    ) -> (bool, Result<Vec<SessionEvent>, String>)
    where
        F: FnMut() -> bool,
    {
        let mut events = Vec::new();
        if self.recvd.contains(pn)
            || (self.have_recv && pn.saturating_add(REPLAY_WINDOW) < self.largest_recv)
        {
            let mut pos = 0usize;
            while pos < frames.len() {
                match parse_one_frame(&frames[pos..]) {
                    Ok(step) => {
                        if step.is_padding_end {
                            break;
                        }
                        pos += step.consumed;
                        if step.typ != FR_ACK && step.typ != FR_LOST && step.typ != FR_PING {
                            self.rx_data = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            return (false, Ok(events));
        }

        self.recvd.add(pn, pn + 1);
        if !self.have_recv || pn > self.largest_recv {
            self.largest_recv = pn;
            self.have_recv = true;
        }
        if self.largest_recv > REPLAY_WINDOW {
            self.recvd.trim_below(self.largest_recv - REPLAY_WINDOW);
        }

        let mut eliciting = false;
        let mut pos = 0usize;
        let mut parse_err: Option<String> = None;

        while pos < frames.len() {
            match parse_one_frame(&frames[pos..]) {
                Ok(step) => {
                    if step.is_padding_end {
                        break;
                    }
                    let frame_slice = &frames[pos..pos + step.consumed];
                    pos += step.consumed;
                    if step.typ != FR_ACK && step.typ != FR_LOST {
                        eliciting = true;
                    }
                    if step.typ != FR_ACK && step.typ != FR_LOST && step.typ != FR_PING {
                        self.rx_data = true;
                    }
                    if step.typ == FR_PING {
                    } else if step.typ == FR_ACK {
                        let mut rs = RangeSet::new();
                        for (lo, hi) in step.ranges {
                            rs.add(lo, hi);
                        }
                        self.on_ack(&rs, now_ns, &mut events);
                    } else if step.typ == FR_LOST {
                        for up in step.lost {
                            if let Some(down) = self.reply_of.remove(&up) {
                                self.declare_lost(down, &mut events);
                            } else {
                                events.push(SessionEvent::LostUnknown(up));
                            }
                        }
                    } else if step.typ == FR_RESET {
                        if let Some(st) = self.streams.get_mut(&step.id) {
                            if st.rfin && st.rcontig() == st.rfin_off {
                                st.sbuf.clear();
                                st.spending.clear();
                                st.sacked.clear();
                                st.sfin = true;
                                st.saborted = true;
                                st.kill(&mut events);
                            } else if self.client && step.val == RESET_UNREACHABLE {
                                st.abort(ERR_UNREACHABLE, &mut events);
                            } else {
                                st.abort(ERR_STREAM_RESET, &mut events);
                            }
                            self.maybe_remove(step.id, &mut events);
                        }
                    } else if step.typ == FR_MAX_STREAM {
                        if self.peer_stream(step.id, accept_reserve, &mut events)
                            && let Some(st) = self.streams.get_mut(&step.id)
                            && step.val > st.smax
                        {
                            st.smax = step.val;
                        }
                    } else if step.typ == FR_OPENED {
                        if self.client
                            && let Some(st) = self.streams.get_mut(&step.id)
                            && !st.opened_closed
                        {
                            st.opened_closed = true;
                            events.push(SessionEvent::StreamOpened(step.id));
                        }
                    } else if step.typ == FR_CLOSE {
                        self.close_locked(ERR_PEER_CLOSED, step.val, &mut events);
                    } else if (step.typ & 0xF8) == FR_STREAM
                        && self.peer_stream(step.id, accept_reserve, &mut events)
                    {
                        let data =
                            &frame_slice[step.data_offset..step.data_offset + step.data_len];
                        let res = match self.streams.get_mut(&step.id) {
                            Some(st) => st.on_data(step.off, data, step.fin, &mut events),
                            None => Ok(()),
                        };
                        if let Err(msg) = res {
                            parse_err = Some(msg.to_string());
                            break;
                        }
                        self.maybe_remove(step.id, &mut events);
                    }
                }
                Err(SoarError::Frame) | Err(_) => {
                    parse_err = Some("soar: malformed frame".to_string());
                    break;
                }
            }
        }

        if self.client && eliciting {
            self.to_ack.add(pn, pn + 1);
            if self.to_ack.len() > MAX_ACK_RANGES {
                let excess = self.to_ack.len() - MAX_ACK_RANGES;
                self.to_ack.spans.drain(..excess);
            }
        }

        match parse_err {
            Some(e) => (true, Err(e)),
            None => (true, Ok(events)),
        }
    }

    pub fn on_ack(&mut self, rs: &RangeSet, now_ns: i64, events: &mut Vec<SessionEvent>) {
        let mut largest = 0u64;
        let mut newly = false;
        let matched: Vec<u64> = self
            .sent
            .keys()
            .copied()
            .filter(|&pn| rs.contains(pn))
            .collect();
        for pn in matched {
            if let Some(p) = self.sent.get(&pn) {
                let sample = now_ns.saturating_sub(p.at_ns);
                if self.ack_rtt_ns == 0 {
                    self.ack_rtt_ns = sample;
                } else {
                    self.ack_rtt_ns = (7 * self.ack_rtt_ns + sample) / 8;
                }
                largest = largest.max(pn);
                newly = true;
            }
            self.acked(pn, events);
        }
        if !newly {
            return;
        }
        let thresh = self.ack_rtt_ns * 9 / 8;
        let to_lose: Vec<u64> = self
            .sent
            .iter()
            .filter(|(pn, p)| **pn < largest && now_ns.saturating_sub(p.at_ns) > thresh)
            .map(|(pn, _)| *pn)
            .collect();
        for pn in to_lose {
            self.declare_lost(pn, events);
        }
    }

    pub fn acked(&mut self, pn: u64, events: &mut Vec<SessionEvent>) {
        let Some(p) = self.sent.remove(&pn) else {
            return;
        };
        if self.reply_of.get(&p.reply_to).copied() == Some(pn) {
            self.reply_of.remove(&p.reply_to);
        }
        for r in &p.streams {
            if let Some(st) = self.streams.get_mut(&r.id) {
                st.on_acked(r.lo, r.hi, r.fin, events);
            }
            self.maybe_remove(r.id, events);
        }
        for a in &p.ack.spans {
            self.to_ack.remove(a.lo, a.hi);
        }
    }

    pub fn data_in_flight(&self) -> bool {
        self.sent
            .values()
            .any(|p| !p.streams.is_empty() || !p.ctrls.is_empty())
    }

    pub fn declare_lost(&mut self, pn: u64, events: &mut Vec<SessionEvent>) {
        let Some(p) = self.sent.remove(&pn) else {
            return;
        };
        if self.reply_of.get(&p.reply_to).copied() == Some(pn) {
            self.reply_of.remove(&p.reply_to);
        }
        for r in &p.streams {
            if let Some(st) = self.streams.get_mut(&r.id) {
                st.on_lost(r.lo, r.hi, r.fin);
            }
        }
        for c in p.ctrls {
            if c.typ == FR_MAX_STREAM {
                let keep = self
                    .streams
                    .get(&c.id)
                    .map(|st| st.rmax == c.val)
                    .unwrap_or(false);
                if !keep {
                    continue;
                }
            }
            self.queue_ctrl(c, events);
        }
        for a in &p.ack.spans {
            if self.recvd.contains(a.lo) {
                self.to_ack.add(a.lo, a.hi);
            }
        }
        self.lost_q.extend_from_slice(&p.lost);
    }

    pub fn declare_lost_before(
        &mut self,
        now_ns: i64,
        loss_timeout_ns: i64,
        events: &mut Vec<SessionEvent>,
    ) -> usize {
        let expired: Vec<u64> = self
            .sent
            .iter()
            .filter(|(_, p)| now_ns.saturating_sub(p.at_ns) > loss_timeout_ns)
            .map(|(pn, _)| *pn)
            .collect();
        let n = expired.len();
        for pn in expired {
            self.declare_lost(pn, events);
        }
        n
    }

    pub fn requeue(&mut self, pn: u64) -> bool {
        let Some(streams) = self.sent.get(&pn).map(|p| p.streams.clone()) else {
            return false;
        };
        let mut any = false;
        for r in streams {
            let Some(st) = self.streams.get_mut(&r.id) else {
                continue;
            };
            if st.reset {
                continue;
            }
            if r.lo < r.hi {
                st.spending.add(r.lo.max(st.sbase), r.hi);
                any = true;
            }
            if r.fin && !st.sfin_acked {
                st.sfin_sent = false;
                any = true;
            }
        }
        any
    }

    pub fn has_data(&self) -> bool {
        if !self.ctrl_q.is_empty() || !self.lost_q.is_empty() {
            return true;
        }
        for &id in &self.rr {
            if let Some(st) = self.streams.get(&id)
                && st.wants_send()
            {
                return true;
            }
        }
        false
    }

    pub fn pending_bytes(&self) -> usize {
        let mut n = 0usize;
        for st in self.streams.values() {
            for r in &st.spending.spans {
                if r.lo < st.smax {
                    n += (r.hi.min(st.smax) - r.lo) as usize;
                }
            }
        }
        n
    }

    /// Resets the oldest abandoned client stream to free a slot when `max_streams` is full (`d7c81ce`).
    pub fn drop_abandoned(&mut self, events: &mut Vec<SessionEvent>) -> bool {
        if !self.client {
            return false;
        }
        let oldest_id = self
            .streams
            .values()
            .filter(|st| st.abandoned(true))
            .map(|st| st.id)
            .min();
        let Some(oldest_id) = oldest_id else {
            return false;
        };
        self.queue_ctrl(
            Ctrl {
                typ: FR_RESET,
                id: oldest_id,
                val: 0,
            },
            events,
        );
        if self.closed {
            return false;
        }
        if let Some(st) = self.streams.get_mut(&oldest_id) {
            st.abort(ERR_CLOSED, events);
        }
        self.maybe_remove(oldest_id, events);
        true
    }

    /// Orders send-ready streams so concurrent handshakes do not starve each other (`d7c81ce`):
    /// begun small sends (least-left first) -> unbegun small sends (newest first) ->
    /// bulk transfers round-robin (taking first turn every `BULK_SHARE`-th data packet) ->
    /// abandoned streams last.
    pub fn send_order(&mut self, take: bool) -> Vec<u64> {
        let mut small: Vec<(u64, bool, usize)> = Vec::new();
        let mut bulk: Vec<u64> = Vec::new();
        let mut last: Vec<u64> = Vec::new();
        for &id in &self.rr {
            let Some(st) = self.streams.get(&id) else {
                continue;
            };
            if !st.wants_send() {
                continue;
            }
            if st.abandoned(self.client) {
                last.push(id);
            } else {
                let sendable = st.sendable();
                if sendable <= SMALL_SEND {
                    small.push((id, st.begun(), sendable));
                } else {
                    bulk.push(id);
                }
            }
        }
        small.sort_by(|a, b| {
            let (aid, abegun, asend) = *a;
            let (bid, bbegun, bsend) = *b;
            if abegun != bbegun {
                return if abegun {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                };
            }
            if !abegun {
                return bid.cmp(&aid);
            }
            asend.cmp(&bsend).then_with(|| aid.cmp(&bid))
        });
        last.sort_unstable();
        let small_ids: Vec<u64> = small.into_iter().map(|(id, _, _)| id).collect();
        if !bulk.is_empty() && take {
            self.bulk_turn += 1;
            if !small_ids.is_empty() && self.bulk_turn >= BULK_SHARE {
                self.bulk_turn = 0;
                let mut out = Vec::with_capacity(bulk.len() + small_ids.len() + last.len());
                out.extend_from_slice(&bulk);
                out.extend_from_slice(&small_ids);
                out.extend_from_slice(&last);
                return out;
            }
        }
        if bulk.is_empty() || small_ids.is_empty() {
            self.bulk_turn = 0;
        }
        let mut out = Vec::with_capacity(small_ids.len() + bulk.len() + last.len());
        out.extend_from_slice(&small_ids);
        out.extend_from_slice(&bulk);
        out.extend_from_slice(&last);
        out
    }

    pub fn build(&mut self, prefix: &[u8], budget: usize, now_ns: i64, reply_to: u64) -> BuildResult {
        let mut b = Vec::with_capacity(prefix.len() + budget.max(MIN_PLAIN));
        b.extend_from_slice(prefix);
        let start = prefix.len();
        let pn = self.next_pn;
        self.next_pn += 1;

        let mut pkt = SentPkt {
            pn,
            at_ns: now_ns,
            streams: Vec::new(),
            ctrls: Vec::new(),
            ack: RangeSet::new(),
            lost: Vec::new(),
            reply_to,
        };
        let mut data = false;

        let room = |buf: &Vec<u8>| -> usize { budget.saturating_sub(buf.len() - start) };

        // Control frames first.
        while let Some(&c) = self.ctrl_q.first() {
            if c.encoded_len() > room(&b) {
                break;
            }
            c.append_to(&mut b);
            pkt.ctrls.push(c);
            self.ctrl_q.remove(0);
            data = true;
        }

        // LOST frame.
        if !self.lost_q.is_empty() && room(&b) > 4 {
            self.lost_q.sort_unstable();
            self.lost_q.dedup();
            self.lost_q.reverse();
            let mut n = self.lost_q.len().min(MAX_LOST_PER_PKT);
            while n > 0 {
                let tmp = append_lost(&self.lost_q[..n]);
                if tmp.len() <= room(&b) {
                    b.extend_from_slice(&tmp);
                    pkt.lost.extend_from_slice(&self.lost_q[..n]);
                    self.lost_q.drain(..n);
                    break;
                }
                n -= 1;
            }
        }

        // ACK frame (client only).
        if self.client && !self.to_ack.is_empty() {
            let mut start_idx = 0usize;
            while start_idx < self.to_ack.spans.len() {
                let tuples: Vec<(u64, u64)> = self.to_ack.spans[start_idx..]
                    .iter()
                    .map(|s| (s.lo, s.hi))
                    .collect();
                let tmp = append_ack(&tuples);
                if tmp.len() <= room(&b) {
                    b.extend_from_slice(&tmp);
                    pkt.ack.spans = self.to_ack.spans[start_idx..].to_vec();
                    break;
                }
                start_idx += 1;
            }
        }

        // Stream data, in `send_order`: closest-to-done small sends first (`d7c81ce`).
        let order = self.send_order(room(&b) > 3);
        for id in order {
            if room(&b) <= 3 {
                break;
            }
            let before = pkt.streams.len();
            loop {
                if room(&b) <= 3 {
                    break;
                }
                let Some(st) = self.streams.get_mut(&id) else {
                    break;
                };
                if !st.wants_send() {
                    break;
                }
                if st.spending.is_empty() {
                    let off = st.send_end();
                    if stream_header_len(id, off, 0) > room(&b) {
                        break;
                    }
                    let enc = append_stream(id, off, &[], true, false);
                    b.extend_from_slice(&enc);
                    st.sfin_sent = true;
                    pkt.streams.push(SentRange {
                        id,
                        lo: off,
                        hi: off,
                        fin: true,
                    });
                    data = true;
                    break;
                }
                let r = st.spending.spans[0];
                let mut hi = r.hi.min(st.smax);
                let hdr = stream_header_len(id, r.lo, (hi - r.lo) as usize);
                if hdr >= room(&b) {
                    break;
                }
                hi = hi.min(r.lo + (room(&b) - hdr) as u64);
                let fin = st.sfin && !st.sfin_acked && hi == st.send_end();
                let lo_idx = (r.lo - st.sbase) as usize;
                let hi_idx = (hi - st.sbase) as usize;
                let chunk = &st.sbuf[lo_idx..hi_idx];
                let enc = append_stream(id, r.lo, chunk, fin, false);
                b.extend_from_slice(&enc);
                st.spending.remove(r.lo, hi);
                if fin {
                    st.sfin_sent = true;
                }
                pkt.streams.push(SentRange {
                    id,
                    lo: r.lo,
                    hi,
                    fin,
                });
                data = true;
            }
            if pkt.streams.len() > before
                && let Some(i) = self.rr.iter().position(|&x| x == id)
            {
                self.rr.remove(i);
                self.rr.push(id);
            }
        }

        while b.len() - start < MIN_PLAIN {
            b.push(FR_PADDING);
        }

        let stream_count = pkt.streams.len();
        let has_pkt = data || !pkt.ack.is_empty() || !pkt.lost.is_empty();
        if has_pkt {
            if !self.client {
                self.reply_of.insert(pkt.reply_to, pn);
            }
            self.sent.insert(pn, pkt);
        }

        BuildResult {
            pn,
            bytes: b,
            data,
            has_pkt,
            stream_count,
        }
    }

    pub fn stream_append_initial(&mut self, id: u64, data: &[u8]) {
        if let Some(st) = self.streams.get_mut(&id) {
            st.sbuf.extend_from_slice(data);
            let end = st.sbuf.len() as u64;
            st.spending.add(0, end);
        }
    }

    pub fn stream_read(&mut self, id: u64, max_len: usize) -> ReadResult {
        let mut events = Vec::new();
        let Some(st) = self.streams.get_mut(&id) else {
            return ReadResult {
                data: Vec::new(),
                status: 3,
                err_kind: ERR_NET_CLOSED,
                grant: false,
                wake_read: false,
                events,
            };
        };
        if !st.rbuf.is_empty() {
            let n = max_len.min(st.rbuf.len());
            let data: Vec<u8> = st.rbuf.drain(..n).collect();
            st.rread += n as u64;
            let mut grant = false;
            let mut grant_val = 0u64;
            let limit = st.rread.saturating_add(st.rwin);
            if limit > st.rmax && limit - st.rmax >= st.rwin / 2 && !st.rfin {
                st.rmax = limit;
                grant = true;
                grant_val = limit;
            }
            let wake_read = !st.rbuf.is_empty() || (st.rfin && st.rread == st.rfin_off);
            if grant {
                self.queue_ctrl(
                    Ctrl {
                        typ: FR_MAX_STREAM,
                        id,
                        val: grant_val,
                    },
                    &mut events,
                );
            }
            self.maybe_remove(id, &mut events);
            return ReadResult {
                data,
                status: 0,
                err_kind: ERR_NONE,
                grant,
                wake_read,
                events,
            };
        }
        if st.rfin && st.rread == st.rfin_off {
            self.maybe_remove(id, &mut events);
            return ReadResult {
                data: Vec::new(),
                status: 1,
                err_kind: ERR_NONE,
                grant: false,
                wake_read: true,
                events,
            };
        }
        if st.reset {
            let err_kind = st.reset_err;
            return ReadResult {
                data: Vec::new(),
                status: 2,
                err_kind,
                grant: false,
                wake_read: false,
                events,
            };
        }
        if st.rclosed || st.dead_closed {
            return ReadResult {
                data: Vec::new(),
                status: 3,
                err_kind: ERR_NET_CLOSED,
                grant: false,
                wake_read: false,
                events,
            };
        }
        ReadResult {
            data: Vec::new(),
            status: 4,
            err_kind: ERR_NONE,
            grant: false,
            wake_read: false,
            events,
        }
    }

    pub fn stream_write(&mut self, id: u64, data: &[u8]) -> WriteResult {
        let Some(st) = self.streams.get_mut(&id) else {
            return WriteResult {
                written: 0,
                status: 3,
                err_kind: ERR_NET_CLOSED,
                wake_write: false,
            };
        };
        if st.reset {
            return WriteResult {
                written: 0,
                status: 2,
                err_kind: st.reset_err,
                wake_write: false,
            };
        }
        if st.sfin || st.dead_closed {
            return WriteResult {
                written: 0,
                status: 3,
                err_kind: ERR_NET_CLOSED,
                wake_write: false,
            };
        }
        let room = st.scap.saturating_sub(st.sbuf.len());
        if room > 0 {
            let n = room.min(data.len());
            let start = st.send_end();
            st.sbuf.extend_from_slice(&data[..n]);
            st.spending.add(start, start + n as u64);
            let wake_write = n == data.len() && st.sbuf.len() < st.scap;
            return WriteResult {
                written: n,
                status: 0,
                err_kind: ERR_NONE,
                wake_write,
            };
        }
        WriteResult {
            written: 0,
            status: 4,
            err_kind: ERR_NONE,
            wake_write: false,
        }
    }

    pub fn stream_close_write(&mut self, id: u64) {
        if let Some(st) = self.streams.get_mut(&id) {
            st.sfin = true;
        }
    }

    pub fn stream_close(&mut self, id: u64) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        let mut need_reset = false;
        if let Some(st) = self.streams.get_mut(&id) {
            st.sfin = true;
            if !st.done_receiving() {
                st.rclosed = true;
                st.rbuf.clear();
                st.rooo.clear();
                st.rgot.clear();
                if st.done_sending() {
                    need_reset = true;
                }
            }
        } else {
            return events;
        }
        if need_reset {
            self.queue_ctrl(
                Ctrl {
                    typ: FR_RESET,
                    id,
                    val: 0,
                },
                &mut events,
            );
            if let Some(st) = self.streams.get_mut(&id) {
                st.abort(ERR_NET_CLOSED, &mut events);
            }
        }
        self.maybe_remove(id, &mut events);
        if let Some(st) = self.streams.get_mut(&id) {
            st.kill(&mut events);
        }
        events
    }

    /// Immediately drops unsent bytes, sends `FR_RESET` if needed, and frees the stream slot (`Conn.Abort`, `d7c81ce`).
    pub fn stream_abort(&mut self, id: u64) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        let need_reset_and_abort = match self.streams.get(&id) {
            Some(st) if !st.reset => Some(!(st.done_sending() && st.done_receiving())),
            _ => None,
        };
        if let Some(send_reset) = need_reset_and_abort {
            if send_reset {
                self.queue_ctrl(
                    Ctrl {
                        typ: FR_RESET,
                        id,
                        val: 0,
                    },
                    &mut events,
                );
            }
            if !self.closed {
                if let Some(st) = self.streams.get_mut(&id) {
                    st.abort(ERR_NET_CLOSED, &mut events);
                }
                self.maybe_remove(id, &mut events);
            }
        }
        if let Some(st) = self.streams.get_mut(&id) {
            st.kill(&mut events);
        } else {
            events.push(SessionEvent::StreamKilled(id));
        }
        events
    }

    pub fn stream_set_serving(&mut self, id: u64, serving: bool) {
        if let Some(st) = self.streams.get_mut(&id) {
            st.serving = serving;
        }
    }

    pub fn stats(&self) -> SessionStats {
        SessionStats {
            streams: self.streams.len(),
            sent: self.sent.len(),
            ctrl_q: self.ctrl_q.len(),
            lost_q: self.lost_q.len(),
            to_ack: self.to_ack.len(),
            largest_recv: self.largest_recv,
            have_recv: self.have_recv,
            rx_data: self.rx_data,
            closed: self.closed,
            next_pn: self.next_pn,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rangeset_ops() {
        let mut rs = RangeSet::new();
        rs.add(5, 10);
        rs.add(1, 3);
        rs.add(3, 5);
        assert_eq!(rs.as_tuples(), vec![(1, 10)]);
        assert!(rs.contains(1));
        assert!(rs.contains(9));
        assert!(!rs.contains(10));
        assert_eq!(rs.covered_from(1), 10);
        rs.remove(3, 7);
        assert_eq!(rs.as_tuples(), vec![(1, 3), (7, 10)]);
        rs.trim_below(8);
        assert_eq!(rs.as_tuples(), vec![(8, 10)]);
    }

    #[test]
    fn decode_pn_rfc9000() {
        assert_eq!(decode_pn(0, false, 5), 5);
        assert_eq!(decode_pn(0xFFFE, true, 1), 0x10001);
        assert_eq!(decode_pn(0x10005, true, 0xFFFE), 0xFFFE);
    }

    #[test]
    fn stream_reassembly_overlaps() {
        let cfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        let mut st = StreamCore::new(0, cfg);
        st.rmax = 1 << 16;
        let data: Vec<u8> = (0..5000).map(|i| (i * 31) as u8).collect();
        let pieces = [
            (3000, 5000),
            (1000, 2500),
            (1200, 3200),
            (4000, 4500),
            (2400, 2600),
            (0, 1100),
        ];
        let mut ev = Vec::new();
        for (lo, hi) in pieces {
            st.on_data(lo as u64, &data[lo..hi], hi == 5000, &mut ev)
                .unwrap();
            let held: usize = st.rooo.values().map(|v| v.len()).sum();
            assert!(held <= 5000);
        }
        assert_eq!(st.rbuf, data);
        assert!(st.rooo.is_empty());
        assert!(st.rgot.is_empty());
    }

    #[test]
    fn close_after_data_acked_still_sends_fin() {
        let cfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        let mut c = SessionCore::new(true, cfg);
        let mut s = SessionCore::new(false, cfg);
        let mut ev = Vec::new();
        let id = c.open_stream(&mut ev).unwrap();
        c.stream_append_initial(id, b"\x03a:1request");
        let r1 = c.build(&[], 1000, 100, 0);
        c.acked(r1.pn, &mut ev);
        let mut accept_all = || true;
        let (_, res) = s.receive(r1.pn, &r1.bytes, 100, &mut accept_all);
        res.unwrap();
        c.stream_close(id);
        let r2 = c.build(&[], 1000, 200, 0);
        let (_, res2) = s.receive(r2.pn, &r2.bytes, 200, &mut accept_all);
        res2.unwrap();
        let ss = s.streams.get(&0).unwrap();
        assert!(ss.rfin && !ss.reset);
    }

    #[test]
    fn send_order_prioritizes_small_handshakes_bulk_share_and_drops_abandoned() {
        let cfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 3,
        };
        let mut c = SessionCore::new(true, cfg);
        let mut ev = Vec::new();

        // Stream 0: bulk transfer (> SMALL_SEND)
        let s0 = c.open_stream(&mut ev).unwrap();
        c.stream_append_initial(s0, &vec![b'B'; SMALL_SEND + 500]);

        // Stream 1: unbegun small send (older)
        let s1 = c.open_stream(&mut ev).unwrap();
        c.stream_append_initial(s1, &vec![b'1'; 300]);

        // Stream 2: unbegun small send (newer -> goes ahead of s1!)
        let s2 = c.open_stream(&mut ev).unwrap();
        c.stream_append_initial(s2, &vec![b'2'; 300]);

        // Packet 1 (narrow 60-byte DNS budget): s2 (newest unbegun small) goes first!
        let p1 = c.build(&[], 60, 100, 0);
        assert_eq!(c.sent.get(&p1.pn).unwrap().streams[0].id, s2);

        // Packet 2 & 3: s2 is now `begun`, so s2 stays first until completed, while bulk_turn increments!
        let p2 = c.build(&[], 60, 110, 0);
        assert_eq!(c.sent.get(&p2.pn).unwrap().streams[0].id, s2);
        let p3 = c.build(&[], 60, 120, 0);
        assert_eq!(c.sent.get(&p3.pn).unwrap().streams[0].id, s2);

        // Packet 4 (`BULK_SHARE == 4`): bulk stream s0 gets its guaranteed turn!
        let p4 = c.build(&[], 60, 130, 0);
        assert_eq!(c.sent.get(&p4.pn).unwrap().streams[0].id, s0);

        // Abandon s1 (app closes before any server byte arrives), then open s3 when max_streams=3 is full:
        // `drop_abandoned` evicts s1 so s3 succeeds!
        c.stream_close(s1);
        let s3 = c.open_stream(&mut ev).expect("abandoned stream must yield its slot");
        assert_eq!(s3, 3);
        assert!(!c.streams.contains_key(&s1));

        // `stream_abort` drops unsent bytes immediately and frees the slot.
        c.stream_abort(s3);
        assert!(!c.streams.contains_key(&s3));
    }
}
