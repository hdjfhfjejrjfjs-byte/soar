use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use parking_lot::Mutex;
use sing::{AsyncStream, CancelToken};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use crate::session_core::{
    ERR_CLOSED, ERR_CTRL_OVERFLOW, ERR_NET_CLOSED, ERR_PEER_CLOSED, ERR_STREAM_RESET,
    ERR_UNREACHABLE, SessionCore, SessionEvent, StreamConfig, decode_pn,
};
use crate::wire::{
    SAMPLE_LEN, SoarError, cipher_mask, cipher_open, cipher_seal_down, cipher_seal_up, down_ad,
};

#[derive(Clone, Copy)]
pub struct PacketCipher {
    pub key: [u8; 32],
    pub iv: [u8; 12],
    pub hp: [u8; 32],
}

impl PacketCipher {
    pub fn from_material(raw: &[u8; 76]) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 32];
        key.copy_from_slice(&raw[0..32]);
        iv.copy_from_slice(&raw[32..44]);
        hp.copy_from_slice(&raw[44..76]);
        Self { key, iv, hp }
    }

    pub fn seal_up(&self, sid: u16, pn: u64, plain: &[u8]) -> Vec<u8> {
        cipher_seal_up(&self.key, &self.iv, &self.hp, sid, pn, plain)
    }

    pub fn open_up<F>(&self, pkt: &[u8], decode: F) -> Result<(u64, Vec<u8>), SoarError>
    where
        F: FnOnce(u16) -> u64,
    {
        if pkt.len() < 4 + SAMPLE_LEN {
            return Err(SoarError::Auth);
        }
        let sealed = &pkt[4..];
        let mask = cipher_mask(&self.hp, sealed)?;
        let hdr = [pkt[0], pkt[1], pkt[2] ^ mask[0], pkt[3] ^ mask[1]];
        let trunc = u16::from_be_bytes([hdr[2], hdr[3]]);
        let pn = decode(trunc);
        let plain = cipher_open(&self.key, &self.iv, &hdr, sealed, pn)?;
        Ok((pn, plain))
    }

    pub fn seal_down(&self, pn: u64, up_pn: u64, plain: &[u8]) -> Vec<u8> {
        cipher_seal_down(&self.key, &self.iv, &self.hp, pn, up_pn, plain)
    }

    pub fn open_down<F>(
        &self,
        pkt: &[u8],
        up_pn: u64,
        decode: F,
    ) -> Result<(u64, Vec<u8>), SoarError>
    where
        F: FnOnce(u16) -> u64,
    {
        if pkt.len() < 2 + SAMPLE_LEN {
            return Err(SoarError::Auth);
        }
        let sealed = &pkt[2..];
        let mask = cipher_mask(&self.hp, sealed)?;
        let hdr = [pkt[0] ^ mask[0], pkt[1] ^ mask[1]];
        let trunc = u16::from_be_bytes(hdr);
        let pn = decode(trunc);
        let ad = down_ad(hdr, up_pn);
        let plain = cipher_open(&self.key, &self.iv, &ad, sealed, pn)?;
        Ok((pn, plain))
    }
}

#[derive(Default)]
struct StreamWakers {
    read: Option<Waker>,
    write: Option<Waker>,
    open: Option<Waker>,
    opened: bool,
    aborted: Option<u8>,
    dead: bool,
}

impl StreamWakers {
    fn wake_all(&mut self) {
        if let Some(w) = self.read.take() {
            w.wake();
        }
        if let Some(w) = self.write.take() {
            w.wake();
        }
        if let Some(w) = self.open.take() {
            w.wake();
        }
    }
}

pub struct SharedSessionState {
    pub core: SessionCore,
    wakers: HashMap<u64, StreamWakers>,
    pub used: bool,
    pub custom_close_reason: Option<String>,
}

pub struct SessionHandle {
    pub state: Mutex<SharedSessionState>,
    pub seal: PacketCipher,
    pub open: PacketCipher,
    pub sid: u16,
    pub session_wake: Arc<Notify>,
    pub closed_notify: Notify,
}

impl SessionHandle {
    pub fn new(
        client: bool,
        cfg: StreamConfig,
        seal: PacketCipher,
        open: PacketCipher,
        sid: u16,
        session_wake: Arc<Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SharedSessionState {
                core: SessionCore::new(client, cfg),
                wakers: HashMap::new(),
                used: false,
                custom_close_reason: None,
            }),
            seal,
            open,
            sid,
            session_wake,
            closed_notify: Notify::new(),
        })
    }

    pub fn decode_trunc_pn(core: &SessionCore, trunc: u16) -> u64 {
        decode_pn(core.largest_recv, core.have_recv, trunc)
    }

    pub fn dispatch_events(&self, st: &mut SharedSessionState, events: &[SessionEvent]) {
        let mut session_closed = false;
        for ev in events {
            match *ev {
                SessionEvent::StreamCreated(id) => {
                    st.wakers.entry(id).or_default();
                }
                SessionEvent::StreamOpened(id) => {
                    let entry = st.wakers.entry(id).or_default();
                    entry.opened = true;
                    if let Some(w) = entry.open.take() {
                        w.wake();
                    }
                }
                SessionEvent::StreamReadReady(id) => {
                    if let Some(entry) = st.wakers.get_mut(&id)
                        && let Some(w) = entry.read.take()
                    {
                        w.wake();
                    }
                }
                SessionEvent::StreamWriteReady(id) => {
                    if let Some(entry) = st.wakers.get_mut(&id)
                        && let Some(w) = entry.write.take()
                    {
                        w.wake();
                    }
                }
                SessionEvent::StreamKilled(id) => {
                    let entry = st.wakers.entry(id).or_default();
                    entry.dead = true;
                    entry.wake_all();
                }
                SessionEvent::StreamAborted { id, err_kind } => {
                    let entry = st.wakers.entry(id).or_default();
                    entry.aborted = Some(err_kind);
                    entry.dead = true;
                    entry.wake_all();
                }
                SessionEvent::StreamRemoved(id) => {
                    if let Some(mut entry) = st.wakers.remove(&id) {
                        entry.wake_all();
                    }
                }
                SessionEvent::SessionClosed { .. } => {
                    session_closed = true;
                    for entry in st.wakers.values_mut() {
                        entry.dead = true;
                        entry.wake_all();
                    }
                }
                SessionEvent::SlotReturn | SessionEvent::LostUnknown(_) => {}
            }
        }
        if session_closed {
            self.closed_notify.notify_waiters();
        }
    }

    pub fn close(&self, err_kind: u8, reason: Option<String>) {
        {
            let mut st = self.state.lock();
            if st.custom_close_reason.is_none() {
                st.custom_close_reason = reason;
            }
            let mut events = Vec::new();
            st.core.close_locked(err_kind, 0, &mut events);
            self.dispatch_events(&mut st, &events);
        }
        self.session_wake.notify_one();
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().core.closed
    }
}

pub fn err_kind_to_io(err_kind: u8, custom: Option<&str>) -> io::Error {
    match err_kind {
        ERR_UNREACHABLE => io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "soar: destination unreachable",
        ),
        ERR_STREAM_RESET => io::Error::new(io::ErrorKind::ConnectionReset, "soar: stream reset"),
        ERR_CLOSED | ERR_PEER_CLOSED => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            custom.unwrap_or("soar: session closed"),
        ),
        ERR_CTRL_OVERFLOW => io::Error::other("soar: control queue overflow"),
        ERR_NET_CLOSED => io::Error::new(io::ErrorKind::BrokenPipe, "soar: stream closed"),
        _ => io::Error::other(custom.unwrap_or("soar: stream error")),
    }
}

/// Multiplexed stream over a Soar DNS tunnel session implementing [`AsyncRead`] + [`AsyncWrite`].
pub struct SoarStream {
    session: Arc<SessionHandle>,
    id: u64,
    closed_by_handle: bool,
}

impl SoarStream {
    pub fn new(session: Arc<SessionHandle>, id: u64) -> Self {
        session.state.lock().wakers.entry(id).or_default();
        Self {
            session,
            id,
            closed_by_handle: false,
        }
    }

    pub fn stream_id(&self) -> u64 {
        self.id
    }

    /// Wait until the server confirms it dialed the destination (`FR_OPENED`) or resets the stream.
    pub async fn wait_opened(&self, cancel: &CancelToken) -> io::Result<()> {
        let wait_fut = poll_fn(|cx| {
            let mut st = self.session.state.lock();
            let core_closed = st.core.closed;
            let close_ek = st.core.close_err_kind;
            let reason = st.custom_close_reason.clone();
            if let Some(w) = st.wakers.get_mut(&self.id) {
                if w.opened {
                    return Poll::Ready(Ok(()));
                }
                if let Some(ek) = w.aborted {
                    return Poll::Ready(Err(err_kind_to_io(ek, reason.as_deref())));
                }
                if w.dead || core_closed {
                    return Poll::Ready(Err(err_kind_to_io(close_ek, reason.as_deref())));
                }
                w.open = Some(cx.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(Err(err_kind_to_io(close_ek, reason.as_deref())))
            }
        });

        tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::TimedOut, "soar: wait_opened cancelled")),
            res = wait_fut => res,
        }
    }

    pub fn close_stream(&mut self) {
        if self.closed_by_handle {
            return;
        }
        self.closed_by_handle = true;
        {
            let mut st = self.session.state.lock();
            let events = st.core.stream_close(self.id);
            self.session.dispatch_events(&mut st, &events);
        }
        self.session.session_wake.notify_one();
    }

    /// Aborts both directions immediately, dropping unsent bytes and freeing the stream slot (`Conn.Abort`, `d7c81ce`).
    pub fn abort(&mut self) {
        self.closed_by_handle = true;
        {
            let mut st = self.session.state.lock();
            let events = st.core.stream_abort(self.id);
            self.session.dispatch_events(&mut st, &events);
        }
        self.session.session_wake.notify_one();
    }
}

impl Drop for SoarStream {
    fn drop(&mut self) {
        self.close_stream();
    }
}

impl AsyncRead for SoarStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut notify_tx = false;
        let poll_res = {
            let mut st = self.session.state.lock();
            let rr = st.core.stream_read(self.id, buf.remaining());
            if !rr.events.is_empty() {
                self.session.dispatch_events(&mut st, &rr.events);
            }
            if rr.grant {
                notify_tx = true;
            }
            match rr.status {
                0 => {
                    buf.put_slice(&rr.data);
                    if rr.wake_read {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Ready(Ok(()))
                }
                1 => Poll::Ready(Ok(())),
                2 | 3 => Poll::Ready(Err(err_kind_to_io(
                    rr.err_kind,
                    st.custom_close_reason.as_deref(),
                ))),
                _ => {
                    st.wakers.entry(self.id).or_default().read = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        };
        if notify_tx {
            self.session.session_wake.notify_one();
        }
        poll_res
    }
}

impl AsyncWrite for SoarStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut notify_tx = false;
        let poll_res = {
            let mut st = self.session.state.lock();
            let wr = st.core.stream_write(self.id, data);
            match wr.status {
                0 => {
                    notify_tx = true;
                    if wr.wake_write {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Ready(Ok(wr.written))
                }
                2 | 3 => Poll::Ready(Err(err_kind_to_io(
                    wr.err_kind,
                    st.custom_close_reason.as_deref(),
                ))),
                _ => {
                    st.wakers.entry(self.id).or_default().write = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        };
        if notify_tx {
            self.session.session_wake.notify_one();
        }
        poll_res
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.session_wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut st = self.session.state.lock();
            st.core.stream_close_write(self.id);
        }
        self.session.session_wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for SoarStream {}
