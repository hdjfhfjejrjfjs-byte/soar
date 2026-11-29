package soar

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/include
#include "hiddify_rs.h"
extern uint8_t hiddifySoarAcceptReserve(uintptr_t ctx);
*/
import "C"

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"
)

const (
	initialWindow = 32 << 10
	maxCtrlQueue  = 1024
	maxStreamsCap = maxCtrlQueue / 4
	replayWindow  = 1 << 14
	maxGaps       = 1024
	maxPieces     = 4096

	rsErrNone         = 0
	rsErrStreamReset  = 1
	rsErrUnreachable  = 2
	rsErrClosed       = 3
	rsErrNetClosed    = 4
	rsErrCtrlOverflow = 5
	rsErrPeerClosed   = 6
	rsErrCustom       = 7
)

var (
	ErrStreamReset = errors.New("soar: stream reset by peer")
	// ErrUnreachable is the reset a server sends when it can't reach the stream's destination:
	// its dial failed or was refused (by default only ports 80 and 443 and public addresses are
	// allowed), or the destination was malformed. errors.Is(err, ErrStreamReset) holds for it.
	ErrUnreachable = fmt.Errorf("%w: the server could not reach the destination", ErrStreamReset)
	ErrClosed      = errors.New("soar: closed")
)

// span is the half-open interval [lo, hi), kept for frame wire helpers and tests.
type span struct{ lo, hi uint64 }

// rangeSet is a sorted set of disjoint, non-adjacent spans.
type rangeSet []span

func (s rangeSet) rawPtr() (*C.uint64_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	return (*C.uint64_t)(unsafe.Pointer(&s[0])), C.size_t(len(s))
}

func unpackRangeSet(raw []byte) rangeSet {
	if len(raw) == 0 {
		return nil
	}
	out := make(rangeSet, 0, len(raw)/16)
	for i := 0; i+16 <= len(raw); i += 16 {
		out = append(out, span{binary.NativeEndian.Uint64(raw[i:]), binary.NativeEndian.Uint64(raw[i+8:])})
	}
	return out
}

func (s *rangeSet) add(lo, hi uint64) {
	p, n := s.rawPtr()
	var o C.HiddifyBuf
	C.hiddify_soar_ranges_add(p, n, C.uint64_t(lo), C.uint64_t(hi), &o)
	*s = unpackRangeSet(takeBytes(o))
}

func (s *rangeSet) remove(lo, hi uint64) {
	p, n := s.rawPtr()
	var o C.HiddifyBuf
	C.hiddify_soar_ranges_remove(p, n, C.uint64_t(lo), C.uint64_t(hi), &o)
	*s = unpackRangeSet(takeBytes(o))
}

func (s rangeSet) contains(v uint64) bool {
	p, n := s.rawPtr()
	return C.hiddify_soar_ranges_contains(p, n, C.uint64_t(v)) != 0
}

func (s rangeSet) coveredFrom(v uint64) uint64 {
	p, n := s.rawPtr()
	return uint64(C.hiddify_soar_ranges_covered_from(p, n, C.uint64_t(v)))
}

func (s rangeSet) empty() bool { return len(s) == 0 }

func (s *rangeSet) trimBelow(v uint64) {
	if v > 0 {
		s.remove(0, v)
	}
}

// streamConfig bounds per-stream memory.
type streamConfig struct {
	StreamWindow uint64 // receive window per stream
	SendBuffer   int    // bytes the app may buffer per stream
	MaxStreams   int
}

// ctrl is a retransmittable control frame.
type ctrl struct {
	typ byte
	id  uint64
	val uint64
}

func (c ctrl) appendTo(b []byte) []byte {
	b = append(b, c.typ)
	if c.typ == frClose {
		return appendVarint(b, c.val)
	}
	b = appendVarint(b, c.id)
	return appendVarint(b, c.val)
}

type sentPkt struct {
	pn          uint64
	streamCount int
}

//export hiddifySoarAcceptReserve
func hiddifySoarAcceptReserve(ctx C.uintptr_t) C.uint8_t {
	fn := cgo.Handle(ctx).Value().(func() bool)
	if fn() {
		return 1
	}
	return 0
}

func freeSoarSession(h uintptr) {
	C.hiddify_soar_sess_free(C.uintptr_t(h))
}

func decodePN(largest uint64, have bool, trunc uint16) uint64 {
	return uint64(C.hiddify_soar_decode_pn(C.uint64_t(largest), b2u(have), C.uint16_t(trunc)))
}

func mapStreamErr(kind uint8, custom error) error {
	switch kind {
	case rsErrUnreachable:
		return ErrUnreachable
	case rsErrStreamReset:
		return ErrStreamReset
	case rsErrClosed:
		return ErrClosed
	case rsErrNetClosed:
		return net.ErrClosed
	case rsErrCtrlOverflow:
		return errors.New("soar: control frame queue overflow")
	case rsErrCustom:
		if custom != nil {
			return custom
		}
		return ErrClosed
	default:
		if custom != nil {
			return custom
		}
		return ErrStreamReset
	}
}

func mapSessionCloseErr(kind uint8, code uint64, custom error) error {
	switch kind {
	case rsErrCtrlOverflow:
		return errors.New("soar: control frame queue overflow")
	case rsErrPeerClosed:
		return fmt.Errorf("soar: session closed by peer (code %d)", code)
	case rsErrClosed:
		return ErrClosed
	case rsErrNetClosed:
		return net.ErrClosed
	default:
		if custom != nil {
			return custom
		}
		return ErrClosed
	}
}

type session struct {
	mu     sync.Mutex
	cfg    streamConfig
	client bool
	seal   *packetCipher
	open   *packetCipher
	handle C.uintptr_t

	streams map[uint64]*stream

	closed   bool
	closeErr error
	done     chan struct{}

	wakeFn        func()
	acceptFn      func(*stream) bool
	streamGone    func()
	onLostUnknown func(up uint64)
}

func newSession(client bool, cfg streamConfig, seal, open *packetCipher) *session {
	h := C.hiddify_soar_sess_new(b2u(client), C.uint64_t(cfg.StreamWindow), C.size_t(cfg.SendBuffer), C.size_t(cfg.MaxStreams))
	s := &session{
		cfg:     cfg,
		client:  client,
		seal:    seal,
		open:    open,
		handle:  h,
		streams: make(map[uint64]*stream),
		done:    make(chan struct{}),
	}
	runtime.AddCleanup(s, freeSoarSession, uintptr(h))
	return s
}

func (s *session) wake() {
	if s.wakeFn != nil {
		s.wakeFn()
	}
}

func (s *session) stats() C.CSoarSessionStats {
	var st C.CSoarSessionStats
	C.hiddify_soar_sess_stats(s.handle, &st)
	runtime.KeepAlive(s)
	return st
}

func (s *session) rxData() bool {
	return s.stats().rx_data != 0
}

func (s *session) setRxData(v bool) {
	C.hiddify_soar_sess_set_rx_data(s.handle, b2u(v))
	runtime.KeepAlive(s)
}

func (s *session) allocPN() uint64 {
	pn := uint64(C.hiddify_soar_sess_alloc_pn(s.handle))
	runtime.KeepAlive(s)
	return pn
}

func (s *session) hasSent(pn uint64) bool {
	ok := C.hiddify_soar_sess_has_sent(s.handle, C.uint64_t(pn)) != 0
	runtime.KeepAlive(s)
	return ok
}

func (s *session) decodeTruncPN(trunc uint16) uint64 {
	st := s.stats()
	return decodePN(uint64(st.largest_recv), st.have_recv != 0, trunc)
}

func (s *session) applyEvents(raw []byte, customErr error) {
	if len(raw) < 4 {
		return
	}
	cnt := int(binary.NativeEndian.Uint32(raw[:4]))
	raw = raw[4:]
	for i := 0; i < cnt && len(raw) >= 18; i++ {
		kind := raw[0]
		aux := raw[1]
		v1 := binary.NativeEndian.Uint64(raw[2:10])
		raw = raw[18:]
		switch kind {
		case 1: // StreamCreated
			st := newStreamHandle(s, v1)
			s.streams[v1] = st
			if s.acceptFn != nil {
				s.acceptFn(st)
			}
		case 2: // StreamOpened
			if st := s.streams[v1]; st != nil && !st.openedClosed {
				st.openedClosed = true
				close(st.opened)
			}
		case 3: // StreamReadReady
			if st := s.streams[v1]; st != nil {
				signal(st.readCh)
			}
		case 4: // StreamWriteReady
			if st := s.streams[v1]; st != nil {
				signal(st.writeCh)
			}
		case 5: // StreamKilled
			if st := s.streams[v1]; st != nil {
				st.killLocal()
			}
		case 6: // StreamAborted
			if st := s.streams[v1]; st != nil {
				st.abortLocal(mapStreamErr(aux, customErr))
			}
		case 7: // StreamRemoved
			if _, ok := s.streams[v1]; ok {
				delete(s.streams, v1)
				if !s.client && s.streamGone != nil {
					s.streamGone()
				}
			}
		case 8: // SlotReturn
			if s.streamGone != nil {
				s.streamGone()
			}
		case 9: // LostUnknown
			if s.onLostUnknown != nil {
				s.onLostUnknown(v1)
			}
		case 10: // SessionClosed
			if !s.closed {
				s.closed = true
				s.closeErr = mapSessionCloseErr(aux, v1, customErr)
				close(s.done)
			}
		}
	}
}

func (s *session) queueCtrl(c ctrl) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_sess_queue_ctrl(s.handle, C.uint8_t(c.typ), C.uint64_t(c.id), C.uint64_t(c.val), &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
}

func (s *session) pushCtrlRaw(c ctrl) {
	C.hiddify_soar_sess_push_ctrl_raw(s.handle, C.uint8_t(c.typ), C.uint64_t(c.id), C.uint64_t(c.val))
	runtime.KeepAlive(s)
}

func (s *session) openStream() (*stream, error) {
	if s.closed {
		return nil, s.closeErr
	}
	var id C.uint64_t
	var errKind C.uint8_t
	var oEv C.HiddifyBuf
	rc := C.hiddify_soar_sess_open_stream(s.handle, &id, &errKind, &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
	if rc != 0 {
		if errKind == 254 {
			return nil, errors.New("soar: too many streams")
		}
		if s.closeErr != nil {
			return nil, s.closeErr
		}
		return nil, mapSessionCloseErr(uint8(errKind), 0, nil)
	}
	st := newStreamHandle(s, uint64(id))
	s.streams[uint64(id)] = st
	return st, nil
}

func (s *session) peerStream(id uint64) *stream {
	if st := s.streams[id]; st != nil {
		return st
	}
	var cbCtx C.uintptr_t
	var cb C.CSoarAcceptCb
	if s.acceptFn != nil {
		h := cgo.NewHandle(func() bool { return s.acceptFn(nil) })
		defer h.Delete()
		cbCtx = C.uintptr_t(h)
		cb = C.CSoarAcceptCb(C.hiddifySoarAcceptReserve)
	}
	var oEv C.HiddifyBuf
	ok := C.hiddify_soar_sess_peer_stream(s.handle, C.uint64_t(id), cbCtx, cb, &oEv) != 0
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
	if !ok {
		return nil
	}
	return s.streams[id]
}

func (s *session) maybeRemove(st *stream) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_sess_maybe_remove(s.handle, C.uint64_t(st.id), &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
}

func (s *session) close(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked(err)
}

func (s *session) closeLocked(err error) {
	if s.closed {
		return
	}
	var ek C.uint8_t = rsErrCustom
	if errors.Is(err, ErrClosed) {
		ek = rsErrClosed
	} else if errors.Is(err, net.ErrClosed) {
		ek = rsErrNetClosed
	}
	var oEv C.HiddifyBuf
	C.hiddify_soar_sess_close(s.handle, ek, 0, &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), err)
	if !s.closed {
		s.closed = true
		s.closeErr = err
		close(s.done)
	}
}

func (s *session) receive(pn uint64, frames []byte, now time.Time) (bool, error) {
	fp, fl := bp(frames)
	var cbCtx C.uintptr_t
	var cb C.CSoarAcceptCb
	if s.acceptFn != nil {
		h := cgo.NewHandle(func() bool { return s.acceptFn(nil) })
		defer h.Delete()
		cbCtx = C.uintptr_t(h)
		cb = C.CSoarAcceptCb(C.hiddifySoarAcceptReserve)
	}
	var fresh C.uint8_t
	var oEv, oErr C.HiddifyBuf
	rc := C.hiddify_soar_sess_receive(
		s.handle,
		C.uint64_t(pn),
		fp,
		fl,
		C.int64_t(now.UnixNano()),
		cbCtx,
		cb,
		&fresh,
		&oEv,
		&oErr,
	)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
	if rc != 0 {
		msg := string(takeBytes(oErr))
		if msg == "soar: malformed frame" {
			return fresh != 0, errFrame
		}
		return fresh != 0, errors.New(msg)
	}
	return fresh != 0, nil
}

func (s *session) ackedPN(pn uint64) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_sess_acked(s.handle, C.uint64_t(pn), &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
}

func (s *session) dataInFlight() bool {
	v := C.hiddify_soar_sess_data_in_flight(s.handle) != 0
	runtime.KeepAlive(s)
	return v
}

func (s *session) declareLost(pn uint64) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_sess_declare_lost(s.handle, C.uint64_t(pn), 0, &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
}

func (s *session) declareLostAndReport(pn uint64) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_sess_declare_lost(s.handle, C.uint64_t(pn), 1, &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
}

func (s *session) declareLostBefore(now time.Time, timeout time.Duration) int {
	var oEv C.HiddifyBuf
	n := int(C.hiddify_soar_sess_declare_lost_before(s.handle, C.int64_t(now.UnixNano()), C.int64_t(timeout.Nanoseconds()), &oEv))
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), nil)
	return n
}

func (s *session) requeue(p *sentPkt) bool {
	if p == nil {
		return false
	}
	ok := C.hiddify_soar_sess_requeue(s.handle, C.uint64_t(p.pn)) != 0
	runtime.KeepAlive(s)
	return ok
}

func (s *session) hasData() bool {
	v := C.hiddify_soar_sess_has_data(s.handle) != 0
	runtime.KeepAlive(s)
	return v
}

func (s *session) pendingBytes() int {
	n := int(C.hiddify_soar_sess_pending_bytes(s.handle))
	runtime.KeepAlive(s)
	return n
}

func (s *session) build(prefix []byte, budget int, now time.Time, replyTo uint64) (pn uint64, out []byte, data bool, pkt *sentPkt) {
	pp, pl := bp(prefix)
	var res C.CSoarBuildOut
	C.hiddify_soar_sess_build(s.handle, pp, pl, C.size_t(budget), C.int64_t(now.UnixNano()), C.uint64_t(replyTo), &res)
	runtime.KeepAlive(s)
	out = takeBytes(res.bytes)
	pn = uint64(res.pn)
	data = res.data != 0
	if res.has_pkt != 0 {
		pkt = &sentPkt{pn: pn, streamCount: int(res.stream_count)}
	}
	return pn, out, data, pkt
}

// --- stream ---

type stream struct {
	id uint64
	s  *session

	reset    bool
	resetErr error

	readCh, writeCh chan struct{}
	dead            chan struct{}
	deadClosed      bool
	aborted         chan struct{}
	opened          chan struct{}
	openedClosed    bool
	rdl, wdl        deadline
}

func newStreamHandle(s *session, id uint64) *stream {
	return &stream{
		id:      id,
		s:       s,
		readCh:  make(chan struct{}, 1),
		writeCh: make(chan struct{}, 1),
		dead:    make(chan struct{}),
		aborted: make(chan struct{}),
		opened:  make(chan struct{}),
	}
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (st *stream) abortLocal(err error) {
	if !st.reset {
		close(st.aborted)
	}
	st.reset, st.resetErr = true, err
	st.killLocal()
}

func (st *stream) killLocal() {
	if !st.deadClosed {
		st.deadClosed = true
		close(st.dead)
	}
	signal(st.readCh)
	signal(st.writeCh)
}

func (st *stream) appendInitial(data []byte) {
	p, l := bp(data)
	C.hiddify_soar_stream_append_initial(st.s.handle, C.uint64_t(st.id), p, l)
	runtime.KeepAlive(st.s)
}

func (st *stream) setServing(serving bool) {
	C.hiddify_soar_stream_set_serving(st.s.handle, C.uint64_t(st.id), b2u(serving))
	runtime.KeepAlive(st.s)
}

func (st *stream) abort(err error) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_stream_abort(st.s.handle, C.uint64_t(st.id), rsErrCustom, &oEv)
	runtime.KeepAlive(st.s)
	st.s.applyEvents(takeBytes(oEv), err)
	st.abortLocal(err)
}

func (st *stream) isGone() bool {
	if st.reset {
		return true
	}
	v := C.hiddify_soar_stream_is_gone(st.s.handle, C.uint64_t(st.id)) != 0
	runtime.KeepAlive(st.s)
	return v
}

func (st *stream) onAcked(lo, hi uint64, fin bool) {
	var oEv C.HiddifyBuf
	C.hiddify_soar_stream_on_acked(st.s.handle, C.uint64_t(st.id), C.uint64_t(lo), C.uint64_t(hi), b2u(fin), &oEv)
	runtime.KeepAlive(st.s)
	st.s.applyEvents(takeBytes(oEv), nil)
}

func (st *stream) onLost(lo, hi uint64, fin bool) {
	C.hiddify_soar_stream_on_lost(st.s.handle, C.uint64_t(st.id), C.uint64_t(lo), C.uint64_t(hi), b2u(fin))
	runtime.KeepAlive(st.s)
}

func (st *stream) doneSending() bool {
	v := C.hiddify_soar_stream_done_sending(st.s.handle, C.uint64_t(st.id)) != 0
	runtime.KeepAlive(st.s)
	return v
}

func (st *stream) wantsSend() bool {
	v := C.hiddify_soar_stream_wants_send(st.s.handle, C.uint64_t(st.id)) != 0
	runtime.KeepAlive(st.s)
	return v
}

func (st *stream) setFlags(sfin, sfinAcked, rfin, rclosed, saborted int8, rmax uint64) {
	C.hiddify_soar_stream_set_flags(st.s.handle, C.uint64_t(st.id), C.int8_t(sfin), C.int8_t(sfinAcked), C.int8_t(rfin), C.int8_t(rclosed), C.int8_t(saborted), C.uint64_t(rmax))
	runtime.KeepAlive(st.s)
}

func (st *stream) onData(off uint64, data []byte, fin bool) error {
	dp, dl := bp(data)
	var oEv, oErr C.HiddifyBuf
	rc := C.hiddify_soar_stream_on_data(st.s.handle, C.uint64_t(st.id), C.uint64_t(off), dp, dl, b2u(fin), &oEv, &oErr)
	runtime.KeepAlive(st.s)
	st.s.applyEvents(takeBytes(oEv), nil)
	if rc != 0 {
		return errors.New(string(takeBytes(oErr)))
	}
	return nil
}

func (st *stream) debugState() (rfin, reset bool, oooBytes, oooPieces, rgotLen int, rbuf []byte) {
	var cRfin, cReset C.uint8_t
	var cOooB, cOooP, cRgot C.size_t
	var cRbuf C.HiddifyBuf
	if C.hiddify_soar_stream_debug(st.s.handle, C.uint64_t(st.id), &cRfin, &cReset, &cOooB, &cOooP, &cRgot, &cRbuf) != 0 {
		rfin = cRfin != 0
		reset = cReset != 0
		oooBytes = int(cOooB)
		oooPieces = int(cOooP)
		rgotLen = int(cRgot)
		rbuf = takeBytes(cRbuf)
	}
	runtime.KeepAlive(st.s)
	return
}

// --- Conn & deadline ---

func (c *Conn) waitOpened(ctx context.Context) error {
	st := c.st
	select {
	case <-st.opened:
		return nil
	case <-st.aborted:
		st.s.mu.Lock()
		err := st.resetErr
		st.s.mu.Unlock()
		return err
	case <-st.s.done:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

type Conn struct {
	st     *stream
	local  net.Addr
	remote net.Addr
}

func (c *Conn) Read(p []byte) (int, error) {
	st, s := c.st, c.st.s
	for {
		if st.rdl.expired() {
			return 0, os.ErrDeadlineExceeded
		}
		s.mu.Lock()
		var out C.CSoarReadOut
		C.hiddify_soar_stream_read(s.handle, C.uint64_t(st.id), C.size_t(len(p)), &out)
		runtime.KeepAlive(s)
		data := takeBytes(out.data)
		s.applyEvents(takeBytes(out.events), nil)
		switch out.status {
		case 0:
			n := copy(p, data)
			if out.wake_read != 0 {
				signal(st.readCh)
			}
			grant := out.grant != 0
			s.mu.Unlock()
			if grant {
				s.wake()
			}
			return n, nil
		case 1:
			if out.wake_read != 0 {
				signal(st.readCh)
			}
			s.mu.Unlock()
			return 0, io.EOF
		case 2:
			err := st.resetErr
			if err == nil {
				err = mapStreamErr(uint8(out.err_kind), nil)
			}
			s.mu.Unlock()
			return 0, err
		case 3:
			if st.reset && st.resetErr != nil {
				err := st.resetErr
				s.mu.Unlock()
				return 0, err
			}
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		s.mu.Unlock()
		if err := st.rdl.wait(st.readCh, s.done, st.dead); err != nil {
			return 0, err
		}
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	st, s := c.st, c.st.s
	written := 0
	for written < len(p) {
		if st.wdl.expired() {
			return written, os.ErrDeadlineExceeded
		}
		s.mu.Lock()
		dp, dl := bp(p[written:])
		var out C.CSoarWriteOut
		C.hiddify_soar_stream_write(s.handle, C.uint64_t(st.id), dp, dl, &out)
		runtime.KeepAlive(s)
		switch out.status {
		case 0:
			written += int(out.written)
			if out.wake_write != 0 {
				signal(st.writeCh)
			}
			s.mu.Unlock()
			s.wake()
			continue
		case 2:
			err := st.resetErr
			if err == nil {
				err = mapStreamErr(uint8(out.err_kind), nil)
			}
			s.mu.Unlock()
			return written, err
		case 3:
			if st.reset && st.resetErr != nil {
				err := st.resetErr
				s.mu.Unlock()
				return written, err
			}
			s.mu.Unlock()
			return written, net.ErrClosed
		}
		s.mu.Unlock()
		if err := st.wdl.wait(st.writeCh, s.done, st.dead); err != nil {
			return written, err
		}
	}
	return written, nil
}

func (c *Conn) CloseWrite() error {
	s := c.st.s
	s.mu.Lock()
	C.hiddify_soar_stream_close_write(s.handle, C.uint64_t(c.st.id))
	runtime.KeepAlive(s)
	s.mu.Unlock()
	s.wake()
	return nil
}

func (c *Conn) Close() error {
	st, s := c.st, c.st.s
	s.mu.Lock()
	var oEv C.HiddifyBuf
	C.hiddify_soar_stream_close(s.handle, C.uint64_t(st.id), &oEv)
	runtime.KeepAlive(s)
	s.applyEvents(takeBytes(oEv), net.ErrClosed)
	st.killLocal()
	s.mu.Unlock()
	s.wake()
	return nil
}

func (c *Conn) LocalAddr() net.Addr  { return c.local }
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

func (c *Conn) SetDeadline(t time.Time) error {
	c.st.rdl.set(t)
	c.st.wdl.set(t)
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.st.rdl.set(t)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.st.wdl.set(t)
	return nil
}

type deadline struct {
	mu      sync.Mutex
	t       time.Time
	changed chan struct{}
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	d.t = t
	if d.changed != nil {
		close(d.changed)
	}
	d.changed = make(chan struct{})
	d.mu.Unlock()
}

func (d *deadline) expired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.t.IsZero() && !time.Now().Before(d.t)
}

func (d *deadline) wait(ch, done, dead <-chan struct{}) error {
	d.mu.Lock()
	t := d.t
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	changed := d.changed
	d.mu.Unlock()
	var timeout <-chan time.Time
	if !t.IsZero() {
		dur := time.Until(t)
		if dur <= 0 {
			return os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(dur)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-ch:
		return nil
	case <-dead:
		return nil
	case <-changed:
		return nil
	case <-done:
		return ErrClosed
	case <-timeout:
		return os.ErrDeadlineExceeded
	}
}
