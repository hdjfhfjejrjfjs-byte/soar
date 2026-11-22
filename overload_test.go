package soar

import (
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// meteredResolver forwards queries to server like a recursive resolver of a filtered network:
// names longer than maxName are dropped, at most rate queries a second pass (the rest are
// dropped without an answer, as a rate limit does), and each direction takes delay.
func meteredResolver(t *testing.T, server string, maxName int, rate float64, delay time.Duration) string {
	t.Helper()
	front, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { front.Close() })
	saddr, _ := net.ResolveUDPAddr("udp", server)
	var mu sync.Mutex
	tokens, last := rate/2, time.Now()
	take := func() bool {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		tokens = min(rate/2, tokens+now.Sub(last).Seconds()*rate) // half a second of burst
		last = now
		if tokens < 1 {
			return false
		}
		tokens--
		return true
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := append([]byte(nil), buf[:n]...)
			if end, err := skipName(msg, hdrLen); err != nil || end-hdrLen-2 > maxName || !take() {
				continue
			}
			go func() {
				back, _ := net.ListenPacket("udp", "127.0.0.1:0")
				defer back.Close()
				time.Sleep(delay)
				back.WriteTo(msg, saddr)
				back.SetReadDeadline(time.Now().Add(3 * time.Second))
				rb := make([]byte, 4096)
				if m, _, err := back.ReadFrom(rb); err == nil {
					time.Sleep(delay)
					front.WriteTo(rb[:m], from)
				}
			}()
		}
	}()
	return front.LocalAddr().String()
}

// handshakeOrigin answers like a TLS server: once it has read hello bytes it writes reply bytes
// and closes; a client that has not sent its hello within patience is dropped without an answer.
func handshakeOrigin(t *testing.T, hello, reply int, patience time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(patience))
				if _, err := io.ReadFull(c, make([]byte, hello)); err != nil {
					return
				}
				c.Write(pattern(reply))
			}()
		}
	}()
	return ln.Addr().String()
}

// overloadRun is a phone behind the tunnel: apps apps each keep opening a connection, send a
// hello of hello bytes and wait appTimeout for the reply, again and again for d. It returns how
// many handshakes completed and how many were given up.
func overloadRun(t *testing.T, c *Client, origin string, apps, hello, reply int, appTimeout, d time.Duration) (done, gaveUp int64) {
	t.Helper()
	var ok, failed atomic.Int64
	var errMu sync.Mutex
	errs := map[string]int{}
	note := func(stage string, err error) {
		errMu.Lock()
		errs[stage+": "+err.Error()]++
		errMu.Unlock()
	}
	defer func() {
		for k, v := range errs {
			t.Logf("  %7d x %s", v, k)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	var wg sync.WaitGroup
	for i := range apps {
		wg.Go(func() {
			select { // the apps do not all start in the same instant
			case <-time.After(time.Duration(i) * 50 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			for ctx.Err() == nil {
				func() {
					dialCtx, dialCancel := context.WithTimeout(ctx, appTimeout)
					defer dialCancel()
					conn, err := c.DialContext(dialCtx, "tcp", origin)
					if err != nil {
						if ctx.Err() == nil {
							failed.Add(1)
							note("dial", err)
							time.Sleep(100 * time.Millisecond) // an app does not spin on a refusal
						}
						return
					}
					// As a proxy closes it for an app that gives up: the app's FIN closes the
					// sending side, and the rest follows once the far side has closed too.
					defer func() {
						conn.(*Conn).CloseWrite()
						conn.SetReadDeadline(time.Time{})
						go func() {
							conn.Read(make([]byte, 1)) // the first byte back meets a closed socket
							conn.(*Conn).Abort()
						}()
					}()
					conn.SetDeadline(time.Now().Add(appTimeout))
					_, err = conn.Write(pattern(hello))
					if err == nil {
						if _, err = io.ReadFull(conn, make([]byte, reply)); err == nil {
							ok.Add(1)
							return
						}
					}
					if ctx.Err() == nil {
						failed.Add(1)
						note("io", err)
					}
				}()
			}
		})
	}
	wg.Wait()
	return ok.Load(), failed.Load()
}

// The measurement behind hiddify-app#2634: many connections at once over resolvers that carry
// little. Run with SOAR_OVERLOAD=1; it prints the numbers and asserts nothing.
func TestOverloadMeasure(t *testing.T) {
	if os.Getenv("SOAR_OVERLOAD") == "" {
		t.Skip("set SOAR_OVERLOAD=1")
	}
	for _, apps := range []int{8, 16, 40} {
		srv, pub := startServer(t)
		origin := handshakeOrigin(t, 1700, 3000, 30*time.Second)
		c, err := NewClient(Config{Zone: testZone, ServerKey: pub, Resolvers: []string{
			meteredResolver(t, srv, 101, 30, 60*time.Millisecond),
			meteredResolver(t, srv, 101, 30, 60*time.Millisecond),
		}})
		if err != nil {
			t.Fatal(err)
		}
		done, gaveUp := overloadRun(t, c, origin, apps, 1700, 3000, 10*time.Second, 40*time.Second)
		t.Logf("apps=%d: %d handshakes completed, %d given up, in 40s", apps, done, gaveUp)
		c.Close()
	}
}

// More connections at once than the resolvers carry: the tunnel still finishes about as many as
// it has room for. Sharing the packets round-robin, and still sending the request of every
// connection its app had given up, it finished none (hiddify-app#2634).
func TestManyConnectionsStillComplete(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 25 s")
	}
	srv, pub := startServer(t)
	origin := handshakeOrigin(t, 1700, 3000, 30*time.Second)
	c, err := NewClient(Config{Zone: testZone, ServerKey: pub, Resolvers: []string{
		meteredResolver(t, srv, 101, 30, 60*time.Millisecond),
		meteredResolver(t, srv, 101, 30, 60*time.Millisecond),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// two apps alone finish about 19 in this time; sixteen used to finish none
	done, gaveUp := overloadRun(t, c, origin, 16, 1700, 3000, 10*time.Second, 25*time.Second)
	t.Logf("%d handshakes completed, %d given up", done, gaveUp)
	if done < 6 {
		t.Fatalf("%d handshakes completed with 16 connections at once, want at least 6", done)
	}
}

func orderSession(t *testing.T, maxStreams int) *session {
	t.Helper()
	return newSession(true, streamConfig{StreamWindow: 1 << 16, SendBuffer: 1 << 16, MaxStreams: maxStreams}, nil, nil)
}

// writeTo opens a stream with n bytes waiting to be sent.
func writeTo(t *testing.T, s *session, n int) *stream {
	t.Helper()
	st, err := s.openStream()
	if err != nil {
		t.Fatal(err)
	}
	st.sbuf = append(st.sbuf, make([]byte, n)...)
	st.spending.add(0, uint64(n))
	return st
}

func orderIDs(s *session, take bool) []uint64 {
	var ids []uint64
	for _, st := range s.sendOrder(take) {
		ids = append(ids, st.id)
	}
	return ids
}

func TestSendOrder(t *testing.T) {
	s := orderSession(t, 16)
	s.ctrlQ = nil
	hello0 := writeTo(t, s, 1700) // 0: not begun
	hello1 := writeTo(t, s, 500)  // 1: not begun
	half := writeTo(t, s, 1700)   // 2: begun, 1200 left
	nearly := writeTo(t, s, 1700) // 3: begun, 100 left
	bulkA := writeTo(t, s, 20000) // 4: a transfer
	bulkB := writeTo(t, s, 30000) // 5: a transfer
	gone := writeTo(t, s, 1700)   // 6: its app closed before any answer
	half.spending.remove(0, 500)
	nearly.spending.remove(0, 1600)
	gone.sfin = true
	// begun ones first, least left first; then not begun, newest first; transfers; abandoned
	want := []uint64{nearly.id, half.id, hello1.id, hello0.id, bulkA.id, bulkB.id, gone.id}
	if got := orderIDs(s, false); !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	// while small sends keep waiting, a transfer goes first every bulkShare-th data packet
	var firsts []uint64
	for range 2 * bulkShare {
		firsts = append(firsts, orderIDs(s, true)[0])
	}
	wantFirsts := []uint64{nearly.id, nearly.id, nearly.id, bulkA.id, nearly.id, nearly.id, nearly.id, bulkA.id}
	if !slices.Equal(firsts, wantFirsts) {
		t.Fatalf("first of each packet %v, want %v", firsts, wantFirsts)
	}
	// an answer makes a closed stream an ordinary one: the app sent its request and waits
	gone.rhigh = 1
	if got := orderIDs(s, false); got[len(got)-1] == gone.id {
		t.Fatalf("a half-closed stream with an answer is still served last: %v", got)
	}
}

// A packet goes to one small send until it is done, instead of a slice to each in turn.
func TestBuildFinishesOneStreamBeforeTheNext(t *testing.T) {
	s := orderSession(t, 16)
	s.ctrlQ = nil
	for range 5 {
		writeTo(t, s, 400)
	}
	now := time.Now()
	var served []uint64
	for range 20 { // 40-byte packets, as a 101-character name carries
		_, _, _, pkt := s.build([]byte{0}, 40, now, 0)
		if pkt == nil || len(pkt.streams) == 0 {
			t.Fatalf("packet %+v, want stream data", pkt)
		}
		for _, r := range pkt.streams {
			if len(served) == 0 || served[len(served)-1] != r.id {
				served = append(served, r.id)
			}
		}
	}
	// 20 packets of about 36 bytes: the newest stream whole, then the next one begun
	if !slices.Equal(served, []uint64{4, 3}) {
		t.Fatalf("streams served in turn %v, want 4 to its end, then 3", served)
	}
}

// Transfers alone share the packets in turns, as before.
func TestTransfersTakeTurns(t *testing.T) {
	s := orderSession(t, 16)
	s.ctrlQ = nil
	a, b, c := writeTo(t, s, 20000), writeTo(t, s, 20000), writeTo(t, s, 20000)
	now := time.Now()
	var served []uint64
	for range 6 {
		_, _, _, pkt := s.build([]byte{0}, 40, now, 0)
		served = append(served, pkt.streams[0].id)
	}
	if want := []uint64{a.id, b.id, c.id, a.id, b.id, c.id}; !slices.Equal(served, want) {
		t.Fatalf("transfers served %v, want %v", served, want)
	}
}

func TestAbandonedStreamGivesItsSlotToANewOne(t *testing.T) {
	s := orderSession(t, 2)
	waiting := writeTo(t, s, 1700)
	gone := writeTo(t, s, 1700)
	if _, err := s.openStream(); err == nil {
		t.Fatal("a third stream opened past MaxStreams with both still wanted")
	}
	gone.sfin = true // its app closed before any answer
	s.ctrlQ = nil
	third, err := s.openStream()
	if err != nil {
		t.Fatalf("no room for a new stream beside an abandoned one: %v", err)
	}
	if s.streams[gone.id] != nil || s.streams[waiting.id] == nil || s.streams[third.id] == nil {
		t.Fatalf("streams left %v, want the abandoned one gone", s.streams)
	}
	if !slices.Contains(s.ctrlQ, ctrl{typ: frReset, id: gone.id}) {
		t.Fatalf("the server is not told to drop the abandoned stream: %v", s.ctrlQ)
	}
	if !gone.reset {
		t.Fatal("the abandoned stream's reader and writer are not woken")
	}
}

func TestAbortDropsWhatWasNotSent(t *testing.T) {
	s := orderSession(t, 4)
	st := writeTo(t, s, 1700)
	s.ctrlQ = nil
	conn := &Conn{st: st}
	if err := conn.Abort(); err != nil {
		t.Fatal(err)
	}
	if len(s.streams) != 0 || len(s.rr) != 0 {
		t.Fatalf("stream still open after Abort: %v", s.streams)
	}
	if !slices.Equal(s.ctrlQ, []ctrl{{typ: frReset, id: st.id}}) {
		t.Fatalf("control queue %v, want one RESET", s.ctrlQ)
	}
	if _, _, data, pkt := s.build([]byte{0}, 40, time.Now(), 0); !data || len(pkt.streams) != 0 {
		t.Fatalf("after Abort the next packet still carries stream data: %+v", pkt)
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("Write after Abort succeeded")
	}
	if err := conn.Abort(); err != nil || len(s.ctrlQ) != 0 {
		t.Fatalf("a second Abort: err %v, control queue %v", err, s.ctrlQ)
	}
}
