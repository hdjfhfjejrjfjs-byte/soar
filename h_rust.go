package soar

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"unsafe"
)

// The DNS wire codec, the truncated-tag ChaCha20-Poly1305 packet protection, the signed handshake
// and the frame codec run in Rust (libhiddify_rs, crate hiddify-dns-tunnel, module soar). The
// wire format is unchanged: testdata/vectors.json still matches byte for byte.

const (
	typeTXT  = 16
	typeAAAA = 28
	// An AAAA record carries an index byte and 15 payload bytes: resolvers may shuffle an RRset
	// and drop duplicate records, so each is numbered (and so unique).
	aaaaChunk   = 15
	aaaaRRLen   = 2 + 10 + 16
	aaaaMaxRecs = 255
	typeOPT     = 41
	classIN     = 1
	hdrLen      = 12
	maxLabel    = 63
	// maxName is the longest presentation-format name (RFC 1035: 255 wire bytes).
	maxName = 253

	rcodeOK       = 0
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeRefused  = 5

	b32 = "abcdefghijklmnopqrstuvwxyz234567"

	typeSOA = 6
)

const (
	tagLen    = 8 // truncated Poly1305 tag: a forgery succeeds with p=2^-64 per attempt
	sampleLen = 12
	minPlain  = sampleLen - tagLen // plaintext floor so header protection has a full sample
	pubLen    = 32
	sigLen    = ed25519.SignatureSize
	// helloReplyLen is serverEph || sid || signature.
	helloReplyLen = pubLen + 2 + sigLen

	sigContext = "soar v1 hello"
	// unknownContext domain-separates the server's signed "no such session" reply.
	unknownContext = "soar v1 unknown session"
	kdfLabel       = "soar v1 "
)

const (
	frPadding   = 0x00
	frPing      = 0x01
	frAck       = 0x02 // ranges of the peer's packet numbers received
	frReset     = 0x03 // stream id, code: abort a stream in both directions
	frMaxStream = 0x04 // stream id, max offset the sender may send to
	frClose     = 0x05 // code: the session is over
	frLost      = 0x06 // client→server: upstream pns whose queries got no usable answer
	frOpened    = 0x07 // server→client: stream id, 0: the stream's destination dial succeeded
	frStream    = 0x08 // 0x08|OFF|LEN|FIN: stream id, [offset], [length], data

	// resetUnreachable is the RESET code a server sends when the destination's dial failed or
	// was refused. Code 0 means the peer stops reading, or had no slot for the stream.
	resetUnreachable = 1

	streamFin = 0x01
	streamLen = 0x02
	streamOff = 0x04

	maxAckRanges  = 16
	maxLostPerPkt = 32
)

// QUIC variable-length integers (RFC 9000 §16): 1, 2, 4 or 8 bytes, length in the top two bits.
const maxVarint = 1<<62 - 1

var (
	errDNS          = errors.New("soar: malformed DNS message")
	errAuth         = errors.New("soar: packet authentication failed")
	errBadSignature = errors.New("soar: server signature verification failed")
	errFrame        = errors.New("soar: malformed frame")
	errShort        = errors.New("soar: short buffer")
	errLowOrder     = errors.New("crypto/ecdh: bad X25519 remote ECDH input: low order point")
)

// soarErr maps the Rust status codes to the package's sentinel errors.
func soarErr(code C.int32_t) error {
	switch code {
	case 1:
		return errShort
	case 2:
		return errDNS
	case 3:
		return errFrame
	case 4:
		return errAuth
	case 5:
		return errBadSignature
	case 6:
		return errLowOrder
	case 7:
		return errors.New("soar: empty zone")
	case 8:
		return errors.New("soar: zone must be printable ASCII")
	case 9:
		return errors.New("soar: bad zone")
	case 10:
		return errors.New("soar: zone too long to carry a handshake")
	}
	return errDNS
}

func takeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func bp(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func b2u(v bool) C.uint8_t {
	if v {
		return 1
	}
	return 0
}

// --- varint ---

func varintLen(v uint64) int {
	return int(C.hiddify_soar_varint_len(C.uint64_t(v)))
}

func appendVarint(b []byte, v uint64) []byte {
	var out [8]byte
	n := C.hiddify_soar_append_varint(C.uint64_t(v), (*C.uint8_t)(unsafe.Pointer(&out[0])))
	return append(b, out[:n]...)
}

// reader consumes a byte slice.
type reader struct {
	b   []byte
	err error
}

func (r *reader) varint() uint64 {
	if r.err != nil {
		return 0
	}
	p, l := bp(r.b)
	var v C.uint64_t
	var used C.size_t
	if rc := C.hiddify_soar_read_varint(p, l, &v, &used); rc != 0 {
		r.err = soarErr(rc)
		return 0
	}
	r.b = r.b[used:]
	return uint64(v)
}

func (r *reader) byte() byte {
	if r.err != nil {
		return 0
	}
	if len(r.b) == 0 {
		r.err = errShort
		return 0
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c
}

func (r *reader) bytes(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if uint64(len(r.b)) < n {
		r.err = errShort
		return nil
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s
}

// --- base32 ---

func b32EncLen(n int) int { return (n*8 + 4) / 5 }

func b32Append(dst, src []byte) []byte {
	p, l := bp(src)
	var o C.HiddifyBuf
	C.hiddify_soar_b32_append(p, l, &o)
	return append(dst, takeBytes(o)...)
}

// b32Decode decodes unpadded base32 case-insensitively: resolvers may randomize case (0x20).
func b32Decode(dst, src []byte) ([]byte, error) {
	p, l := bp(src)
	var o C.HiddifyBuf
	if rc := C.hiddify_soar_b32_decode(p, l, &o); rc != 0 {
		return nil, errDNS
	}
	return append(dst, takeBytes(o)...), nil
}

// --- zone & DNS messages ---

// zone is a tunnel domain in wire form, lower-cased, without the root label.
type zone struct {
	wire []byte // length-prefixed labels
	text string
}

func parseZone(s string) (zone, error) {
	var p *C.uint8_t
	if len(s) > 0 {
		p = (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s)))
	}
	var w, t C.HiddifyBuf
	if rc := C.hiddify_soar_parse_zone(p, C.size_t(len(s)), &w, &t); rc != 0 {
		return zone{}, soarErr(rc)
	}
	return zone{wire: takeBytes(w), text: string(takeBytes(t))}, nil
}

// maxPayload returns how many bytes fit base32-encoded under z in a name of at most nameLen
// presentation characters.
func (z zone) maxPayload(nameLen int) int {
	return int(C.hiddify_soar_zone_max_payload(C.size_t(len(z.text)), C.ptrdiff_t(nameLen)))
}

// appendQuery appends a qtype (TXT or AAAA) query for payload under z.
func appendQuery(b []byte, txn uint16, payload []byte, z zone, qtype uint16, ednsSize uint16) []byte {
	pp, pl := bp(payload)
	zp, zl := bp(z.wire)
	var o C.HiddifyBuf
	C.hiddify_soar_append_query(C.uint16_t(txn), pp, pl, zp, zl, C.uint16_t(qtype), C.uint16_t(ednsSize), &o)
	return append(b, takeBytes(o)...)
}

// query is a parsed incoming query.
type query struct {
	txn      uint16
	rd       bool
	question []byte // QNAME through QCLASS, as received
	qtype    uint16
	payload  []byte // decoded tunnel payload, or nil if the name isn't under the zone
	edns     int    // the sender's UDP payload size; 512 without OPT
	hasOPT   bool
	size     int  // bytes in the query message, for amplification accounting
	inZone   bool // the name is the zone or under it
	apex     bool // the name is the zone itself
}

// parseQuery parses a query and decodes the tunnel payload under z.
func parseQuery(msg []byte, z zone) (*query, error) {
	mp, ml := bp(msg)
	zp, zl := bp(z.wire)
	var r C.CSoarParsedQuery
	if rc := C.hiddify_soar_parse_query(mp, ml, zp, zl, &r); rc != 0 {
		return nil, errDNS
	}
	q := &query{
		txn:      uint16(r.txn),
		rd:       r.rd != 0,
		question: msg[hdrLen:int(r.question_end)],
		qtype:    uint16(r.qtype),
		edns:     int(r.edns),
		hasOPT:   r.has_opt != 0,
		size:     len(msg),
		inZone:   r.in_zone != 0,
		apex:     r.apex != 0,
	}
	payload := takeBytes(r.payload)
	if r.has_payload != 0 {
		if payload == nil {
			payload = []byte{}
		}
		q.payload = payload
	}
	return q, nil
}

// answerOverhead is the size of a TXT answer to q, excluding the RDATA.
func answerOverhead(q *query) int {
	n := hdrLen + len(q.question) + 2 + 2 + 2 + 4 + 2
	if q.hasOPT {
		n += 11
	}
	return n
}

// capacity is how many payload bytes fit in an answer of at most limit bytes to q.
func capacity(q *query, limit int) int {
	return int(C.hiddify_soar_capacity(C.size_t(len(q.question)), C.uint16_t(q.qtype), b2u(q.hasOPT), C.int64_t(limit)))
}

// appendAnswer appends a response to q carrying payload in records of the query's type, or no
// records if payload is nil.
func appendAnswer(b []byte, q *query, rcode byte, payload []byte) []byte {
	qp, ql := bp(q.question)
	pp, pl := bp(payload)
	var o C.HiddifyBuf
	C.hiddify_soar_append_answer(C.uint16_t(q.txn), b2u(q.rd), C.uint16_t(q.qtype), b2u(q.hasOPT), qp, ql,
		C.uint8_t(rcode), b2u(payload != nil), pp, pl, &o)
	return append(b, takeBytes(o)...)
}

// appendNoData answers an in-zone query that isn't tunnel traffic: NOERROR with no records and
// the zone's SOA in the authority section (or the SOA itself, for an SOA query at the apex).
// Resolvers doing QNAME minimisation (RFC 9156) walk down one label at a time; NXDOMAIN or
// REFUSED for those partial names would make them abandon the real query.
func appendNoData(b []byte, q *query, z zone) []byte {
	qp, ql := bp(q.question)
	zp, zl := bp(z.wire)
	var o C.HiddifyBuf
	C.hiddify_soar_append_no_data(C.uint16_t(q.txn), b2u(q.rd), C.uint16_t(q.qtype), b2u(q.apex), b2u(q.hasOPT),
		qp, ql, zp, zl, &o)
	return append(b, takeBytes(o)...)
}

// answer is a parsed response.
type answer struct {
	txn      uint16
	tc       bool
	rcode    int
	question []byte
	txt      []byte // the carried payload (TXT strings, or reassembled AAAA chunks)
	hasTXT   bool   // a carrier record was present
}

func parseAnswer(msg []byte) (*answer, error) {
	mp, ml := bp(msg)
	var r C.CSoarParsedAnswer
	if rc := C.hiddify_soar_parse_answer(mp, ml, &r); rc != 0 {
		return nil, errDNS
	}
	return &answer{
		txn:      uint16(r.txn),
		tc:       r.tc != 0,
		rcode:    int(r.rcode),
		question: msg[hdrLen:int(r.question_end)],
		txt:      takeBytes(r.txt),
		hasTXT:   r.has_txt != 0,
	}, nil
}

func skipName(msg []byte, i int) (int, error) {
	mp, ml := bp(msg)
	var next C.size_t
	if rc := C.hiddify_soar_skip_name(mp, ml, C.size_t(i), &next); rc != 0 {
		return 0, errDNS
	}
	return int(next), nil
}

// --- packet protection ---

// packetCipher seals one direction's packets: ChaCha20-Poly1305 (RFC 8439) with the tag truncated
// to 8 bytes, a per-packet nonce derived from the packet number, and QUIC-style protection of the
// truncated packet number so it doesn't appear as a counter on the wire.
type packetCipher struct {
	key [32]byte
	iv  [12]byte
	hp  [32]byte
}

func (c *packetCipher) nonce(pn uint64) []byte {
	n := make([]byte, 12)
	C.hiddify_soar_cipher_nonce((*C.uint8_t)(unsafe.Pointer(&c.iv[0])), C.uint64_t(pn), (*C.uint8_t)(unsafe.Pointer(&n[0])))
	return n
}

// seal appends the encryption of plain and its tag to dst.
func (c *packetCipher) seal(dst, ad, plain []byte, pn uint64) []byte {
	ap, al := bp(ad)
	pp, pl := bp(plain)
	var o C.HiddifyBuf
	C.hiddify_soar_cipher_seal((*C.uint8_t)(unsafe.Pointer(&c.key[0])), (*C.uint8_t)(unsafe.Pointer(&c.iv[0])),
		ap, al, pp, pl, C.uint64_t(pn), &o)
	return append(dst, takeBytes(o)...)
}

// open authenticates and decrypts ct||tag, returning a new plaintext slice.
func (c *packetCipher) open(ad, sealed []byte, pn uint64) ([]byte, error) {
	ap, al := bp(ad)
	sp, sl := bp(sealed)
	var o C.HiddifyBuf
	if rc := C.hiddify_soar_cipher_open((*C.uint8_t)(unsafe.Pointer(&c.key[0])), (*C.uint8_t)(unsafe.Pointer(&c.iv[0])),
		ap, al, sp, sl, C.uint64_t(pn), &o); rc != 0 {
		return nil, errAuth
	}
	plain := takeBytes(o)
	if plain == nil {
		plain = []byte{}
	}
	return plain, nil
}

// mask returns the 2-byte packet-number mask for a ciphertext sample.
func (c *packetCipher) mask(sample []byte) [2]byte {
	sample = sample[:sampleLen]
	var m [2]byte
	C.hiddify_soar_cipher_mask((*C.uint8_t)(unsafe.Pointer(&c.hp[0])), (*C.uint8_t)(unsafe.Pointer(&sample[0])),
		C.size_t(len(sample)), (*C.uint8_t)(unsafe.Pointer(&m[0])))
	return m
}

// downAD is a downstream packet's associated data: its truncated packet number on the wire, and,
// implicitly, the upstream packet number of the query it answers, so a valid answer can't be
// replayed onto another query (which would falsely acknowledge that query's data).
func downAD(trunc [2]byte, upPN uint64) []byte {
	return binary.BigEndian.AppendUint64(trunc[:], upPN)
}

// sealUp builds an upstream packet: the session id, the protected truncated packet number, and
// the sealed plaintext. The associated data is the session id and the truncated packet number
// unmasked; on the wire the packet number is masked.
func (c *packetCipher) sealUp(sid uint16, pn uint64, plain []byte) []byte {
	_ = make([]byte, len(plain)+tagLen)[:sampleLen] // the sample must be there, as before
	pp, pl := bp(plain)
	var o C.HiddifyBuf
	C.hiddify_soar_cipher_seal_up((*C.uint8_t)(unsafe.Pointer(&c.key[0])), (*C.uint8_t)(unsafe.Pointer(&c.iv[0])),
		(*C.uint8_t)(unsafe.Pointer(&c.hp[0])), C.uint16_t(sid), C.uint64_t(pn), pp, pl, &o)
	return takeBytes(o)
}

// openUp authenticates the upstream packet p, expanding its truncated packet number with decode.
func (c *packetCipher) openUp(p []byte, decode func(uint16) uint64) (pn uint64, plain []byte, err error) {
	if len(p) < 4+sampleLen {
		return 0, nil, errAuth
	}
	sealed := p[4:]
	m := c.mask(sealed)
	hdr := [4]byte{p[0], p[1], p[2] ^ m[0], p[3] ^ m[1]}
	pn = decode(binary.BigEndian.Uint16(hdr[2:]))
	plain, err = c.open(hdr[:], sealed, pn)
	return pn, plain, err
}

// sealDown builds a downstream packet answering the query that carried upstream packet upPN: the
// protected truncated packet number, then the sealed plaintext.
func (c *packetCipher) sealDown(pn, upPN uint64, plain []byte) []byte {
	_ = make([]byte, len(plain)+tagLen)[:sampleLen] // the sample must be there, as before
	pp, pl := bp(plain)
	var o C.HiddifyBuf
	C.hiddify_soar_cipher_seal_down((*C.uint8_t)(unsafe.Pointer(&c.key[0])), (*C.uint8_t)(unsafe.Pointer(&c.iv[0])),
		(*C.uint8_t)(unsafe.Pointer(&c.hp[0])), C.uint64_t(pn), C.uint64_t(upPN), pp, pl, &o)
	return takeBytes(o)
}

// openDown authenticates the downstream packet p as the answer to upstream packet upPN.
func (c *packetCipher) openDown(p []byte, upPN uint64, decode func(uint16) uint64) (pn uint64, plain []byte, err error) {
	if len(p) < 2+sampleLen {
		return 0, nil, errAuth
	}
	sealed := p[2:]
	m := c.mask(sealed)
	hdr := [2]byte{p[0] ^ m[0], p[1] ^ m[1]}
	pn = decode(binary.BigEndian.Uint16(hdr[:]))
	plain, err = c.open(downAD(hdr, upPN), sealed, pn)
	return pn, plain, err
}

func ciphersFrom(up, down *[76]byte) (*packetCipher, *packetCipher) {
	u, d := &packetCipher{}, &packetCipher{}
	copy(u.key[:], up[0:32])
	copy(u.iv[:], up[32:44])
	copy(u.hp[:], up[44:76])
	copy(d.key[:], down[0:32])
	copy(d.iv[:], down[32:44])
	copy(d.hp[:], down[44:76])
	return u, d
}

// sessionCiphers derives both directions' ciphers from the ephemeral-ephemeral secret, salted with
// the handshake transcript.
func sessionCiphers(ee, transcript []byte) (up, down *packetCipher, err error) {
	ep, el := bp(ee)
	tp, tl := bp(transcript)
	var u, d [76]byte
	if rc := C.hiddify_soar_session_ciphers(ep, el, tp, tl, (*C.uint8_t)(unsafe.Pointer(&u[0])), (*C.uint8_t)(unsafe.Pointer(&d[0]))); rc != 0 {
		return nil, nil, soarErr(rc)
	}
	up, down = ciphersFrom(&u, &d)
	return up, down, nil
}

// unknownSessionMsg is what the server signs to say a query's session doesn't exist: the
// question, lower-cased since resolvers may randomize case on the way to us. Only ASCII letters
// are folded, so every implementation signs the same bytes whatever the question holds.
func unknownSessionMsg(question []byte) []byte {
	qp, ql := bp(question)
	var o C.HiddifyBuf
	C.hiddify_soar_unknown_session_msg(qp, ql, &o)
	return takeBytes(o)
}

func transcript(clientEph, serverEph []byte, sid uint16) []byte {
	cp, cl := bp(clientEph)
	sp, sl := bp(serverEph)
	var o C.HiddifyBuf
	C.hiddify_soar_transcript(cp, cl, sp, sl, C.uint16_t(sid), &o)
	return takeBytes(o)
}

// serverHello answers a client's ephemeral key: it returns the reply bytes and the session ciphers.
func serverHello(priv ed25519.PrivateKey, clientEph []byte, sid uint16) (reply []byte, up, down *packetCipher, err error) {
	cpub, err := ecdh.X25519().NewPublicKey(clientEph)
	if err != nil {
		return nil, nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	return serverHelloWith(priv, eph, cpub, sid)
}

// serverHelloWith is serverHello with the server's ephemeral key given.
func serverHelloWith(priv ed25519.PrivateKey, eph *ecdh.PrivateKey, cpub *ecdh.PublicKey, sid uint16) (reply []byte, up, down *packetCipher, err error) {
	pp, pl := bp(priv)
	ephPriv := eph.Bytes()
	cp, cl := bp(cpub.Bytes())
	var o C.HiddifyBuf
	var u, d [76]byte
	if rc := C.hiddify_soar_server_hello_with(pp, pl, (*C.uint8_t)(unsafe.Pointer(&ephPriv[0])), cp, cl, C.uint16_t(sid), &o,
		(*C.uint8_t)(unsafe.Pointer(&u[0])), (*C.uint8_t)(unsafe.Pointer(&d[0]))); rc != 0 {
		return nil, nil, nil, soarErr(rc)
	}
	up, down = ciphersFrom(&u, &d)
	return takeBytes(o), up, down, nil
}

// clientFinish verifies the server's hello reply and derives the session.
func clientFinish(pub ed25519.PublicKey, eph *ecdh.PrivateKey, reply []byte) (sid uint16, up, down *packetCipher, err error) {
	if len(reply) < helloReplyLen {
		return 0, nil, nil, errBadSignature
	}
	pp, pl := bp(pub)
	ephPriv := eph.Bytes()
	rp, rl := bp(reply)
	var s C.uint16_t
	var u, d [76]byte
	if rc := C.hiddify_soar_client_finish(pp, pl, (*C.uint8_t)(unsafe.Pointer(&ephPriv[0])), rp, rl, &s,
		(*C.uint8_t)(unsafe.Pointer(&u[0])), (*C.uint8_t)(unsafe.Pointer(&d[0]))); rc != 0 {
		return 0, nil, nil, soarErr(rc)
	}
	up, down = ciphersFrom(&u, &d)
	return uint16(s), up, down, nil
}

// --- frames ---

type frame struct {
	typ    byte
	id     uint64 // stream id (stream, reset, maxStream)
	off    uint64 // stream offset
	data   []byte // stream data
	fin    bool
	val    uint64   // reset/close code, maxStream offset
	ranges rangeSet // ack
	lost   []uint64 // lost
}

// parseFrames calls fn for each frame in b. Stream data aliases b.
func parseFrames(b []byte, fn func(*frame) error) error {
	for len(b) > 0 {
		var step C.CSoarFrameStep
		p, l := bp(b)
		if rc := C.hiddify_soar_parse_one_frame(p, l, &step); rc != 0 {
			return soarErr(rc)
		}
		ranges := takeBytes(step.ranges_packed)
		lost := takeBytes(step.lost_packed)
		if step.is_padding_end != 0 {
			// Padding runs to the end of the packet.
			return nil
		}
		f := frame{
			typ: byte(step.typ),
			id:  uint64(step.id),
			off: uint64(step.off),
			fin: step.fin != 0,
			val: uint64(step.val),
		}
		if f.typ&0xF8 == frStream {
			off := int(step.data_offset)
			f.data = b[off : off+int(step.data_len)]
		}
		if f.typ == frAck {
			f.ranges = make(rangeSet, 0, len(ranges)/16)
			for i := 0; i+16 <= len(ranges); i += 16 {
				f.ranges = append(f.ranges, span{binary.NativeEndian.Uint64(ranges[i:]), binary.NativeEndian.Uint64(ranges[i+8:])})
			}
		}
		for i := 0; i+8 <= len(lost); i += 8 {
			f.lost = append(f.lost, binary.NativeEndian.Uint64(lost[i:]))
		}
		b = b[int(step.consumed):]
		if err := fn(&f); err != nil {
			return err
		}
	}
	return nil
}

// appendAck encodes up to maxAckRanges of the highest spans in rs.
func appendAck(b []byte, rs rangeSet) []byte {
	var p *C.uint64_t
	if len(rs) > 0 {
		p = (*C.uint64_t)(unsafe.Pointer(&rs[0]))
	}
	var o C.HiddifyBuf
	C.hiddify_soar_append_ack(p, C.size_t(len(rs)), &o)
	return append(b, takeBytes(o)...)
}

func ackLen(rs rangeSet) int {
	return len(appendAck(make([]byte, 0, 64), rs))
}

// appendLost encodes pns, which must be sorted descending and distinct.
func appendLost(b []byte, pns []uint64) []byte {
	var p *C.uint64_t
	if len(pns) > 0 {
		p = (*C.uint64_t)(unsafe.Pointer(&pns[0]))
	}
	var o C.HiddifyBuf
	C.hiddify_soar_append_lost(p, C.size_t(len(pns)), &o)
	return append(b, takeBytes(o)...)
}

// streamHeaderLen is the size of a STREAM frame header that carries an explicit length.
func streamHeaderLen(id, off uint64, n int) int {
	return int(C.hiddify_soar_stream_header_len(C.uint64_t(id), C.uint64_t(off), C.size_t(n)))
}

func appendStream(b []byte, id, off uint64, data []byte, fin, last bool) []byte {
	dp, dl := bp(data)
	var o C.HiddifyBuf
	C.hiddify_soar_append_stream(C.uint64_t(id), C.uint64_t(off), dp, dl, b2u(fin), b2u(last), &o)
	return append(b, takeBytes(o)...)
}
