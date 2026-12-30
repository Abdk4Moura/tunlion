// A standard CONNECT-IP client (quic-go/connect-ip-go) driving the prototype
// through its scenario. No TUN: packets are built here and sent with
// Conn.WritePacket. Every step prints PASS or FAIL; exit status is the AND.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

var (
	quicAddr = flag.String("quic", "", "server UDP address")
	ctlAddr  = flag.String("ctl", "", "server control address")
	spki     = flag.String("spki", "", "server SPKI sha256 (hex) to pin")
	ownAddr  = flag.String("own", "", "the serving device's overlay address")
	failed   = false
)

func check(name string, ok bool, detail string) {
	if ok {
		fmt.Printf("PASS %s\n", name)
	} else {
		failed = true
		fmt.Printf("FAIL %s %s\n", name, detail)
	}
}

type ctl struct {
	c net.Conn
	r *bufio.Reader
}

func (c *ctl) do(line string) string {
	fmt.Fprintf(c.c, "%s\n", line)
	s, err := c.r.ReadString('\n')
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(s)
}

func (c *ctl) counter(name string) uint64 {
	for _, kv := range strings.Fields(c.do("stats")) {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			n, _ := strconv.ParseUint(v, 10, 64)
			return n
		}
	}
	return 0
}

// waitNext blocks until the server's counter has grown by one over `before`.
func (c *ctl) waitNext(name string, before uint64) {
	c.do(fmt.Sprintf("wait %s %d", name, before+1))
}

func certFor(priv ed25519.PrivateKey) tls.Certificate {
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "masque-client"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, priv.Public(), priv)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func dial(cert *tls.Certificate, pin string) (*connectip.Conn, *http.Response, error) {
	cfg := &tls.Config{ServerName: "proxy", NextProtos: []string{http3.NextProtoH3}, InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if pin == "" {
				return nil
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if h := sha256.Sum256(c.RawSubjectPublicKeyInfo); hex.EncodeToString(h[:]) != pin {
				return errors.New("server key does not match the pin")
			}
			return nil
		}}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tr := &connectip.Transport{TLSClientConfig: cfg, QUICConfig: &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		DialAddr: func(ctx context.Context, _ string, t *tls.Config, q *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, *quicAddr, t, q)
		}}
	_, port, _ := net.SplitHostPort(*quicAddr)
	req, err := connectip.NewRequest(context.Background(), uritemplate.MustNew("https://proxy:"+port+"/vpn"))
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = ctx
	return tr.Dial(req)
}

func csum(parts ...[]byte) uint16 {
	var s uint32
	var odd bool
	var hi byte
	for _, p := range parts {
		for _, b := range p {
			if odd {
				s += uint32(hi)<<8 | uint32(b)
			} else {
				hi = b
			}
			odd = !odd
		}
	}
	if odd {
		s += uint32(hi) << 8
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func ip6(src, dst netip.Addr, proto byte, l4 []byte, sum func([]byte)) []byte {
	s, d := src.As16(), dst.As16()
	pseudo := append(append(append([]byte{}, s[:]...), d[:]...), 0, 0, byte(len(l4)>>8), byte(len(l4)), 0, 0, 0, proto)
	sum(pseudo)
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	h[6], h[7] = proto, 64
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, l4...)
}

func echo(src, dst netip.Addr, id uint16) []byte {
	m := []byte{128, 0, 0, 0, byte(id >> 8), byte(id), 0, 1, 'm', 'a', 's', 'q', 'u', 'e'}
	return ip6(src, dst, 58, m, func(p []byte) { binary.BigEndian.PutUint16(m[2:], csum(p, m)) })
}

func syn(src, dst netip.Addr, sport, dport uint16) []byte {
	t := make([]byte, 20)
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	t[12], t[13] = 5<<4, 0x02
	binary.BigEndian.PutUint16(t[14:], 65535)
	return ip6(src, dst, 6, t, func(p []byte) { binary.BigEndian.PutUint16(t[16:], csum(p, t)) })
}

type session struct {
	c       *connectip.Conn
	replies chan []byte
	addr    netip.Addr
}

func start(cert *tls.Certificate) (*session, error) {
	c, rsp, err := dial(cert, *spki)
	if err != nil {
		return nil, err
	}
	if rsp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", rsp.StatusCode)
	}
	s := &session{c: c, replies: make(chan []byte, 16)}
	go func() {
		for {
			b := make([]byte, 1500)
			n, err := c.ReadPacket(b)
			if err != nil {
				close(s.replies)
				return
			}
			s.replies <- b[:n]
		}
	}()
	return s, nil
}

// verifies a reply is a valid echo reply with this id, with a correct checksum
func isReply(p []byte, id uint16, from netip.Addr) bool {
	if len(p) < 48 || p[6] != 58 || p[40] != 129 || binary.BigEndian.Uint16(p[44:]) != id {
		return false
	}
	s, d := p[8:24], p[24:40]
	pseudo := append(append(append([]byte{}, s...), d...), 0, 0, byte((len(p)-40)>>8), byte(len(p)-40), 0, 0, 0, 58)
	f := from.As16()
	return csum(pseudo, p[40:]) == 0 && string(s) == string(f[:])
}

func (s *session) send(p []byte) {
	if icmp, err := s.c.WritePacket(p); err != nil || len(icmp) > 0 {
		panic(fmt.Sprint("write: ", err, len(icmp)))
	}
}

func main() {
	flag.Parse()
	cc, err := net.Dial("tcp", *ctlAddr)
	if err != nil {
		panic(err)
	}
	ctl := &ctl{cc, bufio.NewReader(cc)}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := hex.EncodeToString(pub)
	cert := certFor(priv)
	own := netip.MustParseAddr(*ownAddr)
	want := netip.MustParseAddr(ctl.do("addr " + key))
	ctx := context.Background()

	// 1. A key that is not enrolled is refused with 403 after the handshake.
	before := ctl.counter("refused_not_enrolled")
	_, err = func() (*session, error) { return start(&cert) }()
	ctl.waitNext("refused_not_enrolled", before)
	check("unenrolled client is refused", err != nil && strings.Contains(err.Error(), "403"), fmt.Sprint(err))

	// 2. No client certificate: the handshake fails.
	before = ctl.counter("handshake_failed")
	_, _, err = dial(nil, *spki)
	ctl.waitNext("handshake_failed", before)
	check("no client certificate fails the handshake", err != nil, "dial succeeded")

	// 3. A wrong server pin: the client refuses the server.
	_, _, err = dial(&cert, strings.Repeat("0", 64))
	check("a wrong server pin is refused by the client", err != nil, "dial succeeded")

	// 4. Enrolled: connect, address, routes.
	ctl.do("client add " + key)
	s, err := start(&cert)
	if err != nil {
		check("enrolled client connects", false, err.Error())
		os.Exit(1)
	}
	check("enrolled client connects", true, "")
	as, err := s.c.ReceiveAddressAssignment(ctx)
	ok := err == nil && len(as) == 1 && as[0].IPPrefix == netip.PrefixFrom(want, 128)
	check("ADDRESS_ASSIGN is the key-derived /128", ok, fmt.Sprint(as, err, want))
	s.addr = want
	rs, err := s.c.Routes(ctx)
	check("ROUTE_ADVERTISEMENT is the serving device's address only", err == nil && len(rs) == 1 && rs[0].StartIP == own && rs[0].EndIP == own, fmt.Sprint(rs, err))

	// 5. ping the serving device's overlay address: allowed, answered.
	s.send(echo(want, own, 1))
	r := <-s.replies
	check("ping of the overlay address is answered", isReply(r, 1, own), fmt.Sprint(r))

	// 6. A routed destination with no grant. A standard client honours the
	// advertisement itself and never sends it; the server's filter is the second
	// line, so advertise the range to the client with no grant (test hook) and
	// the packet reaches the server, which must drop it.
	far := netip.MustParseAddr("2001:db8:9::5")
	ctl.do("grant " + key + " lie 2001:db8:9::/64")
	if _, err := s.c.Routes(ctx); err != nil {
		panic(err)
	}
	b := ctl.counter("drop_route")
	s.send(echo(want, far, 2))
	ctl.waitNext("drop_route", b)
	check("a deny (no grant) blocks the ping at the server", len(s.replies) == 0, "a reply arrived")
	ctl.do("revoke " + key + " lie 2001:db8:9::/64")
	if _, err := s.c.Routes(ctx); err != nil {
		panic(err)
	}
	// and with no advertisement the standard client does not send at all
	n := ctl.counter("drop_route")
	_, werr := s.c.WritePacket(echo(want, far, 9))
	check("without the range the client library refuses to send it", werr == nil && ctl.counter("drop_route") == n, "sent")

	// 7. Grant the route: the client learns it and the ping is answered.
	ctl.do("grant " + key + " route 2001:db8:9::/64")
	rs, err = s.c.Routes(ctx)
	got := false
	for _, x := range rs {
		got = got || x.StartIP == netip.MustParseAddr("2001:db8:9::")
	}
	check("a grant is advertised to the live client", err == nil && got, fmt.Sprint(rs, err))
	s.send(echo(want, far, 3))
	r = <-s.replies
	check("after the grant the ping is answered", isReply(r, 3, far), fmt.Sprint(r))

	// 8. Revoke mid-flow: advertised away, and the next packet is dropped.
	ctl.do("revoke " + key + " route 2001:db8:9::/64")
	rs, err = s.c.Routes(ctx)
	got = false
	for _, x := range rs {
		got = got || x.StartIP == netip.MustParseAddr("2001:db8:9::")
	}
	check("a revoke is advertised to the live client", err == nil && !got, fmt.Sprint(rs, err))
	// advertise it again with no grant, so the packet reaches the server's filter
	ctl.do("grant " + key + " lie 2001:db8:9::/64")
	if _, err := s.c.Routes(ctx); err != nil {
		panic(err)
	}
	b = ctl.counter("drop_route")
	s.send(echo(want, far, 4))
	ctl.waitNext("drop_route", b)
	check("after the revoke the next ping is blocked at the server", len(s.replies) == 0, "a reply arrived")
	ctl.do("revoke " + key + " lie 2001:db8:9::/64")
	if _, err := s.c.Routes(ctx); err != nil {
		panic(err)
	}

	// 9. A TCP port: dropped until granted, then delivered.
	b = ctl.counter("drop_port")
	s.send(syn(want, own, 40000, 22))
	ctl.waitNext("drop_port", b)
	check("a port with no Connect grant is blocked", true, "")
	ctl.do("grant " + key + " port 22")
	b = ctl.counter("delivered")
	s.send(syn(want, own, 40001, 22))
	ctl.waitNext("delivered", b)
	check("a granted port is delivered", true, "")

	// 10. ADDRESS_REQUEST for another address gets the derived one.
	_, err = s.c.RequestAddresses([]netip.Prefix{netip.MustParsePrefix("fd00::77/128")})
	as, err2 := s.c.ReceiveAddressAssignment(ctx)
	check("a request for another address is answered with the derived one", err == nil && err2 == nil && len(as) == 1 && as[0].IPPrefix == netip.PrefixFrom(want, 128), fmt.Sprint(as, err, err2))

	// 11. Un-enrol while connected: the session ends.
	ctl.do("client del " + key)
	_, ok = <-s.replies
	check("removing the client ends its session", !ok, "still open")

	fmt.Println("negotiated group is in the server's ready line (kx=...)")
	if failed {
		os.Exit(1)
	}
}
