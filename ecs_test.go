package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestECSQuestionsAndAnswers(t *testing.T) {
	for _, tc := range []struct {
		family                        int
		qtype                         dnsmessage.Type
		source, client, anon, address string
	}{
		{4, dnsmessage.TypeA, "192.0.2.193", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.7"},
		{6, dnsmessage.TypeAAAA, "2001:db8:12:34ff::9", "2001:db8:12:3400::/56", "2001:db8:ab:cd00::/56", "2001:db8::7"},
	} {
		client, err := clientPrefix(tc.source, tc.family)
		if err != nil || client.String() != tc.client {
			t.Fatalf("client prefix = %v, %v", client, err)
		}
		for _, target := range ecsTargets {
			anon, err := anonymizedPrefix(tc.anon, tc.family)
			if err != nil || anon.String() != tc.anon {
				t.Fatalf("anonymized prefix = %v, %v", anon, err)
			}
			for _, prefix := range []*net.IPNet{nil, client, anon} {
				query, err := ecsQuestion(target.name, tc.qtype, prefix)
				if err != nil {
					t.Fatal(err)
				}
				wire, err := query.Pack()
				if err != nil {
					t.Fatal(err)
				}
				var decoded dnsmessage.Message
				if err := decoded.Unpack(wire); err != nil {
					t.Fatal(err)
				}
				if decoded.RecursionDesired || decoded.Questions[0] != (dnsmessage.Question{Name: dnsmessage.MustNewName(target.name), Type: tc.qtype, Class: dnsmessage.ClassINET}) {
					t.Fatal(&decoded)
				}
				options := decoded.Additionals[0].Body.(*dnsmessage.OPTResource).Options
				if prefix == nil {
					if len(options) != 0 {
						t.Fatal("ECS present in baseline")
					}
				} else {
					if len(options) != 1 {
						t.Fatalf("options = %v", options)
					}
					if options[0].Code != 8 || options[0].Data[3] != 0 {
						t.Fatal(options[0])
					}
				}
				decoded.Authoritative = true
				record := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: decoded.Questions[0].Name, Type: tc.qtype, Class: dnsmessage.ClassINET}}
				if tc.family == 4 {
					body := &dnsmessage.AResource{}
					copy(body.A[:], net.ParseIP(tc.address).To4())
					record.Body = body
				} else {
					body := &dnsmessage.AAAAResource{}
					copy(body.AAAA[:], net.ParseIP(tc.address))
					record.Body = body
				}
				decoded.Answers = []dnsmessage.Resource{record}
				ip, scope, err := ecsAnswer(&decoded, target.name, tc.qtype, prefix)
				if err != nil || !ip.Equal(net.ParseIP(tc.address)) || (scope == nil) != (prefix == nil) {
					t.Fatalf("answer = %v, %v, %v", ip, scope, err)
				}
				if scope != nil && *scope != 0 {
					t.Fatalf("global scope = %d", *scope)
				}
			}
		}
	}
}

func TestUnavailableAnonymizedPrefix(t *testing.T) {
	for _, value := range []string{"", "invalid", "192.0.2.7/24", "0.0.0.0/0", "2001:db8::/56", "::ffff:192.0.2.0/120"} {
		if prefix, err := anonymizedPrefix(value, 4); err == nil || prefix != nil {
			t.Errorf("accepted %q as IPv4 ECS", value)
		}
	}
}

func TestECSAnswerRejectsUnrelatedData(t *testing.T) {
	prefix, _ := clientPrefix("192.0.2.11", 4)
	msg, err := ecsQuestion("google.com.", dnsmessage.TypeA, prefix)
	if err != nil {
		t.Fatal(err)
	}
	msg.Authoritative = true
	msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("other.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}}}}
	if _, _, err := ecsAnswer(msg, "google.com.", dnsmessage.TypeA, prefix); err == nil {
		t.Fatal("accepted unrelated address")
	}
	opt := msg.Additionals[0].Body.(*dnsmessage.OPTResource)
	for _, data := range [][]byte{{0, 1, 24}, {0, 2, 24, 0, 192, 0, 2}, {0, 1, 24, 33, 192, 0, 2}, {0, 1, 24, 12, 198, 51, 100}} {
		opt.Options[0].Data = data
		if _, _, err := ecsAnswer(msg, "google.com.", dnsmessage.TypeA, prefix); err == nil || !strings.Contains(err.Error(), "mismatched ECS") {
			t.Errorf("invalid ECS %x: %v", data, err)
		}
	}
}

// These wire vectors are independent of the encoder and include non-octet prefixes.
func TestECSOptionData(t *testing.T) {
	for _, tc := range []struct {
		cidr string
		want []byte
	}{
		{"192.0.2.0/24", []byte{0, 1, 24, 0, 192, 0, 2}},
		{"198.51.100.248/29", []byte{0, 1, 29, 0, 198, 51, 100, 248}},
		{"2001:db8:12:3400::/56", []byte{0, 2, 56, 0, 0x20, 1, 0x0d, 0xb8, 0, 0x12, 0x34}},
		{"2001:db8:8000::/33", []byte{0, 2, 33, 0, 0x20, 1, 0x0d, 0xb8, 0x80}},
	} {
		_, prefix, err := net.ParseCIDR(tc.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if got := ecsOptionData(prefix); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: got %x, want %x", tc.cidr, got, tc.want)
		}
	}
}

func TestECSQueryRetriesTruncatedUDPOverTCP(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	deadline := time.Now().Add(5 * time.Second)
	udp.SetDeadline(deadline)
	tcp.(*net.TCPListener).SetDeadline(deadline)
	done := make(chan error, 1)
	go func() {
		done <- serveTruncatedECS(udp, tcp, deadline)
	}()
	prefix, _ := clientPrefix("192.0.2.10", 4)
	reply, err := ecsQuery(context.Background(), tcp.Addr().String(), "example.org.", dnsmessage.TypeA, prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ip, scope, err := ecsAnswer(reply, "example.org.", dnsmessage.TypeA, prefix)
	if err != nil || !ip.Equal(net.IPv4(203, 0, 113, 7)) || scope == nil || *scope != 20 {
		t.Fatalf("answer = %v, %v, %v", ip, scope, err)
	}
}

func serveTruncatedECS(udp net.PacketConn, tcp net.Listener, deadline time.Time) error {
	var buf [1232]byte
	n, peer, err := udp.ReadFrom(buf[:])
	if err != nil {
		return err
	}
	query := append([]byte(nil), buf[:n]...)
	buf[2] |= 0x82 // QR and TC; intentionally omit the question and OPT.
	if _, err = udp.WriteTo(buf[:12], peer); err != nil {
		return err
	}
	conn, err := tcp.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return err
	}
	packet := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, packet); err != nil {
		return err
	}
	if !bytes.Equal(packet, query) {
		return fmt.Errorf("TCP retry changed the query")
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil {
		return err
	}
	msg.Response, msg.Authoritative = true, true
	msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}}}}
	msg.Additionals[0].Body.(*dnsmessage.OPTResource).Options[0].Data[3] = 20
	wire, err := msg.Pack()
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint16(length[:], uint16(len(wire)))
	if _, err := conn.Write(length[:]); err != nil {
		return err
	}
	_, err = conn.Write(wire)
	return err
}
