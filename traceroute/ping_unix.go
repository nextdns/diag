//go:build !windows
// +build !windows

package traceroute

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/icmp"
)

// Ping measures one ICMP echo round trip to the given address.
func Ping(ctx context.Context, dest net.IP, timeout time.Duration) (time.Duration, error) {
	family := traceFamily(dest)
	rawNetwork := "ip4:icmp"
	if family == 6 {
		rawNetwork = "ip6:ipv6-icmp"
	}
	var dst net.Addr = &net.UDPAddr{IP: dest}
	conn, err := icmp.ListenPacket(fmt.Sprintf("udp%d", family), "")
	if err != nil {
		dst = &net.IPAddr{IP: dest}
		conn, err = icmp.ListenPacket(rawNetwork, "")
		if err != nil {
			return 0, err
		}
	}
	defer conn.Close()

	// The nonce also distinguishes simultaneous probes to the same anycast IP.
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return 0, err
	}
	echo := &icmp.Echo{ID: int(binary.BigEndian.Uint16(nonce[:2])), Seq: 1, Data: nonce}
	packet, err := (&icmp.Message{Type: icmpEchoType(family), Body: echo}).Marshal(nil)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := conn.WriteTo(packet, dst); err != nil {
		return 0, err
	}
	var buf [1500]byte
	for {
		n, peer, err := conn.ReadFrom(buf[:])
		if err != nil {
			return 0, fmt.Errorf("ICMP echo: %w", err)
		}
		if !netAddrToIP(peer).Equal(dest) {
			continue
		}
		m, err := icmp.ParseMessage(icmpProto(family), buf[:n])
		if err != nil || !isICMPEchoReply(m.Type) || m.Code != 0 {
			continue
		}
		reply, ok := m.Body.(*icmp.Echo)
		if ok && reply.Seq == echo.Seq && bytes.Equal(reply.Data, nonce) {
			return time.Since(start), nil
		}
	}
}
