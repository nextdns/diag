package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nextdns/diag/traceroute"
	"golang.org/x/net/dns/dnsmessage"
)

// Query the delivery records directly so every mode reaches the same authority.
var ecsTargets = []struct{ provider, name, zone string }{
	{"Google", "google.com.", "google.com."},
	{"Facebook", "facebook.com.", "facebook.com."},
	{"CDN77", "1669655317.rsc.cdn77.org.", "cdn77.org."},
	{"Azure", "mr-b02.tm-azurefd.net.", "tm-azurefd.net."},
}

type ECSTest struct {
	Provider   string
	Name       string
	Protocol   int
	Authority  string `json:",omitempty"`
	SmartECS   string `json:",omitempty"`
	NoECS      ECSMeasurement
	Client     ECSMeasurement
	Anonymized ECSMeasurement
}

type ECSMeasurement struct {
	Prefix string `json:",omitempty"`
	// Scope is the acknowledged response scope, including an explicit zero.
	Scope   *uint8         `json:",omitempty"`
	Address string         `json:",omitempty"`
	RTT     *time.Duration `json:",omitempty"`
	Error   string         `json:",omitempty"`
}

func ecsTests(hasV6 bool) []ECSTest {
	fmt.Println("Testing CDN latency with EDNS Client Subnet")
	var results []ECSTest
	for _, family := range []int{4, 6} {
		if family == 6 && !hasV6 {
			break
		}
		info, fetchErr := fetchECSTest(family)
		client, clientErr := clientPrefix(info.SrcIP, family)
		anon, anonErr := anonymizedPrefix(info.ECSPrefix, family)
		if fetchErr != nil {
			clientErr, anonErr = fetchErr, fetchErr
		}
		rows := make([]ECSTest, len(ecsTargets))
		var wg sync.WaitGroup
		for i := range ecsTargets {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				target := ecsTargets[i]
				r := &rows[i]
				r.Provider, r.Name, r.Protocol = target.provider, target.name, family
				if clientErr != nil {
					r.Client.Error = clientErr.Error()
				}
				if anonErr != nil {
					r.Anonymized.Error = anonErr.Error()
				}
				r.run(client, anon, target.zone)
			}(i)
		}
		wg.Wait()
		for _, row := range rows {
			fmt.Printf("  %s IPv%d (%s)\n", row.Provider, family, row.Name)
			fmt.Printf("    no ECS: %s\n    client ECS: %s\n    anonymized ECS: %s\n", row.NoECS, row.Client, row.Anonymized)
		}
		results = append(results, rows...)
	}
	return results
}

func (m ECSMeasurement) String() string {
	var fields []string
	if m.Prefix != "" {
		fields = append(fields, m.Prefix)
	}
	if m.Scope != nil {
		fields = append(fields, fmt.Sprintf("scope /%d", *m.Scope))
	} else if m.Prefix != "" && m.Address != "" {
		fields = append(fields, "(no ECS acknowledgement)")
	}
	if m.Address != "" {
		fields = append(fields, m.Address)
	}
	if m.RTT != nil {
		fields = append(fields, m.RTT.String())
	}
	if m.Error != "" {
		fields = append(fields, m.Error)
	}
	return strings.Join(fields, " ")
}

func fetchECSTest(family int) (Test, error) {
	d := net.Dialer{Resolver: &net.Resolver{}}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, fmt.Sprintf("tcp%d", family), addr)
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 6 * time.Second}
	req, err := http.NewRequest("GET", "https://test.nextdns.io/?ecsSource=srcIP", nil)
	if err != nil {
		return Test{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Test{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Test{}, fmt.Errorf("client IP lookup: %s", resp.Status)
	}
	var info Test
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return Test{}, err
	}
	return info, nil
}

func clientPrefix(address string, family int) (*net.IPNet, error) {
	ip := net.ParseIP(address)
	mask := net.CIDRMask(56, 128)
	if family == 4 {
		ip = ip.To4()
		mask = net.CIDRMask(24, 32)
	}
	if ip == nil || (family == 6 && ip.To4() != nil) {
		return nil, fmt.Errorf("no IPv%d source address", family)
	}
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, nil
}

func (r *ECSTest) run(client, anon *net.IPNet, zone string) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	qtype := dnsmessage.TypeA
	if r.Protocol == 6 {
		qtype = dnsmessage.TypeAAAA
	}
	if client != nil {
		r.Client.Prefix = client.String()
	}
	if anon != nil {
		r.SmartECS = anon.String()
		r.Anonymized.Prefix = r.SmartECS
	}

	var err error
	r.Authority, err = ecsAuthority(ctx, zone, r.Protocol)
	for _, mode := range []struct {
		result *ECSMeasurement
		prefix *net.IPNet
	}{
		{&r.NoECS, nil}, {&r.Client, client}, {&r.Anonymized, anon},
	} {
		if mode.result.Error != "" {
			continue
		}
		if err != nil {
			mode.result.Error = err.Error()
			continue
		}
		if probeErr := mode.result.ping(ctx, r.Authority, r.Name, qtype, mode.prefix); probeErr != nil {
			mode.result.Error = probeErr.Error()
		}
	}
}

func (m *ECSMeasurement) ping(ctx context.Context, authority, name string, qtype dnsmessage.Type, prefix *net.IPNet) error {
	reply, err := ecsQuery(ctx, net.JoinHostPort(authority, "53"), name, qtype, prefix)
	if err != nil {
		return err
	}
	ip, scope, err := ecsAnswer(reply, name, qtype, prefix)
	if err != nil {
		return err
	}
	m.Scope = scope
	m.Address = ip.String()
	rtt, err := traceroute.Ping(ctx, ip, 2*time.Second)
	if err != nil {
		return err
	}
	m.RTT = &rtt
	return nil
}

func ecsAuthority(ctx context.Context, zone string, family int) (string, error) {
	resolver := &net.Resolver{}
	ns, err := resolver.LookupNS(ctx, zone)
	if err != nil {
		return "", err
	}
	// The DNS transport may use IPv4 for an AAAA lookup if the zone has
	// no IPv6 nameserver. The ECS prefix and ping still use IPv6.
	networks := []string{"ip4"}
	if family == 6 {
		networks = []string{"ip6", "ip4"}
	}
	for _, network := range networks {
		for _, server := range ns {
			var ips []net.IP
			ips, err = resolver.LookupIP(ctx, network, server.Host)
			if err == nil && len(ips) > 0 {
				return ips[0].String(), nil
			}
		}
	}
	if err != nil {
		return "", err
	}
	return "", fmt.Errorf("no nameserver address for %s", zone)
}

const (
	ecsOptionCode = 8 // RFC 7871
	ecsUDPSize    = 1232
)

func ecsQuery(ctx context.Context, addr, name string, qtype dnsmessage.Type, prefix *net.IPNet) (*dnsmessage.Message, error) {
	query, err := ecsQuestion(name, qtype, prefix)
	if err != nil {
		return nil, err
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	query.ID = binary.BigEndian.Uint16(id[:])
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	for _, network := range []string{"udp", "tcp"} {
		packet, err := exchangeDNS(ctx, network, addr, wire)
		if err != nil {
			return nil, err
		}
		var parser dnsmessage.Parser
		header, err := parser.Start(packet)
		if err != nil {
			return nil, err
		}
		if !header.Response || header.ID != query.ID || header.OpCode != query.OpCode {
			return nil, fmt.Errorf("mismatched DNS response header")
		}
		// A truncated UDP datagram may end in the middle of a resource record.
		if header.Truncated && network == "udp" {
			continue
		}
		if header.Truncated {
			return nil, fmt.Errorf("truncated DNS response over TCP")
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(packet); err != nil {
			return nil, err
		}
		if len(reply.Questions) != 1 || reply.Questions[0].Class != dnsmessage.ClassINET || reply.Questions[0].Type != qtype || !strings.EqualFold(reply.Questions[0].Name.String(), name) {
			return nil, fmt.Errorf("mismatched DNS response question")
		}
		rcode := reply.RCode
		for _, rr := range reply.Additionals {
			if rr.Header.Type == dnsmessage.TypeOPT {
				rcode = rr.Header.ExtendedRCode(rcode)
				break
			}
		}
		if rcode != dnsmessage.RCodeSuccess {
			return nil, fmt.Errorf("DNS %v", rcode)
		}
		return &reply, nil
	}
	return nil, fmt.Errorf("no complete DNS response")
}

func exchangeDNS(ctx context.Context, network, addr string, wire []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if network == "udp" {
		if _, err := conn.Write(wire); err != nil {
			return nil, err
		}
		// A connected UDP socket only accepts datagrams from this authority.
		buf := make([]byte, ecsUDPSize+1)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return nil, err
			}
			if n < 2 || !bytes.Equal(buf[:2], wire[:2]) {
				continue
			}
			if n > ecsUDPSize {
				return nil, fmt.Errorf("DNS datagram exceeds advertised size")
			}
			return buf[:n], nil
		}
	}
	// DNS over TCP frames each message with a two-byte network-order length.
	frame := make([]byte, 2, 2+len(wire))
	binary.BigEndian.PutUint16(frame, uint16(len(wire)))
	if _, err := conn.Write(append(frame, wire...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, frame); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(frame))
	_, err = io.ReadFull(conn, reply)
	return reply, err
}

func ecsQuestion(name string, qtype dnsmessage.Type, prefix *net.IPNet) (*dnsmessage.Message, error) {
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	opt := &dnsmessage.OPTResource{}
	if prefix != nil {
		opt.Options = []dnsmessage.Option{{Code: ecsOptionCode, Data: ecsOptionData(prefix)}}
	}
	return &dnsmessage.Message{
		Questions:   []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: ecsUDPSize}, Body: opt}},
	}, nil
}

// RFC 7871 carries family, source length, scope length, and just enough
// address octets to cover the source prefix. Query scope is always zero.
func ecsOptionData(prefix *net.IPNet) []byte {
	bits, size := prefix.Mask.Size()
	family := byte(1)
	if size == 128 {
		family = 2
	}
	ip := prefix.IP.Mask(prefix.Mask)
	return append([]byte{0, family, byte(bits), 0}, ip[:(bits+7)/8]...)
}

func anonymizedPrefix(value string, family int) (*net.IPNet, error) {
	if value == "" {
		return nil, fmt.Errorf("test.nextdns.io did not report an ECS prefix")
	}
	ip, prefix, err := net.ParseCIDR(value)
	if err != nil {
		return nil, fmt.Errorf("invalid ECS prefix from test.nextdns.io")
	}
	bits, size := prefix.Mask.Size()
	if bits == 0 || !ip.Equal(prefix.IP) || (size == 32) != (family == 4) || (ip.To4() != nil) != (family == 4) {
		return nil, fmt.Errorf("invalid IPv%d ECS prefix from test.nextdns.io", family)
	}
	return prefix, nil
}

func ecsAnswer(reply *dnsmessage.Message, name string, qtype dnsmessage.Type, prefix *net.IPNet) (net.IP, *uint8, error) {
	if !reply.Authoritative {
		return nil, nil, fmt.Errorf("non-authoritative DNS reply")
	}
	var scope *uint8
	for _, rr := range reply.Additionals {
		opt, ok := rr.Body.(*dnsmessage.OPTResource)
		if !ok {
			continue
		}
		for _, option := range opt.Options {
			if option.Code != ecsOptionCode {
				continue
			}
			if prefix == nil {
				return nil, nil, fmt.Errorf("unexpected ECS response")
			}
			want := ecsOptionData(prefix)
			data := option.Data
			_, size := prefix.Mask.Size()
			if scope != nil || len(data) != len(want) || !bytes.Equal(data[:3], want[:3]) || int(data[3]) > size || !bytes.Equal(data[4:], want[4:]) {
				return nil, nil, fmt.Errorf("mismatched ECS response")
			}
			scope = &data[3]
		}
	}
	for _, rr := range reply.Answers {
		if rr.Header.Class != dnsmessage.ClassINET || rr.Header.Type != qtype || !strings.EqualFold(rr.Header.Name.String(), name) {
			continue
		}
		switch a := rr.Body.(type) {
		case *dnsmessage.AResource:
			return net.IP(a.A[:]), scope, nil
		case *dnsmessage.AAAAResource:
			return net.IP(a.AAAA[:]), scope, nil
		}
	}
	return nil, nil, fmt.Errorf("no %v answer", qtype)
}
