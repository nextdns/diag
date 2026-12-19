package traceroute

import (
	"encoding/binary"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestParseWindowsIPv4Reply(t *testing.T) {
	reply := make([]byte, windowsIPv4ReplyPrefixSize)
	copy(reply[:4], []byte{45, 90, 28, 0})
	binary.LittleEndian.PutUint32(reply[4:8], windowsIPTTLExpiredTransit)
	binary.LittleEndian.PutUint32(reply[8:12], 17)

	info, status, err := parseWindowsIPv4Reply(reply)
	if err != nil {
		t.Fatalf("parseWindowsIPv4Reply() error = %v", err)
	}
	if got, want := info, (HopInfo{
		IP:  net.IPv4(45, 90, 28, 0),
		RTT: 17 * time.Millisecond,
	}); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseWindowsIPv4Reply() info = %#v, want %#v", got, want)
	}
	if status != windowsIPTTLExpiredTransit {
		t.Fatalf("unexpected ICMP status %d", status)
	}
}

func TestParseWindowsIPv4ReplyTimeout(t *testing.T) {
	reply := make([]byte, windowsIPv4ReplyPrefixSize)
	binary.LittleEndian.PutUint32(reply[4:8], windowsIPReqTimedOut)

	info, status, err := parseWindowsIPv4Reply(reply)
	if err != nil {
		t.Fatalf("parseWindowsIPv4Reply() error = %v", err)
	}
	if got, want := info, (HopInfo{RTT: -1}); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseWindowsIPv4Reply() info = %#v, want %#v", got, want)
	}
	if status != windowsIPReqTimedOut {
		t.Fatalf("unexpected ICMP status %d", status)
	}
}

func TestParseWindowsIPv6Reply(t *testing.T) {
	reply := make([]byte, windowsIPv6ReplyPrefixSize)
	ip := net.ParseIP("2800:1e0:1060:2::4").To16()
	// IPV6_ADDRESS_EX is packed: the address follows a 2-byte port and
	// 4-byte flowinfo, independent of the parser's offset constant.
	copy(reply[6:22], ip)
	copy(reply[22:26], []byte{0x12, 0x34, 0x56, 0x78}) // scope ID
	binary.LittleEndian.PutUint32(reply[windowsIPv6StatusOffset:windowsIPv6StatusOffset+4], windowsIPSuccess)
	binary.LittleEndian.PutUint32(reply[windowsIPv6RTTOffset:windowsIPv6RTTOffset+4], 9)

	info, status, err := parseWindowsIPv6Reply(reply)
	if err != nil {
		t.Fatalf("parseWindowsIPv6Reply() error = %v", err)
	}
	if got, want := info, (HopInfo{
		IP:  ip,
		RTT: 9 * time.Millisecond,
	}); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseWindowsIPv6Reply() info = %#v, want %#v", got, want)
	}
	if status != windowsIPSuccess {
		t.Fatalf("unexpected ICMP status %d", status)
	}
}

func TestParseWindowsIPv6ReplyTimeout(t *testing.T) {
	reply := make([]byte, windowsIPv6ReplyPrefixSize)
	binary.LittleEndian.PutUint32(reply[windowsIPv6StatusOffset:windowsIPv6StatusOffset+4], windowsIPReqTimedOut)

	info, status, err := parseWindowsIPv6Reply(reply)
	if err != nil {
		t.Fatalf("parseWindowsIPv6Reply() error = %v", err)
	}
	if got, want := info, (HopInfo{RTT: -1}); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseWindowsIPv6Reply() info = %#v, want %#v", got, want)
	}
	if status != windowsIPReqTimedOut {
		t.Fatalf("unexpected ICMP status %d", status)
	}
}
