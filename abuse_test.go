package nextserver

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/constant"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	boxAdapter "github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// decodeAbuse decodes an abuse section the way the command decodes the file.
func decodeAbuse(t *testing.T, content string) *option.AbuseOptions {
	t.Helper()
	var options option.ServerOptions
	decoder := json.NewDecoder(json.NewCommentFilter(strings.NewReader(`{"url": "", "key": "", "abuse": ` + content + `}`)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&options); err != nil {
		t.Fatal(err)
	}
	return options.Abuse
}

func TestAbuseGuardOptions(t *testing.T) {
	logger := log.NewNOPFactory().Logger()

	guard, err := newAbuseGuard(nil, logger, newAuditor())
	if err != nil {
		t.Fatal(err)
	}
	if !guard.p2p || !slices.Equal(guard.blockedPorts, constant.DefaultBlockedPorts) ||
		!slices.Equal(guard.loginPorts, constant.DefaultLoginPorts) ||
		guard.limits.LoginHosts != constant.DefaultBruteForceHosts ||
		guard.limits.FailedDestinations != constant.DefaultPortScanFailedDestinations ||
		guard.limits.ConnectionsPerDestination != constant.DefaultFloodConnectionsPerDestination ||
		guard.banDuration != constant.DefaultAbuseBanDuration {
		t.Fatalf("defaults not applied: %+v", guard)
	}

	guard, err = newAbuseGuard(decodeAbuse(t, `{"disabled": true}`), logger, newAuditor())
	if err != nil {
		t.Fatal(err)
	}
	if guard.p2p || len(guard.blockedPorts) > 0 || len(guard.loginPorts) > 0 || guard.watchesDials() || guard.limits.Connections > 0 || guard.signatures != nil {
		t.Fatalf("disabled guard still checks: %+v", guard)
	}

	// An empty list is not the same as leaving it out.
	guard, err = newAbuseGuard(decodeAbuse(t, `{
		"blocked_ports": { "ports": [], "rule_id": 3 },
		"port_scan": { "disabled": true },
		"flood": { "window": "1m", "connections_per_destination": 50 }
	}`), logger, newAuditor())
	if err != nil {
		t.Fatal(err)
	}
	if guard.blockedPorts == nil || len(guard.blockedPorts) > 0 {
		t.Fatalf("ports: [] gave %v", guard.blockedPorts)
	}
	if guard.watchesDials() || guard.limits.PortsPerHost > 0 {
		t.Fatal("disabled port scan check still runs")
	}
	if guard.limits.FloodWindow.Minutes() != 1 || guard.limits.ConnectionsPerDestination != 50 ||
		guard.limits.Connections != constant.DefaultFloodConnections {
		t.Fatalf("flood options: %+v", guard.limits)
	}

	for _, invalid := range []string{`{"ban_duration": "-1s"}`, `{"p2p": {"rule_id": -1}}`, `{"mining": {"rule_id": -2}}`, `{"signatures": {"url": "http://example.com/s.json"}}`, `{"brute_force": {"hosts": -1}}`, `{"flood": {"connections": -5}}`} {
		if _, err = newAbuseGuard(decodeAbuse(t, invalid), logger, newAuditor()); err == nil {
			t.Error(invalid, " accepted")
		}
	}
}

// packetSource replays packets, as a client's UDP session would.
type packetSource struct {
	N.PacketConn
	packets []struct {
		destination M.Socksaddr
		payload     []byte
	}
}

func (s *packetSource) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if len(s.packets) == 0 {
		return M.Socksaddr{}, context.Canceled
	}
	packet := s.packets[0]
	s.packets = s.packets[1:]
	buffer.Write(packet.payload)
	return packet.destination, nil
}

func TestPacketFilter(t *testing.T) {
	auditor := newAuditor()
	guard, err := newAbuseGuard(decodeAbuse(t, `{"p2p": {"rule_id": 5}, "blocked_ports": {"rule_id": 6}}`), log.NewNOPFactory().Logger(), auditor)
	if err != nil {
		t.Fatal(err)
	}
	user := newUserState(context.Background(), 1)
	source := &packetSource{}
	add := func(destination string, payload string) {
		source.packets = append(source.packets, struct {
			destination M.Socksaddr
			payload     []byte
		}{M.ParseSocksaddr(destination), []byte(payload)})
	}
	add("198.51.100.1:443", "first")
	add("198.51.100.2:6881", "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")
	add("198.51.100.3:25", "spam")
	add("198.51.100.4:4672", "\xe4\x60")
	add("198.51.100.1:443", "second")
	conn := guard.filterPackets(context.Background(), user, source, netip.Addr{})

	for _, want := range []string{"first", "second"} {
		buffer := buf.NewPacket()
		// The caller's headroom survives dropped packets.
		buffer.Resize(16, 0)
		destination, err := conn.ReadPacket(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buffer.Bytes(), []byte(want)) || buffer.Start() != 16 || destination.String() != "198.51.100.1:443" {
			t.Fatalf("got %q at %d to %s, want %q", buffer.Bytes(), buffer.Start(), destination, want)
		}
		buffer.Release()
	}
	logs := auditor.collect()
	slices.SortFunc(logs, func(a, b adapter.DetectLog) int { return a.RuleID - b.RuleID })
	if len(logs) != 2 || logs[0].RuleID != 5 || logs[1].RuleID != 6 {
		t.Fatalf("detect logs: %+v", logs)
	}
}

func TestDialFailuresDuringOutage(t *testing.T) {
	guard, err := newAbuseGuard(decodeAbuse(t, `{"port_scan": {"failed_destinations": 2}}`), log.NewNOPFactory().Logger(), newAuditor())
	if err != nil {
		t.Fatal(err)
	}
	user := newUserState(context.Background(), 1)
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	fail := func(port uint16, err error) {
		guard.dialFailed(context.Background(), user, guard.watchDial(nil), M.ParseSocksaddrHostPort("203.0.113.1", port), err)
	}

	// Nothing on the node has got through: its uplink is down, not the user scanning.
	for port := uint16(1); port <= 5; port++ {
		fail(port, refused)
	}
	if user.abuse.Banned(time.Now()) {
		t.Fatal("banned while the node reached nothing")
	}

	guard.lastDial.Store(time.Now().UnixNano())
	// A network the node has no route to says nothing about the user either.
	unreachable := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
	for port := uint16(10); port <= 15; port++ {
		fail(port, unreachable)
	}
	fail(20, context.Canceled)
	if user.abuse.Banned(time.Now()) {
		t.Fatal("banned for failures that are the node's")
	}
	for port := uint16(30); port <= 32; port++ {
		fail(port, refused)
	}
	if !user.abuse.Banned(time.Now()) {
		t.Fatal("not banned after three refused destinations")
	}
}

// v1.2.0's only production flood ban was an app retrying an API, 201
// connections in 10 s; the default lets that through.
func TestFloodDefaultAllowsRetryingApps(t *testing.T) {
	guard, err := newAbuseGuard(nil, log.NewNOPFactory().Logger(), newAuditor())
	if err != nil {
		t.Fatal(err)
	}
	user := newUserState(context.Background(), 1)
	api := M.ParseSocksaddrHostPort("open.feishu.cn", 443)
	for i := 0; i < 250; i++ {
		if err = guard.admit(context.Background(), user, N.NetworkTCP, api); err != nil {
			t.Fatal("connection ", i+1, ": ", err)
		}
	}
}

type singlePacketConn struct {
	N.PacketConn
	payload     []byte
	destination M.Socksaddr
}

func (c *singlePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if _, err := buffer.Write(c.payload); err != nil {
		return M.Socksaddr{}, err
	}
	return c.destination, nil
}

func (c *singlePacketConn) SetReadDeadline(time.Time) error {
	return nil
}

func TestInspectPacketUTP(t *testing.T) {
	sdrProbe := make([]byte, 1300)
	sdrProbe[0] = 0x01
	sdrProbe[1] = 0x02
	copy(sdrProbe[2:], "sdping")
	sdrProbe[20] = 0x00
	sdrProbe[21] = 0xaa

	truncExtHeader := make([]byte, 21)
	truncExtHeader[0] = 0x01
	truncExtHeader[1] = 0x02

	truncExtData := make([]byte, 25)
	truncExtData[0] = 0x01
	truncExtData[1] = 0x02
	truncExtData[20] = 0x00
	truncExtData[21] = 0x08

	badChainedExt2 := make([]byte, 36)
	badChainedExt2[0] = 0x01
	badChainedExt2[1] = 0x01
	badChainedExt2[20] = 0x02
	badChainedExt2[21] = 0x04
	badChainedExt2[26] = 0x00
	badChainedExt2[27] = 0x03

	truncChainedExt2 := make([]byte, 30)
	truncChainedExt2[0] = 0x01
	truncChainedExt2[1] = 0x01
	truncChainedExt2[20] = 0x02
	truncChainedExt2[21] = 0x04
	truncChainedExt2[26] = 0x00
	truncChainedExt2[27] = 0x08

	badInitialExt := make([]byte, 24)
	badInitialExt[0] = 0x01
	badInitialExt[1] = 0x05

	validSYN := make([]byte, 20)
	validSYN[0] = 0x41

	validSYNExt2 := make([]byte, 30)
	validSYNExt2[0] = 0x41
	validSYNExt2[1] = 0x02
	validSYNExt2[20] = 0x00
	validSYNExt2[21] = 0x08

	validDATA := make([]byte, 40)
	validDATA[0] = 0x01

	validChainedDATA := make([]byte, 48)
	validChainedDATA[0] = 0x01
	validChainedDATA[1] = 0x01
	validChainedDATA[20] = 0x02
	validChainedDATA[21] = 0x04
	validChainedDATA[26] = 0x00
	validChainedDATA[27] = 0x08

	udpTracker := []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 0x78, 0xe9, 0x05, 0x60}
	dhtQuery := []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")
	kadPing := []byte{0xe4, 0x01}

	testCases := []struct {
		name       string
		payload    []byte
		wantRefuse bool
		wantRuleID int
	}{
		{name: "sdr_probe_ext2_len_170", payload: sdrProbe},
		{name: "truncated_ext_header", payload: truncExtHeader},
		{name: "truncated_ext2_data", payload: truncExtData},
		{name: "bad_chained_ext2_len", payload: badChainedExt2},
		{name: "truncated_chained_ext2", payload: truncChainedExt2},
		{name: "invalid_initial_ext", payload: badInitialExt},
		{name: "valid_utp_syn", payload: validSYN, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
		{name: "valid_utp_syn_ext2", payload: validSYNExt2, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
		{name: "valid_utp_data", payload: validDATA, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
		{name: "valid_utp_data_chained_ext", payload: validChainedDATA, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
		{name: "udp_tracker", payload: udpTracker, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
		{name: "dht_query", payload: dhtQuery, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
		{name: "kad_ping", payload: kadPing, wantRefuse: true, wantRuleID: constant.DefaultP2PRuleID},
	}

	dest := M.ParseSocksaddrHostPort("155.133.227.35", 27034)
	for _, auditEnabled := range []bool{false, true} {
		mode := "audit_off"
		if auditEnabled {
			mode = "audit_on"
		}
		t.Run(mode, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					aud := newAuditor()
					if auditEnabled {
						aud.setRules([]adapter.DetectRule{{
							ID:     99,
							Type:   adapter.DetectRuleTypePlain,
							Regexp: regexp.MustCompile(`^nextserver-abuse-p2p$`),
						}})
					}
					guard, err := newAbuseGuard(nil, log.NewNOPFactory().Logger(), aud)
					if err != nil {
						t.Fatal(err)
					}
					server := &Server{
						logger:  log.NewNOPFactory().Logger(),
						auditor: aud,
						abuse:   guard,
					}
					user := newUserState(context.Background(), 97)
					var metadata boxAdapter.InboundContext
					cached, err := server.inspectPacket(context.Background(), &singlePacketConn{
						payload:     tc.payload,
						destination: dest,
					}, &metadata, user)
					if tc.wantRefuse {
						if err == nil {
							t.Fatalf("expected packet to be refused")
						}
						logs := aud.collect()
						if len(logs) != 1 || logs[0].UserID != 97 || logs[0].RuleID != tc.wantRuleID {
							t.Fatalf("detect logs = %+v, want user=97 rule=%d", logs, tc.wantRuleID)
						}
						return
					}
					if err != nil {
						t.Fatalf("unexpected refusal: %v", err)
					}
					if logs := aud.collect(); len(logs) != 0 {
						t.Fatalf("unexpected detect logs: %+v", logs)
					}
					readBuf := buf.NewPacket()
					defer readBuf.Release()
					gotDest, err := cached.ReadPacket(readBuf)
					if err != nil {
						t.Fatalf("read cached packet: %v", err)
					}
					if gotDest != dest || !bytes.Equal(readBuf.Bytes(), tc.payload) {
						t.Fatalf("cached packet mismatch: dest=%v len=%d (want %v len=%d)", gotDest, readBuf.Len(), dest, len(tc.payload))
					}
				})
			}
		})
	}

	// Verify normal panel detect rule still triggers on a non-uTP SDR-style packet.
	aud := newAuditor()
	aud.setRules([]adapter.DetectRule{{
		ID:     42,
		Type:   adapter.DetectRuleTypePlain,
		Regexp: regexp.MustCompile(`sdping`),
	}})
	guard, err := newAbuseGuard(nil, log.NewNOPFactory().Logger(), aud)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		logger:  log.NewNOPFactory().Logger(),
		auditor: aud,
		abuse:   guard,
	}
	var metadata boxAdapter.InboundContext
	_, err = server.inspectPacket(context.Background(), &singlePacketConn{
		payload:     sdrProbe,
		destination: dest,
	}, &metadata, newUserState(context.Background(), 97))
	if err == nil {
		t.Fatal("expected panel detect rule 42 to block packet")
	}
	logs := aud.collect()
	if len(logs) != 1 || logs[0].RuleID != 42 {
		t.Fatalf("detect logs = %+v, want rule 42", logs)
	}
}

func TestPacketFilterAppliesDetectRulesAndAllowsWriteUnwrap(t *testing.T) {
	auditor := newAuditor()
	auditor.setRules([]adapter.DetectRule{{ID: 99, Type: adapter.DetectRuleTypePlain, Regexp: mustCompile(t, `forbidden\.example`)}})
	guard, err := newAbuseGuard(decodeAbuse(t, `{"disabled": true}`), log.NewNOPFactory().Logger(), auditor)
	if err != nil {
		t.Fatal(err)
	}
	user := newUserState(context.Background(), 1)
	source := &packetSource{}
	add := func(destination, payload string) {
		source.packets = append(source.packets, struct {
			destination M.Socksaddr
			payload     []byte
		}{M.ParseSocksaddr(destination), []byte(payload)})
	}
	add("198.51.100.1:53", "query for forbidden.example")
	add("198.51.100.1:53", "clean")
	conn := guard.filterPackets(context.Background(), user, source, netip.Addr{})
	pfc, ok := conn.(*packetFilterConn)
	if !ok || !pfc.WriterReplaceable() {
		t.Fatal("packetFilterConn should wrap for detect rules and be writer-replaceable")
	}
	buffer := buf.NewPacket()
	defer buffer.Release()
	if _, err = conn.ReadPacket(buffer); err != nil {
		t.Fatal(err)
	}
	if string(buffer.Bytes()) != "clean" {
		t.Fatalf("got %q, want clean", buffer.Bytes())
	}
	logs := auditor.collect()
	if len(logs) != 1 || logs[0].RuleID != 99 {
		t.Fatalf("detect logs: %+v", logs)
	}
}
