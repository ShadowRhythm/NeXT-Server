package nextserver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/common/reporter"

	"github.com/sagernet/sing-box/log"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

func trafficOf(items []adapter.UserTraffic) map[int][2]int64 {
	result := make(map[int][2]int64)
	for _, item := range items {
		result[item.UserID] = [2]int64{item.Upload, item.Download}
	}
	return result
}

func TestUserTableKeepsTrafficAcrossUpdates(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 1}, {ID: 2}}, 0)
	kept, removed := table.get(1), table.get(2)
	kept.upload.Add(10)
	removed.download.Add(20)

	table.update([]adapter.User{{ID: 1}, {ID: 3}}, 0)
	if table.get(1) != kept {
		t.Fatal("a kept user got new state")
	}
	if removed.ctx.Err() == nil {
		t.Fatal("removing a user did not cancel their connections")
	}
	if table.get(2) != nil {
		t.Fatal("removed user is still served")
	}
	traffic := trafficOf(table.collectTraffic())
	if traffic[1] != [2]int64{10, 0} || traffic[2] != [2]int64{0, 20} {
		t.Fatal("traffic lost across an update: ", traffic)
	}
	// Reported and idle, the retired user is dropped.
	table.collectTraffic()
	if len(table.retired) != 0 {
		t.Fatal("retired user kept after its traffic was reported")
	}
}

func TestUserTableRestoresFailedReports(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 1}}, 0)
	table.get(1).upload.Add(5)
	items := table.collectTraffic()
	table.restoreTraffic(items)
	// A report for a user dropped in between must not vanish either.
	table.restoreTraffic([]adapter.UserTraffic{{UserID: 9, Download: 7}})
	traffic := trafficOf(table.collectTraffic())
	if traffic[1] != [2]int64{5, 0} || traffic[9] != [2]int64{0, 7} {
		t.Fatal("restored traffic: ", traffic)
	}
}

func TestUserSpeedLimit(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 1, SpeedLimit: 100}, {ID: 2}}, 0)
	if table.get(1).limiter.Load() == nil || table.get(2).limiter.Load() != nil {
		t.Fatal("limits not applied")
	}
	// The node limit applies to users without their own.
	table.update([]adapter.User{{ID: 1, SpeedLimit: 100}, {ID: 2}}, 50)
	if table.get(2).limiter.Load() == nil {
		t.Fatal("node limit not applied")
	}
	for _, testCase := range [][3]uint64{{0, 0, 0}, {0, 5, 5}, {5, 0, 5}, {3, 5, 3}, {5, 3, 3}} {
		if got := effectiveLimit(testCase[0], testCase[1]); got != testCase[2] {
			t.Errorf("effectiveLimit(%d, %d) = %d", testCase[0], testCase[1], got)
		}
	}
}

func TestOnlineIPs(t *testing.T) {
	state := newUserState(context.Background(), 1)
	start := time.Now()
	address := netip.MustParseAddr("::ffff:1.2.3.4")
	_, done, err := state.open(address)
	if err != nil {
		t.Fatal("unexpected open error: ", err)
	}
	if ips := state.onlineIPs(start); len(ips) != 1 || ips[0] != netip.MustParseAddr("1.2.3.4") {
		t.Fatal("active address: ", ips)
	}
	done()
	done()
	if state.activeConnections() != 0 {
		t.Fatal("closing twice was counted twice")
	}
	// Seen since the last report, so reported once more, then forgotten.
	if len(state.onlineIPs(start)) != 1 {
		t.Fatal("recently closed address not reported")
	}
	if ips := state.onlineIPs(time.Now().Add(time.Second)); len(ips) != 0 {
		t.Fatal("idle address still reported: ", ips)
	}

	// Source IP tracking is bounded against IPv6 /64 rotation while active
	// connection counts stay exact.
	var closers []func()
	for i := 0; i < maxTrackedIPs+50; i++ {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
		_, closeFn, err := state.open(addr)
		if err != nil {
			t.Fatalf("open %s: %v", addr, err)
		}
		closers = append(closers, closeFn)
	}
	if got := len(state.onlineIPs(start)); got != maxTrackedIPs {
		t.Fatalf("tracked %d IPs, want cap %d", got, maxTrackedIPs)
	}
	if state.activeConnections() != maxTrackedIPs+50 {
		t.Fatalf("active connections = %d, want %d", state.activeConnections(), maxTrackedIPs+50)
	}
	for _, closeFn := range closers {
		closeFn()
	}
	if state.activeConnections() != 0 {
		t.Fatalf("active connections after close = %d", state.activeConnections())
	}
}

func TestUserIPLimitEvictionAndCooldown(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	state := newUserState(context.Background(), 1)
	state.setIPLimit(2)

	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("2.2.2.2")
	ip3 := netip.MustParseAddr("3.3.3.3")
	ip4 := netip.MustParseAddr("4.4.4.4")

	ctx1, done1, err := state.openAt(ip1, base)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, _, err := state.openAt(ip2, base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	// Connecting ip3 exceeds limit=2 and evicts active ip1 (oldest), placing ip1 on cooldown.
	ctx3, done3, err := state.openAt(ip3, base.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if ctx1.Err() == nil {
		t.Fatal("expected oldest active ip1 context to be canceled")
	}
	if ctx2.Err() != nil || ctx3.Err() != nil {
		t.Fatal("expected newer active IPs to stay connected")
	}
	done1()

	// ip1 is rejected during cooldown, then allowed again once cooldown expires.
	if _, _, err := state.openAt(ip1, base.Add(10*time.Second)); !errors.Is(err, errIPLimitCooldown) {
		t.Fatalf("expected cooldown error for ip1, got %v", err)
	}

	// Disconnect ip3 cleanly so it becomes active==0; ip4 should prefer evicting idle ip3 over active ip2.
	done3()
	_, _, err = state.openAt(ip4, base.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if ctx2.Err() != nil {
		t.Fatal("expected active ip2 to remain connected when idle ip3 could be evicted")
	}
	// Evicting an already-disconnected IP must not put it into cooldown.
	if _, done3Again, err := state.openAt(ip3, base.Add(6*time.Second)); err != nil {
		t.Fatalf("expected idle-evicted ip3 to reconnect without cooldown, got %v", err)
	} else {
		done3Again()
	}

	// After 45s cooldown, ip1 can reconnect again.
	if _, done1Again, err := state.openAt(ip1, base.Add(48*time.Second)); err != nil {
		t.Fatalf("expected ip1 to reconnect after cooldown, got %v", err)
	} else {
		done1Again()
	}
}

func TestUserGlobalKickIPAndLowerLimit(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	state := newUserState(context.Background(), 2)
	state.setIPLimit(3)

	ip1 := netip.MustParseAddr("10.0.0.1")
	ip2 := netip.MustParseAddr("10.0.0.2")

	ctx1, done1, err := state.openAt(ip1, base)
	if err != nil {
		t.Fatal(err)
	}
	defer done1()
	ctx2, done2, err := state.openAt(ip2, base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer done2()

	// Explicit global kick cancels only ip1 and enforces cooldown.
	state.kickIPAt(ip1, base.Add(2*time.Second), 45*time.Second)
	if ctx1.Err() == nil {
		t.Fatal("expected kicked ip1 to be canceled")
	}
	if ctx2.Err() != nil {
		t.Fatal("expected ip2 to stay open after kicking ip1")
	}
	if _, _, err := state.openAt(ip1, base.Add(10*time.Second)); !errors.Is(err, errIPLimitCooldown) {
		t.Fatalf("expected cooldown after global kick, got %v", err)
	}

	// Lowering limit from 3 -> 1 immediately evicts excess IPs.
	_, done3, err := state.openAt(netip.MustParseAddr("10.0.0.3"), base.Add(50*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer done3()
	state.setIPLimit(1)
	if ctx2.Err() == nil {
		t.Fatal("expected older ip2 to be evicted when lowering ip limit to 1")
	}
}

func TestFilterKickedOnlineDropsHeartbeatKickedIPs(t *testing.T) {
	online := []adapter.UserOnline{
		{UserID: 1, IP: "1.1.1.1"},
		{UserID: 1, IP: "2.2.2.2"},
		{UserID: 2, IP: "1.1.1.1"},
	}
	kicks := []adapter.UserKickIP{
		{UserID: 1, IP: "::ffff:1.1.1.1"},
	}
	got := filterKickedOnline(online, kicks)
	if len(got) != 2 || got[0].IP != "2.2.2.2" || got[1].UserID != 2 {
		t.Fatalf("unexpected filtered online slice: %+v", got)
	}
}

func TestAuditor(t *testing.T) {
	auditor := newAuditor()
	if auditor.enabled() {
		t.Fatal("enabled without rules")
	}
	auditor.setRules([]adapter.DetectRule{
		{ID: 1, Type: adapter.DetectRuleTypePlain, Regexp: mustCompile(t, `torrent`)},
		{ID: 2, Type: adapter.DetectRuleTypeHex, Regexp: mustCompile(t, `^1603`)},
	})
	cases := []struct {
		host, domain string
		payload      []byte
		rule         int
	}{
		{"tracker.torrent.example", "", nil, 1},
		{"1.2.3.4", "x.torrent.example", nil, 1},
		{"1.2.3.4", "", []byte("GET /announce?torrent"), 1},
		{"1.2.3.4", "", []byte{0x16, 0x03, 0x01}, 2},
		{"example.com", "", []byte("hello"), 0},
	}
	for _, testCase := range cases {
		rule, hit := auditor.match(testCase.host, testCase.domain, testCase.payload)
		if (testCase.rule == 0 && hit) || (testCase.rule != 0 && rule.ID != testCase.rule) {
			t.Errorf("%+v: got rule %d, hit %v", testCase, rule.ID, hit)
		}
	}
	auditor.record(1, 1)
	auditor.record(1, 1)
	logs := auditor.collect()
	if len(logs) != 1 {
		t.Fatal("hits not deduplicated: ", logs)
	}
	auditor.restore(logs)
	if len(auditor.collect()) != 1 {
		t.Fatal("restored hits lost")
	}
	// Payloads beyond maxAuditScan are capped instead of scanning/hex-encoding 64 KiB.
	large := make([]byte, maxAuditScan+64)
	copy(large[maxAuditScan:], "torrent")
	if _, hit := auditor.match("example.com", "", large); hit {
		t.Fatal("scanned past maxAuditScan")
	}
}

func mustCompile(t *testing.T, pattern string) *regexp.Regexp {
	t.Helper()
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

func TestConnectionClosedClassification(t *testing.T) {
	for _, testCase := range []struct {
		err    error
		closed bool
	}{
		{http2.StreamError{StreamID: 1, Code: http2.ErrCodeNo}, true},
		{E.Cause(http2.StreamError{StreamID: 3, Code: http2.ErrCodeCancel}, "read"), true},
		{http2.StreamError{StreamID: 5, Code: http2.ErrCodeInternal}, false},
		{E.New("connection reset"), false},
		// A dial over several addresses the client stopped waiting for.
		{E.Errors(
			&net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled},
			&net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled},
		), true},
		{E.Cause(errors.New("http2: stream closed"), "download"), true},
		// The destination failing is worth a warning.
		{&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, false},
	} {
		if got := isConnectionClosed([]any{"connection upload closed: ", testCase.err}); got != testCase.closed {
			t.Errorf("%v: closed = %v", testCase.err, got)
		}
	}
}

// On Go 1.27 the HTTP/2 server behind x/net/http2 is net/http's internal
// copy, so a real reset must be recognized through its conversion, not just
// an x/net value built by hand.
func TestConnectionClosedFromNetHTTP(t *testing.T) {
	readErr := make(chan error, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, err := io.Copy(io.Discard, r.Body)
		readErr <- err
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	body, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, body)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.ProtoMajor != 2 {
		t.Fatal("not HTTP/2: ", response.Proto)
	}
	// The client resets the stream with CANCEL.
	writer.Write([]byte("partial"))
	writer.CloseWithError(errors.New("abort"))
	response.Body.Close()
	cancel()
	select {
	case err = <-readErr:
	case <-time.After(5 * time.Second):
		t.Fatal("server read did not end")
	}
	t.Logf("server saw %T: %v", err, err)
	if !isConnectionClosed([]any{"connection upload closed: ", err}) {
		t.Fatalf("not recognized: %T %v", err, err)
	}
}

type capturingReporter struct {
	access   sync.Mutex
	messages []string
}

func (r *capturingReporter) CaptureError(err error) { r.CaptureMessage(err.Error()) }
func (r *capturingReporter) CaptureMessage(message string) {
	r.access.Lock()
	r.messages = append(r.messages, message)
	r.access.Unlock()
}
func (r *capturingReporter) Recover()     {}
func (r *capturingReporter) Close() error { return nil }

// Connection failures stay out of error reports; server failures do not.
func TestConnectionErrorsAreNotReported(t *testing.T) {
	captured := &capturingReporter{}
	logger := connectionLogger{reporter.WrapLogger(log.NewNOPFactory().Logger(), captured)}
	ctx := context.Background()
	logger.ErrorContext(ctx, E.Cause(errors.New("bad path: /robots.txt"), "process connection from 1.2.3.4:5"))
	logger.ErrorContext(ctx, "open connection to 1.2.3.4:443: ", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED})
	logger.ErrorContext(ctx, "connection upload closed: ", http2.StreamError{StreamID: 1, Code: http2.ErrCodeNo})
	logger.Error("tcp listener closed: ", errors.New("accept: too many open files"))
	if len(captured.messages) != 1 || captured.messages[0] != "tcp listener closed: accept: too many open files" {
		t.Fatal("reported: ", captured.messages)
	}
}

func TestUserTableRetriesFailedDialerAndKeepsPrevious(t *testing.T) {
	table := newUserTable(context.Background())
	var (
		failBuild bool
		calls     int
		lastEpoch int
	)
	table.makeDialer = func(userID, epoch int) N.Dialer {
		calls++
		lastEpoch = epoch
		if failBuild {
			return nil
		}
		return N.SystemDialer
	}

	// Initial failure with epoch=0 marks dialer dirty and is retried on next update.
	failBuild = true
	table.update([]adapter.User{{ID: 1, IPv6Epoch: 0}}, 0)
	if !table.needsDialerRetry() || table.get(1).getDialer() != nil {
		t.Fatalf("expected dirty dialer after initial failure, dirty=%v dialer=%v", table.needsDialerRetry(), table.get(1).getDialer())
	}

	// Retry succeeds.
	failBuild = false
	table.update([]adapter.User{{ID: 1, IPv6Epoch: 0}}, 0)
	if table.needsDialerRetry() || table.get(1).getDialer() == nil {
		t.Fatalf("expected dialer ready after retry, dirty=%v dialer=%v", table.needsDialerRetry(), table.get(1).getDialer())
	}

	// Rotation failure preserves existing dialer and epoch, and retries next update.
	prevDialer := table.get(1).getDialer()
	failBuild = true
	table.update([]adapter.User{{ID: 1, IPv6Epoch: 2}}, 0)
	state := table.get(1)
	if state.getDialer() != prevDialer || state.ipv6Epoch != 0 || !table.needsDialerRetry() {
		t.Fatalf("expected previous dialer/epoch preserved on failed rotation: epoch=%d dirty=%v", state.ipv6Epoch, table.needsDialerRetry())
	}

	failBuild = false
	callsBefore := calls
	table.update([]adapter.User{{ID: 1, IPv6Epoch: 2}}, 0)
	if calls != callsBefore+1 || lastEpoch != 2 || table.get(1).ipv6Epoch != 2 || table.needsDialerRetry() {
		t.Fatalf("expected rotation retried and applied: calls=%d/%d epoch=%d dirty=%v", calls, callsBefore+1, table.get(1).ipv6Epoch, table.needsDialerRetry())
	}
}

func TestUserOpenAtDoesNotEvictOpeningIP(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	state := newUserState(context.Background(), 1)
	state.setIPLimit(1)

	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("2.2.2.2")

	ctx1, done1, err := state.openAt(ip1, base)
	if err != nil {
		t.Fatal(err)
	}
	done1() // ip1 is now idle (active == 0)

	// Raise limit temporarily so both IPs coexist, then lower internal limit without evicting via direct write
	// to reproduce the race where openAt sees len(u.ips) > limit while reopening idle ip1.
	state.access.Lock()
	state.ipLimit = 2
	state.access.Unlock()
	ctx2, done2, err := state.openAt(ip2, base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer done2()

	state.access.Lock()
	state.ipLimit = 1
	state.access.Unlock()

	ctx1Reopen, done1Reopen, err := state.openAt(ip1, base.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer done1Reopen()

	if ctx1Reopen.Err() != nil {
		t.Fatal("openAt evicted the IP it was opening")
	}
	if ctx1.Err() != nil {
		t.Fatal("existing activity context for opening IP should remain valid")
	}
	if ctx2.Err() == nil {
		t.Fatal("expected other IP to be evicted when over capacity")
	}
}

func TestUserTableUpdatePrunesRetiredUsers(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 1}, {ID: 2}}, 0)
	table.get(2).upload.Add(100)

	// Removing user 1 (idle, 0 traffic) prunes it immediately during update;
	// user 2 (unsent traffic) is kept until collected.
	table.update(nil, 0)
	table.access.Lock()
	retiredCount := len(table.retired)
	table.access.Unlock()
	if retiredCount != 1 {
		t.Fatalf("expected 1 retired user kept (with traffic), got %d", retiredCount)
	}

	table.collectTraffic()
	table.update([]adapter.User{{ID: 3}}, 0)
	table.access.Lock()
	retiredCount = len(table.retired)
	table.access.Unlock()
	if retiredCount != 0 {
		t.Fatalf("expected retired list pruned to 0, got %d", retiredCount)
	}
}

func TestUserTableRestoreTrafficMultipleRetired(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 10}, {ID: 20}}, 0)
	table.get(10).upload.Add(1)
	table.get(20).upload.Add(2)
	table.update(nil, 0) // Both move to retired.
	table.collectTraffic()

	table.restoreTraffic([]adapter.UserTraffic{
		{UserID: 10, Upload: 5},
		{UserID: 20, Download: 7},
		{UserID: 30, Upload: 9},
		{UserID: 30, Download: 4},
	})
	traffic := trafficOf(table.collectTraffic())
	if traffic[10] != [2]int64{5, 0} || traffic[20] != [2]int64{0, 7} || traffic[30] != [2]int64{9, 4} {
		t.Fatalf("unexpected restored traffic: %+v", traffic)
	}
}
