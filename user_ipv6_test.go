package nextserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/common/reporter"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	boxOption "github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestUserIPv6OptionsDecode(t *testing.T) {
	raw := `{
		"servers": [
			{
				"url": "https://panel.example.com",
				"key": "node-key"
			},
			{
				"url": "https://panel.example.com",
				"key": "node-key",
				"user_ipv6": {
					"enabled": true,
					"prefix": "2a13:edc0:1:7:8000::/65",
					"assign_delay": "75s",
					"idle_reset": "30m",
					"health_check": {
						"interval": "1800s",
						"timeout": "5s",
						"failure_threshold": 3,
						"targets": ["[2606:4700:4700::1111]:443"],
						"notify_url": "https://notify.example.com/hook?msg={message}"
					}
				}
			}
		]
	}`
	var opts option.Options
	dec := singJSON.NewDecoder(bytes.NewBufferString(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&opts); err != nil {
		t.Fatalf("decode options: %v", err)
	}
	if opts.Servers[0].UserIPv6 != nil {
		t.Fatalf("expected omitted user_ipv6 to be nil, got %+v", opts.Servers[0].UserIPv6)
	}
	got := opts.Servers[1].UserIPv6
	if got == nil || !got.Enabled || got.Prefix != "2a13:edc0:1:7:8000::/65" {
		t.Fatalf("unexpected decoded user_ipv6: %+v", got)
	}
	if got.AssignDelay == nil || time.Duration(*got.AssignDelay) != 75*time.Second {
		t.Fatalf("unexpected assign_delay: %+v", got.AssignDelay)
	}
	if got.IdleReset == nil || time.Duration(*got.IdleReset) != 30*time.Minute {
		t.Fatalf("unexpected idle_reset: %+v", got.IdleReset)
	}
	if got.HealthCheck == nil || time.Duration(got.HealthCheck.Interval) != 30*time.Minute || time.Duration(got.HealthCheck.Timeout) != 5*time.Second || got.HealthCheck.FailureThreshold != 3 {
		t.Fatalf("unexpected health_check: %+v", got.HealthCheck)
	}
}

func TestParseUserIPv6OptionsValidation(t *testing.T) {
	base := option.ServerOptions{
		URL: "https://panel.example.com",
		Key: "node-key",
	}

	if cfg, err := parseUserIPv6Options(base); err != nil || cfg != nil {
		t.Fatalf("expected nil, nil when omitted; got %v, %v", cfg, err)
	}

	disabled := base
	disabled.UserIPv6 = &option.UserIPv6Options{Enabled: false, Prefix: "not-a-prefix"}
	if cfg, err := parseUserIPv6Options(disabled); err != nil || cfg != nil {
		t.Fatalf("expected nil, nil when disabled; got %v, %v", cfg, err)
	}

	invalidCases := []struct {
		name   string
		mutate func(*option.ServerOptions)
	}{
		{
			name: "missing_prefix",
			mutate: func(o *option.ServerOptions) {
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true}
			},
		},
		{
			name: "bad_prefix",
			mutate: func(o *option.ServerOptions) {
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "invalid"}
			},
		},
		{
			name: "ipv4_prefix",
			mutate: func(o *option.ServerOptions) {
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "192.0.2.0/24"}
			},
		},
		{
			name: "ipv4_mapped_prefix",
			mutate: func(o *option.ServerOptions) {
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "::ffff:192.0.2.0/120"}
			},
		},
		{
			name: "prefix_128",
			mutate: func(o *option.ServerOptions) {
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::1/128"}
			},
		},
		{
			name: "with_front_proxy",
			mutate: func(o *option.ServerOptions) {
				o.FrontProxy = &option.FrontProxyOptions{Type: option.FrontProxyTypeSOCKS5, Server: "127.0.0.1:1080"}
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65"}
			},
		},
		{
			name: "with_inet6_bind_address",
			mutate: func(o *option.ServerOptions) {
				addr := badoption.Addr(netip.MustParseAddr("2a13:edc0:1:7::a"))
				o.Dialer = &boxOption.DialerOptions{
					AbstractDialerOptions: boxOption.AbstractDialerOptions{
						Inet6BindAddress: &addr,
					},
				}
				o.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65"}
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			tc.mutate(&opts)
			if _, err := parseUserIPv6Options(opts); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Unmasked prefix should be masked, and key should come from ServerOptions.Key.
	valid := base
	valid.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::1/65"}
	cfg, err := parseUserIPv6Options(valid)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.prefix != netip.MustParsePrefix("2a13:edc0:1:7:8000::/65") {
		t.Fatalf("expected masked prefix, got %v", cfg.prefix)
	}
	if cfg.key != base.Key {
		t.Fatalf("expected key %q, got %q", base.Key, cfg.key)
	}
	if cfg.assignDelay != 75*time.Second {
		t.Fatalf("expected default assignDelay 75s, got %v", cfg.assignDelay)
	}
	if cfg.idleReset != 30*time.Minute {
		t.Fatalf("expected default idleReset 30m, got %v", cfg.idleReset)
	}
	if !cfg.healthCheck.enabled || cfg.healthCheck.interval != 30*time.Minute || cfg.healthCheck.timeout != 15*time.Second || cfg.healthCheck.failureThreshold != 2 || len(cfg.healthCheck.targets) != 2 {
		t.Fatalf("unexpected default healthCheck config: %+v", cfg.healthCheck)
	}

	// assign_delay and idle_reset: explicit zero disables; custom positive is respected; negative is rejected.
	zeroDelay := badoption.Duration(0)
	optsZeroDelay := valid
	optsZeroDelay.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65", AssignDelay: &zeroDelay, IdleReset: &zeroDelay}
	if cfgZero, err := parseUserIPv6Options(optsZeroDelay); err != nil || cfgZero.assignDelay != 0 || cfgZero.idleReset != 0 {
		t.Fatalf("expected assignDelay=0 idleReset=0, got %+v, %v", cfgZero, err)
	}
	customDelay := badoption.Duration(5 * time.Minute)
	customIdle := badoption.Duration(30 * time.Minute)
	optsCustomDelay := valid
	optsCustomDelay.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65", AssignDelay: &customDelay, IdleReset: &customIdle}
	if cfgCustom, err := parseUserIPv6Options(optsCustomDelay); err != nil || cfgCustom.assignDelay != 5*time.Minute || cfgCustom.idleReset != 30*time.Minute {
		t.Fatalf("expected assignDelay=5m idleReset=30m, got %+v, %v", cfgCustom, err)
	}
	negDelay := badoption.Duration(-time.Second)
	optsNegDelay := valid
	optsNegDelay.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65", AssignDelay: &negDelay}
	if _, err := parseUserIPv6Options(optsNegDelay); err == nil {
		t.Fatalf("expected error for negative assign_delay")
	}
	optsNegIdle := valid
	optsNegIdle.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65", IdleReset: &negDelay}
	if _, err := parseUserIPv6Options(optsNegIdle); err == nil {
		t.Fatalf("expected error for negative idle_reset")
	}

	// Health check validation cases.
	hcInvalid := []struct {
		name string
		hc   *option.UserIPv6HealthCheckOptions
	}{
		{name: "negative_interval", hc: &option.UserIPv6HealthCheckOptions{Interval: badoption.Duration(-time.Second)}},
		{name: "negative_timeout", hc: &option.UserIPv6HealthCheckOptions{Timeout: badoption.Duration(-time.Second)}},
		{name: "negative_failure_threshold", hc: &option.UserIPv6HealthCheckOptions{FailureThreshold: -1}},
		{name: "invalid_target", hc: &option.UserIPv6HealthCheckOptions{Targets: []string{"no-port"}}},
		{name: "ipv4_target", hc: &option.UserIPv6HealthCheckOptions{Targets: []string{"1.1.1.1:443"}}},
		{name: "bad_notify_scheme", hc: &option.UserIPv6HealthCheckOptions{NotifyURL: "ftp://example.com/hook"}},
	}
	for _, tc := range hcInvalid {
		t.Run(tc.name, func(t *testing.T) {
			opts := valid
			opts.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::/65", HealthCheck: tc.hc}
			if _, err := parseUserIPv6Options(opts); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	disabledHC := valid
	disabledHC.UserIPv6 = &option.UserIPv6Options{
		Enabled:     true,
		Prefix:      "2a13:edc0:1:7:8000::/65",
		HealthCheck: &option.UserIPv6HealthCheckOptions{Disabled: true, NotifyURL: "invalid"},
	}
	cfgDisabledHC, err := parseUserIPv6Options(disabledHC)
	if err != nil || cfgDisabledHC.healthCheck.enabled {
		t.Fatalf("expected disabled healthCheck without error, got %+v, %v", cfgDisabledHC, err)
	}
}

func TestDeriveUserIPv6(t *testing.T) {
	for _, prefixStr := range []string{
		"2a13:edc0:1:7::/64",
		"2a13:edc0:1:7:8000::/65",
		"2001:db8:1234::/56",
		"2001:db8:1234:5600::/60",
		"2001:db8::/120",
		"2001:db8::/127",
	} {
		prefix := netip.MustParsePrefix(prefixStr)
		cfg := &userIPv6Config{prefix: prefix, key: "test-key"}
		seen := make(map[netip.Addr]int)
		for id := 1; id <= 50; id++ {
			addr := cfg.addressForUser(id, 0)
			if !prefix.Contains(addr) {
				t.Fatalf("prefix %s does not contain derived addr %s for user %d", prefix, addr, id)
			}
			if prefix.Bits() <= 126 && addr == prefix.Addr() {
				t.Fatalf("prefix %s generated all-zero host address %s for user %d", prefix, addr, id)
			}
			if cfg.addressForUser(id, 0) != addr {
				t.Fatalf("addressForUser(%d, 0) is not deterministic", id)
			}
			if rotated := cfg.addressForUser(id, 1); !prefix.Contains(rotated) || (prefix.Bits() <= 96 && rotated == addr) {
				t.Fatalf("epoch rotation failed for user %d in %s: base=%s rotated=%s", id, prefix, addr, rotated)
			}
			if prefix.Bits() <= 96 {
				if prev, dup := seen[addr]; dup {
					t.Fatalf("collision on %s between user %d and %d in %s", addr, prev, id, prefix)
				}
				seen[addr] = id
			}
		}

		otherKey := &userIPv6Config{prefix: prefix, key: "other-key"}
		if cfg.addressForUser(1, 0) == otherKey.addressForUser(1, 0) {
			t.Fatalf("different keys produced identical address in %s", prefix)
		}
	}
}

func TestDeriveUserIPv6Vectors(t *testing.T) {
	cases := []struct {
		prefix string
		key    string
		userID int
		epoch  int
		want   string
	}{
		{"2a13:edc0:1:7:8000::/65", "node-key", 101, 0, "2a13:edc0:1:7:c431:35d3:a913:3944"},
		{"2a13:edc0:1:7:8000::/65", "node-key", 101, 1, "2a13:edc0:1:7:e6d2:2138:8a51:ed09"},
		{"2a13:edc0:1:7:8000::/65", "node-key", 101, 2, "2a13:edc0:1:7:c1c9:d008:1138:28b7"},
		{"2a13:edc0:1:7::/64", "node-key", 1, 0, "2a13:edc0:1:7:a7e2:6524:ccde:b0de"},
	}
	for _, tc := range cases {
		cfg := &userIPv6Config{
			prefix: netip.MustParsePrefix(tc.prefix).Masked(),
			key:    tc.key,
		}
		if got := cfg.addressForUser(tc.userID, tc.epoch).String(); got != tc.want {
			t.Fatalf("addressForUser(%s, %q, %d, %d) = %s, want %s", tc.prefix, tc.key, tc.userID, tc.epoch, got, tc.want)
		}
	}
}

func TestServerUserIPv6Dialers(t *testing.T) {
	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	nopReporter, err := reporter.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Disabled by default: user dialer is nil and dialerForUser returns shared dialer.
	disabledSrv, err := NewServer(ctx, logger, nopReporter, option.ServerOptions{
		URL: "https://panel.example.com",
		Key: "node-key",
	})
	if err != nil {
		t.Fatalf("NewServer disabled: %v", err)
	}
	defer disabledSrv.Close()
	if disabledSrv.userIPv6Prefix() != "" {
		t.Fatalf("expected empty userIPv6Prefix when disabled, got %q", disabledSrv.userIPv6Prefix())
	}
	disabledSrv.users.update([]adapter.User{{ID: 1}}, 0)
	if u1 := disabledSrv.users.get(1); u1 == nil || u1.getDialer() != nil {
		t.Fatalf("expected nil per-user dialer when disabled")
	}
	if disabledSrv.dialerForUser(disabledSrv.users.get(1)) != disabledSrv.dialer {
		t.Fatalf("expected dialerForUser to fall back to shared dialer")
	}

	// Enabled with default assign_delay (75s): new user gets main dialer before
	// accumulating 75s connected time, and switches to dedicated dialer afterward.
	enabledSrv, err := NewServer(ctx, logger, nopReporter, option.ServerOptions{
		URL: "https://panel.example.com",
		Key: "node-key",
		UserIPv6: &option.UserIPv6Options{
			Enabled: true,
			Prefix:  "2a13:edc0:1:7:8000::/65",
		},
	})
	if err != nil {
		t.Fatalf("NewServer enabled: %v", err)
	}
	defer enabledSrv.Close()
	if got := enabledSrv.userIPv6Prefix(); got != "2a13:edc0:1:7:8000::/65" {
		t.Fatalf("userIPv6Prefix = %q, want 2a13:edc0:1:7:8000::/65", got)
	}

	enabledSrv.users.update([]adapter.User{{ID: 10}, {ID: 20}}, 0)
	u10 := enabledSrv.users.get(10)
	u20 := enabledSrv.users.get(20)
	if u10 == nil || u10.getDialer() == nil || u20 == nil || u20.getDialer() == nil {
		t.Fatalf("expected non-nil per-user dialers")
	}
	d10 := u10.getDialer()
	d20 := u20.getDialer()
	if enabledSrv.dialerForUser(u10) != enabledSrv.dialer {
		t.Fatalf("expected dialerForUser to return main dialer before assign_delay elapses")
	}
	u10.ipv6Eligible.Store(true)
	if enabledSrv.dialerForUser(u10) != d10 {
		t.Fatalf("expected dialerForUser to return user dialer after assign_delay elapses")
	}
	if d10 == enabledSrv.dialer || d10 == d20 {
		t.Fatalf("expected distinct per-user dialer instances")
	}
	if _, ok := d10.(*privateFilterDialer); !ok {
		t.Fatalf("expected privateFilterDialer wrapper, got %T", d10)
	}
	if _, ok := d10.(*privateFilterDialer).Dialer.(*dialer.DefaultDialer); !ok {
		t.Fatalf("expected inner *dialer.DefaultDialer, got %T", d10.(*privateFilterDialer).Dialer)
	}

	// Existing user keeps its dialer across updates when epoch is unchanged,
	// and hot-swaps its dialer when ipv6_epoch changes.
	enabledSrv.users.update([]adapter.User{{ID: 10, IPv6Epoch: 0}, {ID: 30}}, 0)
	if enabledSrv.users.get(10) != u10 || u10.getDialer() != d10 {
		t.Fatalf("expected kept user state and dialer to persist when epoch unchanged")
	}
	if u30 := enabledSrv.users.get(30); u30 == nil || u30.getDialer() == nil {
		t.Fatalf("expected new user to get a dialer")
	}

	enabledSrv.users.update([]adapter.User{{ID: 10, IPv6Epoch: 1}, {ID: 30}}, 0)
	d10Rotated := u10.getDialer()
	if d10Rotated == nil || d10Rotated == d10 {
		t.Fatalf("expected dialer to hot-update when ipv6_epoch changed")
	}

	// AllowPrivateDestinations skips privateFilterDialer wrapper.
	allowPrivateSrv, err := NewServer(ctx, logger, nopReporter, option.ServerOptions{
		URL:                      "https://panel.example.com",
		Key:                      "node-key",
		AllowPrivateDestinations: true,
		UserIPv6: &option.UserIPv6Options{
			Enabled: true,
			Prefix:  "2a13:edc0:1:7:8000::/65",
		},
	})
	if err != nil {
		t.Fatalf("NewServer allow_private_destinations: %v", err)
	}
	defer allowPrivateSrv.Close()
	allowPrivateSrv.users.update([]adapter.User{{ID: 1}}, 0)
	if _, ok := allowPrivateSrv.users.get(1).getDialer().(*dialer.DefaultDialer); !ok {
		t.Fatalf("expected direct *dialer.DefaultDialer, got %T", allowPrivateSrv.users.get(1).getDialer())
	}

	// Probe dialer uses health_check.timeout instead of dialer.connect_timeout.
	slowHC, err := NewServer(ctx, logger, nopReporter, option.ServerOptions{
		URL: "https://panel.example.com",
		Key: "node-key",
		Dialer: &boxOption.DialerOptions{
			AbstractDialerOptions: boxOption.AbstractDialerOptions{
				ConnectTimeout: badoption.Duration(2 * time.Second),
			},
		},
		UserIPv6: &option.UserIPv6Options{
			Enabled: true,
			Prefix:  "2a13:edc0:1:7:8000::/65",
			HealthCheck: &option.UserIPv6HealthCheckOptions{
				Timeout: badoption.Duration(25 * time.Second),
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServer slowHC: %v", err)
	}
	defer slowHC.Close()
	if slowHC.userIPv6Monitor == nil || slowHC.userIPv6Monitor.timeout != 25*time.Second {
		t.Fatalf("expected monitor timeout 25s, got %+v", slowHC.userIPv6Monitor)
	}

	// NetworkStrategy conflict with Inet6BindAddress is caught at NewServer time.
	strategy := boxOption.NetworkStrategy(0)
	_, err = NewServer(ctx, logger, nopReporter, option.ServerOptions{
		URL: "https://panel.example.com",
		Key: "node-key",
		Dialer: &boxOption.DialerOptions{
			AbstractDialerOptions: boxOption.AbstractDialerOptions{
				NetworkStrategy: &strategy,
			},
		},
		UserIPv6: &option.UserIPv6Options{
			Enabled: true,
			Prefix:  "2a13:edc0:1:7:8000::/65",
		},
	})
	if err == nil {
		t.Fatalf("expected NewServer to fail when user_ipv6 conflicts with dialer.network_strategy")
	}
}

type stubProbeDialer struct {
	N.Dialer
	fail atomic.Bool
}

func (d *stubProbeDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	if d.fail.Load() {
		return nil, errors.New("probe dial failed")
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestUserIPv6MonitorFallbackAndRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logger := log.NewNOPFactory().Logger()
	nopReporter, err := reporter.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	probeDialer := &stubProbeDialer{}
	mainDialer := &stubProbeDialer{}
	server := &Server{
		ctx:      ctx,
		logger:   logger,
		reporter: nopReporter,
		dialer:   mainDialer,
		userIPv6: &userIPv6Config{prefix: netip.MustParsePrefix("2a13:edc0:1:7:8000::/65")},
	}
	user := newUserState(ctx, 42)
	user.setDialer(probeDialer)

	// When health checks are disabled (no monitor), status defaults to "ok".
	if got := server.userIPv6Status(); got != userIPv6StatusOK {
		t.Fatalf("expected %q when monitor disabled, got %q", userIPv6StatusOK, got)
	}

	mon := newUserIPv6Monitor(
		ctx,
		logger,
		nopReporter,
		server.userIPv6Prefix(),
		userIPv6HealthConfig{
			enabled:          true,
			interval:         30 * time.Minute,
			timeout:          time.Second,
			failureThreshold: 2,
			targets:          []M.Socksaddr{M.ParseSocksaddr("[2606:4700:4700::1111]:443")},
		},
		probeDialer,
		mainDialer,
	)
	mon.retryDelay = time.Millisecond
	server.userIPv6Monitor = mon

	// Before the first probe completes, status is omitted rather than falsely reporting "ok".
	if got := server.userIPv6Status(); got != "" {
		t.Fatalf("expected empty status before initial probe, got %q", got)
	}

	// Single failure on startup keeps status omitted while pending confirmation.
	probeDialer.fail.Store(true)
	mon.checkOnce()
	if mon.inFallback() || mon.consecutiveFailures.Load() != 1 || server.userIPv6Status() != "" {
		t.Fatalf("expected empty status during startup failure debounce, got fallback=%v failures=%d status=%q", mon.inFallback(), mon.consecutiveFailures.Load(), server.userIPv6Status())
	}
	probeDialer.fail.Store(false)

	// Healthy initially.
	mon.checkOnce()
	if mon.inFallback() || server.userIPv6Status() != userIPv6StatusOK {
		t.Fatalf("expected healthy status, got fallback=%v status=%s", mon.inFallback(), server.userIPv6Status())
	}
	if got := mon.nextInterval(); got != 30*time.Minute {
		t.Fatalf("healthy nextInterval() = %v, want 30m", got)
	}
	if server.dialerForUser(user) != probeDialer {
		t.Fatalf("expected user dialer when healthy")
	}

	// Both probe and main failing -> full outage, should NOT fall back or accumulate failures.
	probeDialer.fail.Store(true)
	mainDialer.fail.Store(true)
	mon.checkOnce()
	if mon.inFallback() || mon.consecutiveFailures.Load() != 0 {
		t.Fatalf("expected no fallback or failure count when main dialer also fails")
	}

	// Main works while probe fails once -> stays healthy pending confirmation, shortens interval to 1m.
	mainDialer.fail.Store(false)
	mon.checkOnce()
	if mon.inFallback() || mon.consecutiveFailures.Load() != 1 {
		t.Fatalf("expected single failure to debounce, got fallback=%v failures=%d", mon.inFallback(), mon.consecutiveFailures.Load())
	}
	if got := mon.nextInterval(); got != time.Minute {
		t.Fatalf("confirming nextInterval() = %v, want 1m", got)
	}
	if server.dialerForUser(user) != probeDialer {
		t.Fatalf("expected user dialer preserved during single-failure debounce")
	}

	// Transient blip clears on confirmation check -> resets failure count and interval.
	probeDialer.fail.Store(false)
	mon.checkOnce()
	if mon.inFallback() || mon.consecutiveFailures.Load() != 0 || mon.nextInterval() != 30*time.Minute {
		t.Fatalf("expected clean reset after transient failure, got fallback=%v failures=%d interval=%v", mon.inFallback(), mon.consecutiveFailures.Load(), mon.nextInterval())
	}

	// Two consecutive failures -> triggers fallback and 5m recovery interval.
	probeDialer.fail.Store(true)
	mon.checkOnce()
	mon.checkOnce()
	if !mon.inFallback() || server.userIPv6Status() != userIPv6StatusFallback {
		t.Fatalf("expected fallback status, got fallback=%v status=%s", mon.inFallback(), server.userIPv6Status())
	}
	if got := mon.nextInterval(); got != 5*time.Minute {
		t.Fatalf("fallback nextInterval() = %v, want 5m", got)
	}
	if server.dialerForUser(user) != mainDialer {
		t.Fatalf("expected dialerForUser to return mainDialer during fallback")
	}

	// Probe recovers -> resumes user dialer immediately.
	probeDialer.fail.Store(false)
	mon.checkOnce()
	if mon.inFallback() || mon.consecutiveFailures.Load() != 0 || server.userIPv6Status() != userIPv6StatusOK {
		t.Fatalf("expected recovered status, got fallback=%v failures=%d status=%s", mon.inFallback(), mon.consecutiveFailures.Load(), server.userIPv6Status())
	}
	if server.dialerForUser(user) != probeDialer {
		t.Fatalf("expected dialerForUser to resume user dialer after recovery")
	}
}

func TestUserIPv6MonitorNotifications(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logger := log.NewNOPFactory().Logger()
	nopReporter, err := reporter.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var getMessages []string
	var postEvents []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			getMessages = append(getMessages, r.URL.Query().Get("text"))
		case http.MethodPost:
			var body map[string]any
			if decErr := json.NewDecoder(r.Body).Decode(&body); decErr == nil {
				postEvents = append(postEvents, body)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	probeDialer := &stubProbeDialer{}
	mainDialer := &stubProbeDialer{}

	// Test {message} GET placeholder notification (e.g. Telegram/Bark) with default threshold=2.
	monGet := newUserIPv6Monitor(
		ctx,
		logger,
		nopReporter,
		"2a13:edc0:1:7:8000::/65",
		userIPv6HealthConfig{
			enabled:          true,
			interval:         time.Minute,
			timeout:          time.Second,
			failureThreshold: 2,
			targets:          []M.Socksaddr{M.ParseSocksaddr("[2606:4700:4700::1111]:443")},
			notifyURL:        srv.URL + "/sendMessage?text={message}",
		},
		probeDialer,
		mainDialer,
	)
	monGet.retryDelay = time.Millisecond

	probeDialer.fail.Store(true)
	monGet.checkOnce() // 1/2: debounced, no notification yet
	mu.Lock()
	if len(getMessages) != 0 {
		mu.Unlock()
		t.Fatalf("expected no notification on first failure, got %+v", getMessages)
	}
	mu.Unlock()
	monGet.checkOnce() // 2/2: enters fallback and notifies
	monGet.checkOnce() // repeated failure must not send duplicate notification
	probeDialer.fail.Store(false)
	monGet.checkOnce()

	mu.Lock()
	if len(getMessages) != 2 || !strings.Contains(getMessages[0], "fallback active") || !strings.Contains(getMessages[1], "recovered") {
		mu.Unlock()
		t.Fatalf("unexpected GET notifications: %+v", getMessages)
	}
	mu.Unlock()

	// Test JSON POST webhook notification with threshold=1.
	monPost := newUserIPv6Monitor(
		ctx,
		logger,
		nopReporter,
		"2a13:edc0:1:7:8000::/65",
		userIPv6HealthConfig{
			enabled:          true,
			interval:         time.Minute,
			timeout:          time.Second,
			failureThreshold: 1,
			targets:          []M.Socksaddr{M.ParseSocksaddr("[2606:4700:4700::1111]:443")},
			notifyURL:        srv.URL + "/webhook",
		},
		probeDialer,
		mainDialer,
	)
	monPost.retryDelay = time.Millisecond
	probeDialer.fail.Store(true)
	monPost.checkOnce()

	mu.Lock()
	defer mu.Unlock()
	if len(postEvents) != 1 || postEvents[0]["event"] != "user_ipv6_fallback" || postEvents[0]["prefix"] != "2a13:edc0:1:7:8000::/65" {
		t.Fatalf("unexpected POST notifications: %+v", postEvents)
	}
}

func TestUserIPv6AssignDelayAccumulatesActiveTime(t *testing.T) {
	ctx := context.Background()
	u := newUserState(ctx, 7)
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	delay := 3 * time.Minute

	// Short connectivity test (2s) does not qualify, even after long idle gaps.
	u.access.Lock()
	u.active = 1
	u.markConnectedLocked(t0)
	u.active = 0
	u.markDisconnectedLocked(t0.Add(2 * time.Second))
	u.access.Unlock()

	if u.hasUserIPv6DelayElapsed(delay, t0.Add(10*time.Minute)) {
		t.Fatalf("expected 2s test + 10m idle not to qualify for dedicated IPv6")
	}

	// Second 2s test at +10m only brings total active time to 4s.
	u.access.Lock()
	u.active = 1
	u.markConnectedLocked(t0.Add(10 * time.Minute))
	u.active = 0
	u.markDisconnectedLocked(t0.Add(10*time.Minute + 2*time.Second))
	u.access.Unlock()

	if got := u.connectedDuration(t0.Add(20 * time.Minute)); got != 4*time.Second {
		t.Fatalf("connectedDuration = %v, want 4s", got)
	}
	if u.hasUserIPv6DelayElapsed(delay, t0.Add(20*time.Minute)) {
		t.Fatalf("expected 4s total active time not to qualify")
	}

	// Sustained connection crosses 3m threshold (4s + 2m56s = 3m).
	tStart := t0.Add(20 * time.Minute)
	u.access.Lock()
	u.active = 1
	u.markConnectedLocked(tStart)
	u.access.Unlock()

	if u.hasUserIPv6DelayElapsed(delay, tStart.Add(2*time.Minute+55*time.Second)) {
		t.Fatalf("expected 2m59s total active time not to qualify yet")
	}
	if !u.hasUserIPv6DelayElapsed(delay, tStart.Add(2*time.Minute+56*time.Second)) {
		t.Fatalf("expected 3m0s total active time to qualify")
	}

	// Once eligible, stays eligible across short disconnects (< idle_reset=30m),
	// and resets after being idle >= 30m.
	u.ipv6IdleReset = 30 * time.Minute
	tDisc := tStart.Add(3 * time.Minute)
	u.access.Lock()
	u.active = 0
	u.markDisconnectedLocked(tDisc)
	u.access.Unlock()

	tShortReturn := tDisc.Add(15 * time.Minute)
	u.access.Lock()
	u.active = 1
	u.markConnectedLocked(tShortReturn)
	u.access.Unlock()
	if !u.hasUserIPv6DelayElapsed(delay, tShortReturn) {
		t.Fatalf("expected user returning within idle_reset (15m < 30m) to stay eligible")
	}

	u.access.Lock()
	u.active = 0
	u.markDisconnectedLocked(tShortReturn.Add(5 * time.Second))
	u.access.Unlock()

	tLongReturn := tShortReturn.Add(31 * time.Minute)
	u.access.Lock()
	u.active = 1
	u.markConnectedLocked(tLongReturn)
	u.access.Unlock()
	if u.hasUserIPv6DelayElapsed(delay, tLongReturn) {
		t.Fatalf("expected eligibility to reset after idle >= 30m")
	}

	// With idle_reset=0, eligibility never resets even after 24h idle.
	uPerm := newUserState(ctx, 9)
	uPerm.ipv6IdleReset = 0
	uPerm.access.Lock()
	uPerm.active = 1
	uPerm.markConnectedLocked(t0)
	uPerm.active = 0
	uPerm.markDisconnectedLocked(t0.Add(3 * time.Minute))
	uPerm.access.Unlock()
	if !uPerm.hasUserIPv6DelayElapsed(delay, t0.Add(24*time.Hour)) {
		t.Fatalf("expected eligible user with idle_reset=0 to stay eligible after 24h")
	}
	uPerm.access.Lock()
	uPerm.active = 1
	uPerm.markConnectedLocked(t0.Add(24 * time.Hour))
	uPerm.access.Unlock()
	if !uPerm.hasUserIPv6DelayElapsed(delay, t0.Add(24*time.Hour)) {
		t.Fatalf("expected idle_reset=0 not to clear eligibility on reconnect after 24h")
	}

	// Zero delay always qualifies immediately.
	fresh := newUserState(ctx, 8)
	if !fresh.hasUserIPv6DelayElapsed(0, t0) {
		t.Fatalf("expected assign_delay=0 to qualify immediately")
	}
}
