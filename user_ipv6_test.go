package nextserver

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/common/reporter"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	boxOption "github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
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
					"salt": "secret"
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
	if got == nil || !got.Enabled || got.Prefix != "2a13:edc0:1:7:8000::/65" || got.Salt != "secret" {
		t.Fatalf("unexpected decoded user_ipv6: %+v", got)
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

	// Unmasked prefix should be masked, and empty salt should default to Key.
	valid := base
	valid.UserIPv6 = &option.UserIPv6Options{Enabled: true, Prefix: "2a13:edc0:1:7:8000::1/65"}
	cfg, err := parseUserIPv6Options(valid)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.prefix != netip.MustParsePrefix("2a13:edc0:1:7:8000::/65") {
		t.Fatalf("expected masked prefix, got %v", cfg.prefix)
	}
	if cfg.salt != base.Key {
		t.Fatalf("expected salt fallback to Key %q, got %q", base.Key, cfg.salt)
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
		cfg := &userIPv6Config{prefix: prefix, salt: "test-salt"}
		seen := make(map[netip.Addr]int)
		for id := 1; id <= 50; id++ {
			addr := cfg.addressForUser(id)
			if !prefix.Contains(addr) {
				t.Fatalf("prefix %s does not contain derived addr %s for user %d", prefix, addr, id)
			}
			if prefix.Bits() <= 126 && addr == prefix.Addr() {
				t.Fatalf("prefix %s generated all-zero host address %s for user %d", prefix, addr, id)
			}
			if cfg.addressForUser(id) != addr {
				t.Fatalf("addressForUser(%d) is not deterministic", id)
			}
			if prefix.Bits() <= 96 {
				if prev, dup := seen[addr]; dup {
					t.Fatalf("collision on %s between user %d and %d in %s", addr, prev, id, prefix)
				}
				seen[addr] = id
			}
		}

		otherSalt := &userIPv6Config{prefix: prefix, salt: "other-salt"}
		if cfg.addressForUser(1) == otherSalt.addressForUser(1) {
			t.Fatalf("different salts produced identical address in %s", prefix)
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
	disabledSrv.users.update([]adapter.User{{ID: 1}}, 0)
	if u1 := disabledSrv.users.get(1); u1 == nil || u1.dialer != nil {
		t.Fatalf("expected nil per-user dialer when disabled")
	}
	if disabledSrv.dialerForUser(disabledSrv.users.get(1)) != disabledSrv.dialer {
		t.Fatalf("expected dialerForUser to fall back to shared dialer")
	}

	// Enabled: each user gets a distinct dialer wrapped with privateFilterDialer.
	enabledSrv, err := NewServer(ctx, logger, nopReporter, option.ServerOptions{
		URL: "https://panel.example.com",
		Key: "node-key",
		UserIPv6: &option.UserIPv6Options{
			Enabled: true,
			Prefix:  "2a13:edc0:1:7:8000::/65",
			Salt:    "fixed-salt",
		},
	})
	if err != nil {
		t.Fatalf("NewServer enabled: %v", err)
	}
	defer enabledSrv.Close()

	enabledSrv.users.update([]adapter.User{{ID: 10}, {ID: 20}}, 0)
	u10 := enabledSrv.users.get(10)
	u20 := enabledSrv.users.get(20)
	if u10 == nil || u10.dialer == nil || u20 == nil || u20.dialer == nil {
		t.Fatalf("expected non-nil per-user dialers")
	}
	if u10.dialer == enabledSrv.dialer || u10.dialer == u20.dialer {
		t.Fatalf("expected distinct per-user dialer instances")
	}
	if _, ok := u10.dialer.(*privateFilterDialer); !ok {
		t.Fatalf("expected privateFilterDialer wrapper, got %T", u10.dialer)
	}
	if _, ok := u10.dialer.(*privateFilterDialer).Dialer.(*dialer.DefaultDialer); !ok {
		t.Fatalf("expected inner *dialer.DefaultDialer, got %T", u10.dialer.(*privateFilterDialer).Dialer)
	}

	// Existing user keeps its dialer across updates; new user gets one.
	enabledSrv.users.update([]adapter.User{{ID: 10}, {ID: 30}}, 0)
	if enabledSrv.users.get(10) != u10 {
		t.Fatalf("expected kept user state to persist")
	}
	if u30 := enabledSrv.users.get(30); u30 == nil || u30.dialer == nil {
		t.Fatalf("expected new user to get a dialer")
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
	if _, ok := allowPrivateSrv.users.get(1).dialer.(*dialer.DefaultDialer); !ok {
		t.Fatalf("expected direct *dialer.DefaultDialer, got %T", allowPrivateSrv.users.get(1).dialer)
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
