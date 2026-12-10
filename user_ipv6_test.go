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

		otherSalt := &userIPv6Config{prefix: prefix, salt: "other-salt"}
		if cfg.addressForUser(1, 0) == otherSalt.addressForUser(1, 0) {
			t.Fatalf("different salts produced identical address in %s", prefix)
		}
	}
}

func TestDeriveUserIPv6Vectors(t *testing.T) {
	cases := []struct {
		prefix string
		salt   string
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
			salt:   tc.salt,
		}
		if got := cfg.addressForUser(tc.userID, tc.epoch).String(); got != tc.want {
			t.Fatalf("addressForUser(%s, %q, %d, %d) = %s, want %s", tc.prefix, tc.salt, tc.userID, tc.epoch, got, tc.want)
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
