package nextserver

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/netip"
	"strconv"
	"strings"

	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
)

type userIPv6Config struct {
	prefix netip.Prefix
	salt   string
}

func parseUserIPv6Options(options option.ServerOptions) (*userIPv6Config, error) {
	if options.UserIPv6 == nil || !options.UserIPv6.Enabled {
		return nil, nil
	}
	if options.FrontProxy != nil && options.FrontProxy.Type != "" {
		return nil, E.New("user_ipv6 cannot be used with front_proxy")
	}
	if options.Dialer != nil && options.Dialer.Inet6BindAddress != nil {
		return nil, E.New("user_ipv6 conflicts with dialer.inet6_bind_address")
	}
	prefixText := strings.TrimSpace(options.UserIPv6.Prefix)
	if prefixText == "" {
		return nil, E.New("user_ipv6: missing prefix")
	}
	prefix, err := netip.ParsePrefix(prefixText)
	if err != nil {
		return nil, E.Cause(err, "user_ipv6: parse prefix")
	}
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return nil, E.New("user_ipv6: prefix must be IPv6: ", prefixText)
	}
	if prefix.Bits() >= 128 {
		return nil, E.New("user_ipv6: prefix length must be less than 128: ", prefix)
	}
	salt := options.UserIPv6.Salt
	if salt == "" {
		salt = options.Key
	}
	return &userIPv6Config{
		prefix: prefix.Masked(),
		salt:   salt,
	}, nil
}

// addressForUser deterministically maps a panel user ID into the configured
// IPv6 prefix using HMAC-SHA256.
func (c *userIPv6Config) addressForUser(userID int) netip.Addr {
	mac := hmac.New(sha256.New, []byte(c.salt))
	var idBuf [32]byte
	mac.Write(strconv.AppendInt(idBuf[:0], int64(userID), 10))
	sum := mac.Sum(nil)

	base := c.prefix.Addr().As16()
	var out [16]byte
	prefixBits := c.prefix.Bits()
	fullBytes := prefixBits / 8
	remBits := prefixBits % 8
	for i := 0; i < 16; i++ {
		switch {
		case i < fullBytes:
			out[i] = base[i]
		case i == fullBytes && remBits > 0:
			mask := byte(0xff >> remBits)
			out[i] = (base[i] &^ mask) | (sum[i] & mask)
		default:
			out[i] = sum[i]
		}
	}
	addr := netip.AddrFrom16(out)
	// Avoid the subnet-router anycast address (all-zero host bits) when at
	// least two host bits are available.
	if prefixBits <= 126 && addr == c.prefix.Addr() {
		out[15] ^= 1
		addr = netip.AddrFrom16(out)
	}
	return addr
}

func (s *Server) buildUserDialer(userID int) (N.Dialer, error) {
	if s.userIPv6 == nil {
		return nil, nil
	}
	dialerOptions := common.PtrValueOrDefault(s.options.Dialer)
	bindAddr := badoption.Addr(s.userIPv6.addressForUser(userID))
	dialerOptions.Inet6BindAddress = &bindAddr
	userDialer, err := dialer.NewDefault(s.ctx, dialerOptions)
	if err != nil {
		return nil, E.Cause(err, "create user ", userID, " dialer")
	}
	if !s.options.AllowPrivateDestinations {
		return &privateFilterDialer{
			Dialer:      userDialer,
			passDomains: !s.resolveDomain,
			local:       s.local,
		}, nil
	}
	return userDialer, nil
}
