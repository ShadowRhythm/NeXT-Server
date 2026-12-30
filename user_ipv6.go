package nextserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/common/reporter"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	boxOption "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	defaultUserIPv6AssignDelay      = 75 * time.Second
	defaultUserIPv6IdleReset        = 30 * time.Minute
	defaultUserIPv6CheckInterval    = 30 * time.Minute
	defaultUserIPv6ConfirmInterval  = 1 * time.Minute
	defaultUserIPv6RecoveryInterval = 5 * time.Minute
	defaultUserIPv6CheckTimeout     = 15 * time.Second
	defaultUserIPv6RetryDelay       = 5 * time.Second
	defaultUserIPv6FailureThreshold = 2
	userIPv6NotifyTimeout           = 10 * time.Second

	userIPv6StatusOK       = "ok"
	userIPv6StatusFallback = "fallback"
)

var defaultUserIPv6CheckTargets = []string{
	"[2606:4700:4700::1111]:443",
	"[2001:4860:4860::8888]:443",
}

type userIPv6HealthConfig struct {
	enabled          bool
	interval         time.Duration
	timeout          time.Duration
	failureThreshold int
	targets          []M.Socksaddr
	notifyURL        string
}

type userIPv6Config struct {
	prefix      netip.Prefix
	key         string
	assignDelay time.Duration
	idleReset   time.Duration
	healthCheck userIPv6HealthConfig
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
	assignDelay := defaultUserIPv6AssignDelay
	if options.UserIPv6.AssignDelay != nil {
		if *options.UserIPv6.AssignDelay < 0 {
			return nil, E.New("user_ipv6: invalid assign_delay")
		}
		assignDelay = time.Duration(*options.UserIPv6.AssignDelay)
	}
	idleReset := defaultUserIPv6IdleReset
	if options.UserIPv6.IdleReset != nil {
		if *options.UserIPv6.IdleReset < 0 {
			return nil, E.New("user_ipv6: invalid idle_reset")
		}
		idleReset = time.Duration(*options.UserIPv6.IdleReset)
	}
	healthCheck, err := parseUserIPv6HealthCheck(options.UserIPv6.HealthCheck)
	if err != nil {
		return nil, err
	}
	return &userIPv6Config{
		prefix:      prefix.Masked(),
		key:         options.Key,
		assignDelay: assignDelay,
		idleReset:   idleReset,
		healthCheck: healthCheck,
	}, nil
}

func parseUserIPv6HealthCheck(hc *option.UserIPv6HealthCheckOptions) (userIPv6HealthConfig, error) {
	if hc != nil && hc.Disabled {
		return userIPv6HealthConfig{enabled: false}, nil
	}
	cfg := userIPv6HealthConfig{
		enabled:          true,
		interval:         defaultUserIPv6CheckInterval,
		timeout:          defaultUserIPv6CheckTimeout,
		failureThreshold: defaultUserIPv6FailureThreshold,
	}
	targetStrings := defaultUserIPv6CheckTargets
	if hc != nil {
		if hc.Interval < 0 {
			return userIPv6HealthConfig{}, E.New("user_ipv6.health_check: invalid interval")
		}
		if hc.Interval > 0 {
			cfg.interval = time.Duration(hc.Interval)
		}
		if hc.Timeout < 0 {
			return userIPv6HealthConfig{}, E.New("user_ipv6.health_check: invalid timeout")
		}
		if hc.Timeout > 0 {
			cfg.timeout = time.Duration(hc.Timeout)
		}
		if hc.FailureThreshold < 0 {
			return userIPv6HealthConfig{}, E.New("user_ipv6.health_check: invalid failure_threshold")
		}
		if hc.FailureThreshold > 0 {
			cfg.failureThreshold = hc.FailureThreshold
		}
		if len(hc.Targets) > 0 {
			targetStrings = hc.Targets
		}
		notifyURL := strings.TrimSpace(hc.NotifyURL)
		if notifyURL != "" {
			parsed, err := url.Parse(notifyURL)
			if err != nil {
				return userIPv6HealthConfig{}, E.Cause(err, "user_ipv6.health_check: parse notify_url")
			}
			if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				return userIPv6HealthConfig{}, E.New("user_ipv6.health_check: notify_url must be http or https")
			}
			cfg.notifyURL = notifyURL
		}
	}
	cfg.targets = make([]M.Socksaddr, 0, len(targetStrings))
	for _, raw := range targetStrings {
		addr := M.ParseSocksaddr(strings.TrimSpace(raw))
		if !addr.IsValid() || addr.Port == 0 {
			return userIPv6HealthConfig{}, E.New("user_ipv6.health_check: invalid target: ", raw)
		}
		if addr.IsIPv4() {
			return userIPv6HealthConfig{}, E.New("user_ipv6.health_check: target must be IPv6 or domain: ", raw)
		}
		cfg.targets = append(cfg.targets, addr)
	}
	return cfg, nil
}

// addressForUser deterministically maps a panel user ID and rotation epoch into
// the configured IPv6 prefix using HMAC-SHA256.
func (c *userIPv6Config) addressForUser(userID, epoch int) netip.Addr {
	mac := hmac.New(sha256.New, []byte(c.key))
	var idBuf [64]byte
	msg := strconv.AppendInt(idBuf[:0], int64(userID), 10)
	if epoch != 0 {
		msg = append(msg, ':')
		msg = strconv.AppendInt(msg, int64(epoch), 10)
	}
	mac.Write(msg)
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

func (s *Server) userIPv6Prefix() string {
	if s.userIPv6 == nil {
		return ""
	}
	return s.userIPv6.prefix.String()
}

func (s *Server) userIPv6Status() string {
	if s.userIPv6 == nil {
		return ""
	}
	// Defer status reporting until the monitor confirms an initial healthy or
	// fallback state so restarts do not overwrite a panel fallback state with "ok".
	if s.userIPv6Monitor != nil && !s.userIPv6Monitor.hasStatus() {
		return ""
	}
	if s.userIPv6Monitor != nil && s.userIPv6Monitor.inFallback() {
		return userIPv6StatusFallback
	}
	return userIPv6StatusOK
}

func (s *Server) buildUserDialer(userID, epoch int) (N.Dialer, error) {
	return s.buildUserDialerWithOptions(userID, epoch, common.PtrValueOrDefault(s.options.Dialer))
}

func (s *Server) buildProbeDialer() (N.Dialer, error) {
	if s.userIPv6 == nil {
		return nil, nil
	}
	dialerOptions := common.PtrValueOrDefault(s.options.Dialer)
	if s.userIPv6.healthCheck.timeout > 0 {
		dialerOptions.ConnectTimeout = badoption.Duration(s.userIPv6.healthCheck.timeout)
	}
	return s.buildUserDialerWithOptions(0, 0, dialerOptions)
}

func (s *Server) buildUserDialerWithOptions(userID, epoch int, dialerOptions boxOption.DialerOptions) (N.Dialer, error) {
	if s.userIPv6 == nil {
		return nil, nil
	}
	bindAddr := badoption.Addr(s.userIPv6.addressForUser(userID, epoch))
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

type userIPv6Monitor struct {
	ctx              context.Context
	logger           log.ContextLogger
	reporter         reporter.Reporter
	prefix           string
	hostname         string
	targets          []M.Socksaddr
	interval         time.Duration
	timeout          time.Duration
	retryDelay       time.Duration
	failureThreshold int
	notifyURL        string
	httpClient       *http.Client

	probeDialer         N.Dialer
	mainDialer          N.Dialer
	consecutiveFailures atomic.Int32
	fallback            atomic.Bool
	statusKnown         atomic.Bool
}

func newUserIPv6Monitor(
	ctx context.Context,
	logger log.ContextLogger,
	errorReporter reporter.Reporter,
	prefix string,
	cfg userIPv6HealthConfig,
	probeDialer N.Dialer,
	mainDialer N.Dialer,
) *userIPv6Monitor {
	hostname, _ := os.Hostname()
	threshold := cfg.failureThreshold
	if threshold <= 0 {
		threshold = defaultUserIPv6FailureThreshold
	}
	return &userIPv6Monitor{
		ctx:              ctx,
		logger:           logger,
		reporter:         errorReporter,
		prefix:           prefix,
		hostname:         hostname,
		targets:          cfg.targets,
		interval:         cfg.interval,
		timeout:          cfg.timeout,
		retryDelay:       defaultUserIPv6RetryDelay,
		failureThreshold: threshold,
		notifyURL:        cfg.notifyURL,
		httpClient:       &http.Client{Timeout: userIPv6NotifyTimeout},
		probeDialer:      probeDialer,
		mainDialer:       mainDialer,
	}
}

func (m *userIPv6Monitor) inFallback() bool {
	return m != nil && m.fallback.Load()
}

func (m *userIPv6Monitor) hasStatus() bool {
	return m != nil && m.statusKnown.Load()
}

func (m *userIPv6Monitor) nextInterval() time.Duration {
	if m.inFallback() && m.interval > defaultUserIPv6RecoveryInterval {
		return defaultUserIPv6RecoveryInterval
	}
	if !m.inFallback() && m.consecutiveFailures.Load() > 0 && m.interval > defaultUserIPv6ConfirmInterval {
		return defaultUserIPv6ConfirmInterval
	}
	return m.interval
}

func (m *userIPv6Monitor) run(loops *sync.WaitGroup) {
	defer loops.Done()
	defer m.reporter.Recover()
	defer m.httpClient.CloseIdleConnections()
	m.checkOnce()
	timer := time.NewTimer(m.nextInterval())
	defer timer.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-timer.C:
			m.checkOnce()
			timer.Reset(m.nextInterval())
		}
	}
}

func (m *userIPv6Monitor) markHealthy() {
	m.consecutiveFailures.Store(0)
	recovered := m.fallback.CompareAndSwap(true, false)
	m.statusKnown.Store(true)
	if recovered {
		m.logger.Warn("user_ipv6 outbound recovered, resuming per-user IPv6 (prefix=", m.prefix, ")")
		m.sendNotification(true, "")
	}
}

func (m *userIPv6Monitor) checkOnce() {
	if m.ctx.Err() != nil {
		return
	}
	probeErr := m.probeTargets(m.probeDialer)
	if probeErr == nil {
		m.markHealthy()
		return
	}
	if m.ctx.Err() != nil {
		return
	}
	// Debounce transient packet loss before verifying against mainDialer.
	if m.retryDelay > 0 {
		timer := time.NewTimer(m.retryDelay)
		select {
		case <-m.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if retryErr := m.probeTargets(m.probeDialer); retryErr == nil {
			m.markHealthy()
			return
		} else {
			probeErr = retryErr
		}
	}
	// Only fall back when the primary node dialer can still reach a target,
	// so a complete node outage does not falsely trigger fallback.
	if mainErr := m.probeTargets(m.mainDialer); mainErr != nil {
		m.consecutiveFailures.Store(0)
		if !E.IsClosedOrCanceled(mainErr) {
			m.logger.Debug("user_ipv6 probe skipped fallback because main dialer also failed: ", mainErr)
		}
		return
	}
	if m.inFallback() {
		return
	}
	failures := int(m.consecutiveFailures.Add(1))
	if failures < m.failureThreshold {
		m.logger.Warn("user_ipv6 probe failed (", failures, "/", m.failureThreshold, "), rechecking in ", m.nextInterval(), " (prefix=", m.prefix, "): ", probeErr)
		return
	}
	triggered := m.fallback.CompareAndSwap(false, true)
	m.statusKnown.Store(true)
	if triggered {
		m.logger.Error("user_ipv6 outbound unreachable, falling back to primary dialer (prefix=", m.prefix, "): ", probeErr)
		m.sendNotification(false, probeErr.Error())
	}
}

func (m *userIPv6Monitor) probeTargets(d N.Dialer) error {
	var errs []error
	for _, target := range m.targets {
		if m.ctx.Err() != nil {
			return m.ctx.Err()
		}
		dialCtx, cancel := context.WithTimeout(m.ctx, m.timeout)
		conn, err := dialProbeTarget(dialCtx, d, target)
		cancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		errs = append(errs, err)
	}
	return E.Errors(errs...)
}

func dialProbeTarget(ctx context.Context, d N.Dialer, target M.Socksaddr) (net.Conn, error) {
	if !target.IsFqdn() {
		return d.DialContext(ctx, N.NetworkTCP, target)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip6", target.Fqdn)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, addr := range addrs {
		conn, dialErr := d.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(addr.Unmap(), target.Port))
		if dialErr == nil {
			return conn, nil
		}
		errs = append(errs, dialErr)
	}
	return nil, E.Errors(errs...)
}

func (m *userIPv6Monitor) sendNotification(recovered bool, detail string) {
	if m.notifyURL == "" || m.ctx.Err() != nil {
		return
	}
	host := m.hostname
	if host == "" {
		host = "unknown"
	}
	var event, message string
	if recovered {
		event = "user_ipv6_recovered"
		message = "[NeXT-Server] " + host + " user_ipv6 (" + m.prefix + ") recovered"
	} else {
		event = "user_ipv6_fallback"
		message = "[NeXT-Server] " + host + " user_ipv6 (" + m.prefix + ") fallback active"
		if detail != "" {
			message += ": " + detail
		}
	}

	ctx, cancel := context.WithTimeout(m.ctx, userIPv6NotifyTimeout)
	defer cancel()

	var req *http.Request
	var err error
	if strings.Contains(m.notifyURL, "{message}") {
		targetURL := strings.ReplaceAll(m.notifyURL, "{message}", url.QueryEscape(message))
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	} else {
		payload, marshalErr := json.Marshal(struct {
			Event     string `json:"event"`
			Host      string `json:"host"`
			Prefix    string `json:"prefix"`
			Recovered bool   `json:"recovered"`
			Message   string `json:"message"`
			Timestamp string `json:"timestamp"`
		}{
			Event:     event,
			Host:      host,
			Prefix:    m.prefix,
			Recovered: recovered,
			Message:   message,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		if marshalErr != nil {
			return
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, m.notifyURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		m.logger.Warn("user_ipv6 notify request failed: ", err)
		return
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		if !E.IsClosedOrCanceled(err) {
			m.logger.Warn("user_ipv6 notify failed: ", err)
		}
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		m.logger.Warn("user_ipv6 notify returned HTTP ", resp.StatusCode)
	}
}
