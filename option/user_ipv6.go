package option

import "github.com/sagernet/sing/common/json/badoption"

// UserIPv6Options assigns each user a deterministic outbound IPv6 address
// within Prefix when Enabled is true, keyed by the node communication key.
type UserIPv6Options struct {
	Enabled     bool                        `json:"enabled,omitempty"`
	Prefix      string                      `json:"prefix,omitempty"`
	HealthCheck *UserIPv6HealthCheckOptions `json:"health_check,omitempty"`
}

// UserIPv6HealthCheckOptions probes the derived IPv6 outbound periodically and
// falls back to the primary node dialer when it becomes unreachable.
type UserIPv6HealthCheckOptions struct {
	Disabled         bool               `json:"disabled,omitempty"`
	Interval         badoption.Duration `json:"interval,omitempty"`
	Timeout          badoption.Duration `json:"timeout,omitempty"`
	FailureThreshold int                `json:"failure_threshold,omitempty"`
	Targets          []string           `json:"targets,omitempty"`
	NotifyURL        string             `json:"notify_url,omitempty"`
}
