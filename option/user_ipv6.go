package option

// UserIPv6Options assigns each user a deterministic outbound IPv6 address
// within Prefix when Enabled is true, keyed by the node communication key.
type UserIPv6Options struct {
	Enabled bool   `json:"enabled,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
}
