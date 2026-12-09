package option

// UserIPv6Options assigns each user a deterministic outbound IPv6 address
// within Prefix when Enabled is true.
type UserIPv6Options struct {
	Enabled bool   `json:"enabled,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
	// Salt keys the user-to-address mapping. When empty, the server key is used.
	Salt string `json:"salt,omitempty"`
}
