// Package serverv1 implements NeXT-Panel Server API V1 (/api/server/v1).
package serverv1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/constant"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	E "github.com/sagernet/sing/common/exceptions"
)

const defaultTimeout = 30 * time.Second

// Error is an API error response: {"error": {"code", "message"}}.
type Error struct {
	Status  int
	Code    string
	Message string
}

// Refused reports whether the panel refused the request (4xx). The panel
// authenticates and validates a request before acting on it, and proxies in
// front of it answer 4xx without passing it on, so nothing was recorded.
// A 5xx is not a refusal: a gateway timing out while the panel still runs
// the request, or an error after its commit, leaves the outcome open.
func (e *Error) Refused() bool {
	return e.Status >= 400 && e.Status < 500
}

func (e *Error) Error() string {
	if e.Code == "" {
		return "HTTP " + http.StatusText(e.Status)
	}
	return e.Code + ": " + e.Message
}

// ErrNodeUnavailable is wrapped by FetchUsers when the panel refuses to serve
// users to this node at all, and the node must stop accepting them.
var ErrNodeUnavailable = errors.New("node unavailable")

var _ adapter.APIClient = (*Client)(nil)

type Client struct {
	httpClient *http.Client
	baseURL    string
	key        string
	localTLS   *option.InboundTLSOptions

	// Fetches only happen on the pull goroutine, so the ETags need no lock.
	infoETag  string
	usersETag string
	rulesETag string
}

func NewClient(options option.ServerOptions) (*Client, error) {
	baseURL, err := url.Parse(options.URL)
	if err != nil {
		return nil, E.Cause(err, "parse url")
	}
	if baseURL.Scheme != "http" && baseURL.Scheme != "https" {
		return nil, E.New("url must be http or https: ", options.URL)
	}
	if options.Key == "" {
		return nil, E.New("missing key")
	}
	timeout := time.Duration(options.Timeout)
	if timeout == 0 {
		timeout = defaultTimeout
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &Client{
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if baseURL.Scheme == "https" && req.URL.Scheme != "https" {
					return E.New("refusing redirect from https to ", req.URL.Scheme)
				}
				if !strings.EqualFold(req.URL.Host, baseURL.Host) {
					return E.New("refusing cross-host redirect to ", req.URL.Host)
				}
				if len(via) > 0 && via[0].Method != http.MethodGet && via[0].Method != http.MethodHead {
					return E.New("refusing redirect on ", via[0].Method, " request")
				}
				if len(via) >= 10 {
					return E.New("stopped after 10 redirects")
				}
				return nil
			},
		},
		baseURL:  strings.TrimSuffix(baseURL.String(), "/") + "/api/server/v1",
		key:      options.Key,
		localTLS: options.TLS,
	}, nil
}

// get fetches path into data. It returns false when the panel answered 304
// for the ETag in *etag, and updates *etag after a fresh response.
func (c *Client) get(ctx context.Context, path string, etag *string, data any) (bool, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return false, err
	}
	if *etag != "" {
		request.Header.Set("If-None-Match", *etag)
	}
	response, err := c.do(request, data)
	if err != nil {
		return false, E.Cause(err, "GET ", path)
	}
	if response.StatusCode == http.StatusNotModified {
		return false, nil
	}
	*etag = response.Header.Get("ETag")
	return true, nil
}

func (c *Client) send(ctx context.Context, method string, path string, body any) error {
	content, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(content))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	_, err = c.do(request, nil)
	if err != nil {
		return E.Cause(err, method, " ", path)
	}
	return nil
}

func (c *Client) do(request *http.Request, data any) (*http.Response, error) {
	request.Header.Set("Authorization", "Bearer "+c.key)
	request.Header.Set("Accept", "application/json")
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		return response, nil
	}
	if response.StatusCode != http.StatusOK {
		content, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return nil, readErr
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		apiErr := &Error{Status: response.StatusCode}
		var errorResponse struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(content, &errorResponse) == nil {
			apiErr.Code = errorResponse.Error.Code
			apiErr.Message = errorResponse.Error.Message
		}
		return nil, apiErr
	}
	if data != nil {
		envelope := struct {
			Data any `json:"data"`
		}{data}
		if err = json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&envelope); err != nil {
			return nil, E.Cause(err, "decode response")
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	}
	return response, nil
}

func (c *Client) Heartbeat(ctx context.Context, req adapter.HeartbeatRequest) (adapter.HeartbeatResponse, error) {
	content, err := json.Marshal(struct {
		OnlineUser     int    `json:"online_user"`
		Version        string `json:"version"`
		UserIPv6Prefix string `json:"user_ipv6_prefix,omitempty"`
		UserIPv6Status string `json:"user_ipv6_status,omitempty"`
	}{
		OnlineUser:     req.OnlineUsers,
		Version:        constant.Version,
		UserIPv6Prefix: req.UserIPv6Prefix,
		UserIPv6Status: req.UserIPv6Status,
	})
	if err != nil {
		return adapter.HeartbeatResponse{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/heartbeat", bytes.NewReader(content))
	if err != nil {
		return adapter.HeartbeatResponse{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.key)
	request.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(request)
	if err != nil {
		return adapter.HeartbeatResponse{}, E.Cause(err, "PUT /heartbeat")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return adapter.HeartbeatResponse{}, E.New("PUT /heartbeat: HTTP ", http.StatusText(resp.StatusCode))
	}
	var result struct {
		Upgrade bool `json:"upgrade"`
		Restart bool `json:"restart"`
		KickIPs []struct {
			UserID int    `json:"user_id"`
			IP     string `json:"ip"`
		} `json:"kick_ips"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil && !errors.Is(err, io.EOF) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return adapter.HeartbeatResponse{}, E.Cause(err, "PUT /heartbeat: decode response")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	kickIPs := make([]adapter.UserKickIP, 0, len(result.KickIPs))
	for _, item := range result.KickIPs {
		if item.UserID > 0 && item.IP != "" {
			kickIPs = append(kickIPs, adapter.UserKickIP{
				UserID: item.UserID,
				IP:     item.IP,
			})
		}
	}
	return adapter.HeartbeatResponse{
		Upgrade: result.Upgrade,
		Restart: result.Restart,
		KickIPs: kickIPs,
	}, nil
}

func (c *Client) ReportTraffic(ctx context.Context, reportID string, items []adapter.UserTraffic) error {
	type entry struct {
		UserID int   `json:"user_id"`
		U      int64 `json:"u"`
		D      int64 `json:"d"`
	}
	entries := make([]entry, 0, len(items))
	for _, item := range items {
		entries = append(entries, entry{item.UserID, item.Upload, item.Download})
	}
	return c.send(ctx, http.MethodPost, "/users/traffic", struct {
		Traffic  []entry `json:"traffic"`
		ReportID string  `json:"report_id,omitempty"`
	}{
		Traffic:  entries,
		ReportID: reportID,
	})
}

func (c *Client) ReportOnline(ctx context.Context, items []adapter.UserOnline) error {
	type entry struct {
		UserID int    `json:"user_id"`
		IP     string `json:"ip"`
	}
	entries := make([]entry, 0, len(items))
	for _, item := range items {
		entries = append(entries, entry{item.UserID, item.IP})
	}
	return c.send(ctx, http.MethodPost, "/users/online", struct {
		Online []entry `json:"online"`
	}{
		Online: entries,
	})
}

func (c *Client) ReportDetectLogs(ctx context.Context, reportID string, items []adapter.DetectLog) error {
	type entry struct {
		UserID int `json:"user_id"`
		RuleID int `json:"rule_id"`
	}
	entries := make([]entry, 0, len(items))
	for _, item := range items {
		entries = append(entries, entry{item.UserID, item.RuleID})
	}
	return c.send(ctx, http.MethodPost, "/users/detect_logs", struct {
		Logs     []entry `json:"logs"`
		ReportID string  `json:"report_id,omitempty"`
	}{
		Logs:     entries,
		ReportID: reportID,
	})
}
