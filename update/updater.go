// Package update provides self-update functionality for next-server.
// When the panel signals an upgrade, the server downloads the latest release
// binary from GitHub, replaces itself, and exits so the process manager
// (e.g. systemd) can restart it with the new binary.
package update

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	updateTimeout      = 5 * time.Minute
	stallTimeout       = 30 * time.Second
	maxReleaseJSONSize = 4 << 20   // 4 MiB
	maxChecksumSize    = 1 << 20   // 1 MiB
	maxBinarySize      = 256 << 20 // 256 MiB
	maxTarDrainSize    = 64 << 20  // 64 MiB
)

// ErrInProgress is returned when another upgrade in the same process is
// already running (e.g. multiple server entries receiving hb.Upgrade together).
var ErrInProgress = errors.New("upgrade already in progress")

var updateMu sync.Mutex

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Do downloads the latest release for the current platform from the given
// GitHub repo (e.g. "ShadowRhythm/NeXT-Server"), atomically replaces the
// running binary, then returns. The caller should exit so the process manager
// restarts it with the new binary.
func Do(ctx context.Context, repo string) error {
	if !updateMu.TryLock() {
		return ErrInProgress
	}
	defer updateMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	rel, err := fetchLatestRelease(ctx, repo)
	if err != nil {
		return fmt.Errorf("fetch release info: %w", err)
	}

	assetName, downloadURL, isTar := findAssetInfo(rel)
	if downloadURL == "" {
		return fmt.Errorf("no asset for %s/%s in release %s", runtime.GOOS, runtime.GOARCH, rel.TagName)
	}

	var expectedSHA256 string
	if checksumURL, perAsset := findChecksumAsset(rel, assetName); checksumURL != "" {
		sum, found, err := fetchExpectedSHA256(ctx, checksumURL, assetName, perAsset)
		if err != nil {
			return fmt.Errorf("fetch checksum: %w", err)
		}
		if found {
			expectedSHA256 = sum
		}
	}

	// Resolve the current executable path (follow symlinks)
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	exePath, err = filepath.EvalSymlinks(exePath)
	if err != nil {
		return fmt.Errorf("eval symlinks: %w", err)
	}
	exeDir := filepath.Dir(exePath)

	// Stream download + extraction directly to a temp file in the same directory
	// as exePath so os.Rename is atomic on the same filesystem without touching /tmp.
	binTmp, err := os.CreateTemp(exeDir, ".next-server-bin-*")
	if err != nil {
		// Fallback to default temp dir if exeDir is not writable for temp files
		binTmp, err = os.CreateTemp("", "next-server-bin-*")
		if err != nil {
			return fmt.Errorf("create binary temp: %w", err)
		}
	}
	binTmpName := binTmp.Name()
	defer os.Remove(binTmpName)

	if err := downloadBinaryWithRetry(ctx, downloadURL, isTar, expectedSHA256, binTmp); err != nil {
		binTmp.Close()
		return err
	}
	if err := binTmp.Chmod(0o755); err != nil {
		binTmp.Close()
		return fmt.Errorf("chmod binary: %w", err)
	}
	if err := binTmp.Close(); err != nil {
		return fmt.Errorf("close binary temp: %w", err)
	}

	// Atomic replace: try rename first (works on same filesystem), then copy
	if err := os.Rename(binTmpName, exePath); err != nil {
		if err2 := copyReplace(binTmpName, exePath); err2 != nil {
			return fmt.Errorf("replace binary (rename: %v; copy: %v)", err, err2)
		}
	}

	return nil
}

type idleTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	if c.timeout > 0 {
		if err := c.Conn.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

func newUpdateClient(network string, readIdle time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			if network != "" {
				netw = network
			}
			conn, err := dialer.DialContext(ctx, netw, addr)
			if err != nil {
				return nil, err
			}
			if readIdle > 0 {
				return &idleTimeoutConn{Conn: conn, timeout: readIdle}, nil
			}
			return conn, nil
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: transport}
}

func fetchLatestRelease(ctx context.Context, repo string) (*ghRelease, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	var apiErr error
	for _, network := range []string{"", "tcp4"} {
		if ctx.Err() != nil {
			break
		}
		rel, err := fetchLatestReleaseFromAPI(ctx, apiURL, network)
		if err == nil {
			return rel, nil
		}
		apiErr = err
	}
	// Fallback to GitHub web redirect when api.github.com is rate-limited (403/429).
	webURL := fmt.Sprintf("https://github.com/%s/releases/latest", repo)
	for _, network := range []string{"", "tcp4"} {
		if ctx.Err() != nil {
			break
		}
		if rel, err := fetchLatestReleaseFromRedirect(ctx, repo, webURL, network); err == nil {
			return rel, nil
		}
	}
	return nil, apiErr
}

func fetchLatestReleaseFromAPI(ctx context.Context, apiURL, network string) (*ghRelease, error) {
	client := newUpdateClient(network, stallTimeout)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseJSONSize)).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func fetchLatestReleaseFromRedirect(ctx context.Context, repo, webURL, network string) (*ghRelease, error) {
	client := newUpdateClient(network, stallTimeout)
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, webURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return nil, fmt.Errorf("GitHub releases redirect: HTTP %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "/releases/tag/") {
		return nil, fmt.Errorf("unexpected redirect location: %q", loc)
	}
	tag := path.Base(strings.TrimSuffix(loc, "/"))
	if tag == "" || tag == "latest" {
		return nil, fmt.Errorf("invalid release tag in %q", loc)
	}
	tagged := fmt.Sprintf("next-server-%s-%s-%s.tar.gz", tag, runtime.GOOS, runtime.GOARCH)
	baseURL := fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag)
	assets := []ghAsset{{
		Name:               tagged,
		BrowserDownloadURL: baseURL + "/" + tagged,
	}}
	probeClient := newUpdateClient(network, stallTimeout)
	defer probeClient.CloseIdleConnections()
	if checksumAsset, ok := probeChecksumAsset(ctx, probeClient, baseURL, tagged); ok {
		assets = append(assets, checksumAsset)
	}
	return &ghRelease{
		TagName: tag,
		Assets:  assets,
	}, nil
}

func probeChecksumAsset(ctx context.Context, client *http.Client, baseURL, taggedAsset string) (ghAsset, bool) {
	for _, candidate := range []string{taggedAsset + ".sha256", "checksums.txt"} {
		candidateURL := baseURL + "/" + candidate
		headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, candidateURL, nil)
		if err != nil {
			continue
		}
		headResp, err := client.Do(headReq)
		if err != nil {
			continue
		}
		_ = headResp.Body.Close()
		if headResp.StatusCode == http.StatusOK {
			return ghAsset{
				Name:               candidate,
				BrowserDownloadURL: candidateURL,
			}, true
		}
	}
	return ghAsset{}, false
}

// findAsset returns the download URL and whether it is a .tar.gz archive.
// It tries "<name>-<tag>-<os>-<arch>.tar.gz", then "<name>-<os>-<arch>".
func findAsset(rel *ghRelease) (url string, isTar bool) {
	_, url, isTar = findAssetInfo(rel)
	return url, isTar
}

func findAssetInfo(rel *ghRelease) (name, url string, isTar bool) {
	tagged := fmt.Sprintf("next-server-%s-%s-%s.tar.gz", rel.TagName, runtime.GOOS, runtime.GOARCH)
	plain := fmt.Sprintf("next-server-%s-%s", runtime.GOOS, runtime.GOARCH)
	for _, a := range rel.Assets {
		if a.Name == tagged {
			return a.Name, a.BrowserDownloadURL, true
		}
	}
	for _, a := range rel.Assets {
		if a.Name == plain {
			return a.Name, a.BrowserDownloadURL, false
		}
	}
	return "", "", false
}

func findChecksumAsset(rel *ghRelease, assetName string) (url string, perAsset bool) {
	perAssetName := assetName + ".sha256"
	for _, a := range rel.Assets {
		if a.Name == perAssetName {
			return a.BrowserDownloadURL, true
		}
	}
	for _, a := range rel.Assets {
		switch strings.ToLower(a.Name) {
		case "checksums.txt", "sha256sums", "sha256sums.txt":
			return a.BrowserDownloadURL, false
		}
	}
	return "", false
}

func fetchExpectedSHA256(ctx context.Context, checksumURL, assetName string, perAsset bool) (string, bool, error) {
	var lastErr error
	for _, network := range []string{"", "tcp4"} {
		if ctx.Err() != nil {
			break
		}
		client := newUpdateClient(network, stallTimeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
		if err != nil {
			client.CloseIdleConnections()
			return "", false, err
		}
		resp, err := client.Do(req)
		if err != nil {
			client.CloseIdleConnections()
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxChecksumSize+1))
		resp.Body.Close()
		client.CloseIdleConnections()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if len(data) > maxChecksumSize {
			return "", false, fmt.Errorf("checksum file exceeds %d bytes", maxChecksumSize)
		}
		return parseSHA256Checksum(string(data), assetName, perAsset)
	}
	return "", false, lastErr
}

func isValidSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func parseSHA256Checksum(content, assetName string, perAsset bool) (string, bool, error) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !isValidSHA256Hex(fields[0]) {
			continue
		}
		hash := strings.ToLower(fields[0])
		if perAsset && len(fields) == 1 {
			return hash, true, nil
		}
		if len(fields) >= 2 {
			name := strings.TrimPrefix(fields[1], "*")
			if name == assetName || path.Base(name) == assetName {
				return hash, true, nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, err
	}
	if perAsset {
		return "", false, fmt.Errorf("no valid sha256 checksum found for %s", assetName)
	}
	return "", false, nil
}

func downloadBinaryWithRetry(ctx context.Context, url string, isTar bool, expectedSHA256 string, dst *os.File) error {
	var lastErr error
	// Try default dual-stack first, then fall back to IPv4 twice in case IPv6
	// to release-assets.githubusercontent.com is throttled/blackholed or CDN resets.
	for i, network := range []string{"", "tcp4", "tcp4"} {
		if ctx.Err() != nil {
			break
		}
		if i > 0 {
			if err := dst.Truncate(0); err != nil {
				return err
			}
			if _, err := dst.Seek(0, io.SeekStart); err != nil {
				return err
			}
		}
		client := newUpdateClient(network, stallTimeout)
		err := downloadBinaryWithClientAndChecksum(ctx, client, url, isTar, expectedSHA256, dst)
		client.CloseIdleConnections()
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

func downloadBinary(ctx context.Context, url string, isTar bool, dst io.Writer) error {
	return downloadBinaryWithClientAndChecksum(ctx, http.DefaultClient, url, isTar, "", dst)
}

func downloadBinaryWithClient(ctx context.Context, client *http.Client, url string, isTar bool, dst io.Writer) error {
	return downloadBinaryWithClientAndChecksum(ctx, client, url, isTar, "", dst)
}

func downloadBinaryWithClientAndChecksum(ctx context.Context, client *http.Client, url string, isTar bool, expectedSHA256 string, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	var body io.Reader = resp.Body
	var hasher io.Writer
	h := sha256.New()
	if expectedSHA256 != "" {
		hasher = h
		body = io.TeeReader(resp.Body, hasher)
	}
	if isTar {
		if err := extractBinaryFromTarGz(body, dst); err != nil {
			return fmt.Errorf("extract binary: %w", err)
		}
		if hasher != nil {
			drained, err := io.Copy(io.Discard, io.LimitReader(body, maxTarDrainSize+1))
			if err != nil {
				return fmt.Errorf("download: %w", err)
			}
			if drained > maxTarDrainSize {
				return fmt.Errorf("download: trailing archive data exceeds %d bytes", maxTarDrainSize)
			}
			actual := hex.EncodeToString(h.Sum(nil))
			if !strings.EqualFold(actual, expectedSHA256) {
				return fmt.Errorf("checksum mismatch: got %s, want %s", actual, expectedSHA256)
			}
		}
		return nil
	}
	n, err := io.Copy(dst, io.LimitReader(body, maxBinarySize+1))
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n > maxBinarySize {
		return fmt.Errorf("download: binary exceeds %d bytes", maxBinarySize)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return fmt.Errorf("download: incomplete body (%d of %d bytes)", n, resp.ContentLength)
	}
	if hasher != nil {
		actual := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(actual, expectedSHA256) {
			return fmt.Errorf("checksum mismatch: got %s, want %s", actual, expectedSHA256)
		}
	}
	return nil
}

func extractBinaryFromTarGz(r io.Reader, dst io.Writer) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if base == "next-server" || (strings.HasPrefix(base, "next-server-") && !strings.Contains(base, ".")) {
			n, err := io.Copy(dst, io.LimitReader(tr, maxBinarySize+1))
			if err != nil {
				return err
			}
			if n > maxBinarySize {
				return fmt.Errorf("binary exceeds %d bytes", maxBinarySize)
			}
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("binary 'next-server' not found in archive")
	}
	// Drain trailing tar padding so gzip verifies the full CRC32 and length trailer.
	drained, err := io.Copy(io.Discard, io.LimitReader(gz, maxTarDrainSize+1))
	if err != nil {
		return err
	}
	if drained > maxTarDrainSize {
		return fmt.Errorf("archive trailing data exceeds %d bytes", maxTarDrainSize)
	}
	return nil
}

func copyReplace(src, dst string) error {
	dstDir := filepath.Dir(dst)
	// 1. Try to create a temp file in dstDir, copy src to it, and rename it over dst.
	// Since temp file is in dstDir, rename will be on the same filesystem.
	// In Linux, rename over a running binary succeeds (unlinking the old inode without ETXTBSY).
	tmp, err := os.CreateTemp(dstDir, ".next-server-copy-*")
	if err == nil {
		tmpName := tmp.Name()
		defer os.Remove(tmpName)

		in, err := os.Open(src)
		if err != nil {
			tmp.Close()
			return err
		}
		defer in.Close()

		if _, err := io.Copy(tmp, in); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Chmod(0o755); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}

		if err := os.Rename(tmpName, dst); err == nil {
			return nil
		}
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	// 2. If creating temp in dstDir or rename fails, back up dst first (unlink avoids ETXTBSY on running binary)
	backup := dst + ".old"
	_ = os.Remove(backup)
	hasBackup := false
	if err := os.Rename(dst, backup); err == nil {
		hasBackup = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	restoreBackup := func() {
		if hasBackup {
			_ = os.Rename(backup, dst)
		}
	}

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		restoreBackup()
		return err
	}

	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(dst)
		restoreBackup()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	if hasBackup {
		_ = os.Remove(backup)
	}
	return nil
}
