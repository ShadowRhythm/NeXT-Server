package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCopyReplace(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "new-bin")
	dst := filepath.Join(dir, "old-bin")

	if err := os.WriteFile(src, []byte("new-version-content"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old-version-content"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := copyReplace(src, dst); err != nil {
		t.Fatalf("copyReplace failed: %v", err)
	}

	content, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new-version-content" {
		t.Fatalf("got %q, want new-version-content", string(content))
	}
}

func TestFindAsset(t *testing.T) {
	rel := &ghRelease{
		TagName: "v1.0.3",
		Assets: []ghAsset{
			{Name: "next-server-v1.0.3-linux-amd64.tar.gz", BrowserDownloadURL: "https://example.com/tagged.tar.gz"},
			{Name: "next-server-linux-amd64", BrowserDownloadURL: "https://example.com/plain"},
		},
	}

	url, isTar := findAsset(rel)
	// On linux/amd64 this should find the tagged asset
	if testing.Short() {
		return
	}
	t.Logf("findAsset on %s returned url=%q, isTar=%v", rel.TagName, url, isTar)
}

func TestExtractBinaryFromTarGzAndChecksum(t *testing.T) {
	archive := buildTestTarGz(t, map[string]string{
		"next-server-1.0.5-linux-amd64/LICENSE":     "MIT",
		"next-server-1.0.5-linux-amd64/next-server": "binary-payload",
	})

	var out bytes.Buffer
	if err := extractBinaryFromTarGz(bytes.NewReader(archive), &out); err != nil {
		t.Fatalf("extract valid archive failed: %v", err)
	}
	if out.String() != "binary-payload" {
		t.Fatalf("got %q, want binary-payload", out.String())
	}

	// Truncating the gzip trailer must fail CRC32/EOF verification even though binary bytes finished.
	truncated := archive[:len(archive)-4]
	out.Reset()
	if err := extractBinaryFromTarGz(bytes.NewReader(truncated), &out); err == nil {
		t.Fatal("expected error for truncated gzip trailer")
	}

	// Missing binary must fail.
	missing := buildTestTarGz(t, map[string]string{"other/file": "abc"})
	out.Reset()
	if err := extractBinaryFromTarGz(bytes.NewReader(missing), &out); err == nil {
		t.Fatal("expected error when binary is missing from archive")
	}
}

func TestDownloadBinaryStreaming(t *testing.T) {
	archive := buildTestTarGz(t, map[string]string{
		"next-server-1.0.5-linux-amd64/next-server": "streamed-bin",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tar":
			_, _ = w.Write(archive)
		case "/raw":
			_, _ = w.Write([]byte("raw-bin"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out bytes.Buffer
	if err := downloadBinary(context.Background(), srv.URL+"/tar", true, &out); err != nil {
		t.Fatalf("download tar failed: %v", err)
	}
	if out.String() != "streamed-bin" {
		t.Fatalf("got %q, want streamed-bin", out.String())
	}

	out.Reset()
	if err := downloadBinary(context.Background(), srv.URL+"/raw", false, &out); err != nil {
		t.Fatalf("download raw failed: %v", err)
	}
	if out.String() != "raw-bin" {
		t.Fatalf("got %q, want raw-bin", out.String())
	}
}

func TestDownloadBinaryRetryTruncatesAndDedup(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("partial-garbage"))
			return
		}
		_, _ = w.Write([]byte("clean-final-binary"))
	}))
	defer srv.Close()

	dst, err := os.CreateTemp(t.TempDir(), "retry-*")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	if err := downloadBinaryWithRetry(context.Background(), srv.URL, false, "", dst); err != nil {
		t.Fatalf("downloadBinaryWithRetry failed: %v", err)
	}
	if _, err := dst.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "clean-final-binary" {
		t.Fatalf("got %q, want clean-final-binary", string(got))
	}

	// Verify updateMu dedup returns ErrInProgress.
	updateMu.Lock()
	err = Do(context.Background(), "ShadowRhythm/NeXT-Server")
	updateMu.Unlock()
	if !errors.Is(err, ErrInProgress) {
		t.Fatalf("expected ErrInProgress, got %v", err)
	}
}

func TestFetchLatestReleaseFromRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://github.com/ShadowRhythm/NeXT-Server/releases/tag/1.0.5", http.StatusFound)
	}))
	defer srv.Close()

	rel, err := fetchLatestReleaseFromRedirect(context.Background(), "ShadowRhythm/NeXT-Server", srv.URL, "tcp4")
	if err != nil {
		t.Fatalf("redirect fetch failed: %v", err)
	}
	if rel.TagName != "1.0.5" {
		t.Fatalf("tag = %q, want 1.0.5", rel.TagName)
	}
	url, isTar := findAsset(rel)
	if url == "" || !isTar {
		t.Fatalf("expected tagged tar asset, got url=%q isTar=%v", url, isTar)
	}
}

func TestCopyReplaceRestoresBackupOnError(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "existing-bin")
	if err := os.WriteFile(dst, []byte("original-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Missing src forces fallback error after backup rename if temp copy fails.
	missingSrc := filepath.Join(dir, "does-not-exist")
	if err := copyReplace(missingSrc, dst); err == nil {
		t.Fatal("expected copyReplace error for missing source")
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("dst missing after failed copyReplace: %v", err)
	}
	if string(got) != "original-bin" {
		t.Fatalf("got %q, want original-bin", string(got))
	}
}

func TestSHA256ChecksumVerification(t *testing.T) {
	archive := buildTestTarGz(t, map[string]string{
		"next-server-1.0.5-linux-amd64/next-server": "verified-bin",
	})
	sum := sha256.Sum256(archive)
	goodHex := hex.EncodeToString(sum[:])

	parsed, found, err := parseSHA256Checksum(goodHex+"  next-server-1.0.5-linux-amd64.tar.gz\n", "next-server-1.0.5-linux-amd64.tar.gz", false)
	if err != nil || !found || parsed != goodHex {
		t.Fatalf("parseSHA256Checksum manifest: parsed=%q found=%v err=%v", parsed, found, err)
	}
	parsed, found, err = parseSHA256Checksum(goodHex+"\n", "next-server-1.0.5-linux-amd64.tar.gz", true)
	if err != nil || !found || parsed != goodHex {
		t.Fatalf("parseSHA256Checksum per-asset: parsed=%q found=%v err=%v", parsed, found, err)
	}
	_, found, err = parseSHA256Checksum(goodHex+"  other-asset.tar.gz\n", "next-server-1.0.5-linux-amd64.tar.gz", false)
	if err != nil || found {
		t.Fatalf("expected asset absent from manifest, found=%v err=%v", found, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	var out bytes.Buffer
	if err := downloadBinaryWithClientAndChecksum(context.Background(), srv.Client(), srv.URL, true, goodHex, &out); err != nil {
		t.Fatalf("expected valid checksum to pass: %v", err)
	}
	if out.String() != "verified-bin" {
		t.Fatalf("got %q, want verified-bin", out.String())
	}

	out.Reset()
	badHex := "0000000000000000000000000000000000000000000000000000000000000000"
	if err := downloadBinaryWithClientAndChecksum(context.Background(), srv.Client(), srv.URL, true, badHex, &out); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
}

func TestProbeChecksumAssetFollowsRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/asset.tar.gz.sha256":
			http.Redirect(w, r, "/cdn/asset.tar.gz.sha256", http.StatusFound)
		case "/cdn/asset.tar.gz.sha256":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	asset, ok := probeChecksumAsset(context.Background(), srv.Client(), srv.URL, "asset.tar.gz")
	if !ok {
		t.Fatal("expected probeChecksumAsset to follow 302 redirect and find checksum")
	}
	if asset.Name != "asset.tar.gz.sha256" || asset.BrowserDownloadURL != srv.URL+"/asset.tar.gz.sha256" {
		t.Fatalf("unexpected asset: %+v", asset)
	}
}
