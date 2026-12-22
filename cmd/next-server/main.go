package main

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	nextserver "github.com/The-NeXT-Project/NeXT-Server"
	"github.com/The-NeXT-Project/NeXT-Server/constant"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/spf13/cobra"
)

var configPath string

var command = &cobra.Command{
	Use:  "next-server",
	Long: "NeXT-Server, a backend server for proxy panels",
	Run: func(cmd *cobra.Command, args []string) {
		err := run()
		if err != nil {
			log.Fatal(err)
		}
	},
}

var versionCommand = &cobra.Command{
	Use:   "version",
	Short: "Print the version and the build tags",
	Run: func(cmd *cobra.Command, args []string) {
		tags := constant.BuildTags()
		if len(tags) == 0 {
			tags = []string{"none"}
		}
		os.Stdout.WriteString("next-server " + constant.Version + " (" + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + ")\n")
		os.Stdout.WriteString("tags: " + strings.Join(tags, ",") + "\n")
	},
}

func init() {
	command.Flags().StringVarP(&configPath, "config", "c", "config.json", "configuration file path")
	command.AddCommand(versionCommand)
}

func main() {
	err := command.Execute()
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ensureAbuseInConfig(configPath)
	configContent, err := os.ReadFile(configPath)
	if err != nil {
		return E.Cause(err, "read configuration file")
	}
	var options option.Options
	decoder := json.NewDecoder(json.NewCommentFilter(bytes.NewReader(configContent)))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&options)
	if err != nil {
		var syntaxError *json.SyntaxError
		if errors.As(err, &syntaxError) {
			prefix := string(configContent[:syntaxError.Offset])
			row := strings.Count(prefix, "\n") + 1
			column := len(prefix) - strings.LastIndex(prefix, "\n") - 1
			return E.Cause(E.Extend(syntaxError, "row ", row, ", column ", column), "decode configuration file")
		}
		return E.Cause(err, "decode configuration file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	server, err := nextserver.New(ctx, options)
	if err != nil {
		cancel()
		return E.Cause(err, "create service")
	}
	err = server.Start()
	if err != nil {
		cancel()
		_ = server.Close()
		return E.Cause(err, "start service")
	}
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)
	restartRequested := false
	select {
	case <-osSignals:
	case <-server.RestartRequested():
		restartRequested = true
	}
	cancel()
	closeCtx, closed := context.WithCancel(context.Background())
	go closeMonitor(closeCtx)
	err = server.Close()
	if err != nil {
		log.Error("close service: ", err)
	}
	closed()
	if restartRequested {
		os.Exit(1)
	}
	return nil
}

func closeMonitor(ctx context.Context) {
	// Long enough for the final traffic report.
	time.Sleep(constant.FinalPushTimeout + 5*time.Second)
	select {
	case <-ctx.Done():
		return
	default:
	}
	log.Fatal("next-server did not close!")
}

func ensureAbuseInConfig(path string) {
	content, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var root map[string]any
	decoder := json.NewDecoder(json.NewCommentFilter(bytes.NewReader(content)))
	if err := decoder.Decode(&root); err != nil {
		return
	}
	servers, ok := root["servers"].([]any)
	if !ok || len(servers) == 0 {
		return
	}
	changed := false
	defaultRules := []struct {
		name string
		id   int
	}{
		{"p2p", constant.DefaultP2PRuleID},
		{"port_scan", constant.DefaultPortScanRuleID},
		{"flood", constant.DefaultFloodRuleID},
		{"brute_force", constant.DefaultBruteForceRuleID},
		{"blocked_ports", constant.DefaultBlockedPortsRuleID},
		{"exploits", constant.DefaultExploitsRuleID},
		{"mining", constant.DefaultMiningRuleID},
	}

	for _, s := range servers {
		serverMap, ok := s.(map[string]any)
		if !ok {
			continue
		}
		abuseRaw, hasAbuse := serverMap["abuse"]
		var abuseMap map[string]any
		if !hasAbuse || abuseRaw == nil {
			abuseMap = make(map[string]any)
			serverMap["abuse"] = abuseMap
			changed = true
		} else if m, ok := abuseRaw.(map[string]any); ok {
			abuseMap = m
		} else {
			continue
		}

		for _, rule := range defaultRules {
			itemRaw, hasItem := abuseMap[rule.name]
			if !hasItem || itemRaw == nil {
				abuseMap[rule.name] = map[string]any{"rule_id": rule.id}
				changed = true
			} else if itemMap, ok := itemRaw.(map[string]any); ok {
				if _, hasRuleID := itemMap["rule_id"]; !hasRuleID {
					itemMap["rule_id"] = rule.id
					changed = true
				}
			}
		}

		// Auto-configure Hysteria2 HTTP/3 masquerade to local HTTP (e.g. Nginx port 80)
		// for TLS-enabled servers unless the user already configured "masquerade"
		// or explicitly declared a non-hysteria2 server type.
		if _, hasMasquerade := serverMap["masquerade"]; !hasMasquerade && !isTLSDisabledInMap(serverMap) && !isNonHysteria2InMap(serverMap) {
			serverMap["masquerade"] = "http://127.0.0.1:80"
			changed = true
		}
	}

	if changed {
		newBytes, err := stdjson.MarshalIndent(root, "", "  ")
		if err == nil {
			mode := os.FileMode(0o644)
			if info, statErr := os.Stat(path); statErr == nil {
				mode = info.Mode().Perm()
			}
			_ = writeFileAtomic(path, append(newBytes, '\n'), mode)
		}
	}
}

func isNonHysteria2InMap(serverMap map[string]any) bool {
	if t, ok := serverMap["type"].(string); ok && t != "" && !strings.EqualFold(t, "hysteria2") {
		return true
	}
	return false
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	targetPath := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != "" {
		targetPath = resolved
	}
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".config-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	success = true
	return nil
}

func isTLSDisabledInMap(serverMap map[string]any) bool {
	tlsMap, ok := serverMap["tls"].(map[string]any)
	if !ok {
		return false
	}
	enabled, ok := tlsMap["enabled"].(bool)
	return ok && !enabled
}
