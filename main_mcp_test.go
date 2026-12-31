package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startServer runs the real application with the given environment and
// returns its base URL.
func startServer(t *testing.T, env ...string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_, port, _ := net.SplitHostPort(address)
	listener.Close()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestHTTPReadBufferServer$")
	cmd.Env = append([]string{"KOFFAN_HTTP_TEST_SERVER=1", "PORT=" + port, "DB_PATH=" + filepath.Join(dir, "shopping.db"),
		"APP_PASSWORD=test password"}, env...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		logFile.Close()
		if t.Failed() {
			logs, _ := os.ReadFile(logPath)
			t.Logf("Server output:\n%s", logs)
		}
	})
	base := "http://" + address
	client := &http.Client{Timeout: 2 * time.Second}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if r, err := client.Get(base + "/login"); err == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				return base
			}
		}
	}
	t.Fatal("server did not become ready")
	return ""
}

type probe struct {
	status int
	header http.Header
	body   string
}

func get(t *testing.T, method, url string) probe {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	}
	req, _ := http.NewRequest(method, url, body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return probe{resp.StatusCode, resp.Header, string(b)}
}

func TestMCPRoutesFollowTheSwitches(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		base := startServer(t)
		for _, path := range []string{"/mcp", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server", "/oauth/token", "/oauth/register"} {
			if r := get(t, http.MethodGet, base+path); r.status != http.StatusFound || r.header.Get("Location") != "/login" {
				t.Errorf("%s answered without MCP_ENABLED: %d %q", path, r.status, r.header.Get("Location"))
			}
		}
	})
	t.Run("enabled with OAuth", func(t *testing.T) {
		base := startServer(t, "MCP_ENABLED=true")
		r := get(t, http.MethodPost, base+"/mcp")
		if r.status != http.StatusUnauthorized || !strings.Contains(r.header.Get("WWW-Authenticate"), "resource_metadata=") {
			t.Fatalf("/mcp: %d %q", r.status, r.header.Get("WWW-Authenticate"))
		}
		var meta map[string]interface{}
		r = get(t, http.MethodGet, base+"/.well-known/oauth-authorization-server")
		if r.status != 200 || json.Unmarshal([]byte(r.body), &meta) != nil || meta["issuer"] != base {
			t.Fatalf("AS metadata: %d %s", r.status, r.body)
		}
	})
	t.Run("enabled without OAuth", func(t *testing.T) {
		base := startServer(t, "MCP_ENABLED=true", "MCP_OAUTH_ENABLED=false", "API_TOKEN=tok", "MCP_ALLOW_API_TOKEN=true")
		if r := get(t, http.MethodGet, base+"/.well-known/oauth-authorization-server"); r.status != http.StatusFound {
			t.Errorf("AS metadata with OAuth off: %d", r.status)
		}
		var meta map[string]interface{}
		r := get(t, http.MethodGet, base+"/.well-known/oauth-protected-resource/mcp")
		if json.Unmarshal([]byte(r.body), &meta) != nil || len(meta["authorization_servers"].([]interface{})) != 0 {
			t.Errorf("resource metadata names a server with OAuth off: %s", r.body)
		}
	})
}
