package service

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/config"
	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/model"
)

func TestMergeSubContentRequiresURLs(t *testing.T) {
	svc := NewSubscriptionService(&config.Config{})
	if _, err := svc.MergeSubContent(nil, nil); err == nil {
		t.Fatal("MergeSubContent() error = nil, want non-nil")
	}
}

func TestSubscriptionFailureCooldownAndRecovery(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "custom-client/1" {
			t.Errorf("unexpected user agent")
		}
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Subscription-Userinfo", "total=42")
			w.Write([]byte("trojan://demo@example.org:443#old"))
		case 2:
			http.Error(w, "forbidden", http.StatusForbidden)
		case 3:
			w.Write([]byte("no nodes"))
		default:
			w.Write([]byte("trojan://demo@example.org:443#new"))
		}
	}))
	defer up.Close()
	cfg := &config.Config{SubscriptionUserAgent: "custom-client/1", SubCacheTTL: 300}
	svc := NewSubscriptionService(cfg)
	fetch := func() (*model.SubscriptionContent, error) {
		return svc.MergeSubContent([]string{up.URL}, []string{"trojan://extra@example.org:443#self"})
	}
	first, err := fetch()
	if err != nil || first.Degraded {
		t.Fatalf("warmup: %v", err)
	}
	entry := svc.sources[up.URL]
	entry.fetchedAt = time.Now().Add(-6 * time.Minute)
	svc.sources[up.URL] = entry
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := fetch()
			if err != nil || !got.Stale || !got.Degraded || got.Content != first.Content || got.SubscriptionUserinfo != "total=42" {
				t.Error("failed to preserve last good response")
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Fatalf("concurrent refreshes: %d calls", calls.Load())
	}
	entry = svc.sources[up.URL]
	entry.retryAt = time.Now().Add(-time.Second)
	svc.sources[up.URL] = entry
	if got, err := fetch(); err != nil || !got.Stale || got.Content != first.Content || !svc.sources[up.URL].fetchedAt.Equal(entry.fetchedAt) {
		t.Fatal("empty result replaced or extended the good snapshot")
	}
	entry = svc.sources[up.URL]
	entry.fetchedAt = time.Now().Add(-25 * time.Hour)
	svc.sources[up.URL] = entry
	if _, err := fetch(); err == nil || calls.Load() != 3 {
		t.Fatal("expired data or self-only result served during cooldown")
	}
	entry.retryAt = time.Now().Add(-time.Second)
	svc.sources[up.URL] = entry
	got, err := fetch()
	if err != nil || got.Degraded || got.Stale || got.Content == first.Content || got.SubscriptionUserinfo != "" {
		t.Fatal("refresh did not restore fresh nodes and metadata")
	}
}

func TestProcessVmessNodeFillsSNIFromHost(t *testing.T) {
	svc := NewSubscriptionService(&config.Config{})
	raw := map[string]string{
		"v":    "2",
		"ps":   "test",
		"add":  "server.example.com",
		"port": "443",
		"id":   "uuid",
		"aid":  "0",
		"scy":  "auto",
		"net":  "ws",
		"type": "none",
		"host": "host.example.com",
		"path": "/ws",
		"tls":  "tls",
		"sni":  "",
	}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	node := "vmess://" + base64.StdEncoding.EncodeToString(data)

	got := svc.processVmessNode(node)
	parsed, err := base64.StdEncoding.DecodeString(got[len("vmess://"):])
	if err != nil {
		t.Fatal(err)
	}

	var decoded map[string]string
	if err := json.Unmarshal(parsed, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["sni"] != "host.example.com" {
		t.Fatalf("sni = %q, want host.example.com", decoded["sni"])
	}
}

func TestParseClashProxyLine(t *testing.T) {
	line := `- {"name":"demo","type":"vmess","server":"example.com","port":443,"uuid":"uuid","alterId":0,"cipher":"auto","tls":true,"servername":"sni.example.com","network":"ws","ws-opts":{"path":"/ws","headers":{"Host":"host.example.com"}}}`
	got := parseClashProxyLine(line)
	if got == "" {
		t.Fatal("parseClashProxyLine() returned empty result")
	}

	data, err := base64.StdEncoding.DecodeString(got[len("vmess://"):])
	if err != nil {
		t.Fatal(err)
	}

	var decoded map[string]string
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["add"] != "example.com" || decoded["tls"] != "tls" || decoded["host"] != "host.example.com" {
		t.Fatalf("decoded vmess = %#v", decoded)
	}
}

func TestNormalizeHysteria2Node(t *testing.T) {
	got := normalizeHysteria2Node("hy2://pass@example.com:443/?insecure=0&sni=test.example.com#node")
	want := "hysteria2://pass@example.com:443?insecure=0&sni=test.example.com#node"
	if got != want {
		t.Fatalf("normalizeHysteria2Node() = %q, want %q", got, want)
	}
}

func TestExtractNodesIncludesAnyTLS(t *testing.T) {
	svc := NewSubscriptionService(&config.Config{})
	input := "anytls://user@example.com:443?security=tls#demo"

	got := svc.extractNodes(input)
	if len(got) != 1 {
		t.Fatalf("len(extractNodes()) = %d, want 1", len(got))
	}
	if got[0] != input {
		t.Fatalf("extractNodes() = %#v, want %q", got, input)
	}
}

func TestNormalizeAnyTLSNodeCopiesSNIToPeer(t *testing.T) {
	input := "anytls://pass@example.com:443?sni=edge.example.com&insecure=0#demo"
	got := normalizeAnyTLSNode(input)
	if !strings.Contains(got, "peer=edge.example.com") {
		t.Fatalf("normalizeAnyTLSNode() = %q, want peer=edge.example.com", got)
	}
	if !strings.Contains(got, "sni=edge.example.com") {
		t.Fatalf("normalizeAnyTLSNode() = %q, want sni=edge.example.com", got)
	}
}
