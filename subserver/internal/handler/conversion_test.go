//go:build !windows

package handler

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/config"
	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/service"
	"github.com/hzhq1255/my-clash-config-rule/subserver/pkg/subconverter"
)

func TestConvertedVariants(t *testing.T) {
	var changed atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "total=123")
		node := "trojan://demo@example.org:443#us"
		if changed.Load() {
			node += "2"
		}
		io.WriteString(w, node)
	}))
	defer up.Close()
	dir := t.TempDir()
	bin := filepath.Join(dir, "subconverter")
	// Exercise the real generate.ini and file cache boundary without network dependencies.
	const converter = `#!/bin/sh
set -eu
out=$(sed -n 's/^path=//p' generate.ini)
grep '^config=' generate.ini >> calls
grep '^url=' generate.ini >> sources
if grep -q '^target=clash$' generate.ini; then
  printf 'proxy-groups: [{name: Choose, type: select, proxies: [US]}]\nrules: ["MATCH,Choose"]\n' > "$out"
  exit
fi
printf '[Proxy]\nUS = trojan,example.org,443\n[Rule]\nFINAL,US\n' > "$out"
`
	if err := os.WriteFile(bin, []byte(converter), 0700); err != nil {
		t.Fatal(err)
	}
	svc := service.NewConverterService(subconverter.NewManager(bin, dir), dir, 86400)
	cfg := &config.Config{SubscriptionURLs: up.URL}
	h := New(cfg, service.NewSubscriptionService(cfg), nil, nil, svc).Routes()
	check := func(host, path string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://"+host+path, nil))
		if w.Code != 200 || w.Header().Get("Subscription-Userinfo") != "total=123" {
			t.Fatalf("%s status=%d headers=%v", path, w.Code, w.Header())
		}
		gz, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		defer gz.Close()
		body, err := io.ReadAll(gz)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(path, "/sub/surfboard") {
			if !bytes.HasPrefix(body, []byte("#!MANAGED-CONFIG https://"+host+path+" ")) || bytes.Count(body, []byte("#!MANAGED-CONFIG")) != 1 {
				t.Fatal("wrong managed URL")
			}
		} else if bytes.Contains(body, []byte("MANAGED-CONFIG")) {
			t.Fatal("Surfboard header leaked to Clash")
		}
	}
	check("one.example", "/sub/surfboard.txt")
	check("two.example", "/sub/surfboard.txt?foo=2")
	check("one.example", "/sub/surfboard.txt?lite=true")
	check("one.example", "/sub/normal.yaml")
	check("one.example", "/sub/normal.yaml?lite=true")
	changed.Store(true)
	check("one.example", "/sub/surfboard.txt")
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil || bytes.Count(calls, []byte("Normal.ini")) != 3 || bytes.Count(calls, []byte("Normal_Mobile.ini")) != 2 {
		t.Fatalf("unexpected conversions %q: %v", calls, err)
	}
	sources, err := os.ReadFile(filepath.Join(dir, "sources"))
	lines := strings.Fields(string(sources))
	if err != nil || len(lines) != 5 || lines[0] != lines[3] || lines[0] == lines[4] {
		t.Fatal("converter did not get a new subscription URL after the node change")
	}
}
