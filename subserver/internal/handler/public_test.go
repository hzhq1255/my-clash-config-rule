package handler

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/config"
	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/service"
	"gopkg.in/yaml.v3"
)

func TestPublicSubscription(t *testing.T) {
	const usage = "upload=2; download=9; total=100"
	const node = "trojan://dummy@example.org:443#test"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/err" {
			w.Header().Set("Subscription-Userinfo", "total=0")
			w.WriteHeader(503)
			io.WriteString(w, "trojan://dummy@bad.example:443#bad")
			return
		}
		w.Header().Set("Subscription-Userinfo", usage)
		io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(node+"\n"+node)))
	}))
	defer up.Close()
	cfg := &config.Config{SubscriptionURLs: up.URL + "/err\n" + up.URL, SubCacheTTL: 300, PublicOrigin: "https://sub.example", GHProxyDomain: "gh.example"}
	h := New(cfg, service.NewSubscriptionService(), nil, nil, nil).Routes()
	get := func(path string) []byte {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://internal/sub/"+path, nil))
		if w.Code != 200 || w.Header().Get("Subscription-Userinfo") != usage {
			t.Fatalf("%s status=%d userinfo=%q", path, w.Code, w.Header().Get("Subscription-Userinfo"))
		}
		return w.Body.Bytes()
	}
	if string(get("links.txt")) != base64.StdEncoding.EncodeToString([]byte(node)) {
		t.Fatal("invalid merge or duplicate node")
	}
	gz, err := gzip.NewReader(bytes.NewReader(get("normal-ruleset.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	body, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Providers map[string]struct{ URL string } `yaml:"proxy-providers"`
		Groups    []struct {
			Name         string
			Use, Proxies []string
		} `yaml:"proxy-groups"`
		Sets       map[string]any `yaml:"rule-providers"`
		Rules      []string
		Controller string `yaml:"external-controller"`
	}
	if err := yaml.Unmarshal(body, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Providers) != 1 || c.Providers["custom"].URL != "https://sub.example/sub/links.txt" || c.Controller != "127.0.0.1:9090" {
		t.Fatal("unexpected public endpoints")
	}
	names := map[string]bool{"DIRECT": true, "REJECT": true}
	for _, g := range c.Groups {
		if names[g.Name] {
			t.Fatalf("duplicate group %q", g.Name)
		}
		names[g.Name] = true
	}
	for _, g := range c.Groups {
		for _, k := range g.Use {
			if _, ok := c.Providers[k]; !ok {
				t.Fatalf("unknown provider %q", k)
			}
		}
		for _, k := range g.Proxies {
			if !names[k] {
				t.Fatalf("unknown group %q", k)
			}
		}
	}
	if c.Rules[len(c.Rules)-1] != "MATCH,🐟 漏网之鱼" {
		t.Fatal("missing final rule")
	}
	order := map[string]int{}
	for i, rule := range c.Rules[:len(c.Rules)-1] {
		f := strings.Split(rule, ",")
		if len(f) < 3 || f[0] != "RULE-SET" || c.Sets[f[1]] == nil || !names[f[2]] || order[f[1]] != 0 {
			t.Fatalf("invalid or duplicate rule %q", rule)
		}
		order[f[1]] = i + 1
	}
	last := 0
	for _, k := range []string{"NoProxyDomainList", "OpenAI", "BanProgramAD", "MyChinaGame", "ProxyLite", "ChinaGeoSite", "ChinaGeoIP"} {
		if order[k] <= last {
			t.Fatalf("missing or out of order: %s", k)
		}
		last = order[k]
	}
}

func TestSurfboardResponse(t *testing.T) {
	const input = "#!MANAGED-CONFIG http://old\n[Proxy]\nDIRECT = direct\n香港 = direct\nUS = trojan,example.org,443\n[Proxy Group]\nChoose = select,香港,US,DIRECT\n[Rule]\nFINAL,Choose\n"
	raw := []byte(input)
	for _, url := range []string{"https://one.example/sub/surfboard.txt?lite=true", "https://two.example/sub/surfboard.txt"} {
		out, err := surfboardResponse(raw, url)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(out, []byte("#!MANAGED-CONFIG "+url+" ")) || bytes.Contains(out, []byte("香港")) || !bytes.Contains(out, []byte("Choose = select,US,DIRECT")) || string(raw) != input {
			t.Fatalf("bad response %s", out)
		}
	}
	for _, invalid := range []string{strings.Replace(input, "FINAL,Choose", "FINAL,香港", 1), strings.Replace(input, "香港,US,DIRECT", "香港", 1), "[Proxy]\nDIRECT = direct\n"} {
		if _, err := surfboardResponse([]byte(invalid), "https://example.org"); err == nil {
			t.Fatal("accepted unusable configuration")
		}
	}
}

func TestSurfboardMissingSelfNodes(t *testing.T) {
	raw := []byte("[Proxy]\nUS = trojan,example.org,443\nRN = direct\n[Proxy Group]\nMain = select,Self,US,DIRECT\nSelf = select,RN\n[Rule]\nFINAL,Main\n")
	got, err := surfboardResponse(raw, "https://example.org/sub/surfboard.txt")
	if err != nil || !bytes.Contains(got, []byte("Main = select,US,DIRECT")) || bytes.Contains(got, []byte("Self")) || bytes.Contains(got, []byte("RN")) {
		t.Fatalf("invalid nested group handling: %s %v", got, err)
	}
}

func TestSurfboardAIChain(t *testing.T) {
	const node = "(ai|self)yunyoo-vless"
	raw := []byte("[Proxy]\n" + node + " = vless,example.org,443,tls=true\nHK = trojan,example.net,443\n[Proxy Group]\n🇭🇰 香港节点 = url-test,HK,url=http://example.org\n🤖 AI节点 = select," + node + "\n[Rule]\nFINAL,🤖 AI节点\n")
	got, err := surfboardResponse(raw, "https://example.org/sub/surfboard.txt")
	if err != nil || bytes.Count(got, []byte("underlying-proxy=")) != 1 ||
		!bytes.Contains(got, []byte("[链] "+node+" = vless,example.org,443,tls=true,underlying-proxy=🔗 AI中转前置")) ||
		!bytes.Contains(got, []byte("🛡️ AI · Yunyoo = fallback,"+node+",[链] "+node+",url=http://")) {
		t.Fatalf("invalid chain %s %v", got, err)
	}
}
