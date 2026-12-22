package service

import (
	"encoding/base64"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestFixedEgress(t *testing.T) {
	nodes := map[string]string{yHy: "hysteria2", yTLS: "vless", rnWS: "vmess", "HK": "trojan", "JP": "vless"}
	regions := map[string][]string{"🇭🇰 香港节点": {"HK", rnWS, "DIRECT"}, "🇯🇵 日本节点": {"JP", "HK"}}
	gs, aliases, err := ExpandedAI(nodes, regions)
	if err != nil || len(gs) != 5 || len(aliases) != 2 || !slices.Equal(gs[4].Members, []string{"HK", "JP"}) ||
		gs[0].Members[0] != "🛡️ AI · Yunyoo" || !slices.Equal(gs[1].Members, []string{yHy, yTLS, chainPrefix + yTLS}) ||
		!slices.Equal(gs[2].Members, []string{rnWS, chainPrefix + rnWS}) {
		t.Fatalf("unexpected AI paths: %v %v", gs, err)
	}
	delete(nodes, yHy)
	delete(nodes, yTLS)
	gs, aliases, err = ExpandedAI(nodes, nil)
	if err != nil || len(aliases) != 0 || len(gs) != 3 || !slices.Equal(gs[1].Members, []string{"REJECT"}) || gs[0].Members[0] != gs[1].Name {
		t.Fatal("missing default exit must not select another site")
	}
	nodes[chainPrefix+rnWS] = "vmess"
	if _, _, err = ExpandedAI(nodes, regions); err == nil {
		t.Fatal("accepted a colliding chain alias")
	}
}

func TestAIChainSource(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for link, want := range map[string][2]bool{
		"vless://example.org:443#%28ai%7Cself%29yunyoo-vless":   {true, true},
		"vmess://" + b64(`{"ps":"(ai|self)racknerd-vmess"}`):    {true, true},
		"hysteria2://example.org:443#" + yHy:                    {true, false},
		"hy2://example.org:443#%28ai%7Cself%29yunyoo-hysteria2": {true, false},
		"vless://example.org:443#HK":                            {},
	} {
		d, c := AIProviders(b64(link))
		if [2]bool{d, c} != want {
			t.Errorf("incorrect providers for %s", link)
		}
	}
}

func TestExpandedHealthChecks(t *testing.T) {
	raw := []byte(`proxies:
  - {name: HK, type: trojan}
  - {name: "(ai|self)yunyoo-hysteria2", type: hysteria2}
  - {name: "(ai|self)yunyoo-vless", type: vless}
  - {name: "(ai|self)racknerd-vmess", type: vmess}
proxy-groups:
  - {name: "🇭🇰 香港节点", type: select, proxies: [HK]}
  - {name: "🤖 AI节点", type: select, proxies: [DIRECT]}
rules: [MATCH]
`)
	out, err := cleanClashGroups(raw)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Groups []struct {
			Name, URL         string
			Use, Proxies      []string
			Interval, Timeout int
			Lazy              *bool
			Failures          int `yaml:"max-failed-times"`
		} `yaml:"proxy-groups"`
		Providers map[string]struct {
			Type    string
			Payload []map[string]string
			Check   struct {
				URL               string
				Interval, Timeout int
				Enable            bool
				Lazy              *bool
			} `yaml:"health-check"`
		} `yaml:"proxy-providers"`
	}
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Providers) != 2 || len(cfg.Groups) != 6 {
		t.Fatal("missing AI paths")
	}
	for i, want := range [][]string{{yHy, yTLS}, {rnWS}} {
		g := cfg.Groups[2+i]
		if !slices.Equal(g.Proxies, want) || len(g.Use) != 1 || g.Interval != 30 || g.Timeout != 1500 || g.Lazy == nil || *g.Lazy || g.Failures != 2 {
			t.Fatalf("direct: %+v", g)
		}
		p := cfg.Providers[g.Use[0]]
		h := p.Check
		if p.Type != "inline" || len(p.Payload) != 1 || p.Payload[0]["name"] != chainPrefix+want[len(want)-1] || p.Payload[0]["dialer-proxy"] != AIRelay || !h.Enable || h.URL != g.URL || h.Interval != 30 || h.Timeout != 2500 || h.Lazy == nil || *h.Lazy {
			t.Fatalf("chain: %+v", p)
		}
	}
	if g := cfg.Groups[5]; g.Interval != 120 || g.Timeout != 5000 {
		t.Fatal("changed airport checks")
	}
}
