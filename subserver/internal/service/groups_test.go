package service

import (
	"bytes"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestExpandedClashChecks(t *testing.T) {
	input := []byte(`proxies:
  - {name: "(ai|self)yunyoo-vless", type: vless}
  - {name: HK, type: trojan}
proxy-groups:
  - {name: 🇭🇰 香港节点, type: url-test, proxies: [HK], url: http://www.gstatic.com/generate_204, interval: 600}
  - {name: 🤖 AI节点, type: select, proxies: ["(ai|self)yunyoo-vless"]}
rules: ["MATCH,🤖 AI节点"]
`)
	got, err := cleanClashGroups(input)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Groups []struct {
			Name, Type, URL string
			Lazy            bool
			Status          string `yaml:"expected-status"`
			Interval        int
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(got, &cfg); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"🇭🇰 香港节点": 600, "🛡️ AI · Yunyoo": 60, "♻️ AI自动中转": 300}
	for _, g := range cfg.Groups {
		if g.Type == "select" {
			if g.URL != "" || g.Interval != 0 {
				t.Errorf("selector %s gained a probe", g.Name)
			}
			continue
		}
		if !g.Lazy || g.URL != "https://www.gstatic.com/generate_204" || g.Status != "204" || g.Interval != want[g.Name] {
			t.Errorf("unexpected probe: %+v", g)
		}
		delete(want, g.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing groups: %v", want)
	}
}

func TestClashMissingSelfNodes(t *testing.T) {
	input := []byte(`proxy-groups:
  - {name: Main, type: select, proxies: [Self, US, DIRECT]}
  - {name: Self, type: select, proxies: [RN]}
  - {name: RN, type: url-test, proxies: [DIRECT]}
  - {name: US, type: url-test, proxies: [demo], interval: 600}
rules: ["MATCH,Main"]
`)
	got, err := cleanClashGroups(input)
	if err != nil || bytes.Contains(got, []byte("Self")) || bytes.Contains(got, []byte("RN")) || !bytes.Contains(got, []byte("interval: 600")) || !bytes.Contains(got, []byte("DIRECT")) {
		t.Fatalf("invalid filtered groups: %s %v", got, err)
	}
	if _, err := cleanClashGroups(bytes.Replace(input, []byte("MATCH,Main"), []byte("MATCH,Self"), 1)); err == nil {
		t.Fatal("accepted a rule pointing to a removed group")
	}
}
