package service

import (
	"encoding/base64"
	"slices"
	"testing"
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
	if !HasAIChain(b64("vless://example.org:443#%28ai%7Cself%29yunyoo-vless")) ||
		!HasAIChain(b64("vmess://"+b64(`{"ps":"(ai|self)racknerd-vmess"}`))) ||
		HasAIChain(b64("hysteria2://example.org:443#"+yHy)) {
		t.Fatal("incorrect chain provider presence")
	}
}
