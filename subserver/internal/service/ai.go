package service

import (
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
)

// A filtered Mihomo provider cannot initialize with zero matching proxies.
func AIProviders(subscription string) (direct, chain bool) {
	raw, err := base64.StdEncoding.DecodeString(subscription)
	if err != nil {
		return false, false
	}
	for _, link := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(link, "vless://") || strings.HasPrefix(link, "hysteria2://") || strings.HasPrefix(link, "hy2://") {
			u, err := url.Parse(link)
			if err != nil {
				continue
			}
			if u.Scheme == "vless" && u.Fragment == yTLS {
				return true, true
			}
			if u.Scheme != "vless" && u.Fragment == yHy {
				direct = true
			}
		} else if strings.HasPrefix(link, "vmess://") {
			if v, err := NewNodeService().ParseVmessNode(link); err == nil && v.Ps == rnWS {
				return true, true
			}
		}
	}
	return direct, false
}

const (
	AISelector  = "🤖 AI节点"
	AIRelay     = "🔗 AI中转前置"
	AIAutoRelay = "♻️ AI自动中转"
	chainPrefix = "[链] "
	yHy         = "(ai|self)yunyoo-hysteria2"
	yTLS        = "(ai|self)yunyoo-vless"
	rnWS        = "(ai|self)racknerd-vmess"
)

type AIGroup struct {
	Name     string
	Members  []string
	Interval int // zero for selectors
}

// Expanded profiles need concrete proxy names after subconverter has dropped
// incompatible protocols. Never fall through to a different host on failure.
func ExpandedAI(nodes map[string]string, groups map[string][]string) ([]AIGroup, map[string]string, error) {
	relay := AIGroup{Name: AIRelay, Members: []string{AIAutoRelay}}
	pool := AIGroup{Name: AIAutoRelay, Interval: 120}
	seen := make(map[string]bool)
	for _, region := range []string{"🇭🇰 香港节点", "🇯🇵 日本节点", "🇨🇳 台湾节点", "🇸🇬 狮城节点"} {
		for _, n := range groups[region] {
			if nodes[n] == "" || strings.Contains(strings.ToLower(n), "self)") || strings.HasPrefix(n, chainPrefix) || seen[n] {
				continue
			}
			seen[n] = true
			pool.Members = append(pool.Members, n)
			if !slices.Contains(relay.Members, region) {
				relay.Members = append(relay.Members, region)
			}
		}
	}
	var extra []AIGroup
	chains := make(map[string]string)
	selector := AIGroup{Name: AISelector}
	for _, site := range []struct{ name, tcp, protocol string }{
		{"🛡️ AI · Yunyoo", yTLS, "vless"},
		{"🛡️ AI · RackNerd", rnWS, "vmess"},
	} {
		g := AIGroup{Name: site.name, Interval: 30}
		if site.tcp == yTLS && nodes[yHy] == "hysteria2" {
			g.Members = append(g.Members, yHy)
		}
		if nodes[site.tcp] == site.protocol {
			g.Members = append(g.Members, site.tcp)
		}
		if len(g.Members) == 0 {
			// Keep the saved selector valid even when only the other site exists.
			g.Members = []string{"REJECT"}
			g.Interval = 0
		} else {
			if len(pool.Members) > 0 && nodes[site.tcp] == site.protocol {
				alias := chainPrefix + site.tcp
				if _, exists := nodes[alias]; exists {
					return nil, nil, errors.New("duplicate AI chain name")
				}
				chains[site.tcp] = alias
				g.Members = append(g.Members, alias)
			}
		}
		selector.Members = append(selector.Members, g.Name)
		extra = append(extra, g)
	}
	for _, n := range []string{yHy, rnWS, yTLS} {
		for _, site := range extra {
			if slices.Contains(site.Members, n) {
				selector.Members = append(selector.Members, n)
			}
		}
	}
	if len(chains) > 0 {
		extra = append(extra, relay, pool)
	}
	return append([]AIGroup{selector}, extra...), chains, nil
}
