package service

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Drop selectors whose only candidates were removed, including nested groups
// declared after their parents. DIRECT in an ordinary business selector is valid.
func EmptyGroups(groups map[string][]string, empty map[string]bool) {
	for {
		before := len(empty)
		for name, members := range groups {
			if !slices.ContainsFunc(members, func(s string) bool { return !empty[s] }) {
				empty[name] = true
			}
		}
		if len(empty) == before {
			return
		}
	}
}

// In expanded Clash profiles subconverter turns an unmatched filter into
// proxies: [DIRECT]. Our templates never define a DIRECT-only group.
func cleanClashGroups(raw []byte) ([]byte, error) {
	type group struct {
		Name     string
		Type     string
		Proxies  []string
		URL      string               `yaml:"url,omitempty"`
		Interval int                  `yaml:"interval,omitempty"`
		Timeout  int                  `yaml:"timeout,omitempty"`
		Lazy     *bool                `yaml:"lazy,omitempty"`
		Other    map[string]yaml.Node `yaml:",inline"`
	}
	var profile struct {
		Proxies []map[string]any `yaml:"proxies,omitempty"`
		Groups  []group          `yaml:"proxy-groups"`
		Rules   []string
		Other   map[string]yaml.Node `yaml:",inline"`
	}
	if err := yaml.Unmarshal(raw, &profile); err != nil || len(profile.Groups) == 0 {
		return nil, errors.New("invalid converted Clash profile")
	}
	empty := map[string]bool{}
	members := map[string][]string{}
	for _, g := range profile.Groups {
		members[g.Name] = g.Proxies
		if len(g.Proxies) == 1 && g.Proxies[0] == "DIRECT" {
			empty[g.Name] = true
		}
	}
	_, hasAI := members[AISelector]
	if hasAI {
		delete(empty, AISelector)
		delete(members, AISelector)
	}
	EmptyGroups(members, empty)
	if len(empty) == 0 && !hasAI {
		return raw, nil
	}
	for _, rule := range profile.Rules {
		fields := strings.Split(rule, ",")
		i := len(fields) - 1
		if i > 0 && fields[i] == "no-resolve" {
			i--
		}
		if empty[fields[i]] {
			return nil, errors.New("Clash rule references an unavailable group")
		}
	}
	kept := make([]group, 0, len(profile.Groups)+4)
	for _, g := range profile.Groups {
		if g.Name == AISelector {
			nodes := make(map[string]string)
			for _, p := range profile.Proxies {
				name, _ := p["name"].(string)
				nodes[name], _ = p["type"].(string)
			}
			ai, chains, err := ExpandedAI(nodes, members)
			if err != nil {
				return nil, err
			}
			for _, p := range profile.Proxies {
				name, _ := p["name"].(string)
				if alias, ok := chains[name]; ok {
					clone := maps.Clone(p)
					clone["name"], clone["dialer-proxy"] = alias, AIRelay
					profile.Proxies = append(profile.Proxies, clone)
				}
			}
			for _, a := range ai {
				item := group{Name: a.Name, Type: "select", Proxies: a.Members}
				if a.Interval > 0 {
					item.Type = "fallback"
					item.URL = "https://www.gstatic.com/generate_204"
					item.Timeout, item.Interval, item.Lazy = 5000, a.Interval, new(bool)
				}
				kept = append(kept, item)
			}
			continue
		}
		if empty[g.Name] {
			continue
		}
		g.Proxies = slices.DeleteFunc(g.Proxies, func(s string) bool { return empty[s] })
		kept = append(kept, g)
	}
	profile.Groups = kept
	return yaml.Marshal(profile)
}
