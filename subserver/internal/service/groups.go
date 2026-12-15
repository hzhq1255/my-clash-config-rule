package service

import (
	"errors"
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
		Name    string
		Proxies []string
		Other   map[string]yaml.Node `yaml:",inline"`
	}
	var profile struct {
		Groups []group `yaml:"proxy-groups"`
		Rules  []string
		Other  map[string]yaml.Node `yaml:",inline"`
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
	EmptyGroups(members, empty)
	if len(empty) == 0 {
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
	kept := profile.Groups[:0]
	for _, g := range profile.Groups {
		if empty[g.Name] {
			continue
		}
		g.Proxies = slices.DeleteFunc(g.Proxies, func(s string) bool { return empty[s] })
		kept = append(kept, g)
	}
	profile.Groups = kept
	return yaml.Marshal(profile)
}
