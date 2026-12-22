package handler

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/service"
)

// subconverter emits empty selectors as named direct proxies. Never present
// those as real regions, or silently change a proxy-only group into DIRECT.
func surfboardResponse(raw []byte, updateURL string) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	out := []string{"#!MANAGED-CONFIG " + updateURL + " interval=86400 strict=false"}
	empty := make(map[string]bool)
	members := make(map[string][]string)
	groupLines := make(map[int]string)
	nodes := make(map[string]string)
	proxyLines := make(map[int]string)
	ruleStart := len(lines) + 1
	section := ""
	hasProxy := false
	for _, line := range lines {
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "#!MANAGED-CONFIG") {
			continue
		}
		if strings.HasPrefix(text, "[") {
			section = text
			if section == "[Rule]" {
				ruleStart = len(out) + 1
			}
		}
		name, value, ok := strings.Cut(text, "=")
		if ok && !strings.HasPrefix(text, "#") && !strings.HasPrefix(text, ";") {
			name = strings.TrimSpace(name)
			switch section {
			case "[Proxy]":
				if strings.EqualFold(strings.TrimSpace(value), "direct") {
					if !strings.EqualFold(name, "DIRECT") {
						empty[name] = true
						continue
					}
				} else if strings.Contains(value, ",") {
					hasProxy = true
					protocol, _, _ := strings.Cut(value, ",")
					nodes[name] = strings.TrimSpace(protocol)
					proxyLines[len(out)] = name
				}
			case "[Proxy Group]":
				groupLines[len(out)] = name
				fields := strings.Split(value, ",")
				members[name] = nil
				for _, item := range fields[1:] {
					if !strings.Contains(item, "=") {
						members[name] = append(members[name], strings.TrimSpace(item))
					}
				}
			}
		}
		out = append(out, line)
	}
	if !hasProxy {
		return nil, errors.New("no compatible Surfboard proxies")
	}
	_, hasAI := members[service.AISelector]
	missingAI := empty[service.AISelector]
	var ai []service.AIGroup
	var chains map[string]string
	if hasAI || missingAI {
		delete(empty, service.AISelector)
		delete(members, service.AISelector)
		var err error
		ai, chains, err = service.ExpandedAI(nodes, members)
		if err != nil {
			return nil, err
		}
	}
	service.EmptyGroups(members, empty)
	if len(empty) > 0 || len(ai) > 0 {
		kept := make([]string, 0, len(out)+8)
		for i, line := range out {
			if alias, ok := chains[proxyLines[i]]; ok {
				_, value, _ := strings.Cut(line, "=")
				kept = append(kept, line, alias+" ="+value+",underlying-proxy="+service.AIRelay)
				continue
			}
			if groupLines[i] == service.AISelector || (missingAI && strings.TrimSpace(line) == "[Proxy Group]") {
				if missingAI {
					kept = append(kept, line)
				}
				for _, g := range ai {
					members := strings.Join(g.Members, ",")
					if g.Interval == 0 {
						kept = append(kept, g.Name+" = select,"+members)
					} else {
						timeout := 3 // shared whole-second budget for both paths
						if g.Name == service.AIAutoRelay {
							timeout = 5
						}
						kept = append(kept, fmt.Sprintf("%s = fallback,%s,url=http://www.gstatic.com/generate_204,interval=%d,timeout=%d", g.Name, members, g.Interval, timeout))
					}
				}
				continue
			}
			if name, ok := groupLines[i]; ok {
				if empty[name] {
					continue
				}
				fields := strings.Split(line, ",")
				items := fields[:1]
				for _, item := range fields[1:] {
					if !empty[strings.TrimSpace(item)] {
						items = append(items, item)
					}
				}
				line = strings.Join(items, ",")
			} else if i >= ruleStart {
				for _, field := range strings.Split(line, ",") {
					if empty[strings.TrimSpace(field)] {
						return nil, errors.New("Surfboard rule references an unavailable group")
					}
				}
			}
			kept = append(kept, line)
		}
		out = kept
	}
	return []byte(strings.Join(out, "\n")), nil
}
