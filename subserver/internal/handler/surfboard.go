package handler

import (
	"errors"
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
	service.EmptyGroups(members, empty)
	if len(empty) > 0 {
		kept := out[:0]
		for i, line := range out {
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
