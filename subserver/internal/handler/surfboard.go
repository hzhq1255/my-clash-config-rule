package handler

import (
	"errors"
	"strings"
)

// subconverter emits empty selectors as named direct proxies. Never present
// those as real regions, or silently change a proxy-only group into DIRECT.
func surfboardResponse(raw []byte, updateURL string) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	out := []string{"#!MANAGED-CONFIG " + updateURL + " interval=86400 strict=false"}
	empty := make(map[string]bool)
	section := ""
	hasProxy := false
	for _, line := range lines {
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "#!MANAGED-CONFIG") {
			continue
		}
		if strings.HasPrefix(text, "[") {
			section = text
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
				fields := strings.Split(value, ",")
				kept := fields[:1]
				for _, item := range fields[1:] {
					if !empty[strings.TrimSpace(item)] {
						kept = append(kept, item)
					}
				}
				if len(kept) == 1 {
					return nil, errors.New("Surfboard group has no compatible candidates")
				}
				if len(kept) != len(fields) {
					line = name + " = " + strings.TrimSpace(strings.Join(kept, ","))
				}
			}
		}
		if section == "[Rule]" && len(empty) > 0 {
			for _, field := range strings.Split(text, ",") {
				if empty[strings.TrimSpace(field)] {
					return nil, errors.New("Surfboard rule references an unavailable group")
				}
			}
		}
		out = append(out, line)
	}
	if !hasProxy {
		return nil, errors.New("no compatible Surfboard proxies")
	}
	return []byte(strings.Join(out, "\n")), nil
}
