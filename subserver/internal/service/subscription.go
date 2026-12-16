package service

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/config"
	"github.com/hzhq1255/my-clash-config-rule/subserver/internal/model"
)

var excludeNodePattern = regexp.MustCompile(`流量|过期时间|地址|故障`)

const (
	retryInterval = time.Minute
	maxSourceAge  = 24 * time.Hour
)

type sourceCache struct {
	nodes     []string
	userInfo  string
	fetchedAt time.Time
	retryAt   time.Time
}

// SubscriptionService keeps each configured source's last good response in memory.
type SubscriptionService struct {
	client    *http.Client
	userAgent string
	ttl       time.Duration
	mu        sync.Mutex
	sources   map[string]sourceCache
}

// NewSubscriptionService creates a new subscription service.
func NewSubscriptionService(cfg *config.Config) *SubscriptionService {
	return &SubscriptionService{
		client:    &http.Client{},
		userAgent: cfg.SubscriptionUserAgent,
		ttl:       time.Duration(cfg.SubCacheTTL) * time.Second,
		sources:   make(map[string]sourceCache),
	}
}

func (s *SubscriptionService) fetch(ctx context.Context, index int, address string) (sourceCache, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return sourceCache{}, fmt.Errorf("invalid source %d", index)
	}
	req.Header.Set("User-Agent", s.userAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		// Transport errors may include a credential-bearing subscription URL.
		return sourceCache{}, fmt.Errorf("source %d request failed", index)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return sourceCache{}, fmt.Errorf("source %d HTTP %d", index, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceCache{}, fmt.Errorf("source %d read failed", index)
	}
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body))); err == nil {
		body = decoded
	}
	var nodes []string
	for _, node := range s.extractNodes(string(body)) {
		unescaped, err := url.PathUnescape(node)
		if err != nil {
			unescaped = node
		}
		if !excludeNodePattern.MatchString(unescaped) {
			nodes = append(nodes, s.processNode(node))
		}
	}
	if len(nodes) == 0 {
		return sourceCache{}, fmt.Errorf("source %d returned no usable nodes", index)
	}
	return sourceCache{nodes: nodes, userInfo: resp.Header.Get("Subscription-Userinfo"), fetchedAt: time.Now()}, nil
}

// MergeSubContent merges direct subscription contents from configured URLs.
func (s *SubscriptionService) MergeSubContent(subURLs []string, extendNodes []string) (*model.SubscriptionContent, error) {
	if len(subURLs) == 0 {
		return nil, fmt.Errorf("no subscription URLs configured")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Reserve time for later sources and rendering within the server's 30s deadline.
	deadline := time.Now().Add(15 * time.Second)
	var nodeList []string
	var userInfo string
	var degraded, stale bool

	for i, subURL := range subURLs {
		entry := s.sources[subURL]
		now := time.Now()
		if now.Sub(entry.fetchedAt) >= s.ttl && !now.Before(entry.retryAt) {
			budget := time.Until(deadline) / time.Duration(len(subURLs)-i)
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			fresh, err := s.fetch(ctx, i, subURL)
			cancel()
			if err != nil {
				entry.retryAt = time.Now().Add(retryInterval)
				slog.Warn("Subscription refresh failed", "error", err)
			} else {
				entry = fresh
			}
			s.sources[subURL] = entry
		}
		if !entry.retryAt.IsZero() {
			degraded = true
			if time.Since(entry.fetchedAt) >= maxSourceAge {
				continue
			}
			stale = true
		}
		nodeList = append(nodeList, entry.nodes...)
		if userInfo == "" {
			userInfo = entry.userInfo
		}
	}

	if len(nodeList) == 0 {
		return nil, fmt.Errorf("no subscription nodes found")
	}

	filtered := make([]string, 0, len(nodeList)+len(extendNodes))
	seen := make(map[string]bool)
	for _, nodes := range [][]string{extendNodes, nodeList} {
		for _, node := range nodes {
			if node != "" && !seen[node] {
				seen[node] = true
				filtered = append(filtered, node)
			}
		}
	}

	mergedContent := strings.Join(filtered, "\n")
	return &model.SubscriptionContent{
		Content:              base64.StdEncoding.EncodeToString([]byte(mergedContent)),
		SubscriptionUserinfo: userInfo,
		Degraded:             degraded,
		Stale:                stale,
	}, nil
}

func (s *SubscriptionService) extractNodes(decoded string) []string {
	var nodes []string
	scanner := bufio.NewScanner(strings.NewReader(decoded))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		switch {
		case strings.HasPrefix(line, "vmess://"),
			strings.HasPrefix(line, "trojan://"),
			strings.HasPrefix(line, "ss://"),
			strings.HasPrefix(line, "ssr://"),
			strings.HasPrefix(line, "vless://"),
			strings.HasPrefix(line, "anytls://"),
			strings.HasPrefix(line, "hy2://"),
			strings.HasPrefix(line, "hysteria2://"):
			nodes = append(nodes, line)
		case strings.HasPrefix(line, "- {"):
			if vmessNode := parseClashProxyLine(line); vmessNode != "" {
				nodes = append(nodes, vmessNode)
			}
		}
	}
	return nodes
}

func parseClashProxyLine(line string) string {
	payload := strings.TrimSpace(strings.TrimPrefix(line, "- "))
	var proxy map[string]any
	if err := json.Unmarshal([]byte(payload), &proxy); err != nil {
		return ""
	}
	if fmt.Sprint(proxy["type"]) != "vmess" {
		return ""
	}

	node := map[string]string{
		"v":    "2",
		"ps":   stringValue(proxy["name"]),
		"add":  stringValue(proxy["server"]),
		"port": normalizeNumericField(proxy["port"]),
		"id":   stringValue(proxy["uuid"]),
		"aid":  normalizeNumericField(proxy["alterId"]),
		"scy":  stringValue(proxy["cipher"]),
		"net":  stringValue(proxy["network"]),
		"type": "none",
		"host": "",
		"path": "",
		"tls":  "",
		"sni":  stringValue(proxy["servername"]),
		"alpn": stringValue(proxy["alpn"]),
		"fp":   stringValue(proxy["client-fingerprint"]),
	}
	if node["net"] == "" {
		node["net"] = "tcp"
	}

	if tls, ok := proxy["tls"].(bool); ok && tls {
		node["tls"] = "tls"
	}
	if wsOpts, ok := proxy["ws-opts"].(map[string]any); ok {
		if path, ok := wsOpts["path"]; ok {
			node["path"] = stringValue(path)
		}
		if headers, ok := wsOpts["headers"].(map[string]any); ok {
			if host, ok := headers["Host"]; ok {
				node["host"] = stringValue(host)
			}
		}
	}
	if node["host"] == "" {
		node["host"] = stringValue(proxy["host"])
	}

	data, err := json.Marshal(node)
	if err != nil {
		return ""
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(data)
}

func normalizeNumericField(v any) string {
	if v == nil {
		return ""
	}
	switch value := v.(type) {
	case string:
		return value
	case float64:
		return strconv.Itoa(int(value))
	case int:
		return strconv.Itoa(value)
	default:
		return fmt.Sprint(v)
	}
}

func stringValue(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		if s == "<nil>" {
			return ""
		}
		return s
	}
	value := fmt.Sprint(v)
	if value == "<nil>" {
		return ""
	}
	return value
}

func (s *SubscriptionService) processNode(node string) string {
	switch {
	case strings.HasPrefix(node, "vmess://"):
		return s.processVmessNode(node)
	case strings.HasPrefix(node, "anytls://"):
		return normalizeAnyTLSNode(node)
	case strings.HasPrefix(node, "hy2://"), strings.HasPrefix(node, "hysteria2://"):
		return normalizeHysteria2Node(node)
	default:
		return node
	}
}

func (s *SubscriptionService) processVmessNode(node string) string {
	encoded := strings.TrimPrefix(node, "vmess://")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return node
	}

	var vmess map[string]any
	if err := json.Unmarshal(decoded, &vmess); err != nil {
		return node
	}

	sni, _ := vmess["sni"].(string)
	host, _ := vmess["host"].(string)
	if (sni == "" || strings.EqualFold(sni, "null")) && host != "" && !strings.EqualFold(host, "null") {
		vmess["sni"] = host
		newJSON, err := json.Marshal(vmess)
		if err != nil {
			return node
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(newJSON)
	}

	return node
}

func normalizeHysteria2Node(node string) string {
	node = strings.Replace(node, "hy2://", "hysteria2://", 1)
	node = strings.Replace(node, "/?", "?", 1)
	return node
}

func normalizeAnyTLSNode(node string) string {
	parsed, err := url.Parse(node)
	if err != nil {
		return node
	}

	query := parsed.Query()
	sni := query.Get("sni")
	if sni != "" && query.Get("peer") == "" {
		query.Set("peer", sni)
		parsed.RawQuery = query.Encode()
	}

	return parsed.String()
}
