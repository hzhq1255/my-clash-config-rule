package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/hzhq1255/my-clash-config-rule/subserver/pkg/subconverter"
)

// ConverterService handles subconverter operations.
type ConverterService struct {
	manager      *subconverter.Manager
	lockFile     string
	generateIni  string
	semaphore    chan struct{}
	cache        map[string]*CacheEntry
	cacheMutex   sync.RWMutex
	fileCacheTTL time.Duration
}

// CacheEntry represents a cached conversion result.
type CacheEntry struct {
	Content   []byte
	Source    [sha256.Size]byte
	ExpiresAt time.Time
}

// NewConverterService creates a new converter service.
func NewConverterService(manager *subconverter.Manager, workDir string, fileCacheTTL int) *ConverterService {
	return &ConverterService{
		manager:      manager,
		lockFile:     filepath.Join(workDir, "generate.ini.lock"),
		generateIni:  filepath.Join(workDir, "generate.ini"),
		semaphore:    make(chan struct{}, 1),
		cache:        make(map[string]*CacheEntry),
		fileCacheTTL: time.Duration(fileCacheTTL) * time.Second,
	}
}

// Convert converts a subscription using subconverter.
func (s *ConverterService) Convert(ctx context.Context, configName string, params map[string]string, subscription string) ([]byte, error) {
	cacheKey := s.buildCacheKey(configName, params)
	source := sha256.Sum256([]byte(subscription))
	if entry := s.getFromCache(cacheKey, source); entry != nil {
		return entry.Content, nil
	}

	select {
	case s.semaphore <- struct{}{}:
		defer func() { <-s.semaphore }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if entry := s.getFromCache(cacheKey, source); entry != nil {
		return entry.Content, nil
	}
	if err := s.acquireLock(); err != nil {
		return nil, fmt.Errorf("acquire lock: %w", err)
	}
	defer s.releaseLock()

	cacheDir := filepath.Join(s.manager.GetWorkDir(), "caches")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	tmp, err := os.MkdirTemp(cacheDir, "convert-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	outputPath := filepath.Join(tmp, "output")

	iniParams := make(map[string]string, len(params)+1)
	for k, v := range params {
		iniParams[k] = v
	}
	// The converter has its own URL cache. Keep our four variant keys stable,
	// but fetch a fresh loopback subscription when its contents change.
	iniParams["url"] = fmt.Sprintf("%s?rev=%x", params["url"], source)
	iniParams["path"] = outputPath

	if err := s.writeGenerateIni(configName, iniParams); err != nil {
		return nil, fmt.Errorf("write generate.ini: %w", err)
	}
	if err := s.runSubconverter(ctx, configName); err != nil {
		return nil, fmt.Errorf("run subconverter: %w", err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		return nil, fmt.Errorf("subconverter output missing: %w", err)
	}
	if len(content) == 0 {
		return nil, fmt.Errorf("empty subconverter output")
	}
	if params["target"] == "clash" {
		content, err = cleanClashGroups(content)
		if err != nil {
			return nil, err
		}
	}

	s.cacheMutex.Lock()
	s.cache[cacheKey] = &CacheEntry{Content: content, Source: source, ExpiresAt: time.Now().Add(s.fileCacheTTL)}
	s.cacheMutex.Unlock()
	slog.Info("Conversion completed", "config", configName)
	return content, nil
}

func (s *ConverterService) buildCacheKey(configName string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	key := configName
	for _, k := range keys {
		key += fmt.Sprintf(":%s=%s", k, params[k])
	}
	return key
}

func (s *ConverterService) getFromCache(key string, source [sha256.Size]byte) *CacheEntry {
	s.cacheMutex.RLock()
	entry := s.cache[key]
	s.cacheMutex.RUnlock()
	if entry == nil || entry.Source != source || time.Now().After(entry.ExpiresAt) {
		return nil
	}
	return entry
}

func (s *ConverterService) acquireLock() error {
	for i := 0; i < 30; i++ {
		if _, err := os.Stat(s.lockFile); os.IsNotExist(err) {
			if err := os.WriteFile(s.lockFile, []byte("1"), 0644); err != nil {
				return err
			}
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout acquiring lock")
}

func (s *ConverterService) releaseLock() error {
	if err := os.Remove(s.lockFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *ConverterService) writeGenerateIni(configName string, params map[string]string) error {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("[%s]\n", configName))
	for _, k := range keys {
		buf.WriteString(fmt.Sprintf("%s=%s\n", k, params[k]))
	}
	return os.WriteFile(s.generateIni, buf.Bytes(), 0644)
}

func (s *ConverterService) runSubconverter(ctx context.Context, configName string) error {
	cmd := exec.CommandContext(ctx, s.manager.GetBinaryPath(), "-g", "--artifact", configName)
	cmd.Dir = s.manager.GetWorkDir()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
