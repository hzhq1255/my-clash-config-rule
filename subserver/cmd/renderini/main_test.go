package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishedProfiles(t *testing.T) {
	root := "../../.."
	for name, lite := range map[string]bool{"Normal.ini": false, "Normal_Mobile.ini": true} {
		want, err := render(root, lite)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(root, "clash/config", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s out of date: from subserver run go run ./cmd/renderini", name)
		}
		if bytes.Contains(got, []byte("GEOSITE,")) || bytes.Contains(got, []byte("BanEasyListChina.list")) == lite || !bytes.Contains(got, []byte("[]DOMAIN-SUFFIX,hypergryph.com\n")) {
			t.Errorf("incompatible rules in %s", name)
		}
	}
}
