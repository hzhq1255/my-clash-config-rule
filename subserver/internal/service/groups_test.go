package service

import (
	"bytes"
	"testing"
)

func TestClashMissingSelfNodes(t *testing.T) {
	input := []byte(`proxy-groups:
  - {name: Main, type: select, proxies: [Self, US, DIRECT]}
  - {name: Self, type: select, proxies: [RN]}
  - {name: RN, type: url-test, proxies: [DIRECT]}
  - {name: US, type: url-test, proxies: [demo], interval: 600}
rules: ["MATCH,Main"]
`)
	got, err := cleanClashGroups(input)
	if err != nil || bytes.Contains(got, []byte("Self")) || bytes.Contains(got, []byte("RN")) || !bytes.Contains(got, []byte("interval: 600")) || !bytes.Contains(got, []byte("DIRECT")) {
		t.Fatalf("invalid filtered groups: %s %v", got, err)
	}
	if _, err := cleanClashGroups(bytes.Replace(input, []byte("MATCH,Main"), []byte("MATCH,Self"), 1)); err == nil {
		t.Fatal("accepted a rule pointing to a removed group")
	}
}
