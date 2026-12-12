package main

import (
 "strings"
 "testing"
)

func TestTopology(t *testing.T) {
 good := `{"TCP":{"443":{"HTTPS":true}},"Web":{"synthetic.ts.net:443":{"Handlers":{"/":{"Proxy":"http://ingress-proxy:8081"}}}}}`
 running := []byte(`{"BackendState":"Running"}`)
 if !valid(running, []byte(good)) { t.Fatal("valid topology rejected") }
 for _, bad := range []string{
  strings.ReplaceAll(good, `"HTTPS":true`, `"HTTPS":false`),
  strings.ReplaceAll(good, "ingress-proxy:8081", "app:8080"),
  strings.ReplaceAll(good, `"443"`, `"8443"`),
  strings.ReplaceAll(good, `"Web":`, `"AllowFunnel":{"synthetic.ts.net:443":true},"Web":`),
  strings.ReplaceAll(good, `"HTTPS":true`, `"HTTPS":true,"TCPForward":"app:8080"`),
  `{"unrelated":"443"}`, `null`, `{`,
 } { if valid(running, []byte(bad)) { t.Fatalf("invalid topology accepted: %s", bad) } }
 if valid([]byte(`{"BackendState":"NeedsLogin"}`), []byte(good)) { t.Fatal("logged-out accepted") }
}
