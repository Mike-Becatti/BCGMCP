package main

import (
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "strings"
)

func valid(status, serve []byte) bool {
 var state struct { BackendState string }
 var config struct {
  TCP map[string]struct { HTTPS bool; HTTP bool; TCPForward string }
  Web map[string]struct { Handlers map[string]struct { Proxy string; Path string; Text string } }
  AllowFunnel map[string]bool
 }
 if json.Unmarshal(status, &state) != nil || state.BackendState != "Running" || json.Unmarshal(serve, &config) != nil { return false }
 tcp, ok := config.TCP["443"]
 if !ok || len(config.TCP) != 1 || !tcp.HTTPS || tcp.HTTP || tcp.TCPForward != "" || len(config.Web) != 1 { return false }
 for _, enabled := range config.AllowFunnel { if enabled { return false } }
 for host, web := range config.Web {
  if !strings.HasSuffix(host, ":443") || len(web.Handlers) != 1 { return false }
  handler, ok := web.Handlers["/"]
  if !ok || handler.Proxy != "http://ingress-proxy:8081" || handler.Path != "" || handler.Text != "" { return false }
 }
 return true
}

func main() {
 status, err := exec.Command("tailscale", "status", "--json").Output()
 if err != nil { os.Exit(1) }
 serve, err := exec.Command("tailscale", "serve", "status", "--json").Output()
 if err != nil || !valid(status, serve) { fmt.Fprintln(os.Stderr, "Tailscale ingress health failed"); os.Exit(1) }
}
