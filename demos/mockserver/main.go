// Command mockserver provides a lightweight, deterministic Wazuh 4.12.0 REST API
// mock used by VHS demo tapes (scripts/generate-demos.sh) so README GIFs run
// the real wazctl binary with zero external dependencies or live credentials.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
)

type logtestReq struct {
	Token     string `json:"token"`
	LogFormat string `json:"log_format"`
	Location  string `json:"location"`
	Event     string `json:"event"`
}

type demoServer struct {
	mu          sync.Mutex
	sessions    map[string]int
	nextSession int
	ruleFiles   map[string]string
}

func newDemoServer() *demoServer {
	return &demoServer{
		sessions:  make(map[string]int),
		ruleFiles: make(map[string]string),
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	portFile := flag.String("port-file", "", "optional file path to write the bound port number")
	flag.Parse()

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *addr, err)
		os.Exit(1)
	}

	if *portFile != "" {
		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			fmt.Fprintf(os.Stderr, "split host/port: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*portFile, []byte(port+"\n"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write port file: %v\n", err)
			os.Exit(1)
		}
	}

	ds := newDemoServer()
	srv := &http.Server{
		Handler:           ds.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		os.Exit(1)
	}
}

func (s *demoServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/security/user/authenticate", s.handleAuth)
	mux.HandleFunc("/agents", s.handleAgents)
	mux.HandleFunc("/agents/summary/status", s.handleAgentsSummary)
	mux.HandleFunc("/manager/status", s.handleManagerStatus)
	mux.HandleFunc("/rules", s.handleRules)
	mux.HandleFunc("/rules/files", s.handleRuleFiles)
	mux.HandleFunc("/rules/files/", s.handleRuleFileItem)
	mux.HandleFunc("/logtest", s.handleLogtest)
	mux.HandleFunc("/logtest/sessions/", s.handleLogtestEnd)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *demoServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSON(w, http.StatusNotFound, map[string]any{"title": "Not Found", "detail": r.URL.Path})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"title":       "Wazuh API REST",
			"api_version": wasabi.WazuhAPIVersion,
			"revision":    "40900",
			"hostname":    "wazuh-manager-01",
			"timestamp":   "2026-12-14T00:00:00Z",
		},
		"error": 0,
	})
}

func (s *demoServer) handleAuth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ3YXp1aCIsInN1YiI6Ind1aSJ9.demo-signature",
		},
		"error": 0,
	})
}

func (s *demoServer) handleAgents(w http.ResponseWriter, r *http.Request) {
	all := []map[string]any{
		{"id": "000", "name": "wazuh-manager-01", "ip": "127.0.0.1", "status": "active", "version": "Wazuh v" + wasabi.WazuhAPIVersion, "group": []string{"default"}},
		{"id": "001", "name": "web-prod-01", "ip": "10.0.10.11", "status": "active", "version": "Wazuh v" + wasabi.WazuhAPIVersion, "group": []string{"default", "web"}},
		{"id": "002", "name": "web-prod-02", "ip": "10.0.10.12", "status": "active", "version": "Wazuh v" + wasabi.WazuhAPIVersion, "group": []string{"default", "web"}},
		{"id": "003", "name": "db-primary-01", "ip": "10.0.20.5", "status": "active", "version": "Wazuh v" + wasabi.WazuhAPIVersion, "group": []string{"default", "database"}},
		{"id": "004", "name": "bastion-eu-01", "ip": "10.0.30.9", "status": "disconnected", "version": "Wazuh v4.11.2", "group": []string{"default", "edge"}},
	}

	statusFilter := r.URL.Query().Get("status")
	groupFilter := r.URL.Query().Get("group")

	var filtered []map[string]any
	for _, a := range all {
		if statusFilter != "" && a["status"] != statusFilter {
			continue
		}
		if groupFilter != "" {
			matched := false
			if groups, ok := a["group"].([]string); ok {
				for _, g := range groups {
					if g == groupFilter {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, a)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"affected_items":       filtered,
			"total_affected_items": len(filtered),
			"failed_items":         []any{},
			"total_failed_items":   0,
		},
		"error": 0,
	})
}

func (s *demoServer) handleAgentsSummary(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"connection": map[string]any{
				"active":          4,
				"disconnected":    1,
				"never_connected": 0,
				"pending":         0,
				"total":           5,
			},
			"configuration": map[string]any{
				"synced":    4,
				"notSynced": 1,
				"total":     5,
			},
		},
		"error": 0,
	})
}

func (s *demoServer) handleManagerStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"affected_items": []map[string]any{{
				"wazuh-analysisd": "running",
				"wazuh-apid":      "running",
				"wazuh-authd":     "running",
				"wazuh-clusterd":  "running",
				"wazuh-db":        "running",
				"wazuh-remoted":   "running",
				"wazuh-syscheckd": "running",
			}},
			"total_affected_items": 1,
			"failed_items":         []any{},
			"total_failed_items":   0,
		},
		"error": 0,
	})
}

func (s *demoServer) handleRules(w http.ResponseWriter, r *http.Request) {
	items := []map[string]any{
		{"id": 5710, "level": 5, "groups": []string{"syslog", "sshd"}, "filename": "0095-sshd_rules.xml", "description": "sshd: Attempt to login using a non-existent user"},
		{"id": 5712, "level": 10, "groups": []string{"syslog", "sshd"}, "filename": "0095-sshd_rules.xml", "description": "sshd: brute force trying to get access to the system"},
		{"id": 5763, "level": 10, "groups": []string{"syslog", "sshd"}, "filename": "0095-sshd_rules.xml", "description": "sshd: brute force (non-existent users)"},
		{"id": 31151, "level": 10, "groups": []string{"web", "attack"}, "filename": "0250-apache_rules.xml", "description": "Multiple web server 400 error codes from same IP"},
		{"id": 60122, "level": 10, "groups": []string{"windows", "auth"}, "filename": "0580-win-security_rules.xml", "description": "Logon failure - Unknown user or bad password"},
	}

	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 && n < len(items) {
			items = items[:n]
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"affected_items":       items,
			"total_affected_items": len(items),
			"failed_items":         []any{},
			"total_failed_items":   0,
		},
		"error": 0,
	})
}

func (s *demoServer) handleRuleFiles(w http.ResponseWriter, r *http.Request) {
	items := []map[string]any{
		{"filename": "0010-rules_config.xml", "relative_dirname": "ruleset/rules", "status": "enabled"},
		{"filename": "0015-ossec_rules.xml", "relative_dirname": "ruleset/rules", "status": "enabled"},
		{"filename": "0095-sshd_rules.xml", "relative_dirname": "ruleset/rules", "status": "enabled"},
		{"filename": "0250-apache_rules.xml", "relative_dirname": "ruleset/rules", "status": "enabled"},
		{"filename": "local_rules.xml", "relative_dirname": "etc/rules", "status": "enabled"},
	}
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 && n < len(items) {
			items = items[:n]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"affected_items":       items,
			"total_affected_items": len(items),
			"failed_items":         []any{},
			"total_failed_items":   0,
		},
		"error": 0,
	})
}

func (s *demoServer) handleRuleFileItem(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/rules/files/")
	s.mu.Lock()
	defer s.mu.Unlock()

	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		s.ruleFiles[name] = string(body)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"affected_items":       []string{"etc/rules/" + name},
				"total_affected_items": 1,
				"failed_items":         []any{},
				"total_failed_items":   0,
			},
			"error": 0,
		})
	case http.MethodDelete:
		delete(s.ruleFiles, name)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"affected_items":       []string{"etc/rules/" + name},
				"total_affected_items": 1,
				"failed_items":         []any{},
				"total_failed_items":   0,
			},
			"error": 0,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": 1})
	}
}

func (s *demoServer) handleLogtest(w http.ResponseWriter, r *http.Request) {
	var req logtestReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}

	s.mu.Lock()
	tok := req.Token
	if tok == "" {
		s.nextSession++
		tok = fmt.Sprintf("demo-sess-%04d", s.nextSession)
	}
	s.sessions[tok]++
	count := s.sessions[tok]
	hasCustom := len(s.ruleFiles) > 0
	s.mu.Unlock()

	var output map[string]any
	alert := true

	switch {
	case strings.Contains(req.Event, "Failed password for invalid user"):
		srcip := extractAfter(req.Event, "from ")
		switch {
		case hasCustom && count >= 5:
			output = map[string]any{
				"timestamp": "2026-12-14T00:00:00.000+0000",
				"decoder":   map[string]any{"parent": "sshd", "name": "sshd"},
				"rule": map[string]any{
					"id":          "100101",
					"level":       10,
					"description": "SSH brute-force against invalid users from " + srcip,
					"groups":      []string{"local", "sshd"},
					"firedtimes":  1,
					"mitre":       map[string]any{"id": []string{"T1110"}, "tactic": []string{"Credential Access"}},
				},
				"data": map[string]any{"srcip": srcip},
			}
		case hasCustom:
			output = map[string]any{
				"timestamp": "2026-12-14T00:00:00.000+0000",
				"decoder":   map[string]any{"parent": "sshd", "name": "sshd"},
				"rule": map[string]any{
					"id":          "100100",
					"level":       5,
					"description": "SSH login attempt for invalid user from " + srcip,
					"groups":      []string{"local", "sshd"},
					"firedtimes":  count,
				},
				"data": map[string]any{"srcip": srcip},
			}
		default:
			output = map[string]any{
				"timestamp": "2026-12-14T00:00:00.000+0000",
				"decoder":   map[string]any{"parent": "sshd", "name": "sshd"},
				"rule": map[string]any{
					"id":          "5710",
					"level":       5,
					"description": "sshd: Attempt to login using a non-existent user",
					"groups":      []string{"syslog", "sshd", "authentication_failed", "invalid_login"},
					"firedtimes":  count,
					"mitre":       map[string]any{"id": []string{"T1110.001", "T1021.004"}},
				},
				"data": map[string]any{"srcip": srcip},
			}
		}
	case strings.Contains(req.Event, "Accepted publickey"):
		output = map[string]any{
			"timestamp": "2026-12-14T00:00:05.000+0000",
			"decoder":   map[string]any{"parent": "sshd", "name": "sshd"},
			"rule": map[string]any{
				"id":          "5715",
				"level":       3,
				"description": "sshd: authentication success.",
				"groups":      []string{"syslog", "sshd", "authentication_success"},
				"firedtimes":  1,
			},
			"data": map[string]any{"srcip": extractAfter(req.Event, "from ")},
		}
	default:
		alert = false
		output = map[string]any{"full_log": req.Event}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"token":    tok,
			"alert":    alert,
			"codemsg":  0,
			"messages": []string{"INFO: (7202): Session initialized with token '" + tok + "'"},
			"output":   output,
		},
		"error": 0,
	})
}

func (s *demoServer) handleLogtestEnd(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, "/logtest/sessions/")
	s.mu.Lock()
	delete(s.sessions, tok)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{}, "error": 0})
}

func extractAfter(s, marker string) string {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return "203.0.113.10"
	}
	rest := strings.TrimSpace(s[idx+len(marker):])
	if sp := strings.IndexByte(rest, ' '); sp > 0 {
		return rest[:sp]
	}
	return rest
}
