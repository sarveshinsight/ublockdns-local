package api

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostAllowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden host")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) originGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !s.isAllowedOrigin(r, origin) {
				writeJSONError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowedHostsSet() (exactHosts map[string]bool, hostnames map[string]bool) {
	exactHosts = make(map[string]bool)
	hostnames = map[string]bool{
		"localhost": true,
		"127.0.0.1": true,
		"::1":       true,
	}

	if boundHost := extractHostname(s.addr); boundHost != "" && boundHost != "0.0.0.0" && boundHost != "::" {
		hostnames[strings.ToLower(boundHost)] = true
	}

	if env := os.Getenv("UBLOCKDNS_ALLOWED_HOSTS"); env != "" {
		for _, item := range strings.Split(env, ",") {
			entry := strings.ToLower(strings.TrimSpace(item))
			if entry == "" {
				continue
			}
			exactHosts[entry] = true
			if h := extractHostname(entry); h != "" {
				hostnames[h] = true
			}
		}
	}
	return exactHosts, hostnames
}

func (s *Server) isAllowedHost(rawHost string) bool {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" || strings.ContainsAny(rawHost, " \t\r\n/@\\") {
		return false
	}
	lowerRaw := strings.ToLower(rawHost)
	exactHosts, hostnames := s.allowedHostsSet()
	if exactHosts[lowerRaw] {
		return true
	}

	hostname := strings.ToLower(extractHostname(rawHost))
	if hostname == "" {
		return false
	}
	return hostnames[hostname]
}

func (s *Server) isAllowedOrigin(r *http.Request, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}

	originHost := strings.ToLower(u.Host)
	originHostname := strings.ToLower(u.Hostname())
	originPort := u.Port()

	// Allow exact match against the validated Host header on the request.
	if s.isAllowedHost(r.Host) && originHost == strings.ToLower(r.Host) {
		return true
	}

	_, hostnames := s.allowedHostsSet()
	if !hostnames[originHostname] {
		return false
	}

	serverPort := extractPort(s.addr)
	reqPort := extractPort(r.Host)

	if originPort == "5173" && os.Getenv("UBLOCKDNS_DEV_CORS") == "1" {
		return true
	}
	if serverPort != "" && originPort == serverPort {
		return true
	}
	if reqPort != "" && originPort == reqPort {
		return true
	}
	if originPort == "" && ((u.Scheme == "http" && (serverPort == "80" || reqPort == "80")) || (u.Scheme == "https" && (serverPort == "443" || reqPort == "443"))) {
		return true
	}
	return false
}

func extractHostname(hostPort string) string {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return ""
	}
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			return strings.TrimSuffix(strings.TrimPrefix(hostPort, "["), "]")
		}
		if h, _, err := net.SplitHostPort(hostPort); err == nil {
			return h
		}
		return ""
	}
	if strings.Count(hostPort, ":") > 1 {
		// Bare IPv6 literal (e.g., ::1)
		if ip := net.ParseIP(hostPort); ip != nil {
			return ip.String()
		}
		return ""
	}
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return h
	}
	return hostPort
}

func extractPort(hostPort string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(hostPort))
	if err == nil {
		return port
	}
	return ""
}
