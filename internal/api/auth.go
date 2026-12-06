package api

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	sessionCookieName = "ublockdns_session"
	sessionTTL        = 24 * time.Hour
	pbkdf2Iterations  = 100000
	maxPasscodeLen    = 256
	loginMaxFailures  = 5
	loginWindow       = 60 * time.Second
)

var errInvalidPasscode = errors.New("invalid passcode")

type authStoreData struct {
	Enabled       bool   `json:"enabled"`
	SaltB64       string `json:"salt"`
	HashB64       string `json:"hash"`
	HMACSecretB64 string `json:"hmac_secret"`
	Iterations    int    `json:"iterations"`
}

type rateLimitEntry struct {
	failures int
	resetAt  time.Time
}

type authManager struct {
	mu       sync.RWMutex
	filePath string
	state    authStoreData

	limitMu sync.Mutex
	limits  map[string]*rateLimitEntry
}

func newAuthManager(dataDir string) *authManager {
	if dataDir == "" {
		dataDir = "./data"
	}
	m := &authManager{
		filePath: filepath.Join(dataDir, "auth.json"),
		limits:   make(map[string]*rateLimitEntry),
	}
	m.loadFromDisk()
	return m
}

func (m *authManager) SetDataDir(dataDir string) {
	if dataDir == "" {
		return
	}
	m.mu.Lock()
	m.filePath = filepath.Join(dataDir, "auth.json")
	m.state = authStoreData{}
	m.mu.Unlock()
	m.loadFromDisk()
}

func (m *authManager) loadFromDisk() {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := os.ReadFile(m.filePath)
	if err != nil {
		return
	}
	var loaded authStoreData
	if err := json.Unmarshal(data, &loaded); err != nil {
		return
	}
	if loaded.Iterations <= 0 {
		loaded.Iterations = pbkdf2Iterations
	}
	m.state = loaded
}

func (m *authManager) saveLocked() error {
	dir := filepath.Dir(m.filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "auth.json.tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, m.filePath); err != nil {
		return err
	}
	renamed = true
	return nil
}

func (m *authManager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Enabled
}

func (m *authManager) VerifyPasscode(passcode string) bool {
	m.mu.RLock()
	state := m.state
	m.mu.RUnlock()

	if !state.Enabled {
		return true
	}
	salt, err := base64.StdEncoding.DecodeString(state.SaltB64)
	if err != nil {
		return false
	}
	expectedHash, err := base64.StdEncoding.DecodeString(state.HashB64)
	if err != nil {
		return false
	}
	iter := state.Iterations
	if iter <= 0 {
		iter = pbkdf2Iterations
	}
	derived, err := pbkdf2.Key(sha256.New, passcode, salt, iter, len(expectedHash))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derived, expectedHash) == 1
}

func (m *authManager) SetPasscode(currentPasscode, newPasscode string) error {
	if newPasscode != "" && len(newPasscode) < 6 {
		return errors.New("passcode must be at least 6 characters")
	}
	if len(newPasscode) > maxPasscodeLen {
		return fmt.Errorf("passcode exceeds %d characters", maxPasscodeLen)
	}
	for _, r := range newPasscode {
		if r == 0 || r == '\n' || r == '\r' || unicode.IsControl(r) {
			return errors.New("passcode contains invalid control characters")
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state.Enabled {
		salt, err := base64.StdEncoding.DecodeString(m.state.SaltB64)
		if err != nil {
			return errInvalidPasscode
		}
		expectedHash, err := base64.StdEncoding.DecodeString(m.state.HashB64)
		if err != nil {
			return errInvalidPasscode
		}
		iter := m.state.Iterations
		if iter <= 0 {
			iter = pbkdf2Iterations
		}
		derived, err := pbkdf2.Key(sha256.New, currentPasscode, salt, iter, len(expectedHash))
		if err != nil || subtle.ConstantTimeCompare(derived, expectedHash) != 1 {
			return errInvalidPasscode
		}
	}

	hmacSecret := make([]byte, 32)
	if _, err := rand.Read(hmacSecret); err != nil {
		return err
	}

	if newPasscode == "" {
		m.state = authStoreData{
			Enabled:       false,
			HMACSecretB64: base64.StdEncoding.EncodeToString(hmacSecret),
			Iterations:    pbkdf2Iterations,
		}
		return m.saveLocked()
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash, err := pbkdf2.Key(sha256.New, newPasscode, salt, pbkdf2Iterations, 32)
	if err != nil {
		return err
	}

	m.state = authStoreData{
		Enabled:       true,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		HashB64:       base64.StdEncoding.EncodeToString(hash),
		HMACSecretB64: base64.StdEncoding.EncodeToString(hmacSecret),
		Iterations:    pbkdf2Iterations,
	}
	return m.saveLocked()
}

func (m *authManager) IssueSessionToken() (string, error) {
	m.mu.RLock()
	secretB64 := m.state.HMACSecretB64
	m.mu.RUnlock()

	secret, err := base64.StdEncoding.DecodeString(secretB64)
	if err != nil || len(secret) == 0 {
		return "", errors.New("missing session signing secret")
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	exp := time.Now().Add(sessionTTL).Unix()
	payload := fmt.Sprintf("%d.%s", exp, hex.EncodeToString(nonce[:]))
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payloadB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payloadB64 + "." + sigB64, nil
}

func (m *authManager) VerifySessionToken(token string) bool {
	if token == "" {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	payloadB64, sigB64 := parts[0], parts[1]

	m.mu.RLock()
	enabled := m.state.Enabled
	secretB64 := m.state.HMACSecretB64
	m.mu.RUnlock()
	if !enabled {
		return false
	}

	secret, err := base64.StdEncoding.DecodeString(secretB64)
	if err != nil || len(secret) == 0 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payloadB64))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return false
	}
	fields := strings.Split(string(payloadBytes), ".")
	if len(fields) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return false
	}
	return time.Now().Unix() < exp
}

func (m *authManager) isAuthenticatedRequest(r *http.Request) bool {
	if !m.IsEnabled() {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return m.VerifySessionToken(c.Value)
}

func (m *authManager) allowLoginAttempt(ip string) (bool, time.Duration) {
	now := time.Now()
	m.limitMu.Lock()
	defer m.limitMu.Unlock()

	if len(m.limits) > 1024 {
		for k, v := range m.limits {
			if now.After(v.resetAt) {
				delete(m.limits, k)
			}
		}
	}

	entry, ok := m.limits[ip]
	if !ok || now.After(entry.resetAt) {
		return true, 0
	}
	if entry.failures >= loginMaxFailures {
		return false, time.Until(entry.resetAt)
	}
	return true, 0
}

func (m *authManager) recordLoginFailure(ip string) {
	now := time.Now()
	m.limitMu.Lock()
	defer m.limitMu.Unlock()

	entry, ok := m.limits[ip]
	if !ok || now.After(entry.resetAt) {
		m.limits[ip] = &rateLimitEntry{
			failures: 1,
			resetAt:  now.Add(loginWindow),
		}
		return
	}
	entry.failures++
}

func (m *authManager) resetLoginFailures(ip string) {
	m.limitMu.Lock()
	defer m.limitMu.Unlock()
	delete(m.limits, ip)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

func validStreamToken(r *http.Request) bool {
	expected := os.Getenv("UBLOCKDNS_STREAM_TOKEN")
	if expected == "" {
		return false
	}
	candidate := strings.TrimSpace(r.Header.Get("X-Stream-Token"))
	if candidate == "" {
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Bearer ") {
			candidate = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		}
	}
	if candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

func (s *Server) requireAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.isAuthenticatedRequest(r) {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireStreamAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth.isAuthenticatedRequest(r) || validStreamToken(r) {
			next.ServeHTTP(w, r)
			return
		}
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   -1,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	enabled := s.auth.IsEnabled()
	authenticated := !enabled || s.auth.isAuthenticatedRequest(r)
	writeJSON(w, http.StatusOK, map[string]bool{
		"enabled":       enabled,
		"authenticated": authenticated,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if allowed, retryAfter := s.auth.allowLoginAttempt(ip); !allowed {
		secs := int(retryAfter.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeJSONError(w, http.StatusTooManyRequests, "too many login attempts; please try again later")
		return
	}

	var req struct {
		Passcode string `json:"passcode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if !s.auth.IsEnabled() {
		writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
		return
	}

	if !s.auth.VerifyPasscode(req.Passcode) {
		s.auth.recordLoginFailure(ip)
		writeJSONError(w, http.StatusUnauthorized, "invalid passcode")
		return
	}

	s.auth.resetLoginFailures(ip)
	token, err := s.auth.IssueSessionToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

func (s *Server) handleAuthPasscode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPasscode string `json:"current_passcode"`
		NewPasscode     string `json:"new_passcode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.auth.SetPasscode(req.CurrentPasscode, req.NewPasscode); err != nil {
		if errors.Is(err, errInvalidPasscode) {
			writeJSONError(w, http.StatusUnauthorized, "invalid current passcode")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if !s.auth.IsEnabled() {
		s.clearSessionCookie(w, r)
		writeJSON(w, http.StatusOK, map[string]bool{
			"enabled":       false,
			"authenticated": true,
		})
		return
	}

	token, err := s.auth.IssueSessionToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]bool{
		"enabled":       true,
		"authenticated": true,
	})
}
