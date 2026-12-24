package session

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const TicketCookieName = "wengine_vpn_ticketwebvpn_hfut_edu_cn"

type State string

const (
	StateEmpty   State = "empty"
	StateActive  State = "active"
	StateExpired State = "expired"
)

type Snapshot struct {
	State         State     `json:"state"`
	MaskedTicket  string    `json:"masked_ticket"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
	LastCheckAt   time.Time `json:"last_check_at,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
}

type diskRecord struct {
	Ticket    string    `json:"ticket"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Manager struct {
	mu            sync.RWMutex
	webvpnOrigin  string
	webvpnHost    string
	storePath     string
	httpClient    *http.Client
	ticket        string
	state         State
	updatedAt     time.Time
	lastSuccessAt time.Time
	lastCheckAt   time.Time
	lastError     string
}

func NewManager(webvpnOrigin, storePath string, webvpnHost ...string) *Manager {
	if storePath == "" {
		if cfgDir, err := os.UserConfigDir(); err == nil {
			storePath = filepath.Join(cfgDir, "hfut-llm-bridge", "session.json")
		}
	}
	sniHost := ""
	if len(webvpnHost) > 0 {
		sniHost = webvpnHost[0]
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if sniHost != "" {
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: sniHost,
		}
	}
	m := &Manager{
		webvpnOrigin: strings.TrimRight(webvpnOrigin, "/"),
		webvpnHost:   sniHost,
		storePath:    storePath,
		state:        StateEmpty,
		httpClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	_ = m.loadFromDisk()
	return m
}

// ParseTicketInput accepts a raw ticket value ("0123456789abcdef"), a single key=value pair,
// or a full Cookie header string copied from browser DevTools.
func ParseTicketInput(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "Cookie:")
	raw = strings.TrimPrefix(raw, "cookie:")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("ticket input is empty")
	}

	if strings.Contains(raw, "=") {
		parts := strings.Split(raw, ";")
		for _, part := range parts {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) == 2 && strings.TrimSpace(kv[0]) == TicketCookieName {
				val := strings.TrimSpace(kv[1])
				if err := validateTicketToken(val); err != nil {
					return "", err
				}
				return val, nil
			}
		}
		return "", fmt.Errorf("cookie %q not found in input", TicketCookieName)
	}

	if err := validateTicketToken(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func validateTicketToken(tok string) error {
	if len(tok) < 8 || len(tok) > 128 {
		return errors.New("invalid ticket length")
	}
	for _, r := range tok {
		if r <= 0x20 || r >= 0x7f || r == ';' || r == '"' || r == '\'' {
			return errors.New("ticket contains invalid characters")
		}
	}
	return nil
}

// SetAndVerify parses the user-supplied ticket, verifies it live against WebVPN,
// and persists it to local 0600 storage if valid.
func (m *Manager) SetAndVerify(ctx context.Context, rawInput string) error {
	tok, err := ParseTicketInput(rawInput)
	if err != nil {
		return err
	}
	if err := m.verifyToken(ctx, tok); err != nil {
		m.mu.Lock()
		m.lastCheckAt = time.Now()
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}

	now := time.Now()
	m.mu.Lock()
	m.ticket = tok
	m.state = StateActive
	m.updatedAt = now
	m.lastSuccessAt = now
	m.lastCheckAt = now
	m.lastError = ""
	m.mu.Unlock()

	_ = m.saveToDisk(tok, now)
	return nil
}

// VerifyCurrent probes WebVPN with the currently stored ticket.
func (m *Manager) VerifyCurrent(ctx context.Context) error {
	m.mu.RLock()
	tok := m.ticket
	m.mu.RUnlock()
	if tok == "" {
		return errors.New("no ticket configured")
	}
	err := m.verifyToken(ctx, tok)
	now := time.Now()
	m.mu.Lock()
	m.lastCheckAt = now
	if err != nil {
		if errors.Is(err, ErrSessionExpired) {
			m.state = StateExpired
		}
		m.lastError = err.Error()
	} else {
		m.state = StateActive
		m.lastSuccessAt = now
		m.lastError = ""
	}
	m.mu.Unlock()
	return err
}

var ErrSessionExpired = errors.New("WebVPN ticket is invalid or expired (redirected to /login)")

func (m *Manager) verifyToken(ctx context.Context, tok string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.webvpnOrigin+"/", nil)
	if err != nil {
		return err
	}
	if m.webvpnHost != "" {
		req.Host = m.webvpnHost
	}
	req.Header.Set("Cookie", FormatCookieHeader(tok))
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("probe WebVPN failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusSeeOther {
		loc := resp.Header.Get("Location")
		if strings.Contains(loc, "/login") {
			return ErrSessionExpired
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("unexpected WebVPN status %d", resp.StatusCode)
}

func FormatCookieHeader(ticket string) string {
	return fmt.Sprintf("%s=%s; show_vpn=1; show_fast=0; heartbeat=1; show_faq=0; refresh=1", TicketCookieName, ticket)
}

func (m *Manager) CookieHeader() (string, State) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ticket == "" {
		return "", m.state
	}
	return FormatCookieHeader(m.ticket), m.state
}

func (m *Manager) MarkSuccess() {
	m.mu.Lock()
	if m.ticket != "" {
		m.state = StateActive
		m.lastSuccessAt = time.Now()
		m.lastError = ""
	}
	m.mu.Unlock()
}

func (m *Manager) MarkExpired(reason string) {
	m.mu.Lock()
	if m.ticket != "" {
		m.state = StateExpired
		m.lastError = reason
	}
	m.mu.Unlock()
}

func (m *Manager) Clear() {
	m.mu.Lock()
	m.ticket = ""
	m.state = StateEmpty
	m.lastError = ""
	path := m.storePath
	m.mu.Unlock()
	if path != "" {
		_ = os.Remove(path)
	}
}

func (m *Manager) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	masked := ""
	if len(m.ticket) >= 8 {
		masked = m.ticket[:4] + "****" + m.ticket[len(m.ticket)-4:]
	} else if m.ticket != "" {
		masked = "****"
	}
	return Snapshot{
		State:         m.state,
		MaskedTicket:  masked,
		UpdatedAt:     m.updatedAt,
		LastSuccessAt: m.lastSuccessAt,
		LastCheckAt:   m.lastCheckAt,
		LastError:     m.lastError,
	}
}

func (m *Manager) loadFromDisk() error {
	if m.storePath == "" {
		return nil
	}
	b, err := os.ReadFile(m.storePath)
	if err != nil {
		return err
	}
	var rec diskRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return err
	}
	tok, err := ParseTicketInput(rec.Ticket)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.ticket = tok
	m.state = StateActive
	m.updatedAt = rec.UpdatedAt
	m.mu.Unlock()
	return nil
}

func (m *Manager) saveToDisk(tok string, ts time.Time) error {
	if m.storePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.storePath), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(diskRecord{Ticket: tok, UpdatedAt: ts}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.storePath, b, 0o600)
}
