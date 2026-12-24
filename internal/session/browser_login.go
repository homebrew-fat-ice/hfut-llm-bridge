package session

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// FindLocalBrowser locates an installed Chromium-based browser (Edge / Chrome / Chromium)
// on Windows, macOS, or Linux without bundling any browser binary.
func FindLocalBrowser() (string, error) {
	var candidates []string

	switch runtime.GOOS {
	case "windows":
		localApp := os.Getenv("LOCALAPPDATA")
		progFiles := os.Getenv("ProgramFiles")
		progFilesX86 := os.Getenv("ProgramFiles(x86)")
		for _, base := range []string{progFilesX86, progFiles, localApp} {
			if base == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(base, `Microsoft\Edge\Application\msedge.exe`),
				filepath.Join(base, `Google\Chrome\Application\chrome.exe`),
			)
		}
	case "darwin":
		candidates = append(candidates,
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		)
	default:
		for _, bin := range []string{"microsoft-edge", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
			if p, err := exec.LookPath(bin); err == nil {
				return p, nil
			}
		}
	}

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("no local Edge/Chrome browser found; please paste your WebVPN cookie manually")
}

type cdpTarget struct {
	Type                 string `json:"type"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// LoginViaLocalBrowser launches the user's own Edge/Chrome with a brand-new isolated
// temporary profile pointed at the official HFUT WebVPN login page. Once the user
// completes CAS login + CAPTCHA in the visible window and lands on the portal, it
// extracts only the WebVPN ticket cookie over localhost CDP and cleans up the temp profile.
func (m *Manager) LoginViaLocalBrowser(ctx context.Context) error {
	browserBin, err := FindLocalBrowser()
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("allocate local debug port: %w", err)
	}
	debugPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	tmpProfile, err := os.MkdirTemp("", "hfut-llm-bridge-profile-*")
	if err != nil {
		return fmt.Errorf("create isolated browser profile: %w", err)
	}
	defer func() {
		time.Sleep(300 * time.Millisecond)
		_ = os.RemoveAll(tmpProfile)
	}()

	portalOrigin := m.webvpnOrigin
	if m.webvpnHost != "" && !strings.Contains(portalOrigin, m.webvpnHost) {
		portalOrigin = "https://" + m.webvpnHost
	}
	loginURL := portalOrigin + "/login?cas_login=true"
	args := []string{
		fmt.Sprintf("--user-data-dir=%s", tmpProfile),
		fmt.Sprintf("--remote-debugging-port=%d", debugPort),
		"--remote-allow-origins=*",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--window-size=980,720",
		fmt.Sprintf("--app=%s", loginURL),
	}

	cmd := exec.CommandContext(ctx, browserBin, args...)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch browser: %w", err)
	}

	procDone := make(chan error, 1)
	go func() {
		procDone <- cmd.Wait()
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	httpCli := &http.Client{Timeout: 2 * time.Second}
	listEndpoint := fmt.Sprintf("http://127.0.0.1:%d/json/list", debugPort)

	ticker := time.NewTicker(900 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-procDone:
			return errors.New("login window was closed before WebVPN authentication completed")
		case <-ticker.C:
			targets, err := fetchCDPTargets(httpCli, listEndpoint)
			if err != nil {
				continue
			}
			for _, t := range targets {
				if t.Type != "page" || t.WebSocketDebuggerURL == "" {
					continue
				}
				// Wait until CAS login completes and redirects back out of /login and /cas/.
				if !isAuthenticatedPortalURL(t.URL, portalOrigin) {
					continue
				}
				tok, err := readCookieViaCDP(t.WebSocketDebuggerURL, portalOrigin, TicketCookieName)
				if err != nil || tok == "" {
					continue
				}
				// Double-check against live WebVPN portal so unauthenticated pre-login cookies are never accepted.
				if err := m.SetAndVerify(ctx, tok); err == nil {
					return nil
				}
			}
		}
	}
}

func isAuthenticatedPortalURL(rawURL, webvpnOrigin string) bool {
	if !strings.HasPrefix(rawURL, webvpnOrigin) {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	if strings.Contains(p, "/login") || strings.Contains(p, "/cas/") || strings.Contains(p, "/wengine-auth/") {
		return false
	}
	return true
}

func fetchCDPTargets(cli *http.Client, endpoint string) ([]cdpTarget, error) {
	resp, err := cli.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []cdpTarget
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// readCookieViaCDP performs a minimal RFC 6455 WebSocket call to localhost CDP using 100% Go stdlib.
func readCookieViaCDP(wsURL, webvpnOrigin, cookieName string) (string, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return "", err
	}
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	handshake := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, wsKey,
	)
	if _, err := conn.Write([]byte(handshake)); err != nil {
		return "", err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return "", fmt.Errorf("unexpected ws status %d", resp.StatusCode)
	}

	cmdPayload, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Network.getCookies",
		"params": map[string]any{
			"urls": []string{webvpnOrigin + "/"},
		},
	})
	if err := writeMaskedWSFrame(conn, cmdPayload); err != nil {
		return "", err
	}

	for i := 0; i < 8; i++ {
		msg, err := readWSFrame(br)
		if err != nil {
			return "", err
		}
		var reply struct {
			ID     int `json:"id"`
			Result struct {
				Cookies []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"cookies"`
			} `json:"result"`
		}
		if json.Unmarshal(msg, &reply) == nil && reply.ID == 1 {
			for _, c := range reply.Result.Cookies {
				if c.Name == cookieName && c.Value != "" {
					return c.Value, nil
				}
			}
			return "", errors.New("ticket cookie not present yet")
		}
	}
	return "", errors.New("cdp response not received")
}

func writeMaskedWSFrame(w io.Writer, payload []byte) error {
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	var hdr []byte
	hdr = append(hdr, 0x81) // FIN=1, opcode=1 (text)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(0x80|n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		return errors.New("ws payload too large")
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(masked)
	return err
}

func readWSFrame(br *bufio.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, err
	}
	masked := (h[1] & 0x80) != 0
	length := uint64(h[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > 4*1024*1024 {
		return nil, errors.New("ws frame exceeds 4MB limit")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= mask[i%4]
		}
	}
	return buf, nil
}
