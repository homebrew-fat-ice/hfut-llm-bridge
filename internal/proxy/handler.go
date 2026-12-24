package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/codec"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/session"
)

type Metrics struct {
	TotalRequests     uint64 `json:"total_requests"`
	StreamRequests    uint64 `json:"stream_requests"`
	RepairedStreams   uint64 `json:"repaired_streams"`
	UpstreamErrors    uint64 `json:"upstream_errors"`
}

type Handler struct {
	mapping     *codec.TargetMapping
	sessions    *session.Manager
	client      *http.Client
	modelsCache *ModelsCache
	listenAddr  string

	totalReqs       atomic.Uint64
	streamReqs      atomic.Uint64
	repairedStreams atomic.Uint64
	upstreamErrs    atomic.Uint64
}

func NewHandler(mapping *codec.TargetMapping, sessions *session.Manager, listenAddr string) *Handler {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: mapping.WebVPNHost,
		},
	}

	return &Handler{
		mapping:     mapping,
		sessions:    sessions,
		listenAddr:  listenAddr,
		modelsCache: NewModelsCache(60 * time.Second),
		client: &http.Client{
			// Note: No Client.Timeout here so long reasoning SSE streams are never killed mid-flight.
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (h *Handler) MetricsSnapshot() Metrics {
	return Metrics{
		TotalRequests:   h.totalReqs.Load(),
		StreamRequests:  h.streamReqs.Load(),
		RepairedStreams: h.repairedStreams.Load(),
		UpstreamErrors:  h.upstreamErrs.Load(),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setCORSHeaders(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	h.totalReqs.Add(1)

	cookieHdr, state := h.sessions.CookieHeader()
	if cookieHdr == "" {
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "webvpn_ticket_missing",
			fmt.Sprintf("HFUT WebVPN ticket is not configured. Open http://%s in your browser to login or paste your WebVPN cookie.", h.listenAddr))
		return
	}
	_ = state

	reqPath := normalizeOpenAIPath(r.URL.Path, h.mapping.TargetBasePath)
	authHdr := r.Header.Get("Authorization")
	isModelsGet := r.Method == http.MethodGet && strings.TrimRight(reqPath, "/") == h.mapping.TargetBasePath+"/models"

	if isModelsGet {
		if cached, ok := h.modelsCache.Get(authHdr); ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Bridge-Cache", "HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}

	upstreamURL := h.mapping.MapRequestURL(reqPath, r.URL.RawQuery)

	// Per-chunk idle watchdog context: cancelled only if upstream stalls completely for 90s.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	upReq, err := http.NewRequestWithContext(ctx, r.Method, upstreamURL, r.Body)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_upstream_request", err.Error())
		return
	}
	if h.mapping.WebVPNHost != "" {
		upReq.Host = h.mapping.WebVPNHost
	}

	copySanitizedHeaders(upReq.Header, r.Header)
	upReq.Header.Set("Cookie", cookieHdr)
	// Critical workaround #1: Wengine WebVPN deadlocks on SSE when gzip is negotiated.
	upReq.Header.Set("Accept-Encoding", "identity")
	// Critical workaround #2: Prevents Wengine WebVPN from stalling GET /v1/models.
	upReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	upReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := h.client.Do(upReq)
	if err != nil {
		h.upstreamErrs.Add(1)
		status := http.StatusBadGateway
		if errors.Is(err, context.Canceled) {
			return
		}
		writeOpenAIError(w, status, "api_connection_error", "webvpn_upstream_unreachable",
			fmt.Sprintf("Failed to reach HFUT WebVPN upstream: %v", err))
		return
	}
	defer resp.Body.Close()

	// Detect WebVPN session expiration (302 redirect to /login).
	if isRedirectStatus(resp.StatusCode) {
		loc := resp.Header.Get("Location")
		if strings.Contains(loc, "/login") || strings.Contains(loc, "cas/login") {
			h.sessions.MarkExpired("WebVPN redirected to /login")
			writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "webvpn_ticket_expired",
				fmt.Sprintf("HFUT WebVPN session has expired. Open http://%s to refresh your login.", h.listenAddr))
			return
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))

	// Guard against 200 OK HTML login pages vs upstream 5xx HTML error pages wrapped by Wengine JS.
	if strings.Contains(ct, "text/html") {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		bodyStr := string(snippet)
		if resp.StatusCode >= 500 {
			// WebVPN tunnel itself is authenticated and reached campus Nginx, so keep session active!
			h.sessions.MarkSuccess()
			h.upstreamErrs.Add(1)
			writeOpenAIError(w, resp.StatusCode, "upstream_server_error", fmt.Sprintf("campus_upstream_%d", resp.StatusCode),
				fmt.Sprintf("Campus upstream server (%s%s) returned HTTP %d (school backend service is temporarily unavailable; WebVPN tunnel itself is active).",
					h.mapping.TargetOrigin, h.mapping.TargetBasePath, resp.StatusCode))
			return
		}
		if strings.Contains(bodyStr, "cas_login") || strings.Contains(bodyStr, "login-box") || strings.Contains(bodyStr, "WEBVPN系统") {
			h.sessions.MarkExpired("WebVPN returned HTML login page")
			writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "webvpn_ticket_expired",
				fmt.Sprintf("HFUT WebVPN session expired (HTML login returned). Open http://%s to refresh your login.", h.listenAddr))
			return
		}
		writeOpenAIError(w, http.StatusBadGateway, "upstream_html_error", "webvpn_unexpected_html",
			fmt.Sprintf("WebVPN returned an unexpected HTML page (HTTP %d) instead of OpenAI JSON.", resp.StatusCode))
		return
	}

	// Valid upstream response reached intranet target; refresh session activity timestamp.
	h.sessions.MarkSuccess()

	if strings.Contains(ct, "text/event-stream") {
		h.streamReqs.Add(1)
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(resp.StatusCode)

		flusher, _ := w.(http.Flusher)
		watchdogReader := newIdleWatchdogReader(resp.Body, 90*time.Second, cancel)
		defer watchdogReader.Close()

		stats, streamErr := StreamAndRepairSSE(w, watchdogReader, flusher)
		if stats.DroppedTruncatedLines > 0 || stats.SynthesizedDone {
			h.repairedStreams.Add(1)
		}
		if streamErr != nil && !errors.Is(streamErr, context.Canceled) {
			log.Printf("[proxy] SSE stream ended with error after %d events: %v", stats.ValidEvents, streamErr)
		}
		return
	}

	// Non-streaming JSON / binary response.
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		h.upstreamErrs.Add(1)
		writeOpenAIError(w, http.StatusBadGateway, "api_connection_error", "upstream_read_failed", err.Error())
		return
	}

	if isModelsGet && resp.StatusCode == http.StatusOK && json.Valid(bytes.TrimSpace(bodyBytes)) {
		h.modelsCache.Set(authHdr, bodyBytes)
	}

	if upCT := resp.Header.Get("Content-Type"); upCT != "" {
		w.Header().Set("Content-Type", upCT)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(bodyBytes)
}

func normalizeOpenAIPath(inPath, basePath string) string {
	if inPath == "" || inPath == "/" {
		return basePath
	}
	if strings.HasPrefix(inPath, basePath+"/") || inPath == basePath {
		return inPath
	}
	// Compatibility for clients configured with http://127.0.0.1:8080 without /v1 suffix.
	switch {
	case strings.HasPrefix(inPath, "/chat/completions"),
		strings.HasPrefix(inPath, "/completions"),
		strings.HasPrefix(inPath, "/models"),
		strings.HasPrefix(inPath, "/embeddings"),
		strings.HasPrefix(inPath, "/rerank"),
		strings.HasPrefix(inPath, "/audio/"),
		strings.HasPrefix(inPath, "/images/"):
		return basePath + inPath
	default:
		return inPath
	}
}

func copySanitizedHeaders(dst, src http.Header) {
	skip := map[string]bool{
		"Host":              true,
		"Cookie":            true,
		"Accept-Encoding":   true,
		"Connection":        true,
		"Keep-Alive":        true,
		"Proxy-Connection":  true,
		"Transfer-Encoding": true,
		"Upgrade":           true,
		"Origin":            true,
		"Referer":           true,
		"Content-Length":    true,
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if skip[ck] {
			continue
		}
		for _, v := range vals {
			dst.Add(ck, v)
		}
	}
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

func setCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, OpenAI-Organization, OpenAI-Project, X-Requested-With")
	w.Header().Set("Access-Control-Max-Age", "86400")
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	resp := map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    errType,
			"param":   nil,
			"code":    code,
		},
	}
	_ = json.NewEncoder(w).Encode(resp)
}

type idleWatchdogReader struct {
	r           io.Reader
	idleTimeout time.Duration
	cancel      context.CancelFunc
	lastReadNs  atomic.Int64
	done        chan struct{}
}

func newIdleWatchdogReader(r io.Reader, idleTimeout time.Duration, cancel context.CancelFunc) *idleWatchdogReader {
	w := &idleWatchdogReader{
		r:           r,
		idleTimeout: idleTimeout,
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	w.lastReadNs.Store(time.Now().UnixNano())
	go w.loop()
	return w
}

func (w *idleWatchdogReader) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-ticker.C:
			last := time.Unix(0, w.lastReadNs.Load())
			if time.Since(last) > w.idleTimeout {
				w.cancel()
				return
			}
		}
	}
}

func (w *idleWatchdogReader) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.lastReadNs.Store(time.Now().UnixNano())
	}
	return n, err
}

func (w *idleWatchdogReader) Close() {
	close(w.done)
}
