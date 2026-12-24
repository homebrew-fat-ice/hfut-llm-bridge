package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/codec"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/session"
)

func TestHandlerEndToEndWithMockWengine(t *testing.T) {
	var modelsHits atomic.Int32

	// Mock HFUT Wengine WebVPN gateway reproducing real gateway quirks.
	mockWebVPN := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Portal verify endpoint
		if r.URL.Path == "/" {
			if strings.Contains(r.Header.Get("Cookie"), "validticket12345") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("portal ok"))
				return
			}
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			return
		}

		// Simulate Wengine deadlock/error if gzip was leaked upstream
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("expected Accept-Encoding: identity, got %q", r.Header.Get("Accept-Encoding"))
		}
		if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
			t.Errorf("expected X-Requested-With: XMLHttpRequest")
		}

		// Check session cookie
		if !strings.Contains(r.Header.Get("Cookie"), "validticket12345") {
			w.Header().Set("Location", "https://webvpn.hfut.edu.cn/login")
			w.WriteHeader(http.StatusFound)
			return
		}

		if strings.HasSuffix(r.URL.Path, "/v1/models") {
			modelsHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen3.8-Flash"}]}`))
			return
		}

		if strings.HasSuffix(r.URL.Path, "/v1/chat/completions") {
			w.Header().Set("Content-Type", "text/event-stream;charset=utf-8")
			w.WriteHeader(http.StatusOK)
			// Emit valid content + truncated usage tail without [DONE]
			_, _ = w.Write([]byte("data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello HFUT\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"1\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"broken_tail"))
			return
		}

		if strings.HasSuffix(r.URL.Path, "/v1/embeddings") {
			// Simulate campus Nginx 502 wrapped with Wengine's injected /wengine-vpn/js/main.js script
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html><title>502 Bad Gateway</title><script>var __vpn_js_file="/wengine-vpn/js/main.js";</script></html>`))
			return
		}

		http.NotFound(w, r)
	}))
	defer mockWebVPN.Close()

	mapping, err := codec.BuildTargetMapping(mockWebVPN.URL, "http://172.31.243.207/v1")
	if err != nil {
		t.Fatal(err)
	}
	sess := session.NewManager(mockWebVPN.URL, filepath.Join(t.TempDir(), "session.json"))
	h := NewHandler(mapping, sess, "127.0.0.1:8080")
	bridgeSrv := httptest.NewServer(h)
	defer bridgeSrv.Close()

	// 1. Without ticket -> clean OpenAI 401 JSON
	resp1, err := http.Get(bridgeSrv.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when ticket missing, got %d", resp1.StatusCode)
	}

	// 2. Configure valid ticket
	if err := sess.SetAndVerify(t.Context(), "validticket12345"); err != nil {
		t.Fatalf("SetAndVerify failed: %v", err)
	}

	// 3. GET /v1/models twice -> second hit served from SHA-256 isolated cache
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, bridgeSrv.URL+"/v1/models", nil)
		req.Header.Set("Authorization", "Bearer sk-user-test")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("models status = %d", res.StatusCode)
		}
	}
	if modelsHits.Load() != 1 {
		t.Fatalf("expected 1 upstream /v1/models hit due to cache, got %d", modelsHits.Load())
	}

	// 4. Streaming POST /v1/chat/completions with client sending Accept-Encoding: gzip
	reqStream, _ := http.NewRequest(http.MethodPost, bridgeSrv.URL+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	reqStream.Header.Set("Authorization", "Bearer sk-user-test")
	reqStream.Header.Set("Accept-Encoding", "gzip, deflate, br")
	resStream, err := http.DefaultClient.Do(reqStream)
	if err != nil {
		t.Fatal(err)
	}
	rawSSE, _ := io.ReadAll(resStream.Body)
	resStream.Body.Close()

	sseStr := string(rawSSE)
	if strings.Contains(sseStr, "broken_tail") {
		t.Fatalf("truncated tail leaked to client: %q", sseStr)
	}
	if !strings.HasSuffix(sseStr, "data: [DONE]\n\n") {
		t.Fatalf("missing synthesized [DONE]: %q", sseStr)
	}
	if h.MetricsSnapshot().RepairedStreams != 1 {
		t.Fatalf("expected RepairedStreams=1, got %d", h.MetricsSnapshot().RepairedStreams)
	}

	// 5. Upstream 502 HTML wrapped by Wengine JS must return 502 JSON and MUST NOT invalidate active session
	res502, err := http.Get(bridgeSrv.URL + "/v1/embeddings")
	if err != nil {
		t.Fatal(err)
	}
	b502, _ := io.ReadAll(res502.Body)
	res502.Body.Close()
	if res502.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for campus upstream outage, got %d (%s)", res502.StatusCode, string(b502))
	}
	if sess.Snapshot().State != session.StateActive {
		t.Fatalf("502 upstream error wrongly marked active WebVPN session as %s", sess.Snapshot().State)
	}

	// Verify all data JSON frames parse cleanly
	for _, line := range strings.Split(sseStr, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "data:") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if p != "[DONE]" && !json.Valid([]byte(p)) {
				t.Fatalf("invalid JSON frame emitted: %q", p)
			}
		}
	}
}
