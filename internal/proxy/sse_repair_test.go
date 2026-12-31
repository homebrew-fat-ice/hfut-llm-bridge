package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStreamAndRepairSSE_TruncatedWengineTail(t *testing.T) {
	// Reproduces the exact 3072B / 4401B truncation captured on webvpn.hfut.edu.cn:
	// content chunks + finish_reason:"stop" arrive intact, then the trailing usage chunk
	// is cut mid-JSON at EOF and "data: [DONE]" is missing.
	upstream := strings.Join([]string{
		`data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"你好"},"finish_reason":null}]}`,
		"",
		`data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"！"},"finish_reason":"stop"}]}`,
		"",
		`data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":1798085601,"model":"qwen3.8-flash","choices":[],"usage":{"prompt_tokens":66,"completion_tokens":34,"total_tokens":100,"prompt_tokens_detail`,
	}, "\n")

	var out bytes.Buffer
	stats, err := StreamAndRepairSSE(&out, strings.NewReader(upstream), nil)
	if err != nil {
		t.Fatalf("StreamAndRepairSSE failed: %v", err)
	}
	if stats.ValidEvents != 2 {
		t.Fatalf("ValidEvents = %d, want 2", stats.ValidEvents)
	}
	if stats.SalvagedUsageEvents != 1 {
		t.Fatalf("SalvagedUsageEvents = %d, want 1", stats.SalvagedUsageEvents)
	}
	if stats.DroppedTruncatedLines != 1 {
		t.Fatalf("DroppedTruncatedLines = %d, want 1", stats.DroppedTruncatedLines)
	}
	if !stats.SynthesizedDone {
		t.Fatalf("expected SynthesizedDone = true")
	}

	got := out.String()
	if !strings.Contains(got, `"total_tokens":100`) {
		t.Fatalf("expected salvaged usage chunk in output, got: %q", got)
	}
	if !strings.HasSuffix(got, "\n\ndata: [DONE]\n\n") {
		t.Fatalf("output does not end with clean double-LF [DONE] frame: %q", got)
	}

	// Verify every emitted data: frame is either [DONE] or 100% valid JSON.
	for _, ln := range strings.Split(got, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(ln, "data:"))
		if payload == "[DONE]" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(payload), &obj); err != nil {
			t.Fatalf("emitted invalid JSON chunk %q: %v", payload, err)
		}
	}
}

func TestStreamAndRepairSSE_CleanStreamUnmodified(t *testing.T) {
	upstream := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"
	var out bytes.Buffer
	stats, err := StreamAndRepairSSE(&out, strings.NewReader(upstream), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !stats.SawUpstreamDone || stats.SynthesizedDone || stats.DroppedTruncatedLines != 0 {
		t.Fatalf("unexpected stats for clean stream: %+v", stats)
	}
	if out.String() != upstream {
		t.Fatalf("got %q, want %q", out.String(), upstream)
	}
}

func TestStreamAndRepairSSE_ZeroBufferingLatency(t *testing.T) {
	pr, pw := io.Pipe()
	firstChunkReceived := make(chan struct{})

	reader, writer := io.Pipe()
	go func() {
		_, _ = StreamAndRepairSSE(writer, pr, nil)
		_ = writer.Close()
	}()

	go func() {
		buf := make([]byte, 256)
		n, err := reader.Read(buf)
		if err == nil && n > 0 {
			close(firstChunkReceived)
		}
		_, _ = io.Copy(io.Discard, reader)
	}()

	_, err := pw.Write([]byte("data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
	if err != nil {
		t.Fatalf("pipe write failed: %v", err)
	}

	select {
	case <-firstChunkReceived:
		// First chunk arrived immediately while upstream pipe is still open!
	case <-time.After(500 * time.Millisecond):
		t.Fatal("first SSE chunk was buffered instead of streaming immediately")
	}
	_ = pw.Close()
}

func TestStreamAndRepairSSE_MissingBlankLineBetweenEvents(t *testing.T) {
	// Upstream omits the blank line that dispatches an SSE event: without a
	// separator a spec-compliant client merges both data: lines (and [DONE])
	// into one event whose payload is neither valid JSON nor [DONE].
	upstream := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n" +
		"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n" +
		"data: [DONE]\n"
	var out bytes.Buffer
	stats, err := StreamAndRepairSSE(&out, strings.NewReader(upstream), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stats.ValidEvents != 2 || !stats.SawUpstreamDone {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	want := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n" +
		"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\n" +
		"data: [DONE]\n\n"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestStreamAndRepairSSE_SalvagedUsageAfterDataWithoutBlankLine(t *testing.T) {
	upstream := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"}]}\n" +
		`data: {"id":"1","model":"m","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5,"prompt_tokens_detail`
	var out bytes.Buffer
	stats, err := StreamAndRepairSSE(&out, strings.NewReader(upstream), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stats.SalvagedUsageEvents != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if !strings.Contains(out.String(), "}]}\n\ndata: {") {
		t.Fatalf("salvaged frame merged into previous event: %q", out.String())
	}
}

func TestStreamAndRepairSSE_MetaLineAfterBlankLineNotSplit(t *testing.T) {
	upstream := "data: {\"id\":\"1\"}\n\nevent: message\ndata: {\"id\":\"2\"}\n\ndata: [DONE]\n\n"
	var out bytes.Buffer
	if _, err := StreamAndRepairSSE(&out, strings.NewReader(upstream), nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.String() != upstream {
		t.Fatalf("got %q, want %q", out.String(), upstream)
	}
}

func TestStreamAndRepairSSE_MetaLineAfterDataStaysInEvent(t *testing.T) {
	// event:/id: after data: legally belong to the same SSE event and must
	// not be split from it; only the next data: frame needs a boundary.
	upstream := "data: {\"id\":\"1\"}\nevent: custom\ndata: {\"id\":\"2\"}\n\ndata: [DONE]\n\n"
	want := "data: {\"id\":\"1\"}\nevent: custom\n\ndata: {\"id\":\"2\"}\n\ndata: [DONE]\n\n"
	var out bytes.Buffer
	if _, err := StreamAndRepairSSE(&out, strings.NewReader(upstream), nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}
