package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
)

var (
	sseDataPrefix = []byte("data:")
	sseDoneToken  = []byte("[DONE]")
	sseDoneFrame  = []byte("data: [DONE]\n\n")
)

// RepairStats records real-time telemetry for a single SSE stream transfer.
type RepairStats struct {
	ValidEvents           int
	SalvagedUsageEvents   int
	DroppedTruncatedLines int
	DroppedTruncatedBytes int
	SawUpstreamDone       bool
	SynthesizedDone       bool
}

// StreamAndRepairSSE streams an OpenAI text/event-stream response line-by-line with zero
// buffering delay while repairing Wengine WebVPN's end-of-stream truncation bug (~180B tail loss).
func StreamAndRepairSSE(dst io.Writer, src io.Reader, flusher http.Flusher) (RepairStats, error) {
	var stats RepairStats
	br := bufio.NewReaderSize(src, 32*1024)
	lastLineBlank := true

	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}

	writeBytes := func(p []byte) error {
		_, err := dst.Write(p)
		return err
	}

	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			hasNewline := line[len(line)-1] == '\n'
			trimmed := bytes.TrimSpace(line)

			switch {
			case len(trimmed) == 0:
				if hasNewline {
					if err := writeBytes(line); err != nil {
						return stats, err
					}
					lastLineBlank = true
					flush()
				}

			case bytes.HasPrefix(trimmed, sseDataPrefix):
				payload := bytes.TrimSpace(trimmed[len(sseDataPrefix):])
				if bytes.Equal(payload, sseDoneToken) {
					stats.SawUpstreamDone = true
					if !lastLineBlank {
						// Upstream already emitted its data line; keep framing clean.
					}
					if hasNewline {
						if err := writeBytes(line); err != nil {
							return stats, err
						}
						lastLineBlank = false
					} else {
						if err := writeBytes(sseDoneFrame); err != nil {
							return stats, err
						}
						lastLineBlank = true
					}
					flush()
				} else if len(payload) > 0 && json.Valid(payload) {
					stats.ValidEvents++
					if hasNewline {
						if err := writeBytes(line); err != nil {
							return stats, err
						}
						lastLineBlank = false
					} else {
						// Complete valid JSON arrived right at EOF without trailing LF.
						if err := writeBytes(append(trimmed, '\n', '\n')); err != nil {
							return stats, err
						}
						lastLineBlank = true
					}
					flush()
				} else {
					// Truncated / malformed JSON tail caused by Wengine WebVPN EOF truncation.
					// Attempt to salvage token usage fields so Agent Harnesses keep accurate context window meters.
					if salvaged, ok := salvageTruncatedUsageChunk(payload); ok {
						if !lastLineBlank {
							// Keep event boundary intact if previous line wasn't blank.
						}
						frame := append(append([]byte("data: "), salvaged...), '\n', '\n')
						if err := writeBytes(frame); err != nil {
							return stats, err
						}
						lastLineBlank = true
						stats.SalvagedUsageEvents++
						flush()
					}
					stats.DroppedTruncatedLines++
					stats.DroppedTruncatedBytes += len(line)
				}

			case hasNewline && isSSEMetaLine(trimmed):
				if err := writeBytes(line); err != nil {
					return stats, err
				}
				lastLineBlank = false
				flush()

			default:
				// Unterminated non-SSE fragment at EOF.
				stats.DroppedTruncatedLines++
				stats.DroppedTruncatedBytes += len(line)
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return stats, readErr
		}
	}

	if !stats.SawUpstreamDone {
		if !lastLineBlank {
			if err := writeBytes([]byte("\n")); err != nil {
				return stats, err
			}
		}
		if err := writeBytes(sseDoneFrame); err != nil {
			return stats, err
		}
		flush()
		stats.SynthesizedDone = true
	} else if !lastLineBlank {
		if err := writeBytes([]byte("\n")); err != nil {
			return stats, err
		}
		flush()
	}

	return stats, nil
}

func isSSEMetaLine(trimmed []byte) bool {
	return bytes.HasPrefix(trimmed, []byte(":")) ||
		bytes.HasPrefix(trimmed, []byte("event:")) ||
		bytes.HasPrefix(trimmed, []byte("id:")) ||
		bytes.HasPrefix(trimmed, []byte("retry:"))
}

var (
	reID               = regexp.MustCompile(`"id"\s*:\s*"([^"]+)"`)
	reModel            = regexp.MustCompile(`"model"\s*:\s*"([^"]+)"`)
	reCreated          = regexp.MustCompile(`"created"\s*:\s*(\d+)`)
	rePromptTokens     = regexp.MustCompile(`"prompt_tokens"\s*:\s*(\d+)`)
	reCompletionTokens = regexp.MustCompile(`"completion_tokens"\s*:\s*(\d+)`)
	reTotalTokens      = regexp.MustCompile(`"total_tokens"\s*:\s*(\d+)`)
)

// salvageTruncatedUsageChunk extracts intact token counts from a mid-JSON truncated
// trailing GPUStack usage chunk and reconstructs a valid OpenAI chat.completion.chunk.
func salvageTruncatedUsageChunk(broken []byte) ([]byte, bool) {
	if !bytes.Contains(broken, []byte(`"usage"`)) {
		return nil, false
	}
	pm := rePromptTokens.FindSubmatch(broken)
	cm := reCompletionTokens.FindSubmatch(broken)
	tm := reTotalTokens.FindSubmatch(broken)
	if pm == nil || cm == nil || tm == nil {
		return nil, false
	}
	pTok, _ := strconv.Atoi(string(pm[1]))
	cTok, _ := strconv.Atoi(string(cm[1]))
	tTok, _ := strconv.Atoi(string(tm[1]))

	id := "chatcmpl-salvaged"
	if m := reID.FindSubmatch(broken); m != nil {
		id = string(m[1])
	}
	model := "unknown"
	if m := reModel.FindSubmatch(broken); m != nil {
		model = string(m[1])
	}
	var created int64
	if m := reCreated.FindSubmatch(broken); m != nil {
		created, _ = strconv.ParseInt(string(m[1]), 10, 64)
	}

	reconstructed := map[string]any{
		"id":      id,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []any{},
		"usage": map[string]int{
			"prompt_tokens":     pTok,
			"completion_tokens": cTok,
			"total_tokens":      tTok,
		},
	}
	out, err := json.Marshal(reconstructed)
	if err != nil {
		return nil, false
	}
	return out, true
}
