package session

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"log"
	"time"
)

// StartHeartbeat runs a background keep-alive loop that refreshes the WebVPN session
// only during idle periods when no real API traffic has succeeded recently.
func (m *Manager) StartHeartbeat(ctx context.Context, baseInterval time.Duration) {
	if baseInterval <= 0 {
		baseInterval = 8 * time.Minute
	}
	go func() {
		for {
			wait := jitterDuration(baseInterval, 30*time.Second)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			snap := m.Snapshot()
			if snap.State != StateActive {
				continue
			}
			// Skip heartbeat if real user traffic already refreshed the session recently.
			if !snap.LastSuccessAt.IsZero() && time.Since(snap.LastSuccessAt) < baseInterval-time.Minute {
				continue
			}

			probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := m.VerifyCurrent(probeCtx)
			cancel()
			if err != nil {
				log.Printf("[session] keep-alive check failed: %v", err)
			}
		}
	}()
}

func jitterDuration(base, maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return base
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	span := uint64(2 * maxJitter)
	offset := time.Duration(binary.LittleEndian.Uint64(b[:])%span) - maxJitter
	if base+offset < 30*time.Second {
		return 30 * time.Second
	}
	return base + offset
}
