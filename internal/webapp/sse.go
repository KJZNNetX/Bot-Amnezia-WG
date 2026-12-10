package webapp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
)

const maxConcurrentSSE = 8

func (s *Server) buildSSESnapshot() map[string]any {
	stats := s.VPN.GetVPNStats(false)
	online := 0
	for _, u := range stats {
		if u.OnlineEmoji == "🟢" {
			online++
		}
	}
	openTickets := 0
	if list, err := s.Store.GetTickets("open"); err == nil {
		openTickets = len(list)
	}
	var nodesOut []map[string]any
	for i := range s.Cfg.Nodes {
		c := &s.Cfg.Nodes[i]
		m := s.nodeMetrics(c)
		nodesOut = append(nodesOut, map[string]any{
			"id":     c.ID,
			"alias":  c.Alias,
			"online": m["online"],
			"cpu":    m["cpu"],
			"ram":    m["ram"],
			"rx_spd": m["rx_spd"],
			"tx_spd": m["tx_spd"],
		})
	}
	return map[string]any{
		"ts":           time.Now().Unix(),
		"total_users":  len(stats),
		"online_users": online,
		"open_tickets": openTickets,
		"nodes":        nodesOut,
	}
}

// handleSSEEvents streams live telemetry snapshots over Server-Sent Events (/api/events).
func (s *Server) handleSSEEvents(w http.ResponseWriter, r *http.Request) {
	if atomic.AddInt32(&s.activeSSE, 1) > maxConcurrentSSE {
		atomic.AddInt32(&s.activeSSE, -1)
		writeDetailError(w, 429, "Too many active event streams")
		return
	}
	defer atomic.AddInt32(&s.activeSSE, -1)

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	sendEvent := func(name string, payload any) bool {
		raw, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, raw); err != nil {
			return false
		}
		_ = rc.Flush()
		return true
	}

	if !sendEvent("snapshot", s.buildSSESnapshot()) {
		return
	}

	snapTicker := time.NewTicker(5 * time.Second)
	hbTicker := time.NewTicker(25 * time.Second)
	defer snapTicker.Stop()
	defer hbTicker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.shutdownCh:
			return
		case <-snapTicker.C:
			if !sendEvent("snapshot", s.buildSSESnapshot()) {
				return
			}
		case <-hbTicker.C:
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}
