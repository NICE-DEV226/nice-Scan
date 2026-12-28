// Package ui serves the live engagement dashboard: a localhost-only web
// UI that streams Brain events over SSE while a hack run is in flight.
//
// Security posture: the listener binds 127.0.0.1 and an ephemeral port
// by default — the dashboard is a view into a scan the operator already
// launched, never a remote service. Event payloads carry the same
// redacted-safe structs as the report sinks; the browser is just another
// sink, not a trust boundary upgrade.
package ui

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/hacker"
)

//go:embed static
var staticFS embed.FS

const (
	subBuffer    = 256 // per-subscriber event buffer
	ringSize     = 500 // replay window for late-joining clients
	sseKeepAlive = 15 * time.Second
)

// Server fans Brain events out to SSE subscribers and serves the
// embedded dashboard. Publish must never block the scan: slow clients
// drop live events but always see the ring on (re)connect.
type Server struct {
	mu      sync.Mutex
	subs    map[chan hacker.Event]struct{}
	ring    []hacker.Event
	report  *hacker.Report
	done    bool
	ln      net.Listener
	httpSrv *http.Server
}

func New() *Server {
	return &Server{subs: make(map[chan hacker.Event]struct{})}
}

// Listen binds addr ("127.0.0.1:0" for an ephemeral port) and returns
// the bound address for the operator to open.
func (s *Server) Listen(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	s.ln = ln
	return ln.Addr().String(), nil
}

// Addr returns the bound address, or "" before Listen.
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Serve runs the HTTP server until Close. Intended for a goroutine.
func (s *Server) Serve() error {
	s.httpSrv = &http.Server{Handler: s.routes()}
	return s.httpSrv.Serve(s.ln)
}

// Close stops accepting connections and releases the port.
func (s *Server) Close() {
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
}

// Publish records the event in the replay ring and fans it out to every
// subscriber. A full subscriber channel drops the event — the ring still
// holds it for reconnects, and a wedged browser must never stall a scan.
func (s *Server) Publish(e hacker.Event) {
	s.mu.Lock()
	s.ring = append(s.ring, e)
	if len(s.ring) > ringSize {
		s.ring = s.ring[len(s.ring)-ringSize:]
	}
	for ch := range s.subs {
		select {
		case ch <- e:
		default:
		}
	}
	s.mu.Unlock()
}

// Finish stores the final report and broadcasts the done event. The
// report JSON stays available at /api/report for the life of the server.
func (s *Server) Finish(r *hacker.Report) {
	s.mu.Lock()
	s.report = r
	s.done = true
	s.mu.Unlock()
	s.Publish(hacker.Event{Kind: hacker.EventDone})
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	dash, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", http.FileServer(http.FS(dash)))
	mux.HandleFunc("GET /events", s.sse)
	mux.HandleFunc("GET /api/report", s.apiReport)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return mux
}

func (s *Server) sse(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan hacker.Event, subBuffer)
	s.mu.Lock()
	// Replay the ring so a client opening mid-run sees the run so far.
	backlog := append([]hacker.Event(nil), s.ring...)
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()

	write := func(e hacker.Event) bool {
		data, err := json.Marshal(e)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, e := range backlog {
		if !write(e) {
			return
		}
	}

	ticker := time.NewTicker(sseKeepAlive)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			if !write(e) {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) apiReport(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	rep, done := s.report, s.done
	s.mu.Unlock()
	if !done || rep == nil {
		http.Error(w, "report not ready", http.StatusAccepted)
		return
	}
	data, err := json.Marshal(rep)
	if err != nil {
		http.Error(w, "encode failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}
