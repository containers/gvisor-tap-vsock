package filter

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/apilog"
	"github.com/stretchr/testify/require"
)

// The services socket serves the filter API through apilog.Middleware and an
// http.Server with a WriteTimeout, so the event stream must work through both.
func TestHTTP_EventsStreamThroughMiddlewareOutlivesWriteTimeout(t *testing.T) {
	obs := NewFilterObserver(100)
	srv := httptest.NewUnstartedServer(apilog.Middleware(obs.Mux()))
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/events") // #nosec G107
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	lines := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()

	// Publish after the write timeout has passed.
	time.Sleep(600 * time.Millisecond)
	obs.AddBlocklistEntry("tcp", "10.0.0.5", 443, "test")

	timeout := time.After(3 * time.Second)
	for {
		select {
		case line, ok := <-lines:
			require.True(t, ok, "event stream closed before the event arrived")
			if strings.HasPrefix(line, "event: blocklist_updated") {
				return
			}
		case <-timeout:
			t.Fatal("no blocklist_updated event")
		}
	}
}

// A client that stops reading must not hold the handler forever: each write
// has a deadline, so the handler gives up and releases its subscription.
func TestHTTP_EventsStreamGivesUpOnClientThatStopsReading(t *testing.T) {
	old := sseWriteTimeout
	sseWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { sseWriteTimeout = old })

	obs := NewFilterObserver(100)
	srv := httptest.NewServer(obs.Mux())
	t.Cleanup(srv.Close)

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.(*net.TCPConn).SetReadBuffer(4096))
	_, err = conn.Write([]byte("GET /events HTTP/1.1\r\nHost: test\r\n\r\n"))
	require.NoError(t, err)
	// Read the response headers, then never read again.
	status, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, status, "200")

	subscribers := func() int {
		obs.subscribersMu.RLock()
		defer obs.subscribersMu.RUnlock()
		return len(obs.subscribers)
	}
	require.Equal(t, 1, subscribers())

	// Keep publishing large events until the socket buffers are full and the
	// handler's write stalls; it must then time out and unsubscribe.
	reason := strings.Repeat("x", 64*1024)
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; subscribers() > 0; i++ {
		require.True(t, time.Now().Before(deadline), "handler still subscribed after its client stopped reading")
		obs.AddBlocklistEntry("tcp", "10.0.0.5", uint16(1+i%60000), reason) // #nosec G115
		time.Sleep(5 * time.Millisecond)
	}
}

// A writer that cannot set write deadlines could block a stream write
// forever, so the stream is refused rather than opened unbounded.
func TestHTTP_EventsStreamRefusesWriterWithoutDeadlines(t *testing.T) {
	obs := NewFilterObserver(100)
	// httptest.ResponseRecorder flushes but has no write deadlines.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/events", nil)

	done := make(chan struct{})
	go func() {
		obs.Mux().ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream opened on a writer without write deadlines")
	}
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	obs.subscribersMu.RLock()
	defer obs.subscribersMu.RUnlock()
	require.Empty(t, obs.subscribers)
}
