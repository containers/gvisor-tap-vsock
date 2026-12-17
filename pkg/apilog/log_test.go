package apilog

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// failingFlusher is a response writer whose flush fails, as when the client
// has gone away.
type failingFlusher struct {
	*httptest.ResponseRecorder
	err error
}

func (f *failingFlusher) FlushError() error { return f.err }

// A handler behind the middleware must see the underlying writer's flush
// error through http.ResponseController, so a streaming handler can stop.
func TestMiddlewarePassesFlushErrors(t *testing.T) {
	flushErr := errors.New("client gone")
	var got error
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		got = http.NewResponseController(w).Flush()
	}))

	w := &failingFlusher{ResponseRecorder: httptest.NewRecorder(), err: flushErr}
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/events", nil))

	if !errors.Is(got, flushErr) {
		t.Fatalf("Flush() = %v, want %v", got, flushErr)
	}
}
