package transport

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync"
)

type singleConnListener struct {
	mu        sync.Mutex
	conn      net.Conn
	addr      net.Addr
	delivered bool
	closed    bool
	closedCh  chan struct{}
}

func newSingleConnListener(conn net.Conn) net.Listener {
	return &singleConnListener{
		conn:     conn,
		addr:     conn.LocalAddr(),
		closedCh: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.delivered {
		l.delivered = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.mu.Unlock()

	<-l.closedCh
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	conn := l.conn
	close(l.closedCh)
	l.mu.Unlock()

	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

func parseFDURL(u *url.URL, allowPath bool) (uintptr, error) {
	if u.Scheme != "fd" {
		return 0, errors.New("unexpected scheme")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (!allowPath && u.Path != "") {
		return 0, fmt.Errorf("invalid fd URL %q", u.String())
	}
	fd, err := strconv.ParseUint(u.Host, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("invalid file descriptor %q: %w", u.Host, err)
	}
	return uintptr(fd), nil
}

func fileFromFDURL(u *url.URL, allowPath bool) (*os.File, error) {
	fd, err := parseFDURL(u, allowPath)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(fd, u.String())
	if f == nil {
		return nil, fmt.Errorf("invalid file descriptor %d", fd)
	}
	return f, nil
}

func fileListener(f *os.File) (net.Listener, error) {
	if ln, ok, err := connectedStreamListener(f); ok {
		return ln, err
	}
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	if ln.Addr() != nil && ln.Addr().Network() == "unixgram" {
		_ = ln.Close()
		return nil, errors.New("unixgram socket cannot be used as a stream listener")
	}
	return ln, nil
}
