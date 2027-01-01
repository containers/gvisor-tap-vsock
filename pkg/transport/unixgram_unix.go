//go:build !windows

package transport

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"syscall"
)

type connectedUnixgramConn struct {
	*net.UnixConn
	remoteAddr *net.UnixAddr
}

func setUnixgramBuffers(conn *net.UnixConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		if sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 1*1024*1024); sockErr != nil { // #nosec G115 - fd always fits in int
			return
		}
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4*1024*1024) // #nosec G115 - fd always fits in int
	}); err != nil {
		return err
	}
	return sockErr
}

func connectListeningUnixgramConn(conn *net.UnixConn, remoteAddr *net.UnixAddr) (*connectedUnixgramConn, error) {
	if err := setUnixgramBuffers(conn); err != nil {
		return nil, err
	}

	return &connectedUnixgramConn{
		UnixConn:   conn,
		remoteAddr: remoteAddr,
	}, nil
}

func (conn *connectedUnixgramConn) RemoteAddr() net.Addr {
	return conn.remoteAddr
}

func (conn *connectedUnixgramConn) Write(b []byte) (int, error) {
	return conn.WriteTo(b, conn.remoteAddr)
}

func peekAddress(listeningConn *net.UnixConn) (*net.UnixAddr, error) {
	rawConn, err := listeningConn.SyscallConn()
	if err != nil {
		return nil, err
	}

	var vfkitSockaddr syscall.Sockaddr
	var getRemoteAddrErr error

	magic := make([]byte, 4)
	getRemoteAddr := func(fd uintptr) bool {
		_, vfkitSockaddr, getRemoteAddrErr = syscall.Recvfrom(int(fd), magic, syscall.MSG_PEEK|syscall.MSG_TRUNC) // #nosec G115 - fd always fits in int

		return !errors.Is(getRemoteAddrErr, syscall.EAGAIN)
	}
	if err := rawConn.Read(getRemoteAddr); err != nil {
		return nil, err
	}
	if getRemoteAddrErr != nil {
		return nil, getRemoteAddrErr
	}

	// If it's the old vfkit handshake, consume it
	if bytes.Equal(magic, []byte("VFKT")) {
		_, _, err = listeningConn.ReadFrom(magic)
		if err != nil {
			return nil, err
		}
	}

	vfkitSockaddrUnix, ok := vfkitSockaddr.(*syscall.SockaddrUnix)
	if !ok {
		return nil, fmt.Errorf("unexpected remote address type: %t", vfkitSockaddr)
	}
	if vfkitSockaddrUnix.Name == "" {
		return nil, fmt.Errorf("vfkit socket address is empty")
	}

	vfkitAddr := &net.UnixAddr{Name: vfkitSockaddrUnix.Name, Net: "unixgram"}
	return vfkitAddr, nil
}

func ListenUnixgram(endpoint string) (*net.UnixConn, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	switch parsed.Scheme {
	case "unixgram":
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{
			Name: parsed.Path,
			Net:  "unixgram",
		})
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(parsed.Path, 0600); err != nil { // #nosec G703 - socket path from configured listen URL
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	case "fd":
		f, err := fileFromFDURL(parsed, false)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		packetConn, err := net.FilePacketConn(f)
		if err != nil {
			return nil, err
		}
		unixConn, ok := packetConn.(*net.UnixConn)
		if !ok || unixConn.LocalAddr() == nil || unixConn.LocalAddr().Network() != "unixgram" {
			_ = packetConn.Close()
			return nil, fmt.Errorf("fd %s is not a unixgram socket", parsed.Host)
		}
		return unixConn, nil
	default:
		return nil, errors.New("unexpected scheme")
	}
}

func AcceptVfkit(listeningConn *net.UnixConn) (net.Conn, error) {
	if listeningConn.RemoteAddr() != nil {
		if err := setUnixgramBuffers(listeningConn); err != nil {
			return nil, err
		}
		return listeningConn, nil
	}

	peekedAddr, err := peekAddress(listeningConn)
	if err != nil {
		return nil, err
	}

	return connectListeningUnixgramConn(listeningConn, peekedAddr)
}
