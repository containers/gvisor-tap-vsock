//go:build !windows

package transport

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func isConnectedUnixStreamFD(f *os.File) bool {
	fd := int(f.Fd()) // #nosec G115 - fd is validated to 31 bits
	sockType, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || (sockType != unix.SOCK_STREAM && sockType != unix.SOCK_SEQPACKET) {
		return false
	}
	if acceptConn, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err == nil && acceptConn != 0 {
		return false
	}
	sa, err := unix.Getpeername(fd)
	if err != nil {
		return false
	}
	_, isUnix := sa.(*unix.SockaddrUnix)
	return isUnix
}

func connectedStreamListener(f *os.File) (net.Listener, bool, error) {
	if !isConnectedUnixStreamFD(f) {
		return nil, false, nil
	}
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, true, err
	}
	return newSingleConnListener(conn), true, nil
}
