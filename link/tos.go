package link

import (
	"syscall"
	"unsafe"
)

// enableReceiveTOS asks the IPv4 socket to deliver the received TOS byte as an
// IP_TOS ancillary message on every datagram.
func enableReceiveTOS(fd uintptr) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1)
}

// parseReceivedTOS extracts the TOS byte from an IP_TOS control message. The
// oob slice must be trimmed to the byte count the read returned; the receive
// buffer itself is larger and leaves trailing zero bytes that would make the
// generic control-message parser reject the whole buffer. It returns zero when
// no IP_TOS message is present, which is the default marking.
func parseReceivedTOS(oob []byte) uint8 {
	for len(oob) >= syscall.CmsgLen(0) {
		header := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
		length := int(header.Len)
		if length < syscall.CmsgLen(0) || length > len(oob) {
			return 0
		}
		// SOL_IP is zero on Linux; IP_TOS carries the single TOS byte.
		if header.Level == syscall.IPPROTO_IP && header.Type == syscall.IP_TOS &&
			length >= syscall.CmsgLen(1) {
			return oob[syscall.CmsgLen(0)]
		}
		// Advance to the next message, respecting the kernel's word alignment.
		next := cmsgAlign(length)
		if next <= 0 || next >= len(oob) {
			return 0
		}
		oob = oob[next:]
	}
	return 0
}

// cmsgAlign rounds a control-message length up to the platform word size,
// matching CMSG_ALIGN without pulling in x/sys dependencies.
func cmsgAlign(length int) int {
	word := int(unsafe.Sizeof(uintptr(0)))
	return (length + word - 1) &^ (word - 1)
}
