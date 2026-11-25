package link

import (
	"fmt"
	"net"
	"net/netip"
)

func loopbackAddress(input string, allowEphemeral bool) (*net.UDPAddr, error) {
	address, err := netip.ParseAddrPort(input)
	if err != nil || !address.Addr().IsLoopback() {
		return nil, fmt.Errorf("expected a numeric loopback IP and port, got %q", input)
	}
	if address.Port() == 0 && !allowEphemeral {
		return nil, fmt.Errorf("destination port must be nonzero")
	}
	return net.UDPAddrFromAddrPort(address), nil
}

func ValidateListener(address string) error {
	_, err := loopbackAddress(address, true)
	return err
}

func ValidateDestination(address string) error {
	_, err := loopbackAddress(address, false)
	return err
}
