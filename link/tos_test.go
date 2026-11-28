package link

import (
	"context"
	"testing"
	"time"

	"fairlink/classify"
)

func TestEgressDSCPAppearsInReceivedTOS(t *testing.T) {
	reader, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := DialUDP(reader.Addr(), 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Interleave marked classes with unmarked datagrams. Each write is a full
	// v1 frame; the DSCP lives only in the IPv4 header, never on the wire frame.
	cases := []struct {
		name string
		dscp uint8
	}{
		{"default-a", 0},
		{"ef", 46},
		{"cs1", 8},
		{"default-b", 0},
		{"max", classify.MaxDSCP},
	}
	go func() {
		for i, tc := range cases {
			packet := classify.PacketEnvelope{Flow: tc.name, Sequence: uint64(i), Mark: 1, EgressDSCP: tc.dscp, Body: []byte{byte(i)}}
			if feedback := writer.Send(ctx, packet); feedback.Status != Accepted {
				t.Errorf("send %s: %+v", tc.name, feedback)
				return
			}
		}
	}()

	received := 0
	err = reader.Read(ctx, func(event ReceiveEvent) bool {
		if event.Err != nil {
			t.Errorf("decode error: %v", event.Err)
			return false
		}
		want := cases[received]
		// The high six bits of the TOS byte must equal the class DSCP and the
		// low two ECN bits must stay zero.
		if event.DSCP != want.dscp {
			t.Errorf("%s: observed DSCP %d, want %d (tos=0x%02x)", want.name, event.DSCP, want.dscp, event.TOS)
		}
		if event.TOS != want.dscp<<2 {
			t.Errorf("%s: TOS byte 0x%02x, want 0x%02x", want.name, event.TOS, want.dscp<<2)
		}
		if event.TOS&0x03 != 0 {
			t.Errorf("%s: ECN bits not zero: 0x%02x", want.name, event.TOS)
		}
		// The datagram payload itself is unaffected by the marking.
		if event.Packet.Flow != want.name || event.Packet.EgressDSCP != 0 {
			t.Errorf("wire frame leaked egress state: %+v dscp=%d", event.Packet, event.Packet.EgressDSCP)
		}
		received++
		return received < len(cases)
	})
	if err != nil {
		t.Fatal(err)
	}
	if received != len(cases) {
		t.Fatalf("received %d of %d datagrams", received, len(cases))
	}
}

func TestZeroDSCPLeavesSocketDefault(t *testing.T) {
	reader, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := DialUDP(reader.Addr(), 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	packet := classify.PacketEnvelope{Flow: "plain", Sequence: 1, Body: []byte{9}}
	go func() {
		if feedback := writer.Send(ctx, packet); feedback.Status != Accepted {
			t.Errorf("send: %+v", feedback)
		}
	}()

	err = reader.Read(ctx, func(event ReceiveEvent) bool {
		if event.Err != nil {
			t.Fatalf("decode: %v", event.Err)
		}
		if event.TOS != 0 || event.DSCP != 0 {
			t.Fatalf("unmarked datagram carried TOS 0x%02x dscp %d", event.TOS, event.DSCP)
		}
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
}
