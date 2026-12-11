package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

// probe is run by app@<app> as the app, inside its sandbox, before the app
// itself (ExecStartPre):
//
//	keisi-egress probe <enforce|log> <app> <address> <proxy port>
//
// It checks that the kernel applies what the unit asks for, so that an app
// never runs believing it is confined when it is not:
//
//   - the app's own proxy port can be connected to (keisi-egress.socket
//     holds it), and, in enforce, a datagram to its own address can be
//     sent: the filter lets the app's own address through;
//   - in enforce, a datagram to 127.0.0.1 is refused with EPERM: the
//     cgroup's IP filter (IPAddressDeny=any) is in force. Any other result,
//     success included, fails;
//   - binding the app's own proxy port is refused with EPERM: the cgroup's
//     bind filter (SocketBindDeny=any) is in force. EADDRINUSE would mean
//     there is no bind filter and only the proxy's socket was in the way.
func probe(args []string) error {
	if len(args) != 4 || (args[0] != "enforce" && args[0] != "log") {
		return errors.New("usage: keisi-egress probe <enforce|log> <app> <address> <proxy port>")
	}
	enforce := args[0] == "enforce"
	app := args[1]
	addr, err := netip.ParseAddr(args[2])
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(args[3], 10, 16)
	if err != nil {
		return err
	}
	own := netip.AddrPortFrom(addr, uint16(port)).String()

	// The positive controls first: a failure below must be the filter's.
	c, err := net.DialTimeout("tcp", own, 5*time.Second)
	if err != nil {
		return fmt.Errorf("app@%s cannot connect to its own proxy port %s: %v", app, own, err)
	}
	c.Close()
	if enforce {
		if err := sendUDP(netip.AddrPortFrom(addr, 9).String()); err != nil {
			return fmt.Errorf("app@%s cannot send to its own address %s: %v", app, addr, err)
		}
		err := sendUDP("127.0.0.1:9")
		switch {
		case err == nil:
			return fmt.Errorf("app@%s can send to 127.0.0.1: the kernel is not applying IPAddressDeny", app)
		case !errors.Is(err, syscall.EPERM):
			return fmt.Errorf("app@%s: sending to 127.0.0.1 failed, but not with EPERM, so not because of IPAddressDeny: %v", app, err)
		}
	}
	ln, err := net.Listen("tcp", own)
	switch {
	case err == nil:
		ln.Close()
		return fmt.Errorf("app@%s can bind %s: the kernel is not applying SocketBindDeny", app, own)
	case !errors.Is(err, syscall.EPERM):
		return fmt.Errorf("app@%s: binding %s failed, but not with EPERM, so not because of SocketBindDeny: %v", app, own, err)
	}
	return nil
}

func sendUDP(to string) error {
	c, err := net.Dial("udp", to)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("keisi-egress probe"))
	return err
}

func runProbe() {
	if err := probe(os.Args[2:]); err != nil {
		then := "refusing to start"
		if len(os.Args) > 2 && os.Args[2] == "log" {
			then = "log mode: starting anyway"
		}
		fmt.Fprintf(os.Stderr, "keisi-egress probe: %v; %s\n", err, then)
		os.Exit(1)
	}
}
