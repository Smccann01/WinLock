// Private Windows lab kit only. The destination is a fixed documentation
// address on an isolated segment. No input can substitute a different peer.
package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"net"
	"os"
	"time"
)

const target = "203.0.113.42:9443"

func check() error {
	if len(os.Args) != 2 {
		return errors.New("choose hold, allowed or denied")
	}
	op := os.Args[1]
	if op != "hold" && op != "allowed" && op != "denied" {
		return errors.New("invalid mode")
	}
	conn, e := net.DialTimeout("tcp4", target, 2*time.Second)
	if op == "denied" {
		if errors.Is(e, windows.WSAEACCES) {
			return nil
		}
		if conn != nil {
			conn.Close()
		}
		return fmt.Errorf("expected explicit Windows access denial, got %v", e)
	}
	if e != nil {
		return e
	}
	defer conn.Close()
	if op == "hold" {
		// Keep the fixture idle so keepalive packets do not disturb the lease.
		if e := conn.(*net.TCPConn).SetKeepAlive(false); e != nil {
			return e
		}
		if e := allowObservation(); e != nil {
			return e
		}
		fmt.Println("Holding one lab connection for up to 4 minutes")
		time.Sleep(4 * time.Minute)
	}
	return nil
}
func main() {
	if e := check(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("PASS", os.Args[1], time.Now().UTC().Format(time.RFC3339Nano))
}

// The disposable test client opts its own process into limited identity
// queries by the WinLock service SID. Never change another process or grant
// remote memory access. This permission ends with the test client.
func allowObservation() error {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\WinLock`)
	if err != nil {
		return err
	}
	self := windows.CurrentProcess()
	sd, err := windows.GetSecurityInfo(self, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	prior, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if prior == nil {
		return errors.New("missing process ACL")
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.PROCESS_QUERY_LIMITED_INFORMATION, AccessMode: windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, prior)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(self, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
