//go:build !winlockstore

package layout

const Store = false
const Service = "WinLock"
const Pipe = `\\.\pipe\WinLock.Observe.v1`

func State(binaryDir string) (string, error) { return binaryDir, nil }
func Binaries(root string) string            { return root }
func Prepare() error                         { return nil }
func Package() (string, error)               { return "", nil }
