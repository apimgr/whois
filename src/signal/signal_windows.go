//go:build windows

package signal

import "os"

func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}
