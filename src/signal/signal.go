package signal

import (
	"context"
	"os"
	osSignal "os/signal"
)

// NotifyContext returns a context canceled by the platform termination signals.
func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	return osSignal.NotifyContext(parent, terminationSignals()...)
}

// Notify listens for the platform termination signals until its stop function is called.
func Notify() (<-chan os.Signal, func()) {
	channel := make(chan os.Signal, 1)
	osSignal.Notify(channel, terminationSignals()...)
	return channel, func() { osSignal.Stop(channel) }
}
