package signal

import (
	"context"
	"testing"
	"time"
)

func TestNotifyContextFollowsParentCancellation(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, stop := NotifyContext(parent)
	defer stop()
	cancelParent()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("notification context did not follow parent cancellation")
	}
}

func TestNotifyStopUnregistersChannel(t *testing.T) {
	channel, stop := Notify()
	if channel == nil {
		t.Fatal("Notify returned a nil channel")
	}
	stop()
	stop()
}
