package update

import (
	"context"
	"testing"
)

type captureUpdateState struct {
	query string
	args  []any
}

func (c *captureUpdateState) ExecWrite(_ context.Context, query string, args ...any) error {
	c.query = query
	c.args = args
	return nil
}

func TestPersistCheckHandlesOptionalAndAvailableResults(t *testing.T) {
	if err := PersistCheck(context.Background(), nil, ChannelStable, &UpdateInfo{}); err != nil {
		t.Fatal(err)
	}
	store := &captureUpdateState{}
	if err := PersistCheck(context.Background(), store, ChannelBeta, &UpdateInfo{CurrentVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if len(store.args) != 5 || store.args[0] != string(ChannelBeta) || store.args[2] != "1.0.0" || store.args[3] != 0 {
		t.Fatalf("persisted unavailable update state = %#v", store.args)
	}
	if err := PersistCheck(context.Background(), store, ChannelDaily, &UpdateInfo{CurrentVersion: "1.0.0", LatestVersion: "2.0.0", Available: true}); err != nil {
		t.Fatal(err)
	}
	if store.args[2] != "2.0.0" || store.args[3] != 1 {
		t.Fatalf("persisted available update state = %#v", store.args)
	}
}
