package update

import (
	"context"
	"time"
)

type updateStateWriter interface {
	ExecWrite(context.Context, string, ...any) error
}

func PersistCheck(ctx context.Context, store updateStateWriter, channel UpdateChannel, info *UpdateInfo) error {
	if store == nil || info == nil {
		return nil
	}
	available := 0
	if info.Available {
		available = 1
	}
	latest := info.LatestVersion
	if latest == "" {
		latest = info.CurrentVersion
	}
	return store.ExecWrite(ctx, `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at)
		VALUES('server',?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,current_version=excluded.current_version,
		latest_version=excluded.latest_version,available=excluded.available,checked_at=excluded.checked_at`,
		string(channel), info.CurrentVersion, latest, available, time.Now().UTC().Unix())
}
