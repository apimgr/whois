package db

import (
	"context"
	"errors"
	"sync"
	"time"

	sqlite "modernc.org/sqlite"
)

var (
	ErrDatabaseAnomaly     = errors.New("database anomaly detected")
	ErrDatabaseMaintenance = errors.New("database is in maintenance mode")
)

type databaseAnomalyState struct {
	reason  string
	message string
	since   time.Time
}

func isSQLiteAnomaly(err error) bool {
	var coded *sqlite.Error
	if err == nil || !errors.As(err, &coded) {
		return false
	}
	switch coded.Code() & 0xff {
	case 10, 11, 26:
		return true
	default:
		return false
	}
}

func (db *DB) enterMaintenance(reason, message string) error {
	if db != nil && db.anomaly.Load() == nil {
		db.anomaly.CompareAndSwap(nil, &databaseAnomalyState{reason: reason, message: message, since: time.Now().UTC()})
	}
	return ErrDatabaseAnomaly
}

// MaintenanceStatus returns the latched database maintenance details.
func (db *DB) MaintenanceStatus() (reason, message string, active bool) {
	if db == nil {
		return "", "", false
	}
	state := db.anomaly.Load()
	if state == nil {
		return "", "", false
	}
	return state.reason, state.message, true
}

// MaintenanceSince returns when the database entered maintenance mode.
func (db *DB) MaintenanceSince() time.Time {
	if db == nil || db.anomaly.Load() == nil {
		return time.Time{}
	}
	return db.anomaly.Load().since
}

var integrityCheckMu sync.Mutex

// CheckIntegrity verifies the active database with the driver's supported
// structured integrity signals and latches maintenance when a check fails.
func (db *DB) CheckIntegrity(ctx context.Context) error {
	if db == nil || db.Read() == nil {
		return errors.New("database read handle is unavailable")
	}
	if _, _, active := db.MaintenanceStatus(); active {
		return ErrDatabaseMaintenance
	}
	integrityCheckMu.Lock()
	defer integrityCheckMu.Unlock()
	var result string
	if err := db.Read().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		if db.Driver == "sqlite" && isSQLiteAnomaly(err) {
			return db.enterMaintenance("database_storage", "Database integrity check failed")
		}
		return err
	}
	if result != "ok" {
		return db.enterMaintenance("database_integrity", "Database integrity check failed")
	}
	rows, err := db.Read().QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		if db.Driver == "sqlite" && isSQLiteAnomaly(err) {
			return db.enterMaintenance("database_storage", "Database foreign-key check failed")
		}
		return err
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		return db.enterMaintenance("database_foreign_key", "Database foreign-key check failed")
	}
	if err := rows.Err(); err != nil {
		if db.Driver == "sqlite" && isSQLiteAnomaly(err) {
			return db.enterMaintenance("database_storage", "Database foreign-key check failed")
		}
		return err
	}
	return nil
}
