package storage

import (
	"context"
	"encoding/json"

	"github.com/hostwall/hostwall/internal/config"
)

// KeyAlerts holds the Settings page's alert settings as JSON; when set they
// replace the config file's.
const KeyAlerts = "alerts"

// AlertSettings returns the dashboard's alert settings, or nil if none are
// saved.
func (d *DB) AlertSettings(ctx context.Context) (*config.Alerts, error) {
	v, err := d.Setting(ctx, KeyAlerts)
	if err != nil || v == "" {
		return nil, err
	}
	var a config.Alerts
	if err := json.Unmarshal([]byte(v), &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// SaveAlertSettings stores the dashboard's alert settings; nil removes
// them, so the config file's apply again.
func (d *DB) SaveAlertSettings(ctx context.Context, a *config.Alerts) error {
	if a == nil {
		return d.DeleteSetting(ctx, KeyAlerts)
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, KeyAlerts, string(data))
}

// EffectiveAlerts returns the alert settings in use: the dashboard's when
// saved and valid, else the file's. source is "dashboard" or "file".
func (d *DB) EffectiveAlerts(ctx context.Context, file config.Alerts) (a config.Alerts, source string, err error) {
	saved, err := d.AlertSettings(ctx)
	if err != nil || saved == nil {
		return file, "file", err
	}
	if err := saved.Validate(); err != nil {
		return file, "file", err
	}
	return *saved, "dashboard", nil
}
