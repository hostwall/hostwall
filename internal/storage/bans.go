package storage

import (
	"context"
	"encoding/json"

	"github.com/hostwall/hostwall/internal/config"
)

// KeyBans holds the Settings page's automatic ban limits as JSON; when set
// they replace the config file's.
const KeyBans = "bans"

// BanCreator is the created_by of rules HostWall adds itself.
const BanCreator = "HostWall"

// BanSettings returns the dashboard's ban limits, or nil if none are saved.
func (d *DB) BanSettings(ctx context.Context) (*config.Bans, error) {
	v, err := d.Setting(ctx, KeyBans)
	if err != nil || v == "" {
		return nil, err
	}
	var b config.Bans
	if err := json.Unmarshal([]byte(v), &b); err != nil {
		return nil, err
	}
	b.Normalize()
	return &b, nil
}

// SaveBanSettings stores the dashboard's ban limits; nil removes them, so
// the config file's apply again.
func (d *DB) SaveBanSettings(ctx context.Context, b *config.Bans) error {
	if b == nil {
		return d.DeleteSetting(ctx, KeyBans)
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, KeyBans, string(data))
}
