package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// Setting keys for visitor checks.
const (
	// KeyChallengeKey is the random key that signs challenges and the
	// cookies of visitors who passed one.
	KeyChallengeKey = "challenge_key"
	// KeyChallenge holds the Settings page's challenge settings as JSON;
	// when set they replace the config file's.
	KeyChallenge = "challenge"
)

// ChallengeKey returns the challenge signing key, creating it on first use.
func (d *DB) ChallengeKey(ctx context.Context) ([]byte, error) {
	v, err := d.Setting(ctx, KeyChallengeKey)
	if err != nil {
		return nil, err
	}
	if k, err := hex.DecodeString(v); err == nil && len(k) == 32 {
		return k, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	// Another process may have created one at the same time: keep the
	// first and read it back.
	if _, err := d.sql.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING`,
		KeyChallengeKey, hex.EncodeToString(k)); err != nil {
		return nil, err
	}
	v, err = d.Setting(ctx, KeyChallengeKey)
	if err != nil {
		return nil, err
	}
	k, err = hex.DecodeString(v)
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("unreadable challenge key")
	}
	return k, nil
}

// ChallengeSettings returns the dashboard's challenge settings, or nil if
// none were saved.
func (d *DB) ChallengeSettings(ctx context.Context) (*config.Challenge, error) {
	v, err := d.Setting(ctx, KeyChallenge)
	if err != nil || v == "" {
		return nil, err
	}
	var c config.Challenge
	if err := json.Unmarshal([]byte(v), &c); err != nil {
		return nil, err
	}
	c.Normalize()
	return &c, nil
}

// SaveChallengeSettings stores the dashboard's challenge settings; nil
// removes them, so the config file's apply again.
func (d *DB) SaveChallengeSettings(ctx context.Context, c *config.Challenge) error {
	if c == nil {
		return d.DeleteSetting(ctx, KeyChallenge)
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, KeyChallenge, string(data))
}

// KeyUnderAttack holds when "under attack" mode ends (RFC 3339); unset is
// off. Forever is stored as UnderAttackForever.
const KeyUnderAttack = "under_attack"

// UnderAttackForever is the end time of "under attack" mode turned on
// until someone turns it off.
var UnderAttackForever = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

// UnderAttack returns when "under attack" mode ends; zero means off.
func (d *DB) UnderAttack(ctx context.Context) (time.Time, error) {
	v, err := d.Setting(ctx, KeyUnderAttack)
	if err != nil || v == "" {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, nil
	}
	return t, nil
}

// SetUnderAttack turns "under attack" mode on until a time, or off with
// the zero time.
func (d *DB) SetUnderAttack(ctx context.Context, until time.Time) error {
	if until.IsZero() {
		return d.DeleteSetting(ctx, KeyUnderAttack)
	}
	return d.SetSetting(ctx, KeyUnderAttack, until.UTC().Format(time.RFC3339))
}
