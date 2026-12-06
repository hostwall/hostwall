package storage

import (
	"context"
	"encoding/json"
	"time"
)

// SiteCert is a certificate uploaded in the dashboard for a site with
// tls: custom, kept in the database (and so in backups).
type SiteCert struct {
	Cert       string    `json:"cert"` // PEM, with any intermediates
	Key        string    `json:"key"`  // PEM private key
	UploadedBy string    `json:"uploaded_by"`
	UploadedAt time.Time `json:"uploaded_at"`
}

func certKey(domain string) string { return "site_cert:" + domain }

// SiteCert returns the certificate uploaded for a site, or nil.
func (d *DB) SiteCert(ctx context.Context, domain string) (*SiteCert, error) {
	v, err := d.Setting(ctx, certKey(domain))
	if err != nil || v == "" {
		return nil, err
	}
	var c SiteCert
	if err := json.Unmarshal([]byte(v), &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// SaveSiteCert stores a site's uploaded certificate, replacing any other.
func (d *DB) SaveSiteCert(ctx context.Context, domain string, c SiteCert) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, certKey(domain), string(data))
}

// DeleteSiteCert removes a site's uploaded certificate.
func (d *DB) DeleteSiteCert(ctx context.Context, domain string) error {
	return d.DeleteSetting(ctx, certKey(domain))
}
