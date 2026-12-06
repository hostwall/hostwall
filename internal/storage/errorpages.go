package storage

import (
	"context"
	"encoding/json"
)

// KeyErrorPages stores custom error pages set in the dashboard as JSON:
// site domain ("" for all sites) -> page kind -> HTML.
const KeyErrorPages = "error_pages"

// ErrorPages returns the custom error pages set in the dashboard.
func (d *DB) ErrorPages(ctx context.Context) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	v, err := d.Setting(ctx, KeyErrorPages)
	if err != nil || v == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return map[string]map[string]string{}, err
	}
	return out, nil
}

// SaveErrorPage stores one custom page for a site ("" for all sites).
// Empty HTML removes it.
func (d *DB) SaveErrorPage(ctx context.Context, site, kind, html string) error {
	pages, err := d.ErrorPages(ctx)
	if err != nil {
		return err
	}
	if html == "" {
		delete(pages[site], kind)
		if len(pages[site]) == 0 {
			delete(pages, site)
		}
	} else {
		if pages[site] == nil {
			pages[site] = map[string]string{}
		}
		pages[site][kind] = html
	}
	if len(pages) == 0 {
		return d.DeleteSetting(ctx, KeyErrorPages)
	}
	data, err := json.Marshal(pages)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, KeyErrorPages, string(data))
}
