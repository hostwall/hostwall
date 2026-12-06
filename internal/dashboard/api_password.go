package dashboard

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/config"
)

// passwordInput is a password gate as the site form sends it.
type passwordInput struct {
	Paths []string `json:"paths"`
	Users []struct {
		Name     string `json:"name"`
		Password string `json:"password"` // "" keeps the saved one
	} `json:"users"`
}

// resolvePassword hashes new passwords and keeps saved hashes for users
// sent without one. nil turns the gate off.
func resolvePassword(in *passwordInput, current *config.SitePassword) (*config.SitePassword, error) {
	if in == nil {
		return nil, nil
	}
	if len(in.Users) == 0 {
		return nil, errors.New("add at least one user to the password, or turn it off")
	}
	if len(in.Users) > config.MaxPasswordUsers {
		return nil, fmt.Errorf("a password can have at most %d users", config.MaxPasswordUsers)
	}
	saved := map[string]string{}
	if current != nil {
		for _, u := range current.Users {
			saved[u.Name] = u.Hash
		}
	}
	out := &config.SitePassword{Paths: []string{}}
	for _, p := range in.Paths {
		if p = strings.TrimSpace(p); p != "" {
			out.Paths = append(out.Paths, p)
		}
	}
	for _, u := range in.Users {
		name := strings.TrimSpace(u.Name)
		if name == "" {
			return nil, errors.New("every password user needs a name")
		}
		hash := saved[name]
		if u.Password != "" {
			h, err := auth.HashPassword(u.Password)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			hash = h
		}
		if hash == "" {
			return nil, fmt.Errorf("enter a password for %s", name)
		}
		out.Users = append(out.Users, config.PasswordUser{Name: name, Hash: hash})
	}
	return out, nil
}

// scrubSite removes password hashes from a site sent to the browser.
func scrubSite(s config.Site) config.Site {
	if s.Password == nil {
		return s
	}
	p := config.SitePassword{Paths: append([]string{}, s.Password.Paths...), Users: make([]config.PasswordUser, len(s.Password.Users))}
	for i, u := range s.Password.Users {
		p.Users[i] = config.PasswordUser{Name: u.Name}
	}
	s.Password = &p
	return s
}

// passwordText describes a password gate for the activity log, without
// any secret.
func passwordText(p *config.SitePassword) string {
	if p == nil {
		return "off"
	}
	names := make([]string, len(p.Users))
	for i, u := range p.Users {
		names[i] = u.Name
	}
	where := "whole site"
	if len(p.Paths) > 0 {
		where = strings.Join(p.Paths, ", ")
	}
	return fmt.Sprintf("%s for %s", where, strings.Join(names, ", "))
}
