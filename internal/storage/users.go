package storage

import (
	"context"
	"errors"
	"time"
)

// ErrLastAdmin refuses a change that would leave no admin.
var ErrLastAdmin = errors.New("there must always be at least one admin")

// Users lists every user, oldest first.
func (d *DB) Users(ctx context.Context) ([]User, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT id, email, pass_hash, totp_secret, created_at, must_change, role FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var created int64
		if err := rows.Scan(&u.ID, &u.Email, &u.PassHash, &u.TOTPSecret, &created, &u.MustChange, &u.Role); err != nil {
			return nil, err
		}
		u.CreatedAt = time.Unix(created, 0)
		out = append(out, u)
	}
	return out, rows.Err()
}

// otherAdmins counts the admins other than user id.
func (d *DB) otherAdmins(ctx context.Context, id int64) (int, error) {
	var n int
	err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ? AND id != ?`, RoleAdmin, id).Scan(&n)
	return n, err
}

// SetUserRole changes a user's role. The last admin can't be changed.
func (d *DB) SetUserRole(ctx context.Context, id int64, role string) error {
	if !ValidRole(role) {
		return errors.New("unknown role")
	}
	if role != RoleAdmin {
		if n, err := d.otherAdmins(ctx, id); err != nil {
			return err
		} else if n == 0 {
			return ErrLastAdmin
		}
	}
	res, err := d.sql.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, role, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUser removes a user and ends their sessions. The last admin can't
// be deleted.
func (d *DB) DeleteUser(ctx context.Context, id int64) error {
	u, err := d.UserByID(ctx, id)
	if err != nil {
		return err
	}
	if u.Role == RoleAdmin {
		if n, err := d.otherAdmins(ctx, id); err != nil {
			return err
		} else if n == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return err
	}
	_, err = d.sql.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

// ResetUserPassword gives a user a new initial password that must be
// changed at the next sign-in, turns 2FA off and ends their sessions.
func (d *DB) ResetUserPassword(ctx context.Context, id int64, hash string) error {
	res, err := d.sql.ExecContext(ctx, `UPDATE users SET pass_hash = ?, totp_secret = '', must_change = 1 WHERE id = ?`, hash, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id)
	return err
}
