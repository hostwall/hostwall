package storage

import (
	"context"
	"errors"
	"testing"
)

func TestLastAdminIsKept(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	admin, _ := db.CreateUser(ctx, User{Email: "admin", PassHash: "x"})
	viewer, _ := db.CreateUser(ctx, User{Email: "v", PassHash: "x", Role: RoleViewer})
	if u, _ := db.UserByID(ctx, admin); u.Role != RoleAdmin {
		t.Fatalf("default role %q", u.Role)
	}
	if err := db.SetUserRole(ctx, admin, RoleEditor); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demoting the last admin: %v", err)
	}
	if err := db.DeleteUser(ctx, admin); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("deleting the last admin: %v", err)
	}
	if err := db.SetUserRole(ctx, viewer, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserRole(ctx, admin, RoleViewer); err != nil {
		t.Fatalf("demoting with another admin: %v", err)
	}
	if err := db.DeleteUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if users, _ := db.Users(ctx); len(users) != 1 || users[0].Email != "v" {
		t.Fatalf("users = %+v", users)
	}
}
