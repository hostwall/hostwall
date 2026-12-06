package main

import "github.com/hostwall/hostwall/internal/storage"

func openForTest(dir string) (*storage.DB, error) {
	db, err := storage.Open(dir)
	if err != nil {
		return nil, err
	}
	return db, db.Close()
}
