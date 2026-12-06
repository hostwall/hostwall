//go:build !unix

package main

func runAsDataOwner(string) error   { return nil }
func chownToDataOwner(string) error { return nil }
