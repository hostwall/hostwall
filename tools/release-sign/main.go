// Command release-sign creates the release signing key and signs
// checksums.txt for `hostwall upgrade`.
//
//	go run ./tools/release-sign keygen <private-key-file>   # once; prints the public key for internal/update/key.go
//	HOSTWALL_SIGNING_KEY=... go run ./tools/release-sign sign <file>   # writes <file>.sig
//	go run ./tools/release-sign verify <public-key> <file>   # checks <file>.sig
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: release-sign keygen <key-file> | sign <file> | verify <public-key> <file>")
	}
	switch args[0] {
	case "keygen":
		if _, err := os.Stat(args[1]); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite a signing key", args[1])
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.WriteFile(args[1], []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("Private key written to %s. Store it as the HOSTWALL_SIGNING_KEY repository secret, then delete or lock away the file.\n", args[1])
		fmt.Printf("Public key (put it in internal/update/key.go):\n%s\n", base64.StdEncoding.EncodeToString(pub))
		return nil
	case "sign":
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("HOSTWALL_SIGNING_KEY")))
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("HOSTWALL_SIGNING_KEY is missing or invalid")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)
		return os.WriteFile(args[1]+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644)
	case "verify":
		if len(args) < 3 {
			return errors.New("usage: release-sign verify <public-key> <file>")
		}
		pub, err := base64.StdEncoding.DecodeString(args[1])
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("invalid public key")
		}
		data, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		sigText, err := os.ReadFile(args[2] + ".sig")
		if err != nil {
			return err
		}
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
		if err != nil || !ed25519.Verify(pub, data, sig) {
			return errors.New("signature is INVALID")
		}
		fmt.Println("signature OK")
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}
