package update

// PublicKey is the base64 Ed25519 public key that signs checksums.txt in
// every official release. The private half is the HOSTWALL_SIGNING_KEY
// secret used by the release workflow (see tools/release-sign).
// Builds from source can override it with
// -ldflags "-X github.com/hostwall/hostwall/internal/update.PublicKey=...".
var PublicKey = "jxTCWQHoP2KGk/tVpa3V/1V3d7Dg4dyn7itVe8XuMKY="
