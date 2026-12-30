package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"strings"

	utls "github.com/refraction-networking/utls"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// antigravityTLSFingerprint selects a deterministic ClientHello permutation for
// one account. The permutation changes only the ordering of capabilities that
// the native agy 1.6.x profile advertises; cipher suites, extensions, curves and
// signature algorithms stay identical, so the handshake remains native-shaped
// while each account gets a distinguishable JA3/JA4 fingerprint. JA4 ignores
// cipher/extension ordering but includes signature-algorithm order, so
// permuting signature algorithms too keeps JA4 distinct per account.
type antigravityTLSFingerprint struct {
	seed [sha256.Size]byte
}

func (f antigravityTLSFingerprint) isZero() bool {
	return f.seed == [sha256.Size]byte{}
}

// antigravityTLSFingerprintForAuth derives the fingerprint variant from the
// persisted account client_profile. Accounts without a valid profile keep the
// exact native ClientHello so legacy and plugin auths are unaffected.
func antigravityTLSFingerprintForAuth(auth *cliproxyauth.Auth) antigravityTLSFingerprint {
	if auth == nil {
		return antigravityTLSFingerprint{}
	}
	profile, okProfile := antigravity.ProfileForMetadata(auth.Metadata)
	if !okProfile {
		return antigravityTLSFingerprint{}
	}
	seed := strings.TrimSpace(profile.ProfileID)
	if seed == "" {
		seed = strings.TrimSpace(profile.InstallationID)
	}
	if seed == "" {
		seed = strings.TrimSpace(auth.ID)
	}
	if seed == "" {
		return antigravityTLSFingerprint{}
	}
	sum := sha256.Sum256([]byte("agy-tls-fingerprint-v1\x00" + seed + "\x00" + strings.TrimSpace(profile.InstallationID)))
	return antigravityTLSFingerprint{seed: sum}
}

func permuteAntigravitySlice[T any](values []T, seed [sha256.Size]byte, domain string) []T {
	count := len(values)
	if count <= 1 {
		return values
	}
	type keyedValue struct {
		value T
		key   [sha256.Size]byte
	}
	keyed := make([]keyedValue, count)
	for index, value := range values {
		hash := sha256.New()
		_, _ = hash.Write(seed[:])
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(domain))
		_, _ = hash.Write([]byte{0})
		var position [8]byte
		binary.BigEndian.PutUint64(position[:], uint64(index))
		_, _ = hash.Write(position[:])
		var key [sha256.Size]byte
		copy(key[:], hash.Sum(nil))
		keyed[index] = keyedValue{value: value, key: key}
	}
	sort.Slice(keyed, func(i, j int) bool {
		return bytes.Compare(keyed[i].key[:], keyed[j].key[:]) < 0
	})
	permuted := make([]T, count)
	for index, item := range keyed {
		permuted[index] = item.value
	}
	return permuted
}

// antigravityTLSClientHelloSpecForFingerprint returns the native ClientHello
// profile with the account's deterministic ordering permutation applied.
func antigravityTLSClientHelloSpecForFingerprint(fingerprint antigravityTLSFingerprint) *utls.ClientHelloSpec {
	spec := antigravityTLSClientHelloSpec()
	if fingerprint.isZero() {
		return spec
	}
	spec.CipherSuites = permuteAntigravitySlice(spec.CipherSuites, fingerprint.seed, "cipher-suites")
	if len(spec.Extensions) > 1 {
		tail := permuteAntigravitySlice(spec.Extensions[1:], fingerprint.seed, "extensions")
		extensions := make([]utls.TLSExtension, 0, len(spec.Extensions))
		extensions = append(extensions, spec.Extensions[0])
		extensions = append(extensions, tail...)
		spec.Extensions = extensions
	}
	for _, extension := range spec.Extensions {
		switch typed := extension.(type) {
		case *utls.SupportedCurvesExtension:
			typed.Curves = permuteAntigravitySlice(typed.Curves, fingerprint.seed, "supported-curves")
		case *utls.SignatureAlgorithmsExtension:
			typed.SupportedSignatureAlgorithms = permuteAntigravitySlice(typed.SupportedSignatureAlgorithms, fingerprint.seed, "signature-algorithms")
		}
	}
	return spec
}
