package executor

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

type parsedAntigravityClientHello struct {
	ciphers    []uint16
	extensions []uint16
	groups     []uint16
	sigalgs    []uint16
	keyShares  map[uint16]int
	alpn       []string
}

func parseAntigravityClientHello(t *testing.T, raw []byte) parsedAntigravityClientHello {
	t.Helper()
	if len(raw) < 5+4 {
		t.Fatalf("short ClientHello record: %d bytes", len(raw))
	}
	body := raw[5:]
	if body[0] != 1 {
		t.Fatalf("handshake type = %d, want ClientHello(1)", body[0])
	}
	hello := body[4:]
	pos := 34 // legacy version + random
	sessionIDLen := int(hello[pos])
	pos += 1 + sessionIDLen
	cipherLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	parsed := parsedAntigravityClientHello{keyShares: make(map[uint16]int)}
	for index := 0; index < cipherLen; index += 2 {
		parsed.ciphers = append(parsed.ciphers, binary.BigEndian.Uint16(hello[pos+index:pos+index+2]))
	}
	pos += cipherLen
	compLen := int(hello[pos])
	pos += 1 + compLen
	extLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	end := pos + extLen
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hello[pos : pos+2])
		extDataLen := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		pos += 4
		data := hello[pos : pos+extDataLen]
		pos += extDataLen
		parsed.extensions = append(parsed.extensions, extType)
		switch extType {
		case 10:
			if len(data) < 2 {
				continue
			}
			groupLen := int(binary.BigEndian.Uint16(data[:2]))
			for index := 0; index+2 <= groupLen && 2+index+2 <= len(data); index += 2 {
				parsed.groups = append(parsed.groups, binary.BigEndian.Uint16(data[2+index:2+index+2]))
			}
		case 13:
			if len(data) < 2 {
				continue
			}
			sigLen := int(binary.BigEndian.Uint16(data[:2]))
			for index := 0; index+2 <= sigLen && 2+index+2 <= len(data); index += 2 {
				parsed.sigalgs = append(parsed.sigalgs, binary.BigEndian.Uint16(data[2+index:2+index+2]))
			}
		case 16:
			if len(data) < 2 {
				continue
			}
			alpnLen := int(binary.BigEndian.Uint16(data[:2]))
			for index, cursor := 2, 2; index < 2+alpnLen && cursor < len(data); {
				length := int(data[cursor])
				cursor++
				parsed.alpn = append(parsed.alpn, string(data[cursor:cursor+length]))
				cursor += length
				index = cursor
			}
		case 51:
			if len(data) < 2 {
				continue
			}
			sharesLen := int(binary.BigEndian.Uint16(data[:2]))
			for cursor := 2; cursor+4 <= 2+sharesLen && cursor+4 <= len(data); {
				group := binary.BigEndian.Uint16(data[cursor : cursor+2])
				keyLen := int(binary.BigEndian.Uint16(data[cursor+2 : cursor+4]))
				cursor += 4 + keyLen
				parsed.keyShares[group] = keyLen
			}
		}
	}
	return parsed
}

func testAntigravityClientProfile(id string) antigravity.ClientProfile {
	return antigravity.ClientProfile{
		SchemaVersion:       antigravity.ClientProfileSchemaVersion,
		Family:              antigravity.ClientProfileFamily,
		CLIVersion:          antigravity.ApprovedCLIVersion,
		CL:                  antigravity.ApprovedCLIChangelist,
		OSType:              antigravity.ApprovedCLIOS,
		Arch:                antigravity.ApprovedCLIArch,
		AuthMethod:          antigravity.ApprovedCLIAuthMethod,
		OAuthClient:         antigravity.OAuthClientUnified,
		InstallationID:      "11111111-1111-4111-8111-111111111111",
		InstallationUUID:    "22222222-2222-4222-8222-222222222222",
		ProfileID:           id,
		PinnedReleaseSHA256: antigravity.ApprovedReleaseSHA256,
	}
}

func TestAntigravityClientHelloMatchesNativeGo128Shape(t *testing.T) {
	auth := antigravityAuthWithIDAndProxy("native-shape", "")
	raw := captureAntigravityClientHello(t, auth)
	got := parseAntigravityClientHello(t, raw)

	wantCiphers := []uint16{49195, 49199, 49196, 49200, 52393, 52392, 49161, 49171, 49162, 49172, 4865, 4866, 4867}
	wantExtensions := []uint16{0, 11, 65281, 23, 18, 65037, 5, 10, 13, 16, 43, 51}
	wantGroups := []uint16{4588, 4587, 4589, 24, 25, 29, 23}
	wantSigalgs := []uint16{0x0904, 0x0905, 0x0906, 0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603}
	if !slices.Equal(got.ciphers, wantCiphers) {
		t.Fatalf("cipher suites = %v, want %v", got.ciphers, wantCiphers)
	}
	if !slices.Equal(got.extensions, wantExtensions) {
		t.Fatalf("extensions = %v, want %v", got.extensions, wantExtensions)
	}
	if !slices.Equal(got.groups, wantGroups) {
		t.Fatalf("groups = %v, want %v", got.groups, wantGroups)
	}
	if !slices.Equal(got.sigalgs, wantSigalgs) {
		t.Fatalf("signature algorithms = %v, want %v", got.sigalgs, wantSigalgs)
	}
	if len(got.keyShares) != 2 || got.keyShares[4588] != 1216 || got.keyShares[29] != 32 {
		t.Fatalf("key shares = %v, want {4588:1216, 29:32}", got.keyShares)
	}
	if !slices.Equal(got.alpn, []string{"http/1.1"}) {
		t.Fatalf("ALPN = %v, want [http/1.1]", got.alpn)
	}
}

func TestAntigravityTLSFingerprintIsStableAndDistinctPerAccount(t *testing.T) {
	authA := antigravityAuthWithIDAndProxy("tls-fp-a", "")
	profileA := testAntigravityClientProfile("agp-fp-a")
	authA.Metadata["client_profile"] = profileA
	authB := antigravityAuthWithIDAndProxy("tls-fp-b", "")
	profileB := testAntigravityClientProfile("agp-fp-b")
	authB.Metadata["client_profile"] = profileB

	rawA1 := captureAntigravityClientHello(t, authA)
	rawA2 := captureAntigravityClientHello(t, authA)
	rawB := captureAntigravityClientHello(t, authB)
	ja3A1, _ := parseClientHelloJA3(t, rawA1)
	ja3A2, _ := parseClientHelloJA3(t, rawA2)
	ja3B, _ := parseClientHelloJA3(t, rawB)
	if ja3A1 != ja3A2 {
		t.Fatalf("same account produced unstable JA3: %q vs %q", ja3A1, ja3A2)
	}
	if ja3A1 == ja3B {
		t.Fatalf("different accounts share JA3 %q", ja3A1)
	}
	ja4A := computeAntigravityJA4(t, rawA1)
	ja4B := computeAntigravityJA4(t, rawB)
	if ja4A == ja4B {
		t.Fatalf("different accounts share JA4 %q", ja4A)
	}

	parsedA := parseAntigravityClientHello(t, rawA1)
	parsedB := parseAntigravityClientHello(t, rawB)
	for name, pair := range map[string][2][]uint16{
		"ciphers":    {parsedA.ciphers, parsedB.ciphers},
		"extensions": {parsedA.extensions, parsedB.extensions},
		"groups":     {parsedA.groups, parsedB.groups},
		"sigalgs":    {parsedA.sigalgs, parsedB.sigalgs},
	} {
		left, right := slices.Clone(pair[0]), slices.Clone(pair[1])
		slices.Sort(left)
		slices.Sort(right)
		if !slices.Equal(left, right) {
			t.Fatalf("%s set changed by fingerprint rotation: %v vs %v", name, pair[0], pair[1])
		}
	}
	if parsedA.keyShares[4588] != parsedB.keyShares[4588] || parsedA.keyShares[29] != parsedB.keyShares[29] {
		t.Fatalf("key share groups changed by fingerprint rotation: %v vs %v", parsedA.keyShares, parsedB.keyShares)
	}

	seenJA4 := map[string]struct{}{ja4A: {}, ja4B: {}}
	for index := 0; index < 8; index++ {
		id := fmt.Sprintf("agp-fp-many-%d", index)
		auth := antigravityAuthWithIDAndProxy("tls-fp-many-"+id, "")
		auth.Metadata["client_profile"] = testAntigravityClientProfile(id)
		ja4 := computeAntigravityJA4(t, captureAntigravityClientHello(t, auth))
		if _, duplicate := seenJA4[ja4]; duplicate {
			t.Fatalf("JA4 collision %q across accounts", ja4)
		}
		seenJA4[ja4] = struct{}{}
	}
}

func computeAntigravityJA4(t *testing.T, raw []byte) string {
	t.Helper()
	parsed := parseAntigravityClientHello(t, raw)
	sortedCiphers := slices.Clone(parsed.ciphers)
	slices.Sort(sortedCiphers)
	cipherHex := make([]string, len(sortedCiphers))
	for index, cipher := range sortedCiphers {
		cipherHex[index] = fmt.Sprintf("%04x", cipher)
	}
	ja4B := sha256.Sum256([]byte(strings.Join(cipherHex, ",")))

	extensions := make([]uint16, 0, len(parsed.extensions))
	for _, ext := range parsed.extensions {
		if ext == 0 || ext == 16 {
			continue
		}
		extensions = append(extensions, ext)
	}
	slices.Sort(extensions)
	extHex := make([]string, len(extensions))
	for index, ext := range extensions {
		extHex[index] = fmt.Sprintf("%04x", ext)
	}
	sigHex := make([]string, len(parsed.sigalgs))
	for index, sig := range parsed.sigalgs {
		sigHex[index] = fmt.Sprintf("%04x", sig)
	}
	ja4C := sha256.Sum256([]byte(strings.Join(extHex, ",") + "_" + strings.Join(sigHex, ",")))
	alpnTag := "00"
	if len(parsed.alpn) > 0 && len(parsed.alpn[0]) > 0 {
		first := parsed.alpn[0]
		alpnTag = string([]byte{first[0], first[len(first)-1]})
	}
	return fmt.Sprintf("t13d%02d%02d%s_%s_%s",
		len(parsed.ciphers),
		len(parsed.extensions),
		alpnTag,
		hex.EncodeToString(ja4B[:])[:12],
		hex.EncodeToString(ja4C[:])[:12],
	)
}
