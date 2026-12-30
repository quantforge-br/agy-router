package executor

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"slices"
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
			for cursor := 2; cursor < 2+alpnLen && cursor < len(data); {
				length := int(data[cursor])
				cursor++
				if cursor+length > len(data) {
					break
				}
				parsed.alpn = append(parsed.alpn, string(data[cursor:cursor+length]))
				cursor += length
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
	if len(got.keyShares) != 2 || got.keyShares[4588] != 1216 || got.keyShares[24] != 97 {
		t.Fatalf("key shares = %v, want {4588:1216, 24:97}", got.keyShares)
	}
	if !slices.Equal(got.alpn, []string{"http/1.1"}) {
		t.Fatalf("ALPN = %v, want [http/1.1]", got.alpn)
	}
}

func TestAntigravityClientHelloIsNativeForAllAccounts(t *testing.T) {
	authA := antigravityAuthWithIDAndProxy("native-all-a", "")
	authA.Metadata["client_profile"] = testAntigravityClientProfile("agp-native-a")
	authB := antigravityAuthWithIDAndProxy("native-all-b", "")
	authB.Metadata["client_profile"] = testAntigravityClientProfile("agp-native-b")

	rawA := captureAntigravityClientHello(t, authA)
	rawB := captureAntigravityClientHello(t, authB)
	parsedA := parseAntigravityClientHello(t, rawA)
	parsedB := parseAntigravityClientHello(t, rawB)
	for name, pair := range map[string][2][]uint16{
		"ciphers":    {parsedA.ciphers, parsedB.ciphers},
		"extensions": {parsedA.extensions, parsedB.extensions},
		"groups":     {parsedA.groups, parsedB.groups},
		"sigalgs":    {parsedA.sigalgs, parsedB.sigalgs},
	} {
		if !slices.Equal(pair[0], pair[1]) {
			t.Fatalf("%s differ between accounts: %v vs %v", name, pair[0], pair[1])
		}
	}
	if len(parsedA.keyShares) != 2 || parsedA.keyShares[4588] != 1216 || parsedA.keyShares[24] != 97 {
		t.Fatalf("account A key shares = %v, want native {4588:1216, 24:97}", parsedA.keyShares)
	}
	ja3A, md5A := parseClientHelloJA3(t, rawA)
	ja3B, md5B := parseClientHelloJA3(t, rawB)
	if ja3A != ja3B || md5A != md5B {
		t.Fatalf("accounts no longer share the native JA3: %q/%q vs %q/%q", ja3A, md5A, ja3B, md5B)
	}
	const wantMD5 = "ad78022f52a81838af561896e55fa384"
	if md5A != wantMD5 {
		t.Fatalf("JA3 digest = %q, want native %q", md5A, wantMD5)
	}
}

func TestAntigravityClientHelloHandshakesWithHybridAndP384KeyShares(t *testing.T) {
	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
	}{
		{name: "x25519mlkem768", curves: []tls.CurveID{tls.X25519MLKEM768}},
		{name: "p384", curves: []tls.CurveID{tls.CurveP384}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			server.TLS = &tls.Config{
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: tc.curves,
			}
			server.StartTLS()
			defer server.Close()

			base := http.DefaultTransport.(*http.Transport).Clone()
			base.Proxy = nil
			base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
			client := newAntigravityHTTPClient(ctx, nil, antigravityAuthWithIDAndProxy("tls-handshake-"+tc.name, ""), 0)
			response, errDo := client.Get(server.URL)
			if errDo != nil {
				t.Fatalf("handshake with %s key share failed: %v", tc.name, errDo)
			}
			_ = response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", response.StatusCode)
			}
		})
	}
}
