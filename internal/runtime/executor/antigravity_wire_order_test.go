package executor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func testRawTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, errKey := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if errKey != nil {
		t.Fatalf("generate key: %v", errKey)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, errCert := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if errCert != nil {
		t.Fatalf("create certificate: %v", errCert)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func headerNames(rawRequest string) []string {
	lines := strings.Split(rawRequest, "\r\n")
	if len(lines) < 2 {
		return nil
	}
	names := make([]string, 0, len(lines)-2)
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		name, _, ok := strings.Cut(line, ":")
		if ok {
			names = append(names, strings.TrimSpace(name))
		}
	}
	return names
}

func TestAntigravityTransportMatchesNativeHeaderOrder(t *testing.T) {
	certificate := testRawTLSCertificate(t)
	listener, errListen := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"http/1.1"},
	})
	if errListen != nil {
		t.Fatalf("listen TLS: %v", errListen)
	}
	defer listener.Close()

	rawRequest := make(chan string, 1)
	go func() {
		conn, errAccept := listener.Accept()
		if errAccept != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		var header bytes.Buffer
		for {
			line, errRead := reader.ReadString('\n')
			if errRead != nil {
				break
			}
			header.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		rawRequest <- header.String()
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
	}()

	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
	auth := antigravityAuthWithIDAndProxy("wire-order", "")
	auth.Metadata["oauth_client"] = "unified"
	auth.Metadata["project_id"] = "test-project"
	client := newAntigravityHTTPClient(ctx, nil, auth, 0)
	request, errRequest := http.NewRequest(http.MethodPost, "https://"+listener.Addr().String()+"/v1internal:generateContent", strings.NewReader("{}"))
	if errRequest != nil {
		t.Fatalf("new request: %v", errRequest)
	}
	request.Header.Set("Accept-Encoding", "gzip")
	request.Header.Set("Authorization", "Bearer token-123")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "antigravity/1.6.4")
	request.Header.Set("X-Aicode-Account-Track", "consumer")
	response, errDo := client.Do(request)
	if errDo != nil {
		t.Fatalf("Do: %v", errDo)
	}
	_ = response.Body.Close()

	select {
	case raw := <-rawRequest:
		got := headerNames(raw)
		want := []string{"Host", "User-Agent", "Content-Length", "Authorization", "Content-Type", "X-Aicode-Account-Track", "Accept-Encoding"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("header order = %v, want %v\nraw request:\n%s", got, want, raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for raw request")
	}
}

func captureAntigravityClientHello(t *testing.T, auth *cliproxyauth.Auth) []byte {
	t.Helper()
	listener, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatalf("listen raw TCP: %v", errListen)
	}
	t.Cleanup(func() { _ = listener.Close() })
	helloCh := make(chan []byte, 1)
	go func() {
		conn, errAccept := listener.Accept()
		if errAccept != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		record := make([]byte, 5)
		if _, errRead := io.ReadFull(conn, record); errRead != nil {
			return
		}
		recordLen := int(binary.BigEndian.Uint16(record[3:5]))
		payload := make([]byte, recordLen)
		if _, errRead := io.ReadFull(conn, payload); errRead != nil {
			return
		}
		if len(payload) >= 4 {
			helloLen := 4 + (int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3]))
			for len(payload) < helloLen {
				nextHeader := make([]byte, 5)
				if _, errRead := io.ReadFull(conn, nextHeader); errRead != nil {
					break
				}
				nextLen := int(binary.BigEndian.Uint16(nextHeader[3:5]))
				nextPayload := make([]byte, nextLen)
				if _, errRead := io.ReadFull(conn, nextPayload); errRead != nil {
					break
				}
				payload = append(payload, nextPayload...)
			}
		}
		helloCh <- append(record, payload...)
	}()
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
	client := newAntigravityHTTPClient(ctx, nil, auth, 0)
	request, errRequest := http.NewRequest(http.MethodPost, "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", strings.NewReader("{}"))
	if errRequest != nil {
		t.Fatalf("new request: %v", errRequest)
	}
	request.Header.Set("Content-Type", "application/json")
	_, _ = client.Do(request)
	select {
	case raw := <-helloCh:
		return raw
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ClientHello")
		return nil
	}
}

func parseClientHelloJA3(t *testing.T, raw []byte) (string, string) {
	t.Helper()
	if len(raw) < 5+4 {
		t.Fatalf("short ClientHello record: %d bytes", len(raw))
	}
	body := raw[5:]
	if body[0] != 1 {
		t.Fatalf("handshake type = %d, want ClientHello(1)", body[0])
	}
	hello := body[4:]
	if len(hello) < 34 {
		t.Fatalf("short ClientHello body: %d", len(hello))
	}
	pos := 0
	legacyVersion := binary.BigEndian.Uint16(hello[pos : pos+2])
	pos += 2 + 32 // legacy version + random
	sessionIDLen := int(hello[pos])
	pos += 1 + sessionIDLen
	if pos+2 > len(hello) {
		t.Fatal("truncated cipher suites")
	}
	cipherLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	ciphers := make([]uint16, 0, cipherLen/2)
	for index := 0; index+2 <= cipherLen; index += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(hello[pos+index:pos+index+2]))
	}
	pos += cipherLen
	compLen := int(hello[pos])
	pos += 1 + compLen
	if pos+2 > len(hello) {
		t.Fatal("truncated extensions")
	}
	extLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	exts := make([]uint16, 0, 16)
	var groups []uint16
	var points []byte
	end := pos + extLen
	for pos+4 <= end && pos+4 <= len(hello) {
		extType := binary.BigEndian.Uint16(hello[pos : pos+2])
		extDataLen := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		pos += 4
		if pos+extDataLen > len(hello) {
			t.Fatal("truncated extension data")
		}
		exts = append(exts, extType)
		switch extType {
		case 10:
			if extDataLen >= 2 {
				groupLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
				for index := 0; index+2 <= groupLen && pos+2+index+2 <= pos+extDataLen; index += 2 {
					groups = append(groups, binary.BigEndian.Uint16(hello[pos+2+index:pos+2+index+2]))
				}
			}
		case 11:
			if extDataLen >= 1 {
				pointLen := int(hello[pos])
				if 1+pointLen <= extDataLen {
					points = append(points, hello[pos+1:pos+1+pointLen]...)
				}
			}
		}
		pos += extDataLen
	}
	joinUint16 := func(values []uint16, separator string) string {
		parts := make([]string, len(values))
		for index, value := range values {
			parts[index] = fmt.Sprintf("%d", value)
		}
		return strings.Join(parts, separator)
	}
	pointsParts := make([]string, len(points))
	for index, point := range points {
		pointsParts[index] = fmt.Sprintf("%d", point)
	}
	ja3 := fmt.Sprintf("%d,%s,%s,%s,%s", legacyVersion, joinUint16(ciphers, "-"), joinUint16(exts, "-"), joinUint16(groups, "-"), strings.Join(pointsParts, "-"))
	sum := md5.Sum([]byte(ja3))
	return ja3, hex.EncodeToString(sum[:])
}

func TestAntigravityClientHelloMatchesNativeJA3(t *testing.T) {
	auth := antigravityAuthWithIDAndProxy("ja3-order", "")
	raw := captureAntigravityClientHello(t, auth)
	ja3, md5Hex := parseClientHelloJA3(t, raw)
	const wantJA3 = "771,49195-49199-49196-49200-52393-52392-49161-49171-49162-49172-4865-4866-4867,0-11-65281-23-18-65037-5-10-13-16-43-51,4588-4587-4589-24-25-29-23,0"
	const wantMD5 = "ad78022f52a81838af561896e55fa384"
	if ja3 != wantJA3 || md5Hex != wantMD5 {
		t.Fatalf("JA3 mismatch\n got: %s (%s)\nwant: %s (%s)", ja3, md5Hex, wantJA3, wantMD5)
	}
}

func TestAntigravityTransportPreservesTLSVerificationCallbacks(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()

	var peerCalls atomic.Int32
	var connectionCalls atomic.Int32
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	base.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				t.Error("VerifyPeerCertificate received no certificates")
			}
			peerCalls.Add(1)
			return nil
		},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				t.Error("VerifyConnection received no peer certificates")
			}
			connectionCalls.Add(1)
			return nil
		},
	}
	if _, ok := antigravityUTLSConfig(base.TLSClientConfig); ok {
		t.Fatal("VerifyConnection must force the standard TLS fallback so the callback receives the real connection state")
	}
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
	client := newAntigravityHTTPClient(ctx, nil, antigravityAuthWithIDAndProxy("tls-hooks", ""), 0)
	response, errDo := client.Get(server.URL)
	if errDo != nil {
		t.Fatalf("GET: %v", errDo)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	if peerCalls.Load() != 1 || connectionCalls.Load() != 1 {
		t.Fatalf("verification callbacks = peer:%d connection:%d, want 1/1", peerCalls.Load(), connectionCalls.Load())
	}
}

func TestAntigravityUTLSConfigFallsBackForUnsupportedClientCertCallback(t *testing.T) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		},
	}
	if _, ok := antigravityUTLSConfig(cfg); ok {
		t.Fatal("GetClientCertificate must force the standard TLS fallback to preserve callback semantics")
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()

	var peerCalls atomic.Int32
	cfg.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error {
		peerCalls.Add(1)
		return nil
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	base.TLSClientConfig = cfg
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
	client := newAntigravityHTTPClient(ctx, nil, antigravityAuthWithIDAndProxy("tls-fallback", ""), 0)
	response, errDo := client.Get(server.URL)
	if errDo != nil {
		t.Fatalf("GET with fallback TLS: %v", errDo)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	if peerCalls.Load() != 1 {
		t.Fatalf("VerifyPeerCertificate calls = %d, want 1", peerCalls.Load())
	}
}

func TestAntigravityUTLSConfigCopiesClientCertificates(t *testing.T) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate:                  [][]byte{{1, 2, 3}},
			OCSPStaple:                   []byte{4, 5},
			SignedCertificateTimestamps:  [][]byte{{6, 7}},
			SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		}},
	}
	converted, ok := antigravityUTLSConfig(cfg)
	if !ok {
		t.Fatal("supported certificate config should use the uTLS profile")
	}
	if len(converted.Certificates) != 1 {
		t.Fatalf("converted certificates = %d, want 1", len(converted.Certificates))
	}
	cert := converted.Certificates[0]
	if !bytes.Equal(cert.Certificate[0], []byte{1, 2, 3}) ||
		!bytes.Equal(cert.OCSPStaple, []byte{4, 5}) ||
		len(cert.SignedCertificateTimestamps) != 1 ||
		len(cert.SupportedSignatureAlgorithms) != 1 ||
		cert.SupportedSignatureAlgorithms[0] != utls.SignatureScheme(tls.ECDSAWithP256AndSHA256) {
		t.Fatalf("converted certificate did not preserve fields: %+v", cert)
	}
}
