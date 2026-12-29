package executor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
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
