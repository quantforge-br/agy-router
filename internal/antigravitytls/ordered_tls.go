// Package antigravitytls installs the ordered uTLS ClientHello and HTTP/1.1
// header framing measured from the official Antigravity CLI.
package antigravitytls

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/httpwire"
)

// InstallOrderedTLS wraps the transport TLS dialer so outbound HTTP/1.1
// requests use the native uTLS ClientHello and put Accept-Encoding last.
// The standard net/http transport only appends Accept-Encoding after regular
// headers when it adds the header itself; Antigravity sets it explicitly to
// keep raw response compression available to the ingress caller, so the
// connection rewriter restores the native ordering. Transports that already
// supply DialTLS or DialTLSContext (for example HTTP/HTTPS proxy tunnels or
// embedder-provided mTLS transports) cannot be wrapped losslessly and are left
// untouched. It reports whether the ordered TLS dialer was installed.
func InstallOrderedTLS(transport *http.Transport) bool {
	if transport == nil || transport.DialTLSContext != nil || transport.DialTLS != nil {
		return false
	}
	dialContext := transport.DialContext
	if dialContext == nil {
		if dial := transport.Dial; dial != nil {
			dialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return dial(network, addr)
			}
		} else {
			dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			dialContext = dialer.DialContext
		}
	}
	handshakeTimeout := transport.TLSHandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 10 * time.Second
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if ctx == nil {
			ctx = context.Background()
		}
		rawConn, errDial := dialContext(ctx, network, addr)
		if errDial != nil {
			return nil, errDial
		}
		host, _, errSplit := net.SplitHostPort(addr)
		if errSplit != nil {
			_ = rawConn.Close()
			return nil, errSplit
		}
		var tlsConfig *tls.Config
		if transport.TLSClientConfig != nil {
			tlsConfig = transport.TLSClientConfig.Clone()
		} else {
			tlsConfig = &tls.Config{}
		}
		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = host
		}
		handshakeCtx := ctx
		if handshakeTimeout > 0 {
			var cancel context.CancelFunc
			handshakeCtx, cancel = context.WithTimeout(ctx, handshakeTimeout)
			defer cancel()
		}
		var tlsConn net.Conn
		var tlsState tls.ConnectionState
		if utlsConfig, ok := UTLSConfig(tlsConfig); ok {
			uconn := utls.UClient(rawConn, utlsConfig, utls.HelloCustom)
			if errPreset := uconn.ApplyPreset(TLSClientHelloSpec()); errPreset != nil {
				_ = rawConn.Close()
				return nil, errPreset
			}
			if errHandshake := uconn.HandshakeContext(handshakeCtx); errHandshake != nil {
				_ = rawConn.Close()
				return nil, errHandshake
			}
			tlsConn = uconn
			tlsState = UTLSConnectionState(uconn.ConnectionState())
		} else {
			stdTLSConn := tls.Client(rawConn, tlsConfig)
			if errHandshake := stdTLSConn.HandshakeContext(handshakeCtx); errHandshake != nil {
				_ = rawConn.Close()
				return nil, errHandshake
			}
			tlsConn = stdTLSConn
			tlsState = stdTLSConn.ConnectionState()
		}
		return &orderedTLSConn{
			Conn:  httpwire.NewTrailingHeaderConn(tlsConn, "Accept-Encoding"),
			state: tlsState,
		}, nil
	}
	return true
}

// UTLSConfig converts a caller TLS configuration into the uTLS equivalent.
// Fields that cannot be represented losslessly in uTLS (client certificate
// callbacks, session resumption caches, native ECH configuration or custom
// version/cipher/curve constraints) are reported as unsupported so the caller
// falls back to the standard crypto/tls path instead of silently dropping
// security policy or resumption behavior.
func UTLSConfig(cfg *tls.Config) (*utls.Config, bool) {
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if cfg.GetClientCertificate != nil ||
		cfg.ClientSessionCache != nil ||
		len(cfg.EncryptedClientHelloConfigList) > 0 ||
		cfg.EncryptedClientHelloRejectionVerify != nil ||
		cfg.MinVersion != 0 ||
		cfg.MaxVersion != 0 ||
		cfg.CipherSuites != nil ||
		len(cfg.CurvePreferences) > 0 ||
		len(cfg.NameToCertificate) > 0 ||
		cfg.GetCertificate != nil ||
		cfg.GetConfigForClient != nil ||
		cfg.GetEncryptedClientHelloKeys != nil ||
		cfg.VerifyConnection != nil {
		// uTLS cannot faithfully expose crypto/tls's private keying-material
		// exporter or all connection-state fields to a VerifyConnection callback.
		return nil, false
	}
	out := &utls.Config{
		Rand:                   cfg.Rand,
		Time:                   cfg.Time,
		Certificates:           UTLSCertificates(cfg.Certificates),
		VerifyPeerCertificate:  cfg.VerifyPeerCertificate,
		RootCAs:                cfg.RootCAs,
		ServerName:             cfg.ServerName,
		InsecureSkipVerify:     cfg.InsecureSkipVerify,
		SessionTicketsDisabled: cfg.SessionTicketsDisabled,
		Renegotiation:          utls.RenegotiationSupport(cfg.Renegotiation),
		KeyLogWriter:           cfg.KeyLogWriter,
		MinVersion:             utls.VersionTLS12,
		MaxVersion:             utls.VersionTLS13,
	}
	return out, true
}

// UTLSCertificates converts local TLS certificates into uTLS equivalents.
func UTLSCertificates(certs []tls.Certificate) []utls.Certificate {
	if len(certs) == 0 {
		return nil
	}
	out := make([]utls.Certificate, len(certs))
	for index, cert := range certs {
		var schemes []utls.SignatureScheme
		if len(cert.SupportedSignatureAlgorithms) > 0 {
			schemes = make([]utls.SignatureScheme, len(cert.SupportedSignatureAlgorithms))
			for schemeIndex, scheme := range cert.SupportedSignatureAlgorithms {
				schemes[schemeIndex] = utls.SignatureScheme(scheme)
			}
		}
		out[index] = utls.Certificate{
			Certificate:                  cert.Certificate,
			PrivateKey:                   cert.PrivateKey,
			SupportedSignatureAlgorithms: schemes,
			OCSPStaple:                   cert.OCSPStaple,
			SignedCertificateTimestamps:  cert.SignedCertificateTimestamps,
			Leaf:                         cert.Leaf,
		}
	}
	return out
}

// TLSClientHelloSpec matches the official agy 1.6.4-1.6.6 ClientHello wire
// profile captured from the Go 1.28 internal toolchain: cipher/extension
// ordering, supported groups, signature-algorithm order, X25519MLKEM768 +
// P-384 key shares and ECH GREASE extension shape match the native client
// while retaining standard certificate verification and HTTP/1.1 framing.
func TLSClientHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS12,
		TLSVersMax:         utls.VersionTLS13,
		CompressionMethods: []uint8{0},
		CipherSuites: []uint16{
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
		},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.ExtendedMasterSecretExtension{},
			&utls.SCTExtension{},
			&utls.GREASEEncryptedClientHelloExtension{
				CandidateCipherSuites: []utls.HPKESymmetricCipherSuite{{
					KdfId:  0x0001, // HKDF-SHA256
					AeadId: 0x0003, // ChaCha20Poly1305
				}},
				CandidatePayloadLens: []uint16{256},
			},
			&utls.StatusRequestExtension{},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				4588, // X25519MLKEM768
				4587, // SecP256r1MLKEM768
				4589, // SecP384r1MLKEM1024
				24,   // P384
				25,   // P521
				29,   // X25519
				23,   // P256
			}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				0x0904, // ML-DSA-44
				0x0905, // ML-DSA-65
				0x0906, // ML-DSA-87
				utls.PSSWithSHA256,
				utls.ECDSAWithP256AndSHA256,
				utls.Ed25519,
				utls.PSSWithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA256,
				utls.PKCS1WithSHA384,
				utls.PKCS1WithSHA512,
				utls.ECDSAWithP384AndSHA384,
				utls.ECDSAWithP521AndSHA512,
			}},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519MLKEM768},
				{Group: utls.CurveP384},
			}},
		},
	}
}

// UTLSConnectionState converts a uTLS connection state into crypto/tls shape.
func UTLSConnectionState(src utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     src.Version,
		HandshakeComplete:           src.HandshakeComplete,
		DidResume:                   src.DidResume,
		CipherSuite:                 src.CipherSuite,
		NegotiatedProtocol:          src.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  src.NegotiatedProtocolIsMutual,
		ServerName:                  src.ServerName,
		PeerCertificates:            src.PeerCertificates,
		VerifiedChains:              src.VerifiedChains,
		SignedCertificateTimestamps: src.SignedCertificateTimestamps,
		OCSPResponse:                src.OCSPResponse,
		TLSUnique:                   src.TLSUnique,
	}
}

// orderedTLSConn exposes the completed TLS state to net/http while applying
// the ordered HTTP/1.1 header writer on the application data stream.
type orderedTLSConn struct {
	net.Conn
	state tls.ConnectionState
}

func (c *orderedTLSConn) ConnectionState() tls.ConnectionState {
	return c.state
}
