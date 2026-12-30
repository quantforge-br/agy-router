package api

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

func readNativeIngressFixture(t *testing.T) []byte {
	t.Helper()
	raw, errRead := os.ReadFile("testdata/antigravity_stream_generate_fixture.json")
	if errRead != nil {
		t.Fatalf("read captured stream fixture: %v", errRead)
	}
	return raw
}

func nativeIngressJSONObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if errUnmarshal := json.Unmarshal(raw, &out); errUnmarshal != nil {
		t.Fatalf("unmarshal JSON object: %v", errUnmarshal)
	}
	return out
}

func TestNativeIngressDifferentialBodyProjectAndHeaders(t *testing.T) {
	fixture := readNativeIngressFixture(t)
	const (
		sameProject    = "aicode-consumers"
		otherProject   = "account-project-123"
		authID         = "auth-differential"
		authToken      = "token-differential"
		ingressKey     = "ingress-secret"
		clientID       = "diff-client"
		profileVersion = antigravity.ApprovedCLIVersion
	)
	signatureBody := []byte(`{"project":"` + sameProject + `","requestId":"agent/c-1/1/t-1/1","request":{"contents":[{"role":"user","parts":[{"text":"hello","thoughtSignature":"sig-differential-1"}]}],"systemInstruction":{"role":"user","parts":[{"text":"system-instruction-keep"}]},"labels":{"cascade_id":"c-1","root_cascade_id":"c-1","trajectory_id":"t-1","request_id":"r-1","model_enum":"MODEL_PLACEHOLDER_M532"},"sessionId":"sess-diff","generationConfig":{"maxOutputTokens":65536,"thinkingConfig":{"includeThoughts":true,"thinkingLevel":1000}}},"model":"gemini-4-neon-high","userAgent":"antigravity","requestType":"agent"}`)
	noProjectBody := []byte(`{"requestId":"agent/c-2/2/t-2/1","request":{"contents":[{"role":"user","parts":[{"text":"no project"}]}],"labels":{"cascade_id":"c-2","trajectory_id":"t-2"},"sessionId":"sess-no-project"},"model":"gemini-4-neon-high"}`)

	cases := []struct {
		name                    string
		body                    []byte
		accountProject          string
		wantExactBytes          bool
		wantExactOutsideProject bool
		wantProject             string
	}{
		{
			name:           "captured_fixture_same_project_preserves_bytes",
			body:           fixture,
			accountProject: sameProject,
			wantExactBytes: true,
			wantProject:    sameProject,
		},
		{
			name:                    "captured_fixture_other_project_rewrites_only_project",
			body:                    fixture,
			accountProject:          otherProject,
			wantExactOutsideProject: true,
			wantProject:             otherProject,
		},
		{
			name:           "signature_same_project_preserves_bytes",
			body:           signatureBody,
			accountProject: sameProject,
			wantExactBytes: true,
			wantProject:    sameProject,
		},
		{
			name:                    "signature_other_project_preserves_signature_and_other_fields",
			body:                    signatureBody,
			accountProject:          otherProject,
			wantExactOutsideProject: true,
			wantProject:             otherProject,
		},
		{
			name:           "missing_project_preserves_bytes",
			body:           noProjectBody,
			accountProject: otherProject,
			wantExactBytes: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			type captured struct {
				headers       http.Header
				body          []byte
				contentLength int64
			}
			capturedCh := make(chan captured, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				capturedCh <- captured{headers: r.Header.Clone(), body: raw, contentLength: r.ContentLength}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"response":{"candidates":[]}}`)
			}))
			defer upstream.Close()

			cfg := ingressConfig(upstream.URL)
			account := ingressTestAuth(t, authID, authToken, antigravity.OAuthClientUnified)
			account.Metadata["project_id"] = tc.accountProject
			manager := newIngressTestManager(t, cfg, account)
			router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
			defer router.Close()

			resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", tc.body, map[string]string{
				"X-Agy-Ingress-Key":                   ingressKey,
				"Content-Type":                        "application/json",
				"Authorization":                       "Bearer local-cli-token",
				"X-Agy-CLI-Version":                   profileVersion,
				"X-Agy-CLI-Cl":                        antigravity.ApprovedCLIChangelist,
				"X-Agy-Pin-SHA256":                    antigravity.ApprovedReleaseSHA256,
				"X-Agy-Client-Id":                     clientID,
				"X-Goog-Request-Reason":               "differential-reason",
				"X-Vertex-AI-LLM-Shared-Request-Type": "differential-type",
				"X-Goog-User-Project":                 "stale-local-project",
				"X-Not-Allowed":                       "must-not-forward",
				"Cookie":                              "session=must-not-forward",
			})
			respBody, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d body=%s", resp.StatusCode, respBody)
			}

			got := <-capturedCh
			if tc.wantExactBytes {
				if !bytes.Equal(got.body, tc.body) {
					t.Fatalf("body changed even though no field needed rewriting (got %d bytes, want %d)", len(got.body), len(tc.body))
				}
			} else {
				if tc.wantExactOutsideProject {
					wantBytes := bytes.Replace(tc.body,
						[]byte(`"project":"`+sameProject+`"`),
						[]byte(`"project":"`+tc.wantProject+`"`), 1)
					if !bytes.Equal(got.body, wantBytes) {
						t.Fatalf("project rewrite changed bytes outside the project field")
					}
				}
				original := nativeIngressJSONObject(t, tc.body)
				observed := nativeIngressJSONObject(t, got.body)
				if observed["project"] != tc.wantProject {
					t.Fatalf("project = %v, want %q", observed["project"], tc.wantProject)
				}
				delete(original, "project")
				delete(observed, "project")
				if !reflect.DeepEqual(original, observed) {
					t.Fatalf("project rewrite altered other fields:\n got: %#v\nwant: %#v", observed, original)
				}
			}
			if got.contentLength != int64(len(got.body)) {
				t.Fatalf("upstream Content-Length = %d, body bytes = %d", got.contentLength, len(got.body))
			}

			for key := range got.headers {
				lower := strings.ToLower(key)
				if strings.HasPrefix(lower, "x-agy-") {
					t.Fatalf("ingress/pin header leaked upstream: %s=%q", key, got.headers.Get(key))
				}
				if lower == "cookie" || lower == "x-not-allowed" || lower == "x-goog-user-project" {
					t.Fatalf("disallowed header leaked upstream: %s=%q", key, got.headers.Get(key))
				}
			}
			allowedHeaders := map[string]struct{}{
				"authorization":                       {},
				"content-type":                        {},
				"content-length":                      {},
				"user-agent":                          {},
				"accept-encoding":                     {},
				"x-aicode-account-track":              {},
				"x-goog-request-reason":               {},
				"x-vertex-ai-llm-shared-request-type": {},
			}
			for key := range got.headers {
				if _, ok := allowedHeaders[strings.ToLower(key)]; !ok {
					t.Fatalf("header outside native allow-list leaked upstream: %s=%q", key, got.headers.Get(key))
				}
			}
			if got.headers.Get("Authorization") != "Bearer "+authToken {
				t.Fatalf("Authorization = %q, want account token", got.headers.Get("Authorization"))
			}
			if got.headers.Get("Content-Type") != "application/json" || got.headers.Get("Accept-Encoding") != "gzip" {
				t.Fatalf("forwarded headers = %v", got.headers)
			}
			if got.headers.Get("X-Goog-Request-Reason") != "differential-reason" ||
				got.headers.Get("X-Vertex-AI-LLM-Shared-Request-Type") != "differential-type" {
				t.Fatalf("allow-listed headers missing: %v", got.headers)
			}
			if got.headers.Get(antigravity.AccountTrackHeader) != antigravity.AccountTrackConsumer {
				t.Fatalf("%s = %q, want %q", antigravity.AccountTrackHeader, got.headers.Get(antigravity.AccountTrackHeader), antigravity.AccountTrackConsumer)
			}
			wantUA := (&antigravity.ClientProfile{
				CLIVersion: antigravity.ApprovedCLIVersion,
				CL:         antigravity.ApprovedCLIChangelist,
				OSType:     antigravity.ApprovedCLIOS,
				Arch:       antigravity.ApprovedCLIArch,
				AuthMethod: antigravity.ApprovedCLIAuthMethod,
			}).UserAgent()
			if gotUA := got.headers.Get("User-Agent"); gotUA != wantUA {
				t.Fatalf("User-Agent = %q, want profile UA %q", gotUA, wantUA)
			}
		})
	}
}

func TestNativeIngressDifferentialGzipAndResponseEncoding(t *testing.T) {
	fixture := readNativeIngressFixture(t)
	const responsePayload = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"differential-pong"}]}}]}}`
	threshold := 4096
	belowThreshold := len(fixture) + 1024

	cases := []struct {
		name              string
		minBytes          *int
		callerAccept      string
		wantRequestGzip   bool
		wantResponseGzip  bool
		wantContentLength int
	}{
		{
			name:              "default_uncompressed_request_and_identity_response",
			minBytes:          nil,
			callerAccept:      "",
			wantRequestGzip:   false,
			wantResponseGzip:  false,
			wantContentLength: len(fixture),
		},
		{
			name:             "gzip_above_threshold_identity_response",
			minBytes:         &threshold,
			callerAccept:     "identity",
			wantRequestGzip:  true,
			wantResponseGzip: false,
		},
		{
			name:             "gzip_above_threshold_gzip_response",
			minBytes:         &threshold,
			callerAccept:     "gzip",
			wantRequestGzip:  true,
			wantResponseGzip: true,
		},
		{
			name:              "gzip_below_threshold_uncompressed_request",
			minBytes:          &belowThreshold,
			callerAccept:      "gzip",
			wantRequestGzip:   false,
			wantResponseGzip:  true,
			wantContentLength: len(fixture),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			type captured struct {
				acceptEncoding  string
				contentEncoding string
				contentLength   int64
				body            []byte
			}
			capturedCh := make(chan captured, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				capturedCh <- captured{
					acceptEncoding:  r.Header.Get("Accept-Encoding"),
					contentEncoding: r.Header.Get("Content-Encoding"),
					contentLength:   r.ContentLength,
					body:            raw,
				}
				var compressed bytes.Buffer
				zw := gzip.NewWriter(&compressed)
				_, _ = zw.Write([]byte(responsePayload))
				_ = zw.Close()
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", fmt.Sprintf("%d", compressed.Len()))
				_, _ = w.Write(compressed.Bytes())
			}))
			defer upstream.Close()

			cfg := ingressConfig(upstream.URL)
			if tc.minBytes != nil {
				value := *tc.minBytes
				cfg.Antigravity.GzipRequestMinBytes = &value
			}
			manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-gzip-diff", "token-gzip-diff", antigravity.OAuthClientUnified))
			router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
			defer router.Close()

			req, errReq := http.NewRequest(http.MethodPost, router.URL+"/v1internal:streamGenerateContent?alt=sse", bytes.NewReader(fixture))
			if errReq != nil {
				t.Fatal(errReq)
			}
			req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
			req.Header.Set("Content-Type", "application/json")
			if tc.callerAccept != "" {
				req.Header.Set("Accept-Encoding", tc.callerAccept)
			}
			client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
			resp, errDo := client.Do(req)
			if errDo != nil {
				t.Fatalf("request ingress: %v", errDo)
			}
			respBody, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d body=%s", resp.StatusCode, respBody)
			}

			got := <-capturedCh
			if got.acceptEncoding != "gzip" {
				t.Fatalf("upstream Accept-Encoding = %q, want gzip", got.acceptEncoding)
			}
			if tc.wantRequestGzip {
				if got.contentEncoding != "gzip" {
					t.Fatalf("upstream Content-Encoding = %q, want gzip", got.contentEncoding)
				}
				if got.contentLength != int64(len(got.body)) {
					t.Fatalf("upstream compressed Content-Length = %d, body bytes = %d", got.contentLength, len(got.body))
				}
				reader, errGzip := gzip.NewReader(bytes.NewReader(got.body))
				if errGzip != nil {
					t.Fatalf("upstream body is not valid gzip: %v", errGzip)
				}
				decoded, errRead := io.ReadAll(reader)
				_ = reader.Close()
				if errRead != nil || !bytes.Equal(decoded, fixture) {
					t.Fatalf("gzip-decoded upstream body mismatch (err=%v, got=%d, want=%d)", errRead, len(decoded), len(fixture))
				}
			} else {
				if got.contentEncoding != "" {
					t.Fatalf("upstream Content-Encoding = %q, want none", got.contentEncoding)
				}
				if got.contentLength != int64(tc.wantContentLength) || !bytes.Equal(got.body, fixture) {
					t.Fatalf("uncompressed upstream body mismatch: length=%d bytes=%d", got.contentLength, len(got.body))
				}
			}

			if tc.wantResponseGzip {
				if resp.Header.Get("Content-Encoding") != "gzip" {
					t.Fatalf("caller gzip response Content-Encoding = %q, want gzip", resp.Header.Get("Content-Encoding"))
				}
				reader, errGzip := gzip.NewReader(bytes.NewReader(respBody))
				if errGzip != nil {
					t.Fatalf("caller response is not valid gzip: %v", errGzip)
				}
				decoded, _ := io.ReadAll(reader)
				_ = reader.Close()
				if string(decoded) != responsePayload {
					t.Fatalf("decoded caller response = %q", decoded)
				}
			} else {
				if gotCredential := resp.Header.Get("Content-Encoding"); gotCredential != "" {
					t.Fatalf("identity caller response Content-Encoding = %q, want none", gotCredential)
				}
				if string(respBody) != responsePayload {
					t.Fatalf("identity caller response body = %q, want %q", respBody, responsePayload)
				}
			}
		})
	}
}

func TestNativeIngressDifferentialLegacyAccountOmitsAccountTrack(t *testing.T) {
	fixture := readNativeIngressFixture(t)
	var capturedHeaders http.Header
	var capturedBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"response":{"candidates":[]}}`)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-legacy-diff", "token-legacy-diff", antigravity.OAuthClientConsumer))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", fixture, map[string]string{
		"X-Agy-Ingress-Key":   "ingress-secret",
		"Content-Type":        "application/json",
		"Authorization":       "Bearer local-cli-token",
		"X-Goog-User-Project": "stale-local-project",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if !bytes.Equal(capturedBody, fixture) {
		t.Fatal("legacy ingress body changed unexpectedly")
	}
	if got := capturedHeaders.Get(antigravity.AccountTrackHeader); got != "" {
		t.Fatalf("legacy account sent %s = %q", antigravity.AccountTrackHeader, got)
	}
	if got := capturedHeaders.Get("Authorization"); got != "Bearer token-legacy-diff" {
		t.Fatalf("Authorization = %q, want account token", got)
	}
	for key := range capturedHeaders {
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, "x-agy-") || lower == "x-goog-user-project" {
			t.Fatalf("restricted header leaked upstream: %s=%q", key, capturedHeaders.Get(key))
		}
	}
}
