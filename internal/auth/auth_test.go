package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func testCert(t *testing.T, name string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testConfig(ca *x509.Certificate) map[string]string {
	return map[string]string{
		"requestheader-client-ca-file":       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})),
		"requestheader-allowed-names":        `["front-proxy"]`,
		"requestheader-username-headers":     `["X-Proxy-User", "X-Remote-User"]`,
		"requestheader-group-headers":        `["X-Proxy-Group"]`,
		"requestheader-extra-headers-prefix": `["X-Proxy-Extra-"]`,
	}
}

func testAuthorizer(t *testing.T, data map[string]string) *Authorizer {
	t.Helper()
	config, err := parseRequestHeaderConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authorizer{}
	a.config.Store(config)
	return a
}

func testAPI(t *testing.T, handler http.Handler) (*apiClient, string) {
	t.Helper()
	server := httptest.NewTestServer(t, handler)
	client := server.Client()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &apiClient{baseURL: server.URL, tokenFile: tokenFile, http: client}, tokenFile
}

func proxyRequest(t *testing.T, certs []*x509.Certificate, headers ...string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://solver.example/", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: certs}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

func TestParseRequestHeaderConfig(t *testing.T) {
	ca, _ := testCert(t, "proxy-ca", nil, nil)
	tests := []struct {
		name    string
		key     string
		value   string
		missing bool
		wantErr bool
	}{
		{name: "complete", key: "unrelated", value: "ignored"},
		{name: "unset allowed names", key: "requestheader-allowed-names", value: "null"},
		{name: "empty allowed names list", key: "requestheader-allowed-names", value: "[]"},
		{name: "missing allowed names", key: "requestheader-allowed-names", missing: true},
		{name: "blank allowed names value", key: "requestheader-allowed-names", value: " \t\n", wantErr: true},
		{name: "malformed allowed names", key: "requestheader-allowed-names", value: `{"sensitive":true}`, wantErr: true},
		{name: "unset group headers", key: "requestheader-group-headers", value: "null"},
		{name: "missing extra prefixes", key: "requestheader-extra-headers-prefix", value: ""},
		{name: "bad CA", key: "requestheader-client-ca-file", value: "bad CA", wantErr: true},
		{name: "no username headers", key: "requestheader-username-headers", value: "[]", wantErr: true},
		{name: "unset username headers", key: "requestheader-username-headers", value: "null", wantErr: true},
		{name: "malformed list", key: "requestheader-group-headers", value: "not JSON", wantErr: true},
		{name: "empty entry", key: "requestheader-extra-headers-prefix", value: `[""]`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := testConfig(ca)
			if tc.missing {
				delete(data, tc.key)
			} else {
				data[tc.key] = tc.value
			}
			config, err := parseRequestHeaderConfig(data)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error = %v", err, tc.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive") {
				t.Fatal("configuration error repeats untrusted data")
			}
			if (config == nil) != tc.wantErr {
				t.Fatalf("config = %v, want nil = %v", config, tc.wantErr)
			}
		})
	}
}

func TestAuthenticate(t *testing.T) {
	ca, caKey := testCert(t, "proxy-ca", nil, nil)
	otherCA, otherKey := testCert(t, "other-ca", nil, nil)
	proxy, _ := testCert(t, "front-proxy", ca, caKey)
	wrongName, _ := testCert(t, "not-front-proxy", ca, caKey)
	untrusted, _ := testCert(t, "front-proxy", otherCA, otherKey)
	a := testAuthorizer(t, testConfig(ca))

	tests := []struct {
		name    string
		certs   []*x509.Certificate
		headers []string
		want    User
		wantOK  bool
	}{
		{
			name:    "no certificate",
			headers: []string{"X-Remote-User", "alice"},
		},
		{
			name:    "untrusted issuer",
			certs:   []*x509.Certificate{untrusted, otherCA},
			headers: []string{"X-Remote-User", "alice"},
		},
		{
			name:    "name not allowed",
			certs:   []*x509.Certificate{wrongName},
			headers: []string{"X-Remote-User", "alice"},
		},
		{
			name:    "no username",
			certs:   []*x509.Certificate{proxy},
			headers: []string{"X-Proxy-Group", "developers"},
		},
		{
			name:    "user",
			certs:   []*x509.Certificate{proxy},
			headers: []string{"X-Remote-User", "alice"},
			want:    User{Name: "alice"},
			wantOK:  true,
		},
		{
			name:  "groups and extra",
			certs: []*x509.Certificate{proxy},
			headers: []string{
				"X-Remote-User", "alice",
				"X-Proxy-Group", "developers",
				"X-Proxy-Group", "system:authenticated",
				"X-Remote-Group", "not a configured header",
				"x-proxy-extra-Example.com%2fRole", "first",
				"X-Proxy-Extra-Example.com%2FRole", "second",
				"X-Proxy-Extra-Bad%zz", "kept",
			},
			want: User{
				Name:   "alice",
				Groups: []string{"developers", "system:authenticated"},
				Extra: map[string][]string{
					"example.com/role": {"first", "second"},
					"bad%zz":           {"kept"},
				},
			},
			wantOK: true,
		},
		{
			name:    "first username header wins",
			certs:   []*x509.Certificate{proxy},
			headers: []string{"X-Remote-User", "alice", "X-Proxy-User", "preferred"},
			want:    User{Name: "preferred"},
			wantOK:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := a.Authenticate(proxyRequest(t, tc.certs, tc.headers...))
			if ok != tc.wantOK || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Authenticate = %+v, %v; want %+v, %v", got, ok, tc.want, tc.wantOK)
			}
		})
	}

	for _, allowedNames := range []string{"null", "[]"} {
		t.Run("any name with allowed names "+allowedNames, func(t *testing.T) {
			data := testConfig(ca)
			data["requestheader-allowed-names"] = allowedNames
			a := testAuthorizer(t, data)
			r := proxyRequest(t, []*x509.Certificate{wrongName}, "X-Remote-User", "alice")
			if _, ok := a.Authenticate(r); !ok {
				t.Fatal("rejected a certificate issued by the front-proxy CA")
			}
		})
	}

	t.Run("plain HTTP", func(t *testing.T) {
		r := proxyRequest(t, nil, "X-Remote-User", "alice")
		r.TLS = nil
		if _, ok := a.Authenticate(r); ok {
			t.Fatal("authenticated a request without TLS")
		}
	})
}

func TestAuthenticateTLS(t *testing.T) {
	ca, caKey := testCert(t, "proxy-ca", nil, nil)
	otherCA, otherKey := testCert(t, "other-ca", nil, nil)
	a := testAuthorizer(t, testConfig(ca))

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.Authenticate(r); !ok {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)

	tests := []struct {
		name   string
		cn     string
		issuer *x509.Certificate
		signer *ecdsa.PrivateKey
		want   int
	}{
		{name: "no certificate", want: http.StatusForbidden},
		{name: "trusted", cn: "front-proxy", issuer: ca, signer: caKey, want: http.StatusOK},
		{name: "name not allowed", cn: "wrong", issuer: ca, signer: caKey, want: http.StatusForbidden},
		{name: "untrusted issuer", cn: "front-proxy", issuer: otherCA, signer: otherKey, want: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			transport := server.Client().Transport.(*http.Transport).Clone()
			t.Cleanup(transport.CloseIdleConnections)
			if tc.issuer != nil {
				cert, key := testCert(t, tc.cn, tc.issuer, tc.signer)
				transport.TLSClientConfig.Certificates = []tls.Certificate{{
					Certificate: [][]byte{cert.Raw},
					PrivateKey:  key,
				}}
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Remote-User", "alice")
			resp, err := (&http.Client{Transport: transport}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestAuthorize(t *testing.T) {
	user := User{
		Name:   "alice",
		Groups: []string{"developers"},
		Extra:  map[string][]string{"example.com/role": {"admin"}},
	}
	attrs := ResourceAttributes{Group: "acme.example.com", Version: "v1alpha1", Resource: "solvers", Verb: "create"}
	const wantRequest = `{
		"apiVersion": "authorization.k8s.io/v1",
		"kind": "SubjectAccessReview",
		"spec": {
			"user": "alice",
			"groups": ["developers"],
			"extra": {"example.com/role": ["admin"]},
			"resourceAttributes": {"group": "acme.example.com", "version": "v1alpha1", "resource": "solvers", "verb": "create"}
		}
	}`

	tests := []struct {
		name     string
		status   int
		response string
		want     bool
		wantErr  bool
	}{
		{name: "allowed", status: http.StatusCreated, response: `{"status":{"allowed":true}}`, want: true},
		{name: "not allowed", status: http.StatusCreated, response: `{"status":{"allowed":false}}`},
		{name: "denied", status: http.StatusCreated, response: `{"status":{"allowed":true,"denied":true}}`},
		{
			name:     "evaluation error",
			status:   http.StatusCreated,
			response: `{"status":{"allowed":true,"evaluationError":"sensitive details"}}`,
			wantErr:  true,
		},
		{name: "no verdict", status: http.StatusCreated, response: `{"status":{}}`, wantErr: true},
		{name: "not JSON", status: http.StatusCreated, response: `not JSON`, wantErr: true},
		{name: "malformed status", status: http.StatusCreated, response: `{"status":{"allowed":"sensitive details"}}`, wantErr: true},
		{name: "rejected", status: http.StatusForbidden, response: `sensitive details`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api, _ := testAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != subjectAccessReviewPath {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
					t.Errorf("Authorization = %q", got)
				}
				if got := r.Header.Get("Content-Type"); got != "application/json" {
					t.Errorf("Content-Type = %q", got)
				}
				var got, want any
				if err := json.UnmarshalRead(r.Body, &got); err != nil {
					t.Error(err)
				}
				if err := json.Unmarshal([]byte(wantRequest), &want); err != nil {
					t.Error(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("SubjectAccessReview = %v, want %v", got, want)
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.response)
			}))
			a := &Authorizer{api: api}

			got, err := a.Authorize(t.Context(), user, attrs)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("Authorize = %v, %v; want %v, error = %v", got, err, tc.want, tc.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("error repeats the response body: %v", err)
			}
		})
	}
}

func TestAPIClientResponseSize(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int
		wantErr bool
	}{
		{name: "below limit", size: maxResponseBytes - 1},
		{name: "at limit", size: maxResponseBytes},
		{name: "above limit", size: maxResponseBytes + 1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The entire body is valid JSON including its trailing whitespace.
			api, _ := testAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "{}")
				io.WriteString(w, strings.Repeat(" ", tc.size-2))
			}))
			err := api.do(t.Context(), http.MethodGet, requestHeaderConfigPath, nil, &configMap{})
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error = %v", err, tc.wantErr)
			}
		})
	}
}

func TestAPIClientReadsRotatedToken(t *testing.T) {
	var tokens []string
	api, tokenFile := testAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens = append(tokens, r.Header.Get("Authorization"))
		io.WriteString(w, `{}`)
	}))
	for _, token := range []string{"first", "rotated\n"} {
		if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := api.do(t.Context(), http.MethodGet, "/", nil, &configMap{}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"Bearer first", "Bearer rotated"}; !reflect.DeepEqual(tokens, want) {
		t.Fatalf("tokens = %q, want %q", tokens, want)
	}

	if err := os.WriteFile(tokenFile, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := api.do(t.Context(), http.MethodGet, "/", nil, &configMap{}); err == nil {
		t.Fatal("sent a request with an empty token")
	}
}

type configServer struct {
	data atomic.Pointer[map[string]string]
}

func (s *configServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != requestHeaderConfigPath {
		http.NotFound(w, r)
		return
	}
	json.MarshalWrite(w, configMap{Data: *s.data.Load()})
}

func TestRefresh(t *testing.T) {
	oldCA, oldKey := testCert(t, "old-ca", nil, nil)
	newCA, newKey := testCert(t, "new-ca", nil, nil)
	oldProxy, _ := testCert(t, "front-proxy", oldCA, oldKey)
	newProxy, _ := testCert(t, "front-proxy", newCA, newKey)
	authenticates := func(a *Authorizer, cert *x509.Certificate) bool {
		_, ok := a.Authenticate(proxyRequest(t, []*x509.Certificate{cert}, "X-Remote-User", "alice"))
		return ok
	}

	var server configServer
	server.data.Store(new(testConfig(oldCA)))
	api, _ := testAPI(t, &server)
	a, err := newAuthorizer(t.Context(), api)
	if err != nil {
		t.Fatal(err)
	}
	if !authenticates(a, oldProxy) || authenticates(a, newProxy) {
		t.Fatal("initial configuration does not trust exactly the old CA")
	}

	server.data.Store(new(testConfig(newCA)))
	if err := a.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if authenticates(a, oldProxy) || !authenticates(a, newProxy) {
		t.Fatal("refreshed configuration does not trust exactly the new CA")
	}

	previous := a.config.Load()
	server.data.Store(new(map[string]string{"requestheader-client-ca-file": "bad CA"}))
	if err := a.Refresh(t.Context()); err == nil {
		t.Fatal("accepted an invalid configuration")
	}
	if a.config.Load() != previous || !authenticates(a, newProxy) {
		t.Fatal("failed refresh replaced the previous configuration")
	}
}

func TestRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Issued inside the bubble, so that they are valid on its fake clock.
		oldCA, _ := testCert(t, "old-ca", nil, nil)
		newCA, newKey := testCert(t, "new-ca", nil, nil)
		newProxy, _ := testCert(t, "front-proxy", newCA, newKey)

		var server configServer
		server.data.Store(new(testConfig(oldCA)))
		api, _ := testAPI(t, &server)
		a, err := newAuthorizer(t.Context(), api)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.Run(ctx, time.Minute)

		server.data.Store(new(testConfig(newCA)))
		r := proxyRequest(t, []*x509.Certificate{newProxy}, "X-Remote-User", "alice")
		if _, ok := a.Authenticate(r); ok {
			t.Fatal("trusted the new CA before a refresh")
		}
		synctest.Sleep(time.Minute)
		if _, ok := a.Authenticate(r); !ok {
			t.Fatal("did not trust the new CA after the refresh interval")
		}
	})
}
