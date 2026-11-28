package webhook

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/robherley/cert-manager-vercel/internal/auth"
)

const solverPath = "/apis/vercel.cert-manager.reb.gg/v1alpha1/vercel"

type fakeAuthorizer struct {
	unauthenticated bool
	denied          bool
	err             error

	reviews []auth.ResourceAttributes
}

func (f *fakeAuthorizer) Authenticate(*http.Request) (auth.User, bool) {
	return auth.User{Name: "alice"}, !f.unauthenticated
}

func (f *fakeAuthorizer) Authorize(_ context.Context, user auth.User, attrs auth.ResourceAttributes) (bool, error) {
	if user.Name != "alice" {
		return false, errors.New("authorizing a user other than the authenticated one")
	}
	f.reviews = append(f.reviews, attrs)
	return !f.denied, f.err
}

type fakeSolver struct {
	err       error
	presented []Challenge
	cleanedUp []Challenge
}

func (f *fakeSolver) Present(_ context.Context, ch Challenge) error {
	f.presented = append(f.presented, ch)
	return f.err
}

func (f *fakeSolver) CleanUp(_ context.Context, ch Challenge) error {
	f.cleanedUp = append(f.cleanedUp, ch)
	return f.err
}

func serve(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body)))
	return w
}

func wantHTTPError(t *testing.T, w *httptest.ResponseRecorder, code int) {
	t.Helper()
	if w.Code != code || strings.TrimSpace(w.Body.String()) == "" {
		t.Fatalf("status = %d, body = %s; want an HTTP error with code %d", w.Code, w.Body, code)
	}
	if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
}

func TestDiscovery(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	h := New(authorizer, &fakeSolver{})
	tests := []struct {
		path string
		kind string
	}{
		{path: "/apis", kind: "APIGroupList"},
		{path: "/apis/vercel.cert-manager.reb.gg", kind: "APIGroup"},
		{path: "/apis/vercel.cert-manager.reb.gg/v1alpha1", kind: "APIResourceList"},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			w := serve(t, h, http.MethodGet, tc.path, "")
			var got struct {
				Kind string `json:"kind"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusOK || got.Kind != tc.kind {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
		})
	}
	if len(authorizer.reviews) != 0 {
		t.Fatalf("discovery was authorized as %v; it only requires authentication", authorizer.reviews)
	}

	w := serve(t, h, http.MethodGet, "/apis/vercel.cert-manager.reb.gg/v1alpha1", "")
	var got apiResourceList
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := apiResourceList{
		APIVersion:   "v1",
		Kind:         "APIResourceList",
		GroupVersion: "vercel.cert-manager.reb.gg/v1alpha1",
		Resources: []apiResource{{
			Name:         "vercel",
			SingularName: "ChallengePayload",
			Kind:         "ChallengePayload",
			Group:        "webhook.acme.cert-manager.io",
			Version:      "v1alpha1",
			Verbs:        []string{"create"},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("resources = %+v, want %+v", got, want)
	}
}

func TestChallenge(t *testing.T) {
	challenge := Challenge{ResolvedZone: "example.com.", ResolvedFQDN: "_acme-challenge.example.com.", Key: "value"}
	tests := []struct {
		name        string
		action      string
		config      string
		solveErr    error
		presented   []Challenge
		cleanedUp   []Challenge
		wantMessage string
	}{
		{name: "present", action: "Present", presented: []Challenge{challenge}},
		{name: "clean up", action: "CleanUp", cleanedUp: []Challenge{challenge}},
		{name: "null config", action: "Present", config: "null", presented: []Challenge{challenge}},
		{name: "empty config", action: "Present", config: "{}", presented: []Challenge{challenge}},
		{
			name:        "solver failure",
			action:      "Present",
			solveErr:    errors.New("Vercel unavailable"),
			presented:   []Challenge{challenge},
			wantMessage: "Vercel unavailable",
		},
		{name: "unknown action", action: "Other", wantMessage: "unsupported challenge action"},
		{
			name:        "config",
			action:      "Present",
			config:      `{"token":"ignored"}`,
			wantMessage: "solver config must be empty; credentials are configured on the deployment",
		},
		{
			name:        "config of another type",
			action:      "Present",
			config:      `"token"`,
			wantMessage: "solver config must be empty; credentials are configured on the deployment",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			solver := &fakeSolver{err: tc.solveErr}
			request := &challengeRequest{
				UID:          "abc",
				Action:       tc.action,
				Type:         "dns-01",
				Key:          challenge.Key,
				ResolvedZone: challenge.ResolvedZone,
				ResolvedFQDN: challenge.ResolvedFQDN,
			}
			if tc.config != "" {
				request.Config = jsontext.Value(tc.config)
			}
			body, err := json.Marshal(challengePayload{APIVersion: payloadAPIVersion, Kind: payloadKind, Request: request})
			if err != nil {
				t.Fatal(err)
			}

			w := serve(t, New(authorizer, solver), http.MethodPost, solverPath, string(body))

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
			if !reflect.DeepEqual(authorizer.reviews, []auth.ResourceAttributes{solverAccess}) {
				t.Fatalf("authorized %v, want %v", authorizer.reviews, solverAccess)
			}
			if !reflect.DeepEqual(solver.presented, tc.presented) || !reflect.DeepEqual(solver.cleanedUp, tc.cleanedUp) {
				t.Fatalf("presented %v and cleaned up %v; want %v and %v",
					solver.presented, solver.cleanedUp, tc.presented, tc.cleanedUp)
			}
			var got challengePayload
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := challengePayload{
				APIVersion: payloadAPIVersion,
				Kind:       payloadKind,
				Response:   &challengeResponse{UID: "abc", Success: tc.wantMessage == ""},
			}
			if tc.wantMessage != "" {
				want.Response.Result = &status{Message: tc.wantMessage}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("response = %s", w.Body)
			}
		})
	}
}

func TestAuthorization(t *testing.T) {
	const discoveryPath = "/apis/vercel.cert-manager.reb.gg/v1alpha1"
	tests := []struct {
		name        string
		authorizer  fakeAuthorizer
		method      string
		path        string
		want        int
		wantReviews int
	}{
		{
			name:       "unauthenticated discovery",
			authorizer: fakeAuthorizer{unauthenticated: true},
			method:     http.MethodGet,
			path:       discoveryPath,
			want:       http.StatusForbidden,
		},
		{
			name:       "unauthenticated challenge",
			authorizer: fakeAuthorizer{unauthenticated: true},
			method:     http.MethodPost,
			path:       solverPath,
			want:       http.StatusForbidden,
		},
		{
			name:        "denied challenge",
			authorizer:  fakeAuthorizer{denied: true},
			method:      http.MethodPost,
			path:        solverPath,
			want:        http.StatusForbidden,
			wantReviews: 1,
		},
		{
			name:        "failed authorization",
			authorizer:  fakeAuthorizer{err: errors.New("sensitive details")},
			method:      http.MethodPost,
			path:        solverPath,
			want:        http.StatusServiceUnavailable,
			wantReviews: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			solver := &fakeSolver{}
			w := serve(t, New(&tc.authorizer, solver), tc.method, tc.path, "")
			wantHTTPError(t, w, tc.want)
			if len(tc.authorizer.reviews) != tc.wantReviews {
				t.Fatalf("authorized %d times, want %d", len(tc.authorizer.reviews), tc.wantReviews)
			}
			if len(solver.presented)+len(solver.cleanedUp) != 0 {
				t.Fatal("solved a challenge without authorization")
			}
			if strings.Contains(w.Body.String(), "sensitive") {
				t.Fatalf("response repeats the authorization error: %s", w.Body)
			}
		})
	}
}

func TestRouting(t *testing.T) {
	const versionPath = "/apis/vercel.cert-manager.reb.gg/v1alpha1"
	tests := []struct {
		method string
		path   string
		want   int
	}{
		{method: http.MethodGet, path: "/healthz", want: http.StatusOK},
		{method: http.MethodHead, path: "/healthz", want: http.StatusOK},
		{method: http.MethodGet, path: versionPath + "/vercel", want: http.StatusMethodNotAllowed},
		{method: http.MethodPost, path: versionPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: versionPath + "/missing", want: http.StatusNotFound},
		{method: http.MethodPost, path: versionPath + "/vercel/extra", want: http.StatusNotFound},
		{method: http.MethodGet, path: "/apis/acme.example.org", want: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			h := New(&fakeAuthorizer{unauthenticated: true}, &fakeSolver{})
			if w := serve(t, h, tc.method, tc.path, ""); w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}

// cert-manager sends the ChallengePayload without apiVersion and kind.
func TestUntypedPayload(t *testing.T) {
	const request = `"request":{"uid":"abc","action":"Present","type":"dns-01","key":"value","resolvedZone":"example.com.","resolvedFQDN":"_acme-challenge.example.com."}`
	for _, body := range []string{
		`{` + request + `}`,
		`{"kind":"ChallengePayload",` + request + `}`,
		`{"apiVersion":"webhook.acme.cert-manager.io/v1alpha1",` + request + `}`,
	} {
		solver := &fakeSolver{}
		w := serve(t, New(&fakeAuthorizer{}, solver), http.MethodPost, solverPath, body)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body)
		}
		if len(solver.presented) != 1 {
			t.Fatalf("presented %v, want one challenge", solver.presented)
		}
		var got challengePayload
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.APIVersion != payloadAPIVersion || got.Kind != payloadKind {
			t.Fatalf("response = %s", w.Body)
		}
	}
}

func TestInvalidPayload(t *testing.T) {
	const (
		typeMeta = `"apiVersion":"webhook.acme.cert-manager.io/v1alpha1","kind":"ChallengePayload"`
		request  = `"request":{"uid":"abc","action":"Present","type":"dns-01","key":"value"}`
	)
	tests := []struct {
		name string
		body string
	}{
		{name: "empty", body: ``},
		{name: "empty object", body: `{}`},
		{name: "null", body: `null`},
		{name: "no request", body: `{` + typeMeta + `}`},
		{name: "wrong API version", body: `{"apiVersion":"webhook.acme.cert-manager.io/v1","kind":"ChallengePayload",` + request + `}`},
		{name: "wrong kind", body: `{"apiVersion":"webhook.acme.cert-manager.io/v1alpha1","kind":"Other",` + request + `}`},
		{name: "trailing value", body: `{` + typeMeta + `,` + request + `} {}`},
		{name: "duplicate member", body: `{` + typeMeta + `,` + request + `,` + request + `}`},
		{name: "too large", body: strings.Repeat(" ", maxPayloadBytes) + `{` + typeMeta + `,` + request + `}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			solver := &fakeSolver{}
			w := serve(t, New(&fakeAuthorizer{}, solver), http.MethodPost, solverPath, tc.body)
			wantHTTPError(t, w, http.StatusBadRequest)
			if len(solver.presented)+len(solver.cleanedUp) != 0 {
				t.Fatal("solved a challenge from an invalid payload")
			}
		})
	}
}
