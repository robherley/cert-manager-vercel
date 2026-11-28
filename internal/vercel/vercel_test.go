package vercel

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/robherley/cert-manager-vercel/internal/webhook"
)

const (
	testToken = "secretTestToken"
	testKey   = "secretChallengeKey"
)

var testChallenge = webhook.Challenge{
	ResolvedZone: "example.com.",
	ResolvedFQDN: "_acme-challenge.example.com.",
	Key:          testKey,
}

func testClient(t *testing.T, teamID string, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTestServer(t, handler)
	client := NewClient(testToken, teamID)
	client.http.Transport = server.Client().Transport
	return client
}

func offlineClient(transport roundTripper) *Client {
	client := NewClient(testToken, "")
	client.http.Transport = transport
	return client
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPresentAndCleanUp(t *testing.T) {
	const (
		team = "team_123"
		name = "_acme-challenge.sub"
	)
	challenge := webhook.Challenge{
		ResolvedZone: "Example.COM.",
		ResolvedFQDN: "_acme-challenge.SUB.example.com.",
		Key:          testKey,
	}
	unrelated := []record{
		{ID: "other-key", Name: name, Type: "TXT", Value: "other-value"},
		{ID: "other-name", Name: "_acme-challenge", Type: "TXT", Value: testKey},
		{ID: "other-type", Name: name, Type: "CNAME", Value: testKey},
	}
	records := slices.Clone(unrelated)
	var requests []string
	client := testClient(t, team, func(w http.ResponseWriter, r *http.Request) {
		request := r.Method + " " + r.URL.Path
		requests = append(requests, request)
		if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.URL.Query().Get("teamId"); got != team {
			t.Errorf("teamId = %q", got)
		}
		switch request {
		case "GET /v5/domains/example.com/records":
			if err := json.MarshalWrite(w, recordPage{Records: records}); err != nil {
				t.Error(err)
			}
		case "POST /v2/domains/example.com/records":
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			var rec record
			if err := json.UnmarshalRead(r.Body, &rec); err != nil {
				t.Error(err)
			}
			if want := (record{Name: name, Type: "TXT", Value: testKey}); rec != want {
				t.Errorf("created %+v, want %+v", rec, want)
			}
			rec.ID = "challenge-id"
			records = append(records, rec)
		case "DELETE /v2/domains/example.com/records/challenge-id":
			records = slices.DeleteFunc(records, func(rec record) bool { return rec.ID == "challenge-id" })
		default:
			t.Errorf("unexpected request: %s", request)
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	steps := []func(context.Context, webhook.Challenge) error{
		client.Present, client.Present, client.CleanUp, client.CleanUp,
	}
	for i, step := range steps {
		if err := step(t.Context(), challenge); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if !slices.Equal(records, unrelated) {
		t.Fatalf("unrelated records were modified: %+v", records)
	}
	want := []string{
		"GET /v5/domains/example.com/records",
		"POST /v2/domains/example.com/records",
		"GET /v5/domains/example.com/records",
		"GET /v5/domains/example.com/records",
		"DELETE /v2/domains/example.com/records/challenge-id",
		"GET /v5/domains/example.com/records",
	}
	if !slices.Equal(requests, want) {
		t.Fatalf("requests = %q, want %q", requests, want)
	}
}

func TestPagination(t *testing.T) {
	const (
		listPath  = "/v5/domains/example.com/records"
		firstPage = `{"records":[` +
			`{"id":"unrelated","name":"_acme-challenge","type":"TXT","value":"different"}` +
			`],"pagination":{"count":1,"next":1710000000000,"prev":null}}`
		secondPage = `{"records":[` +
			`{"id":"match-1","name":"_ACME-challenge","type":"TXT","value":"` + testKey + `"}` +
			`],"pagination":{"count":1,"next":1700000000000,"prev":1710000000000}}`
		thirdPage = `{"records":[` +
			`{"id":"match-1","name":"_ACME-challenge","type":"TXT","value":"` + testKey + `"},` +
			`{"id":"match-2","name":"_acme-challenge","type":"TXT","value":"` + testKey + `"}` +
			`],"pagination":{"count":2,"next":null,"prev":1700000000000}}`
	)
	tests := []struct {
		name  string
		solve func(*Client, context.Context, webhook.Challenge) error
		want  []string
	}{
		{
			name:  "present",
			solve: (*Client).Present,
			want:  []string{"GET " + listPath, "GET " + listPath + "?until=1710000000000"},
		},
		{
			name:  "clean up",
			solve: (*Client).CleanUp,
			want: []string{
				"GET " + listPath,
				"GET " + listPath + "?until=1710000000000",
				"GET " + listPath + "?until=1700000000000",
				"DELETE /v2/domains/example.com/records/match-1",
				"DELETE /v2/domains/example.com/records/match-1",
				"DELETE /v2/domains/example.com/records/match-2",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			client := testClient(t, "", func(w http.ResponseWriter, r *http.Request) {
				request := r.Method + " " + r.URL.RequestURI()
				repeated := slices.Contains(requests, request)
				requests = append(requests, request)
				switch request {
				case "GET " + listPath:
					io.WriteString(w, firstPage)
				case "GET " + listPath + "?until=1710000000000":
					io.WriteString(w, secondPage)
				case "GET " + listPath + "?until=1700000000000":
					io.WriteString(w, thirdPage)
				case "DELETE /v2/domains/example.com/records/match-1":
					// Listed on two pages, so it is deleted twice.
					if repeated {
						w.WriteHeader(http.StatusNotFound)
					}
				case "DELETE /v2/domains/example.com/records/match-2":
					// A concurrent cleanup already removed this record.
					w.WriteHeader(http.StatusNotFound)
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			if err := tc.solve(client, t.Context(), testChallenge); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(requests, tc.want) {
				t.Fatalf("requests = %q, want %q", requests, tc.want)
			}
		})
	}
}

func TestPaginationCycle(t *testing.T) {
	for _, solve := range []func(*Client, context.Context, webhook.Challenge) error{(*Client).Present, (*Client).CleanUp} {
		var cursors []string
		client := offlineClient(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet {
				t.Error("unexpected mutation after a pagination error")
				return nil, errors.New("unexpected request")
			}
			cursors = append(cursors, r.URL.Query().Get("until"))
			var body string
			switch len(cursors) {
			case 1, 3:
				body = `{"records":[],"pagination":{"next":1710000000000}}`
			case 2:
				body = `{"records":[],"pagination":{"next":1700000000000}}`
			default:
				t.Error("pagination continued after repeating a cursor")
				return nil, errors.New("unexpected request")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		err := solve(client, t.Context(), testChallenge)
		if err == nil || !strings.Contains(err.Error(), "repeated pagination cursor") {
			t.Fatalf("error = %v, want repeated pagination cursor", err)
		}
		if want := []string{"", "1710000000000", "1700000000000"}; !slices.Equal(cursors, want) {
			t.Fatalf("cursors = %q, want %q", cursors, want)
		}
	}
}

func TestPresentAtZoneApex(t *testing.T) {
	var created []map[string]string
	client := testClient(t, "", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"records":[]}`)
			return
		}
		var body map[string]string
		if err := json.UnmarshalRead(r.Body, &body); err != nil {
			t.Error(err)
		}
		created = append(created, body)
	})
	challenge := webhook.Challenge{ResolvedZone: "example.com.", ResolvedFQDN: "example.com.", Key: testKey}
	if err := client.Present(t.Context(), challenge); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"name": "", "type": "TXT", "value": testKey}
	if len(created) != 1 || !maps.Equal(created[0], want) {
		t.Fatalf("created %v, want %v", created, want)
	}
}

func TestInvalidChallenge(t *testing.T) {
	client := offlineClient(func(*http.Request) (*http.Response, error) {
		t.Error("invalid challenge reached the API")
		return nil, errors.New("unexpected request")
	})
	tests := []struct {
		name string
		zone string
		fqdn string
	}{
		{name: "empty zone", zone: "", fqdn: "_acme-challenge.example.com"},
		{name: "empty name", zone: "example.com", fqdn: ""},
		{name: "sibling zone", zone: "example.com", fqdn: "_acme-challenge.notexample.com"},
		{name: "zone as prefix", zone: "example.com", fqdn: "_acme-challenge.example.com.evil.test"},
		{name: "empty label", zone: "example.com", fqdn: "_acme-challenge..example.com"},
		{name: "empty first label", zone: "example.com", fqdn: ".example.com"},
		{name: "slash", zone: "example.com", fqdn: "_acme/challenge.example.com"},
		{name: "escaped slash", zone: "example.com", fqdn: "_acme%2fchallenge.example.com"},
		{name: "non-ASCII letter", zone: "example.com", fqdn: "_acme-K.example.com"},
		{name: "two trailing dots", zone: "example.com", fqdn: "_acme-challenge.example.com.."},
		{name: "underscore in zone", zone: "_example.com", fqdn: "_acme-challenge._example.com"},
		{name: "path traversal", zone: "../example.com", fqdn: "_acme-challenge.../example.com"},
		{name: "leading hyphen", zone: "-example.com", fqdn: "_acme-challenge.-example.com"},
		{name: "long label", zone: "example.com", fqdn: strings.Repeat("a", 64) + ".example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			challenge := webhook.Challenge{ResolvedZone: tc.zone, ResolvedFQDN: tc.fqdn, Key: testKey}
			if err := client.Present(t.Context(), challenge); err == nil {
				t.Error("Present accepted the challenge")
			}
			if err := client.CleanUp(t.Context(), challenge); err == nil {
				t.Error("CleanUp accepted the challenge")
			}
		})
	}
}

func TestErrors(t *testing.T) {
	const secrets = testToken + testKey
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	previousLogger := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	checkSafe := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected an error")
		}
		logger.Error("challenge failed", "error", err)
		for _, secret := range []string{testToken, testKey} {
			if strings.Contains(err.Error(), secret) || strings.Contains(logs.String(), secret) {
				t.Fatal("error or logs contain credential material")
			}
		}
	}
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "rejected", status: http.StatusForbidden, body: secrets, want: "HTTP 403"},
		{
			name:   "rejected with error code",
			status: http.StatusForbidden,
			body:   `{"error":{"code":"forbidden","message":"` + secrets + `"}}`,
			want:   "HTTP 403 (forbidden)",
		},
		{
			name:   "rejected with credential-shaped error code",
			status: http.StatusForbidden,
			body:   `{"error":{"code":"` + testToken + `","message":"` + testKey + `"}}`,
			want:   "HTTP 403",
		},
		{name: "malformed list", status: http.StatusOK, body: `{"records":` + secrets, want: "decode"},
		{name: "no records", status: http.StatusOK, body: `{"error":"` + secrets + `"}`, want: "lacks records"},
		{
			name:   "repeated cursor",
			status: http.StatusOK,
			body:   `{"records":[],"pagination":{"next":1710000000000}}`,
			want:   "repeated pagination cursor",
		},
		{
			name:   "oversized response",
			status: http.StatusOK,
			body:   `{"records":[]}` + strings.Repeat(" ", maxResponseBytes),
			want:   "size limit",
		},
		{name: "redirect", status: http.StatusTemporaryRedirect, want: "HTTP 307"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := testClient(t, "", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v5/domains/example.com/records" {
					t.Errorf("unexpected request after a failed list: %s %s", r.Method, r.URL.Path)
				}
				if tc.status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			for _, solve := range []func(context.Context, webhook.Challenge) error{client.Present, client.CleanUp} {
				err := solve(t.Context(), testChallenge)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error = %v, want one containing %q", err, tc.want)
				}
				checkSafe(t, err)
			}
		})
	}

	t.Run("transport failure", func(t *testing.T) {
		client := offlineClient(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		})
		err := client.CleanUp(t.Context(), testChallenge)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("error = %v, want one containing the cause", err)
		}
		checkSafe(t, err)
	})

	t.Run("canceled", func(t *testing.T) {
		client := offlineClient(func(r *http.Request) (*http.Response, error) {
			return nil, r.Context().Err()
		})
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(errors.New(secrets))
		err := client.CleanUp(ctx, testChallenge)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		checkSafe(t, err)
	})
}

func TestCleanUpUnsafeRecordID(t *testing.T) {
	for _, id := range []string{"", ".", "..", "../other", "foo/bar", `foo\bar`, "foo%2fbar"} {
		t.Run(id, func(t *testing.T) {
			client := offlineClient(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet {
					t.Errorf("unsafe record ID reached %s %s", r.Method, r.URL.Path)
				}
				page := recordPage{Records: []record{{ID: id, Name: "_acme-challenge", Type: "TXT", Value: testKey}}}
				data, err := json.Marshal(page)
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
			})
			if err := client.CleanUp(t.Context(), testChallenge); err == nil {
				t.Error("CleanUp accepted the record ID")
			}
		})
	}
}
