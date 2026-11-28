package auth

import (
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

type User struct {
	Name   string
	Groups []string
	Extra  map[string][]string
}

type ResourceAttributes struct {
	Group    string `json:"group"`
	Version  string `json:"version"`
	Resource string `json:"resource"`
	Verb     string `json:"verb"`
}

type requestHeaderConfig struct {
	clientCAs           *x509.CertPool
	allowedNames        []string
	usernameHeaders     []string
	groupHeaders        []string
	extraHeaderPrefixes []string
}

type Authorizer struct {
	api    *apiClient
	config atomic.Pointer[requestHeaderConfig]
}

func Load(ctx context.Context) (*Authorizer, error) {
	api, err := inClusterClient()
	if err != nil {
		return nil, err
	}
	return newAuthorizer(ctx, api)
}

func newAuthorizer(ctx context.Context, api *apiClient) (*Authorizer, error) {
	a := &Authorizer{api: api}
	if err := a.Refresh(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Authorizer) Refresh(ctx context.Context) error {
	var cm configMap
	if err := a.api.do(ctx, http.MethodGet, requestHeaderConfigPath, nil, &cm); err != nil {
		return err
	}
	config, err := parseRequestHeaderConfig(cm.Data)
	if err != nil {
		return err
	}
	a.config.Store(config)
	return nil
}

func (a *Authorizer) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := a.Refresh(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "front-proxy configuration refresh failed", "error", err)
			}
		}
	}
}

func parseRequestHeaderConfig(data map[string]string) (*requestHeaderConfig, error) {
	config := &requestHeaderConfig{clientCAs: x509.NewCertPool()}
	if !config.clientCAs.AppendCertsFromPEM([]byte(data["requestheader-client-ca-file"])) {
		return nil, errors.New("no certificates found in requestheader-client-ca-file")
	}
	for key, dst := range map[string]*[]string{
		"requestheader-allowed-names":        &config.allowedNames,
		"requestheader-username-headers":     &config.usernameHeaders,
		"requestheader-group-headers":        &config.groupHeaders,
		"requestheader-extra-headers-prefix": &config.extraHeaderPrefixes,
	} {
		// kube-apiserver publishes an unset flag as "null".
		if value := data[key]; value != "" {
			if err := json.Unmarshal([]byte(value), dst); err != nil {
				return nil, fmt.Errorf("invalid %s: expected a JSON string list or null", key)
			}
		}
		if slices.Contains(*dst, "") {
			return nil, fmt.Errorf("invalid %s: empty entry", key)
		}
	}
	if len(config.usernameHeaders) == 0 {
		return nil, errors.New("requestheader-username-headers is empty")
	}
	return config, nil
}

func (a *Authorizer) Authenticate(r *http.Request) (User, bool) {
	config := a.config.Load()
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return User{}, false
	}
	leaf := r.TLS.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, cert := range r.TLS.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         config.clientCAs,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return User{}, false
	}
	// No allowed names means that any certificate issued by the CA is trusted.
	if len(config.allowedNames) > 0 && !slices.Contains(config.allowedNames, leaf.Subject.CommonName) {
		return User{}, false
	}

	user := User{Extra: extra(r.Header, config.extraHeaderPrefixes)}
	for _, header := range config.usernameHeaders {
		if user.Name = r.Header.Get(header); user.Name != "" {
			break
		}
	}
	if user.Name == "" {
		return User{}, false
	}
	for _, header := range config.groupHeaders {
		user.Groups = append(user.Groups, r.Header.Values(header)...)
	}
	return user, true
}

func extra(header http.Header, prefixes []string) map[string][]string {
	var attrs map[string][]string
	for _, prefix := range prefixes {
		prefix = strings.ToLower(prefix)
		for name, values := range header {
			key, ok := strings.CutPrefix(strings.ToLower(name), prefix)
			if !ok {
				continue
			}
			// Like k8s.io/apiserver, keep a key that does not decode.
			if decoded, err := url.PathUnescape(key); err == nil {
				key = decoded
			}
			if attrs == nil {
				attrs = make(map[string][]string)
			}
			attrs[key] = append(attrs[key], values...)
		}
	}
	return attrs
}

func (a *Authorizer) Authorize(ctx context.Context, user User, attrs ResourceAttributes) (bool, error) {
	request := subjectAccessReview{
		APIVersion: "authorization.k8s.io/v1",
		Kind:       "SubjectAccessReview",
		Spec: subjectAccessReviewSpec{
			User:               user.Name,
			Groups:             user.Groups,
			Extra:              user.Extra,
			ResourceAttributes: attrs,
		},
	}
	var review subjectAccessReview
	if err := a.api.do(ctx, http.MethodPost, subjectAccessReviewPath, request, &review); err != nil {
		return false, err
	}
	status := review.Status
	if status.Allowed == nil {
		return false, errors.New("SubjectAccessReview response has no verdict")
	}
	if status.EvaluationError != "" {
		return false, errors.New("SubjectAccessReview evaluation error")
	}
	return *status.Allowed && !status.Denied, nil
}
