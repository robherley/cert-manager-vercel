package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	serviceAccountDir       = "/var/run/secrets/kubernetes.io/serviceaccount"
	requestHeaderConfigPath = "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication"
	subjectAccessReviewPath = "/apis/authorization.k8s.io/v1/subjectaccessreviews"
	apiTimeout              = 10 * time.Second
	maxResponseBytes        = 4 << 20
)

type apiClient struct {
	baseURL   string
	tokenFile string
	http      *http.Client
}

type configMap struct {
	Data map[string]string `json:"data"`
}

type subjectAccessReview struct {
	APIVersion string                    `json:"apiVersion"`
	Kind       string                    `json:"kind"`
	Spec       subjectAccessReviewSpec   `json:"spec"`
	Status     subjectAccessReviewStatus `json:"status,omitzero"`
}

type subjectAccessReviewSpec struct {
	User               string              `json:"user"`
	Groups             []string            `json:"groups,omitempty"`
	Extra              map[string][]string `json:"extra,omitempty"`
	ResourceAttributes ResourceAttributes  `json:"resourceAttributes"`
}

type subjectAccessReviewStatus struct {
	Allowed         *bool  `json:"allowed"`
	Denied          bool   `json:"denied"`
	EvaluationError string `json:"evaluationError"`
}

func inClusterClient() (*apiClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set")
	}
	caFile := filepath.Join(serviceAccountDir, "ca.crt")
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no certificates found in %s", caFile)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	// An egress proxy configured for the Vercel API must not see in-cluster traffic.
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &apiClient{
		baseURL:   "https://" + net.JoinHostPort(host, port),
		tokenFile: filepath.Join(serviceAccountDir, "token"),
		http: &http.Client{
			Transport: transport,
			Timeout:   apiTimeout,
			// Never forward the service account token on redirects.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *apiClient) do(ctx context.Context, method, path string, body, result any) error {
	// The projected service account token is rotated during the process lifetime.
	token, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return err
	}
	if token = bytes.TrimSpace(token); len(token) == 0 {
		return errors.New("service account token is empty")
	}

	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.New("encode Kubernetes API request failed")
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return errors.New("build Kubernetes API request failed")
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("Kubernetes API request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Kubernetes API %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("read Kubernetes API response failed")
	}
	if len(data) > maxResponseBytes {
		return errors.New("Kubernetes API response exceeds size limit")
	}
	if err := json.Unmarshal(data, result); err != nil {
		return errors.New("decode Kubernetes API response failed")
	}
	return nil
}
