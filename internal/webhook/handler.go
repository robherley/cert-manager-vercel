package webhook

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"

	"github.com/robherley/cert-manager-vercel/internal/auth"
)

const maxPayloadBytes = 64 << 10

var solverAccess = auth.ResourceAttributes{
	Group:    groupName,
	Version:  version,
	Resource: solverName,
	Verb:     "create",
}

var (
	discoveryVersion = groupVersion{GroupVersion: groupName + "/" + version, Version: version}
	discoveryGroup   = apiGroup{
		APIVersion:       "v1",
		Kind:             "APIGroup",
		Name:             groupName,
		Versions:         []groupVersion{discoveryVersion},
		PreferredVersion: discoveryVersion,
	}
	discoveryGroups = apiGroupList{
		APIVersion: "v1",
		Kind:       "APIGroupList",
		Groups:     []apiGroup{discoveryGroup},
	}
	discoveryResources = apiResourceList{
		APIVersion:   "v1",
		Kind:         "APIResourceList",
		GroupVersion: discoveryVersion.GroupVersion,
		Resources: []apiResource{{
			Name:         solverName,
			SingularName: payloadKind,
			Kind:         payloadKind,
			Group:        payloadGroup,
			Version:      version,
			Verbs:        []string{solverAccess.Verb},
		}},
	}
)

type Challenge struct {
	ResolvedZone string
	ResolvedFQDN string
	Key          string
}

type Solver interface {
	Present(ctx context.Context, ch Challenge) error
	CleanUp(ctx context.Context, ch Challenge) error
}

type Authorizer interface {
	Authenticate(r *http.Request) (auth.User, bool)
	Authorize(ctx context.Context, user auth.User, attrs auth.ResourceAttributes) (bool, error)
}

type handler struct {
	authorizer Authorizer
	solver     Solver
}

func New(authorizer Authorizer, solver Solver) http.Handler {
	h := &handler{authorizer: authorizer, solver: solver}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	mux.Handle("GET /apis", h.authenticated(discovery(discoveryGroups)))
	mux.Handle("GET /apis/vercel.cert-manager.reb.gg", h.authenticated(discovery(discoveryGroup)))
	mux.Handle("GET /apis/vercel.cert-manager.reb.gg/v1alpha1", h.authenticated(discovery(discoveryResources)))
	mux.Handle("POST /apis/vercel.cert-manager.reb.gg/v1alpha1/vercel", h.authorized(h.challenge))
	return mux
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func discovery(document any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, document)
	}
}

func (h *handler) authenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := h.authorizer.Authenticate(r); !ok {
			http.Error(w, "request not authorized", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (h *handler) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := h.authorizer.Authenticate(r)
		if !ok {
			http.Error(w, "request not authorized", http.StatusForbidden)
			return
		}
		allowed, err := h.authorizer.Authorize(r.Context(), user, solverAccess)
		if err != nil {
			slog.ErrorContext(r.Context(), "authorization failed", "user", user.Name, "error", err)
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			http.Error(w, "request not authorized", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (h *handler) challenge(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var payload challengePayload
	err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, maxPayloadBytes), &payload)
	// cert-manager's webhook client encodes the payload with a scheme that does
	// not register webhook.acme.cert-manager.io, so requests arrive without
	// apiVersion and kind. Accept them empty and reject only a mismatch.
	wrongType := (payload.APIVersion != "" && payload.APIVersion != payloadAPIVersion) ||
		(payload.Kind != "" && payload.Kind != payloadKind)
	if err != nil || wrongType || payload.Request == nil {
		http.Error(w, "invalid "+payloadKind, http.StatusBadRequest)
		return
	}

	req := payload.Request
	log := slog.With("uid", req.UID, "action", req.Action, "zone", req.ResolvedZone, "fqdn", req.ResolvedFQDN)
	resp := &challengeResponse{UID: req.UID, Success: true}
	// cert-manager reads solver failures from the payload, not the HTTP status.
	if err := h.solve(ctx, req); err != nil {
		log.ErrorContext(ctx, "challenge failed", "error", err)
		resp.Success = false
		resp.Result = &status{Message: err.Error()}
	} else {
		log.InfoContext(ctx, "challenge solved")
	}
	writeJSON(w, http.StatusOK, challengePayload{
		APIVersion: payloadAPIVersion,
		Kind:       payloadKind,
		Response:   resp,
	})
}

func (h *handler) solve(ctx context.Context, req *challengeRequest) error {
	if req.Type != "dns-01" || req.Key == "" || req.ResolvedZone == "" || req.ResolvedFQDN == "" {
		return errors.New("invalid DNS-01 challenge")
	}
	if !emptyConfig(req.Config) {
		return errors.New("solver config must be empty; credentials are configured on the deployment")
	}
	ch := Challenge{ResolvedZone: req.ResolvedZone, ResolvedFQDN: req.ResolvedFQDN, Key: req.Key}
	switch req.Action {
	case actionPresent:
		return h.solver.Present(ctx, ch)
	case actionCleanUp:
		return h.solver.CleanUp(ctx, ch)
	default:
		return errors.New("unsupported challenge action")
	}
}

func emptyConfig(config jsontext.Value) bool {
	if len(config) == 0 {
		return true
	}
	var fields map[string]jsontext.Value
	return json.Unmarshal(config, &fields) == nil && len(fields) == 0
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.MarshalWrite(w, value)
}
