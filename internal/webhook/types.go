package webhook

import "encoding/json/jsontext"

const (
	groupName         = "vercel.cert-manager.reb.gg"
	solverName        = "vercel"
	version           = "v1alpha1"
	payloadGroup      = "webhook.acme.cert-manager.io"
	payloadAPIVersion = payloadGroup + "/" + version
	payloadKind       = "ChallengePayload"
	actionPresent     = "Present"
	actionCleanUp     = "CleanUp"
)

type challengePayload struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *challengeRequest  `json:"request,omitempty"`
	Response   *challengeResponse `json:"response,omitempty"`
}

type challengeRequest struct {
	UID          string         `json:"uid"`
	Action       string         `json:"action"`
	Type         string         `json:"type"`
	Key          string         `json:"key"`
	ResolvedZone string         `json:"resolvedZone"`
	ResolvedFQDN string         `json:"resolvedFQDN"`
	Config       jsontext.Value `json:"config,omitzero"`
}

type challengeResponse struct {
	UID     string  `json:"uid"`
	Success bool    `json:"success"`
	Result  *status `json:"status,omitempty"`
}

type status struct {
	Message string `json:"message"`
}

type groupVersion struct {
	GroupVersion string `json:"groupVersion"`
	Version      string `json:"version"`
}

type apiGroup struct {
	APIVersion       string         `json:"apiVersion"`
	Kind             string         `json:"kind"`
	Name             string         `json:"name"`
	Versions         []groupVersion `json:"versions"`
	PreferredVersion groupVersion   `json:"preferredVersion"`
}

type apiGroupList struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Groups     []apiGroup `json:"groups"`
}

type apiResource struct {
	Name         string   `json:"name"`
	SingularName string   `json:"singularName"`
	Namespaced   bool     `json:"namespaced"`
	Kind         string   `json:"kind"`
	Group        string   `json:"group"`
	Version      string   `json:"version"`
	Verbs        []string `json:"verbs"`
}

type apiResourceList struct {
	APIVersion   string        `json:"apiVersion"`
	Kind         string        `json:"kind"`
	GroupVersion string        `json:"groupVersion"`
	Resources    []apiResource `json:"resources"`
}
