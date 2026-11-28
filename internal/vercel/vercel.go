package vercel

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/robherley/cert-manager-vercel/internal/webhook"
)

const (
	defaultBaseURL   = "https://api.vercel.com"
	userAgent        = "cert-manager-vercel"
	solveTimeout     = 30 * time.Second
	requestTimeout   = 15 * time.Second
	maxResponseBytes = 8 << 20
)

type Client struct {
	baseURL string
	token   string
	teamID  string
	http    *http.Client
}

func NewClient(token, teamID string) *Client {
	return &Client{
		baseURL: defaultBaseURL,
		token:   token,
		teamID:  teamID,
		http: &http.Client{
			Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type record struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type recordPage struct {
	Records    []record `json:"records"`
	Pagination struct {
		Next *int64 `json:"next"`
	} `json:"pagination"`
}

// apiError never carries Vercel's free-form error message, which is untrusted
// and would end up in logs and Challenge resources.
type apiError struct {
	method string
	status int
	code   string
}

func (e *apiError) Error() string {
	msg := fmt.Sprintf("Vercel DNS %s request returned HTTP %d", e.method, e.status)
	if e.code != "" {
		msg += " (" + e.code + ")"
	}
	return msg
}

func (c *Client) Present(ctx context.Context, ch webhook.Challenge) error {
	zone, name, err := recordName(ch)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, solveTimeout)
	defer cancel()

	for rec, err := range c.records(ctx, zone) {
		if err != nil {
			return err
		}
		if rec.solves(name, ch.Key) {
			return nil
		}
	}
	body := record{Name: name, Type: "TXT", Value: ch.Key}
	return c.do(ctx, http.MethodPost, "/v2"+recordsPath(zone), nil, body, nil)
}

func (c *Client) CleanUp(ctx context.Context, ch webhook.Challenge) error {
	zone, name, err := recordName(ch)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, solveTimeout)
	defer cancel()

	// Collect all matches before deleting any, so that the deletions cannot
	// interfere with pagination.
	var ids []string
	for rec, err := range c.records(ctx, zone) {
		if err != nil {
			return err
		}
		if !rec.solves(name, ch.Key) {
			continue
		}
		if !validRecordID(rec.ID) {
			return errors.New("Vercel DNS list response has an invalid record ID")
		}
		ids = append(ids, rec.ID)
	}
	for _, id := range ids {
		err := c.do(ctx, http.MethodDelete, "/v2"+recordsPath(zone)+"/"+url.PathEscape(id), nil, nil, nil)
		// The record may already be gone, or was listed on two pages.
		if apiErr, ok := errors.AsType[*apiError](err); ok && apiErr.status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r record) solves(name, key string) bool {
	return r.Type == "TXT" && strings.EqualFold(r.Name, name) && r.Value == key
}

func recordName(ch webhook.Challenge) (zone, name string, err error) {
	zone = strings.TrimSuffix(ch.ResolvedZone, ".")
	fqdn := strings.TrimSuffix(ch.ResolvedFQDN, ".")
	if !validDNSName(zone, false) || !validDNSName(fqdn, true) {
		return "", "", errors.New("invalid DNS zone or challenge name")
	}
	zone, fqdn = strings.ToLower(zone), strings.ToLower(fqdn)
	if fqdn == zone {
		return zone, "", nil
	}
	name, ok := strings.CutSuffix(fqdn, "."+zone)
	if !ok {
		return "", "", errors.New("DNS challenge name is outside the zone")
	}
	return zone, name, nil
}

// validDNSName checks ASCII labels before they are used in API paths.
// DNS-01 challenge names may use underscores, unlike domain zone names.
func validDNSName(name string, allowUnderscore bool) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !asciiAlnum(c) && c != '-' && !(allowUnderscore && c == '_') {
				return false
			}
		}
	}
	return true
}

func validRecordID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	for _, c := range id {
		if !asciiAlnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// validErrorCode accepts only short snake_case codes such as "forbidden".
func validErrorCode(code string) bool {
	return code != "" && len(code) <= 64 && !strings.ContainsFunc(code, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_'
	})
}

func asciiAlnum(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func recordsPath(zone string) string {
	return "/domains/" + url.PathEscape(zone) + "/records"
}

func (c *Client) records(ctx context.Context, zone string) iter.Seq2[record, error] {
	return func(yield func(record, error) bool) {
		query := make(url.Values)
		seenCursors := make(map[int64]bool)
		for {
			var page recordPage
			if err := c.do(ctx, http.MethodGet, "/v5"+recordsPath(zone), query, nil, &page); err != nil {
				yield(record{}, err)
				return
			}
			if page.Records == nil {
				yield(record{}, errors.New("Vercel DNS list response lacks records"))
				return
			}
			for _, rec := range page.Records {
				if !yield(rec, nil) {
					return
				}
			}
			if page.Pagination.Next == nil {
				return
			}
			cursor := *page.Pagination.Next
			if seenCursors[cursor] {
				yield(record{}, errors.New("Vercel DNS list returned a repeated pagination cursor"))
				return
			}
			seenCursors[cursor] = true
			query.Set("until", strconv.FormatInt(cursor, 10))
		}
	}
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, result any) error {
	params := make(url.Values)
	maps.Copy(params, query)
	if c.teamID != "" {
		params.Set("teamId", c.teamID)
	}
	endpoint := c.baseURL + path
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.New("could not encode Vercel DNS request")
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return errors.New("could not construct Vercel DNS request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("Vercel DNS %s request failed: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &apiError{method: method, status: resp.StatusCode}
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.UnmarshalRead(io.LimitReader(resp.Body, maxResponseBytes), &body) == nil && validErrorCode(body.Error.Code) {
			apiErr.code = body.Error.Code
		}
		return apiErr
	}
	if result == nil {
		return nil
	}
	// Read one extra byte to distinguish a complete response at the limit
	// from an oversized response whose prefix happens to contain valid JSON.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("could not read Vercel DNS response")
	}
	if len(data) > maxResponseBytes {
		return errors.New("Vercel DNS response exceeds size limit")
	}
	if err := json.Unmarshal(data, result); err != nil {
		return errors.New("could not decode Vercel DNS response")
	}
	return nil
}
