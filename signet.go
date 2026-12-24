// Package signet is the Signet Sentry server SDK for Go: assess a session, read and search sessions, run workflows, ID verifications and
// photo proofs, and verify webhooks.
// Keep your secret key (sk_live_...) on the server; never send it to a browser.
//
//	client, err := signet.New(os.Getenv("SIGNET_SECRET_KEY"))
//	v, err := client.Assess(ctx, signet.AssessInput{SessionID: r.FormValue("signet_session_id"), Event: "checkout", IP: ip, UserAgent: r.UserAgent()})
//	if v["decision"] == "deny" { ... }
package signet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Version is this package's version, sent in the User-Agent header.
const Version = "2.1.0"

// Client calls the Signet API with a secret key. It is safe for concurrent use.
type Client struct {
	secretKey  string
	baseURL    string
	profile    string
	timeout    time.Duration
	maxRetries int
	retryDelay time.Duration
	http       *http.Client
}

// Option changes a Client made by New.
type Option func(*Client)

// WithBaseURL sends calls to another address than https://signetsentry.com.
func WithBaseURL(baseURL string) Option {
	return func(c *Client) { c.baseURL = strings.TrimRight(baseURL, "/") }
}

// WithProfile names the scoring profile Assess uses when its input names none.
func WithProfile(profile string) Option { return func(c *Client) { c.profile = profile } }

// WithTimeout is how long one try may take (8 seconds by default).
func WithTimeout(d time.Duration) Option { return func(c *Client) { c.timeout = d } }

// WithMaxRetries is how many times a call is tried again when that is safe (2 by default; 0 for never).
func WithMaxRetries(n int) Option { return func(c *Client) { c.maxRetries = n } }

// WithRetryDelay is the first wait before a call is tried again (500 ms by default); it doubles each time.
func WithRetryDelay(d time.Duration) Option { return func(c *Client) { c.retryDelay = d } }

// WithHTTPClient sends calls through your own *http.Client (a proxy, a transport of yours).
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.http = h } }

// New makes a Client for a secret key (sk_live_... or sk_test_...).
func New(secretKey string, options ...Option) (*Client, error) {
	if secretKey == "" {
		return nil, errors.New("signet: secretKey is required (sk_live_... or sk_test_...)")
	}
	c := &Client{secretKey: secretKey, baseURL: "https://signetsentry.com", timeout: 8 * time.Second, maxRetries: 2,
		retryDelay: 500 * time.Millisecond, http: http.DefaultClient}
	for _, option := range options {
		option(c)
	}
	return c, nil
}

// Ptr returns a pointer to v, for the optional fields that take one (AssessInput.Amount, SessionFilters.Test).
func Ptr[T any](v T) *T { return &v }

// Error is an answer from the API that is not a success, or a call that got no answer (Status 0, Code "timeout" or "network_error").
type Error struct {
	// Status is the HTTP status, 0 when no answer came.
	Status int
	// Code is the API's stable error code, such as session_not_found or quota_exceeded.
	Code string
	// Message says what went wrong, in words.
	Message string
	// RequestID is the request's id (X-Request-Id): quote it when you write to support.
	RequestID string
	// Param is the request field the error is about, when there is one.
	Param string
	// Retryable says whether sending the same request again later can succeed. A 402 (quota_exceeded, spend_cap_reached) never is:
	// it waits on a plan or the monthly reset, not on time.
	Retryable bool

	retryAfter int // seconds from a Retry-After header, -1 when there was none
}

func (e *Error) Error() string {
	if e.Status == 0 {
		return "signet: " + e.Code + ": " + e.Message
	}
	return "signet: " + strconv.Itoa(e.Status) + " " + e.Code + ": " + e.Message
}

func newError(status int, code, message, requestID, param string) *Error {
	retryable := status == 0 || status == 429 || status >= 500 || (status == 409 && code == "idempotency_in_progress")
	return &Error{Status: status, Code: code, Message: message, RequestID: requestID, Param: param, Retryable: retryable, retryAfter: -1}
}

// AssessInput is what Assess sends. SessionID is required; the rest is optional. Pass the end user's IP and UserAgent as your server
// saw them, so Signet can check the session is being used by the browser that created it.
type AssessInput struct {
	SessionID     string
	Event         string // checkout, login, signup, password_reset, details_change, pageview or other
	Profile       string // a scoring profile; the client's WithProfile, then your account's default, when empty
	Amount        *float64
	Currency      string
	Email         string
	UserID        string
	PaymentHash   string
	IP            string
	UserAgent     string
	TransactionID string
	ReceiptID     string
	// Extra holds fields this package does not name yet, sent as they are under the API's names.
	Extra map[string]any
}

// Assess asks for a verdict on a session (POST /v1/sessions/{sessionId}) and keeps the answer for Session. With an Email and no UserID,
// the answer's user_id is the one derived from the email. The answer holds decision ("allow", "review" or "deny"), risk_score,
// reasons, visitor_id and more, as the API reference lists them. It uses one assessment.
func (c *Client) Assess(ctx context.Context, in AssessInput) (map[string]any, error) {
	if in.SessionID == "" {
		return nil, errors.New("signet: SessionID is required")
	}
	body := map[string]any{}
	for k, v := range in.Extra {
		body[k] = v
	}
	for k, v := range map[string]string{"event": in.Event, "profile": in.Profile, "currency": in.Currency,
		"email": in.Email, "user_id": in.UserID, "payment_hash": in.PaymentHash, "ip": in.IP, "user_agent": in.UserAgent,
		"transaction_id": in.TransactionID, "receipt_id": in.ReceiptID} {
		if v != "" {
			body[k] = v
		}
	}
	if in.Amount != nil {
		body["amount"] = *in.Amount
	}
	if _, ok := body["profile"]; !ok && c.profile != "" {
		body["profile"] = c.profile
	}
	return c.object(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(in.SessionID), body)
}

// Checked is what Check answers.
type Checked struct {
	// Decision is what to do: "allow", "review" or "deny". It is "allow" when nothing was checked.
	Decision string
	// Answer is the assessment, as Assess gives it; nil when nothing was checked.
	Answer map[string]any
	// Err says why nothing was checked: the request had no session ID, or no answer came. Check has written it to the log.
	Err error
}

// Check is the whole server step in one call, for the request a handler is answering. The session ID (Signet.send's header, else the
// form's signet_session_id), the IP and the User-Agent are read from r; a SessionID, IP or UserAgent in the input is used instead (a
// session ID in a JSON body, the visitor's address behind a proxy). It waits 5 seconds at most and always gives a Decision: with no
// session ID or no answer that is "allow", with the reason in Err and in the standard log.
func (c *Client) Check(r *http.Request, in AssessInput) Checked {
	if in.SessionID == "" {
		in.SessionID = r.Header.Get("X-Signet-Session")
	}
	if in.SessionID == "" {
		in.SessionID = r.FormValue("signet_session_id")
	}
	if in.IP == "" {
		in.IP, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	if in.UserAgent == "" {
		in.UserAgent = r.UserAgent()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	quick := *c
	quick.timeout = min(c.timeout, 3*time.Second)
	answer, err := quick.Assess(ctx, in)
	if err == nil {
		if decision, ok := answer["decision"].(string); ok {
			return Checked{Decision: decision, Answer: answer}
		}
		err = errors.New("signet: the answer had no decision")
	}
	log.Printf("Signet: not checked, so the decision is \"allow\": %v", err)
	return Checked{Decision: "allow", Err: err}
}

// Session reads a session's last assessment, as Assess answered it, without scoring it again: it uses no allowance
// (GET /v1/sessions/{sessionId}). A session that was never assessed is a 404 not_assessed.
func (c *Client) Session(ctx context.Context, sessionID string) (map[string]any, error) {
	if sessionID == "" {
		return nil, errors.New("signet: sessionID is required")
	}
	return c.object(ctx, http.MethodGet, "/v1/sessions/"+url.PathEscape(sessionID), nil)
}

// UpdateSession adds what you learned to a session (PATCH /v1/sessions/{sessionId}). changes, under the API's names: user_id and tags
// (nil clears either), suspect (true or false, counted as feedback). What is left out stays as it is. The answer is the session as
// SearchSessions lists it.
func (c *Client) UpdateSession(ctx context.Context, sessionID string, changes map[string]any) (map[string]any, error) {
	if sessionID == "" || len(changes) == 0 {
		return nil, errors.New("signet: sessionID and at least one change are required")
	}
	return c.object(ctx, http.MethodPatch, "/v1/sessions/"+url.PathEscape(sessionID), changes)
}

// SetDeviceFlags sets the two flags Apple keeps for the iPhone of a session (POST /v1/sessions/{sessionId}/device-flags). A nil flag
// stays as it is (Ptr makes one). It needs your Apple key in the dashboard and a live secret key. The answer holds session_id and
// device_flags.
func (c *Client) SetDeviceFlags(ctx context.Context, sessionID string, first, second *bool) (map[string]any, error) {
	if sessionID == "" || (first == nil && second == nil) {
		return nil, errors.New("signet: sessionID and first or second are required")
	}
	body := map[string]any{}
	if first != nil {
		body["first"] = *first
	}
	if second != nil {
		body["second"] = *second
	}
	return c.object(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(sessionID)+"/device-flags", body)
}

// SplitSessions says that two sessions with one visitor ID are two devices (POST /v1/sessions/{sessionId}/split). The device the ID was
// made for keeps it; the other device's sessions move to a new ID and visitor.split is sent. The answer holds old, new and session_ids.
// It needs a live secret key.
func (c *Client) SplitSessions(ctx context.Context, sessionID, otherSessionID string) (map[string]any, error) {
	if sessionID == "" || otherSessionID == "" {
		return nil, errors.New("signet: sessionID and otherSessionID are required")
	}
	return c.object(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(sessionID)+"/split", map[string]any{"other_session_id": otherSessionID})
}

// UndoSplit takes a split back (DELETE /v1/sessions/{sessionId}/split): sessionID is a session that has the new ID. Both IDs stay and
// count together.
func (c *Client) UndoSplit(ctx context.Context, sessionID string) (map[string]any, error) {
	if sessionID == "" {
		return nil, errors.New("signet: sessionID is required")
	}
	return c.object(ctx, http.MethodDelete, "/v1/sessions/"+url.PathEscape(sessionID)+"/split", nil)
}

// SessionFilters narrow SearchSessions. Every field is optional; an empty one is not sent.
type SessionFilters struct {
	VisitorID    string
	UserID       string
	IP           string // an address, or a range such as 203.0.113.0/24
	ASN          string // 13335 or AS13335
	Country      string // ISO 3166-1 alpha-2
	Platform     string // web, ios, android or react_native
	AppID        string
	Origin       string // https://shop.example.com
	Decision     string // allow, review or deny
	MinRiskScore int    // 0 to 100
	ReasonCode   string
	From         time.Time // sessions that began at or after this time
	To           time.Time // sessions that began before this time
	Test         *bool     // true: only the sandbox's sessions; false: only live ones
	Limit        int       // 1 to 100, 25 by default
	// StartingAfter is the session_id of the last session you have: the page after it.
	StartingAfter string
	// Extra holds the smart signal filters by key ("vpn": "true", "bot": "ai_agent") and any filter this package does not name yet.
	Extra map[string]string
}

// SessionPage is one page of SearchSessions, newest first. While HasMore is true, send the last session_id as StartingAfter, with the
// same filters, for the next page.
type SessionPage struct {
	Data    []map[string]any `json:"data"`
	HasMore bool             `json:"has_more"`
	Test    bool             `json:"test"`
}

// SearchSessions lists your account's sessions, newest first, inside your retention period (GET /v1/sessions). It uses no credits.
func (c *Client) SearchSessions(ctx context.Context, f SessionFilters) (*SessionPage, error) {
	q := url.Values{}
	for k, v := range f.Extra {
		q.Set(k, v)
	}
	for k, v := range map[string]string{"visitor_id": f.VisitorID, "user_id": f.UserID, "ip": f.IP, "asn": f.ASN,
		"country": f.Country, "platform": f.Platform, "app_id": f.AppID, "origin": f.Origin, "decision": f.Decision,
		"reason_code": f.ReasonCode, "starting_after": f.StartingAfter} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if f.MinRiskScore != 0 {
		q.Set("min_risk_score", strconv.Itoa(f.MinRiskScore))
	}
	if f.Limit != 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	if !f.From.IsZero() {
		q.Set("from", f.From.UTC().Format(time.RFC3339Nano))
	}
	if !f.To.IsZero() {
		q.Set("to", f.To.UTC().Format(time.RFC3339Nano))
	}
	if f.Test != nil {
		q.Set("test", strconv.FormatBool(*f.Test))
	}
	path := "/v1/sessions"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	page := &SessionPage{}
	if err := c.send(ctx, http.MethodGet, path, nil, page); err != nil {
		return nil, err
	}
	return page, nil
}

// StartWorkflow starts a run of a published workflow (POST /v1/workflows/{workflowId}/runs): send the customer to the answer's url, or
// give its client_token to your page. input, under the API's names (all optional, nil for none): reference, user_id, session_id, email,
// phone, name, url, campaign, amount, currency, locale, return_url. draft true (with a test key) runs the workflow's draft instead of its
// live version.
func (c *Client) StartWorkflow(ctx context.Context, workflowID string, input map[string]any) (map[string]any, error) {
	if workflowID == "" {
		return nil, errors.New("signet: workflowID is required")
	}
	body := map[string]any{}
	for k, v := range input {
		body[k] = v
	}
	path := "/v1/workflows/" + url.PathEscape(workflowID) + "/runs"
	if body["draft"] == true {
		path += "?draft=true"
	}
	delete(body, "draft")
	return c.object(ctx, http.MethodPost, path, body)
}

// WorkflowRun reads one run of a workflow (GET /v1/workflows/{workflowId}/runs/{runId}): status, decision, risk_score, reason_codes, steps
// and inputs.
func (c *Client) WorkflowRun(ctx context.Context, workflowID, runID string) (map[string]any, error) {
	if workflowID == "" || runID == "" {
		return nil, errors.New("signet: workflowID and runID are required")
	}
	return c.object(ctx, http.MethodGet, "/v1/workflows/"+url.PathEscape(workflowID)+"/runs/"+url.PathEscape(runID), nil)
}

// CreateVerification makes an ID verification link (POST /v1/verifications): send the customer to the answer's url. input, under the
// API's names: assurance_level or checks, reference, return_url, document_type, min_age, session_id, expected, customer_id, scenario
// (test keys), and any other field the API reference lists.
func (c *Client) CreateVerification(ctx context.Context, input map[string]any) (map[string]any, error) {
	if input == nil {
		input = map[string]any{}
	}
	return c.object(ctx, http.MethodPost, "/v1/verifications", input)
}

// Verification reads an ID verification (GET /v1/verifications/{id}): status, decision, reason codes. Read it when the customer returns
// or on verification.completed.
func (c *Client) Verification(ctx context.Context, verificationID string) (map[string]any, error) {
	if verificationID == "" {
		return nil, errors.New("signet: verificationID is required")
	}
	return c.object(ctx, http.MethodGet, "/v1/verifications/"+url.PathEscape(verificationID), nil)
}

// CreatePhotoProof asks for live photos of an item (POST /v1/photo-proofs): send the customer to the answer's url. input, under the
// API's names: reference, customer, prompt, shots (1 to 6), return_url, scenario (test keys).
func (c *Client) CreatePhotoProof(ctx context.Context, input map[string]any) (map[string]any, error) {
	if input == nil {
		input = map[string]any{}
	}
	return c.object(ctx, http.MethodPost, "/v1/photo-proofs", input)
}

// PhotoProof reads a photo proof (GET /v1/photo-proofs/{id}): status, verdict ("genuine", "review" or "suspect"), risk_score, reasons
// and each photo's finding.
func (c *Client) PhotoProof(ctx context.Context, proofID string) (map[string]any, error) {
	if proofID == "" {
		return nil, errors.New("signet: proofID is required")
	}
	return c.object(ctx, http.MethodGet, "/v1/photo-proofs/"+url.PathEscape(proofID), nil)
}

// Request makes any other call of the API, with the same retries, time limit, Idempotency-Key and errors as the methods above:
// c.Request(ctx, http.MethodGet, "/v1/usage", nil). path begins with /v1/, with each value in it escaped by url.PathEscape. body is sent
// as JSON, nil for none. The answer must be a JSON object: a file (a PDF, a photo, CSV) is not read.
func (c *Client) Request(ctx context.Context, method, path string, body any) (map[string]any, error) {
	if !strings.HasPrefix(path, "/v1/") {
		return nil, errors.New("signet: path must begin with /v1/")
	}
	return c.object(ctx, strings.ToUpper(method), path, body)
}

// object makes a call and gives its answer. The answer is read after the call: Go leaves the order open in "return answer, send(&answer)".
func (c *Client) object(ctx context.Context, method, path string, body any) (map[string]any, error) {
	var answer map[string]any
	err := c.send(ctx, method, path, body, &answer)
	return answer, err
}

// send makes one call, tried again (WithMaxRetries times, 2 by default) when that is safe: no answer, a 5xx, a 429 that says when to
// come back (Retry-After, up to 30 seconds), or the 409 idempotency_in_progress of a first try still running. Never another 4xx. A
// POST carries an Idempotency-Key, the same on each try, so a call that reached the server is not done twice.
func (c *Client) send(ctx context.Context, method, path string, body any, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("signet: the request could not be written as JSON: %w", err)
		}
	}
	key := ""
	if method == http.MethodPost {
		key = newIdempotencyKey()
	}
	for attempt := 0; ; attempt++ {
		err := c.once(ctx, method, path, payload, key, out)
		var e *Error
		if err == nil || attempt >= c.maxRetries || ctx.Err() != nil || !errors.As(err, &e) {
			return err
		}
		wait, ok := retryWait(e, attempt, c.retryDelay)
		if !ok {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}

func (c *Client) once(ctx context.Context, method, path string, payload []byte, key string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("signet: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.secretKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "signet-go/"+Version)
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return unreached(ctx, err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		return unreached(ctx, err)
	}
	requestID := res.Header.Get("X-Request-Id")
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var j map[string]any
		_ = json.Unmarshal(text, &j)
		field := func(name string) string { s, _ := j[name].(string); return s }
		code, message := field("error"), field("message")
		if code == "" {
			code = "http_" + strconv.Itoa(res.StatusCode)
		}
		if message == "" {
			message = string(text)
		}
		if message == "" {
			message = http.StatusText(res.StatusCode)
		}
		if id := field("request_id"); id != "" {
			requestID = id
		}
		e := newError(res.StatusCode, code, message, requestID, field("param"))
		if after := strings.TrimSpace(res.Header.Get("Retry-After")); digits.MatchString(after) {
			if n, err := strconv.Atoi(after); err == nil {
				e.retryAfter = n
			}
		}
		return e
	}
	if len(text) == 0 {
		return nil
	}
	if err := json.Unmarshal(text, out); err != nil {
		return newError(res.StatusCode, "invalid_response", "The answer was not JSON.", requestID, "")
	}
	return nil
}

var digits = regexp.MustCompile(`^[0-9]+$`)

// unreached is the Error for a call that got no answer: a timeout or a network error.
func unreached(ctx context.Context, err error) *Error {
	var ne net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return newError(0, "timeout", err.Error(), "", "")
	}
	return newError(0, "network_error", err.Error(), "", "")
}

// retryWait is how long to wait before trying a failed call again, and false when it must not be tried again.
func retryWait(e *Error, attempt int, delay time.Duration) (time.Duration, bool) {
	backoff := time.Duration(float64(delay) * float64(int64(1)<<attempt) * (0.5 + mathrand.Float64()/2))
	switch {
	case e.Status == 0 || e.Status >= 500:
		return backoff, true
	case e.Status == 409 && e.Code == "idempotency_in_progress":
		return max(backoff, 2*delay), true
	case e.Status == 429 && e.retryAfter >= 0 && e.retryAfter <= 30:
		return max(backoff, time.Duration(e.retryAfter)*time.Second), true
	}
	return 0, false
}

// newIdempotencyKey is a random UUID (version 4).
func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
