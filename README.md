# signet-go

The Signet server SDK for Go 1.22+: assess a session, read and search sessions, run workflows, ID verifications and photo proofs, and
verify webhooks. Standard library only.
Keep your secret key (`sk_live_...`) on the server.

```sh
go get github.com/Signet-Sentry/signet-go/v2
```

```go
import signet "github.com/Signet-Sentry/signet-go/v2"

client, err := signet.New(os.Getenv("SIGNET_SECRET_KEY"))

// A decision, for the request a handler is answering (new in 2.1.0). There always is one: see below.
if client.Check(r, signet.AssessInput{Event: "checkout", Email: r.FormValue("email")}).Decision == "deny" {
	http.Error(w, "We could not complete this request.", http.StatusForbidden)
	return
}

// The last assessment again, without scoring it: no allowance used.
s, err := client.Session(ctx, sessionID)

// Your sessions, newest first. While page.HasMore, send the last session_id as StartingAfter for the next page.
page, err := client.SearchSessions(ctx, signet.SessionFilters{UserID: user.ID, Decision: "deny", Extra: map[string]string{"vpn": "true"}})

// Add what you learned, or set an iPhone's two flags.
_, err = client.UpdateSession(ctx, sessionID, map[string]any{"tags": map[string]any{"plan": "pro"}})
_, err = client.SetDeviceFlags(ctx, sessionID, signet.Ptr(true), nil)

// Two devices under one visitor ID; client.UndoSplit(ctx, sessionID) takes it back.
split, err := client.SplitSessions(ctx, sessionID, otherSessionID)

// A workflow (new in 2.1.0): start a run and send the customer to run["url"]. The names are the API's.
run, err := client.StartWorkflow(ctx, "wf_...", map[string]any{"reference": "order-1001", "return_url": "https://shop.example/done"})
// Keep run["id"] with the order. When they are back, or on the workflow.completed webhook:
result, err := client.WorkflowRun(ctx, "wf_...", run["id"].(string)) // result["decision"]: "allow", "review" or "deny"

// ID verification and Photo Proof (new in 2.1.0): send the customer to the answer's url, then read it by its id.
idCheck, err := client.CreateVerification(ctx, map[string]any{"assurance_level": 2}) // client.Verification(ctx, id)
proof, err := client.CreatePhotoProof(ctx, map[string]any{"reference": "order-1001"}) // client.PhotoProof(ctx, id)

// A webhook: check the X-Signet-Signature header against the raw body before you parse it.
body, _ := io.ReadAll(r.Body)
if !signet.VerifyWebhook(body, r.Header.Get("X-Signet-Signature"), os.Getenv("SIGNET_WEBHOOK_SECRET")) {
	w.WriteHeader(http.StatusBadRequest)
	return
}
```

`Check` reads the session ID, IP and User-Agent from the request and waits 5 seconds at most. With no session ID or no answer, `Decision` is
`"allow"`, `Err` says why and the standard log gets a line. A session ID from a JSON body goes in as `SessionID`, and behind a proxy the visitor's
address as `IP`. `Assess(ctx, AssessInput{...})` asks the same and returns the error.

Answers are the API's JSON (`map[string]any`, and `*SessionPage` for a search) with the names the
[API reference](https://signetsentry.com/docs) lists. Errors are `*signet.Error` with `Status`, `Code`, `Message`, `RequestID`, `Param`
and `Retryable` (`Status` 0 and `Code` `timeout` or `network_error` when the API was not reached). A call is tried again, twice by
default, when that is safe: no answer, a 5xx, or a 429 with `Retry-After`. Never another 4xx. Every POST carries an `Idempotency-Key`,
the same on each try. Change this with `WithMaxRetries` and `WithRetryDelay`; `WithBaseURL`, `WithProfile`, `WithTimeout` and
`WithHTTPClient` change the rest.

For the other operations in the API reference use `Request` (new in 2.1.0): `client.Request(ctx, http.MethodGet, "/v1/usage", nil)`. It takes
the method, a path that begins with `/v1/` and a body (`nil` for none), with the same retries, time limit, `Idempotency-Key` and errors. It sends
and reads JSON, not files (a photo, a PDF, CSV).

What `Signet.getResult()` returns on the page opens with `signet.OpenResult(sealed, []string{os.Getenv("SIGNET_RESULT_KEY")}, sessionID)`:
the same answer as `Assess` (a `map[string]any`), or `nil` when the key, the session or its age (two minutes at most) does not match.
Pass the old and the new key together while a rotation waits, and accept each session id once.

MIT License.
