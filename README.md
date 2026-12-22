# signet-go

The Signet server SDK for Go 1.22+: assess a session, read and search sessions, and verify webhooks. Standard library only.
Keep your secret key (`sk_live_...`) on the server.

```sh
go get github.com/Signet-Sentry/signet-go/v2
```

```go
import signet "github.com/Signet-Sentry/signet-go/v2"

client, err := signet.New(os.Getenv("SIGNET_SECRET_KEY"))

// A verdict: send the session id from your form (the tag adds signet_session_id) and the end user's IP and User-Agent as you saw them.
v, err := client.Assess(ctx, signet.AssessInput{SessionID: r.FormValue("signet_session_id"), Event: "checkout", IP: ip, UserAgent: r.UserAgent()})
if err == nil && v["decision"] == "deny" {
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

// A webhook: check the X-Signet-Signature header against the raw body before you parse it.
body, _ := io.ReadAll(r.Body)
if !signet.VerifyWebhook(body, r.Header.Get("X-Signet-Signature"), os.Getenv("SIGNET_WEBHOOK_SECRET")) {
	w.WriteHeader(http.StatusBadRequest)
	return
}
```

Answers are the API's JSON (`map[string]any`, and `*SessionPage` for a search) with the names the
[API reference](https://signetsentry.com/docs) lists. Errors are `*signet.Error` with `Status`, `Code`, `Message`, `RequestID`, `Param`
and `Retryable` (`Status` 0 and `Code` `timeout` or `network_error` when the API was not reached). A call is tried again, twice by
default, when that is safe: no answer, a 5xx, or a 429 with `Retry-After`. Never another 4xx. Every POST carries an `Idempotency-Key`,
the same on each try. Change this with `WithMaxRetries` and `WithRetryDelay`; `WithBaseURL`, `WithProfile`, `WithTimeout` and
`WithHTTPClient` change the rest.

This package covers the calls above; for every other operation use Node, Python, PHP or .NET or call the API directly.

What `Signet.getResult()` returns on the page opens with `signet.OpenResult(sealed, []string{os.Getenv("SIGNET_RESULT_KEY")}, sessionID)`:
the same answer as `Assess` (a `map[string]any`), or `nil` when the key, the session or its age (two minutes at most) does not match.
Pass the old and the new key together while a rotation waits, and accept each session id once.

`go test ./...` runs its checks against a local server, with no network.

MIT License.
