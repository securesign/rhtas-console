package services

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

func TestRequestProbeAuthorizationAndCooldown(t *testing.T) {
	now := time.Now()
	reviews := 0
	h := &healthService{
		now:     func() time.Time { return now },
		trigger: make(chan struct{}, 1),
		stopCh:  make(chan struct{}),
		authorizeProbe: func(_ context.Context, token string) int {
			reviews++
			if token == "allowed" {
				return http.StatusOK
			}
			return http.StatusForbidden
		},
	}
	ctx := context.Background()
	if code, _ := h.RequestProbe(ctx, "denied"); code != http.StatusForbidden || len(h.trigger) != 0 {
		t.Fatalf("denied request: status %d, queued %d", code, len(h.trigger))
	}
	if code, wait := h.RequestProbe(ctx, "allowed"); code != http.StatusTooManyRequests || wait != 1 || reviews != 1 {
		t.Fatalf("review admission: status %d, retry after %d, reviews %d", code, wait, reviews)
	}
	now = now.Add(probeReviewInterval)
	if code, _ := h.RequestProbe(ctx, "allowed"); code != http.StatusAccepted || len(h.trigger) != 1 {
		t.Fatalf("authorized request: status %d, queued %d", code, len(h.trigger))
	}
	now = now.Add(500 * time.Millisecond)
	if code, wait := h.RequestProbe(ctx, "allowed"); code != http.StatusTooManyRequests || wait != 10 || reviews != 2 {
		t.Fatalf("cooldown: status %d, retry after %d, reviews %d", code, wait, reviews)
	}
	now = now.Add(10 * time.Second)
	if code, _ := h.RequestProbe(ctx, "allowed"); code != http.StatusAccepted || len(h.trigger) != 1 {
		t.Fatalf("coalesced request: status %d, queued %d", code, len(h.trigger))
	}
	h.Stop()
	if code, _ := h.RequestProbe(ctx, "allowed"); code != http.StatusServiceUnavailable {
		t.Fatalf("stopped collector: status %d", code)
	}
}

func TestRequestProbeLimitsConcurrentAuthorization(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	result := make(chan int, 1)
	h := &healthService{
		now:     time.Now,
		trigger: make(chan struct{}, 1),
		stopCh:  make(chan struct{}),
		authorizeProbe: func(context.Context, string) int {
			close(entered)
			<-release
			return http.StatusOK
		},
	}
	t.Cleanup(func() {
		close(release)
		if code := <-result; code != http.StatusServiceUnavailable {
			t.Errorf("in-flight review completed after stop: status %d", code)
		}
	})
	go func() {
		code, _ := h.RequestProbe(context.Background(), "first")
		result <- code
	}()
	<-entered

	// Expire the spacing interval while the first review is still in flight.
	h.mu.Lock()
	h.nextProbeReview = time.Time{}
	h.mu.Unlock()
	if code, wait := h.RequestProbe(context.Background(), "second"); code != http.StatusTooManyRequests || wait != 1 {
		t.Fatalf("concurrent review: status %d, retry after %d", code, wait)
	}
	if len(h.trigger) != 0 {
		t.Fatal("probe was queued before the review completed")
	}
	h.Stop()
	if code, _ := h.RequestProbe(context.Background(), "third"); code != http.StatusServiceUnavailable {
		t.Fatalf("stopped collector: status %d", code)
	}
}

func TestAuthorizeManualProbeUsesCallerAndChecksScopedPermission(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" {
			t.Errorf("unexpected authorization request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Impersonate-User"); got != "" {
			t.Errorf("authorization request impersonates %q", got)
		}
		var review struct {
			Spec struct {
				ResourceAttributes map[string]string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
			t.Errorf("decode review: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for key, want := range map[string]string{
			"namespace": "tas", "name": "instance", "group": "rhtas.redhat.com",
			"resource": "securesigns", "verb": "update",
		} {
			if got := review.Spec.ResourceAttributes[key]; got != want {
				t.Errorf("attribute %s = %q, want %q", key, got, want)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer allowed":
			_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{"allowed":true}}`))
		case "Bearer denied":
			_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{"allowed":false}}`))
		case "Bearer expired":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Error("unexpected caller credential")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	config := &rest.Config{
		Host:        server.URL,
		BearerToken: "console",
		Impersonate: rest.ImpersonationConfig{UserName: "console"},
		TLSClientConfig: rest.TLSClientConfig{
			CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
		},
	}
	for token, want := range map[string]int{
		"allowed": http.StatusOK, "denied": http.StatusForbidden, "expired": http.StatusUnauthorized,
	} {
		if got := authorizeManualProbe(context.Background(), config, "tas", "instance", token); got != want {
			t.Errorf("caller %s: got %d, want %d", token, got, want)
		}
	}
}

func TestHealthRunbookURL(t *testing.T) {
	if got := diagnosticsURL("javascript:alert(1)"); got != nil {
		t.Errorf("unexpected URL %v", got)
	}
	if got := diagnosticsURL(" https://example.test/runbook?q=1#signing "); got == nil || got.String() != "https://example.test/runbook?q=1#signing" {
		t.Errorf("unexpected runbook URL %v", got)
	}
}

func TestHealthConditionDiagnosticsUseSourceTransitionTime(t *testing.T) {
	const transition = "2026-01-01T00:00:00Z"
	conditions := []any{
		map[string]any{
			"type": "RekorAvailable", "status": "False", "reason": "DeploymentUnavailable",
			"lastTransitionTime": transition, "message": "private operator details",
		},
		map[string]any{
			"type": "TufAvailable", "status": "False", "reason": "private details",
			"lastTransitionTime": "invalid",
		},
	}
	h := newTestHealthService(makeSecuresignCR("securesign-sample", testNamespace, conditions, allURLs()))
	ctx := context.Background()
	h.collect(ctx)
	response, _, err := h.GetSystemHealth(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	rekor, _ := findService(response, svcRekor)
	if rekor.OperatorConditionReason == nil || *rekor.OperatorConditionReason != "DeploymentUnavailable" {
		t.Errorf("unexpected Rekor condition reason %v", rekor.OperatorConditionReason)
	}
	if got := rekor.OperatorConditionLastTransitionTime; got == nil || got.Format(time.RFC3339) != transition {
		t.Errorf("Rekor transition = %v, want %s", got, transition)
	}
	tuf, _ := findService(response, svcTuf)
	if tuf.OperatorConditionReason != nil || tuf.OperatorConditionLastTransitionTime != nil {
		t.Error("malformed TUF condition fields must be null")
	}
}
