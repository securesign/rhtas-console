package services

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

const (
	manualProbeCooldown = 10 * time.Second
	probeReviewInterval = time.Second
)

var conditionReasonPattern = regexp.MustCompile(`^[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?$`)
var selfSubjectAccessReviewGVR = schema.GroupVersionResource{
	Group: "authorization.k8s.io", Version: "v1", Resource: "selfsubjectaccessreviews",
}

// RequestProbe authorizes the caller and queues a round on the shared collector.
func (h *healthService) RequestProbe(ctx context.Context, token string) (int, int) {
	if h.authorizeProbe == nil {
		return http.StatusServiceUnavailable, 0
	}
	if status, retryAfter := h.admitProbeReview(); status != http.StatusOK {
		return status, retryAfter
	}

	status := h.authorizeProbe(ctx, token)

	h.mu.Lock()
	defer h.mu.Unlock()
	h.probeReviewInProgress = false
	if status != http.StatusOK {
		return status, 0
	}
	select {
	case <-h.stopCh:
		return http.StatusServiceUnavailable, 0
	default:
	}

	h.requestCollect()
	h.nextManualProbe = h.now().Add(manualProbeCooldown)
	return http.StatusAccepted, 0
}

// admitProbeReview allows one in-flight authorization check and spaces check
// starts by at least a second. Only successful requests start a probe cooldown.
func (h *healthService) admitProbeReview() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.stopCh:
		return http.StatusServiceUnavailable, 0
	default:
	}

	now := h.now()
	if wait := h.nextManualProbe.Sub(now); wait > 0 {
		return http.StatusTooManyRequests, int((wait + time.Second - 1) / time.Second)
	}
	if h.probeReviewInProgress || now.Before(h.nextProbeReview) {
		return http.StatusTooManyRequests, 1
	}
	h.probeReviewInProgress = true
	h.nextProbeReview = now.Add(probeReviewInterval)
	return http.StatusOK, 0
}

func authorizeManualProbe(ctx context.Context, config *rest.Config, namespace, name, token string) int {
	// Use the caller's credentials for the review. The console's service account
	// and any impersonation settings in the kubeconfig must not carry over.
	clientConfig := rest.AnonymousClientConfig(config)
	if !rest.IsConfigTransportTLS(*clientConfig) || clientConfig.Insecure {
		return http.StatusServiceUnavailable
	}
	clientConfig.BearerToken = token
	httpClient, err := rest.HTTPClientFor(clientConfig)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client, err := dynamic.NewForConfigAndClient(clientConfig, httpClient)
	if err != nil {
		return http.StatusServiceUnavailable
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	review := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectAccessReview",
		"spec": map[string]any{"resourceAttributes": map[string]any{
			"namespace": namespace,
			"group":     securesignGVR.Group,
			"resource":  securesignGVR.Resource,
			"verb":      "update",
			"name":      name,
		}},
	}}
	result, err := client.Resource(selfSubjectAccessReviewGVR).Create(ctx, review, metav1.CreateOptions{})
	switch {
	case apierrors.IsUnauthorized(err):
		return http.StatusUnauthorized
	case apierrors.IsForbidden(err):
		return http.StatusForbidden
	case err != nil:
		return http.StatusServiceUnavailable
	}
	if allowed, _, _ := unstructured.NestedBool(result.Object, "status", "allowed"); allowed {
		return http.StatusOK
	}
	if evaluationError, _, _ := unstructured.NestedString(result.Object, "status", "evaluationError"); evaluationError != "" {
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

func diagnosticsURL(value string) *url.URL {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil
	}
	return u
}

func conditionReason(reason string) string {
	if len(reason) > 1024 || !conditionReasonPattern.MatchString(reason) {
		return ""
	}
	return reason
}
