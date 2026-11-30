package services

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/securesign/rhtas-console/internal/httpclient"
	"github.com/securesign/rhtas-console/internal/models"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var securesignGVR = schema.GroupVersionResource{
	Group:    "rhtas.redhat.com",
	Version:  "v1",
	Resource: "securesigns",
}

// Default prober tuning. All overridable via environment variables.
const (
	defaultProbeIntervalSeconds = 10
	defaultProbeHistorySize     = 360 // ~1h at a 10s interval
	// watchRetryDelay is the pause before re-establishing a Securesign watch
	// that ended or failed (e.g. missing watch permission, API restart).
	watchRetryDelay            = 10 * time.Second
	defaultProbeTimeoutSeconds = 5
	// defaultFailureThreshold is the number of consecutive failed HTTP probes
	// required before a service is reported unhealthy. It absorbs one-off
	// timeouts (e.g. cold connections through the ingress router) that would
	// otherwise flip the status for a whole probe interval.
	defaultFailureThreshold = 2
	// maxProbeBodyBytes bounds how much of a probe response is drained.
	maxProbeBodyBytes = 1 << 20
)

// Component service identifiers.
const (
	svcRekor    = "rekor"
	svcFulcio   = "fulcio"
	svcCtlog    = "ctlog"
	svcTrillian = "trillian"
	svcTsa      = "tsa"
	svcTuf      = "tuf"
)

// serviceSpec describes how a single component is observed.
type serviceSpec struct {
	name string
	// condition is the Securesign CR status condition type that reports this
	// component's availability.
	condition string
	// urlStatusPath is the Securesign CR `.status.<...>.url` location that holds
	// this component's externally reachable endpoint, or nil when the component
	// has no public endpoint and can only be observed via CR conditions.
	urlStatusPath []string
	// probePath is appended to the discovered URL to form the probe target.
	probePath string
}

// readyCondition is the Securesign CR condition the operator derives from all
// component conditions; it is exposed as the top-level securesignStatus.
const readyCondition = "Ready"

// serviceSpecs lists all components in a stable order. Services with a
// urlStatusPath are actively HTTP-probed; the rest are observed from CR
// conditions only (no latency data is fabricated for them).
var serviceSpecs = []serviceSpec{
	{name: svcRekor, condition: "RekorAvailable", urlStatusPath: []string{"status", "rekor", "url"}, probePath: "/api/v1/log"},
	{name: svcFulcio, condition: "FulcioAvailable", urlStatusPath: []string{"status", "fulcio", "url"}, probePath: "/api/v2/trustBundle"},
	{name: svcCtlog, condition: "CTlogAvailable"},
	{name: svcTrillian, condition: "TrillianAvailable"},
	// The TSA CR `.status.tsa.url` already includes the `/api/v1/timestamp` base
	// path, so only the cert-chain suffix is appended here.
	{name: svcTsa, condition: "TsaAvailable", urlStatusPath: []string{"status", "tsa", "url"}, probePath: "/certchain"},
	{name: svcTuf, condition: "TufAvailable", urlStatusPath: []string{"status", "tuf", "url"}, probePath: "/root.json"},
}

type HealthService interface {
	// GetSystemHealth returns the latest completed probe round. Per-service
	// probe samples are only included when includeHistory is true.
	GetSystemHealth(ctx context.Context, includeHistory bool) (models.SystemHealthResponse, int, error)
	// RequestProbe authorizes and queues a manual probe, returning the HTTP status and retry delay in seconds.
	RequestProbe(ctx context.Context, token string) (int, int)
	// Start launches the background prober without blocking. It collects
	// immediately, then on the configured interval until ctx is cancelled or
	// Stop is called. Services report unknown until the first collection ends.
	Start(ctx context.Context)
	// Stop halts the background prober.
	Stop()
}

// sample is an internal probe observation.
type sample struct {
	timestamp time.Time
	// status is the outcome of this observation. Unknown means the outcome
	// could not be determined (e.g. the Securesign CR could not be read or the
	// condition is not reported) and is never counted as a failure.
	status     models.ServiceHealthStatus
	latency    time.Duration // valid only when source == "http" and a response was received
	hasLatency bool
	httpStatus int
	source     models.ProbeSampleSource
	// err is the short, client-safe reason returned by the API; rawErr is the
	// full error (it can contain the probe URL) and is only logged.
	err    string
	rawErr string
	// operatorFailure marks a failure reported by the operator (an explicit
	// False condition). It applies immediately, without the HTTP debounce.
	operatorFailure bool
}

func (s sample) success() bool { return s.status == models.ServiceHealthStatusHealthy }

// ringBuffer is a fixed-capacity, oldest-first buffer of samples for one service.
type ringBuffer struct {
	samples          []sample
	cap              int
	failureThreshold int
	consecutiveFail  int
	lastStateChange  *time.Time
	status           models.ServiceHealthStatus
	// publicURL is the endpoint published in the Securesign CR status. It is
	// what the API reports; a PROBE_URL_* override is never exposed.
	publicURL string
	// lastProbeErr is the last raw probe error that was logged.
	lastProbeErr string
	probed       bool
	condition    crCondition
}

func newRingBuffer(capacity, failureThreshold int, probed bool) *ringBuffer {
	if failureThreshold < 1 {
		failureThreshold = 1
	}
	return &ringBuffer{
		samples:          make([]sample, 0, capacity),
		cap:              capacity,
		failureThreshold: failureThreshold,
		status:           models.ServiceHealthStatusUnknown,
		probed:           probed,
	}
}

// add appends a sample and updates the derived service status.
//
// Failures reported by the operator (an explicit False condition) apply
// immediately; the operator already debounces them. HTTP probe failures only
// mark the service unhealthy after failureThreshold consecutive failures;
// until then the previous status is kept.
func (b *ringBuffer) add(s sample) {
	if len(b.samples) >= b.cap && b.cap > 0 {
		b.samples = b.samples[1:]
	}
	b.samples = append(b.samples, s)

	newStatus := b.status
	switch s.status {
	case models.ServiceHealthStatusHealthy:
		b.consecutiveFail = 0
		newStatus = models.ServiceHealthStatusHealthy
	case models.ServiceHealthStatusUnhealthy:
		b.consecutiveFail++
		if s.operatorFailure || b.consecutiveFail >= b.failureThreshold {
			newStatus = models.ServiceHealthStatusUnhealthy
		}
	default:
		b.consecutiveFail = 0
		newStatus = models.ServiceHealthStatusUnknown
	}

	if b.status != newStatus {
		ts := s.timestamp
		b.lastStateChange = &ts
		b.status = newStatus
	}
}

type healthService struct {
	dynamicClient dynamic.Interface
	namespace     string
	crName        string

	interval         time.Duration
	timeout          time.Duration
	historySize      int
	failureThreshold int

	httpClient *http.Client

	mu      sync.RWMutex
	buffers map[string]*ringBuffer
	// securesignStatus is the latest observation of the CR Ready condition, and
	// securesignStatusReason explains it when it is not healthy.
	securesignStatus       models.SystemHealthResponseSecuresignStatus
	securesignStatusReason *string
	// lastReadErr is the last CR read error that was logged (collector goroutine only).
	lastReadErr string
	// lastRoundAt is when the most recent probe round completed (nil before the first).
	lastRoundAt *time.Time
	// probeURLs optionally overrides the endpoint probed for a service (e.g. an
	// in-cluster Service URL instead of the external route). Overrides are only
	// used as probe targets and are never returned by the API.
	probeURLs      map[string]string
	runbookURL     *string
	authorizeProbe func(context.Context, string) int
	// Manual request admission and cooldown are protected by mu.
	nextManualProbe       time.Time
	nextProbeReview       time.Time
	probeReviewInProgress bool

	stopOnce sync.Once
	stopCh   chan struct{}
	// trigger requests an immediate probe round (buffered, size 1, so bursts
	// of Securesign changes coalesce into one round).
	trigger chan struct{}
	// lastWatchErr is the last watch error that was logged (watch goroutine only).
	lastWatchErr string

	// metrics computes signing error rates and activity from Prometheus. Nil
	// when PROMETHEUS_URL is not set (metrics reported as disabled).
	metrics *metricsCollector

	// now and probeHTTP are injectable for testing.
	now       func() time.Time
	probeHTTP func(ctx context.Context, url string) (latency time.Duration, statusCode int, err error)
}

func NewHealthService() (HealthService, error) {
	config, err := getKubeConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to get kubernetes config: %w", err)
	}

	dynamicClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create dynamic client: %w", err)
	}

	timeout := time.Duration(envIntMax("PROBE_TIMEOUT_SECONDS", defaultProbeTimeoutSeconds, maxProbeTimeoutSeconds)) * time.Second
	namespace := resolveNamespace()

	h := &healthService{
		dynamicClient: dynamicClient,
		namespace:     namespace,
		metrics:       newMetricsCollectorFromEnv(namespace),
		// Empty means: discover the single Securesign CR in the namespace.
		crName:           os.Getenv("TAS_DEPLOYMENT_NAME"),
		interval:         time.Duration(envIntMax("PROBE_INTERVAL_SECONDS", defaultProbeIntervalSeconds, maxIntervalSeconds)) * time.Second,
		timeout:          timeout,
		historySize:      envIntMax("PROBE_HISTORY_SIZE", defaultProbeHistorySize, maxProbeHistorySize),
		failureThreshold: envInt("PROBE_FAILURE_THRESHOLD", defaultFailureThreshold),
		httpClient:       newProbeClient(timeout),
		probeURLs:        probeURLOverrides(),
		stopCh:           make(chan struct{}),
		trigger:          make(chan struct{}, 1),
		now:              func() time.Time { return time.Now().UTC() },
	}
	if u := diagnosticsURL(os.Getenv("HEALTH_RUNBOOK_URL")); u != nil {
		h.runbookURL = strptr(u.String())
	}
	h.authorizeProbe = func(ctx context.Context, token string) int {
		return authorizeManualProbe(ctx, config, h.namespace, h.crName, token)
	}
	h.probeHTTP = h.defaultProbeHTTP
	h.initBuffers()
	return h, nil
}

// serviceAccountNamespaceFile holds the pod's namespace when running in-cluster.
var serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// resolveNamespace returns the namespace of the Securesign CR: the NAMESPACE
// environment variable, else the pod's own namespace when running in-cluster,
// else the default trusted-artifact-signer.
func resolveNamespace() string {
	if ns := strings.TrimSpace(os.Getenv("NAMESPACE")); ns != "" {
		return ns
	}
	if b, err := os.ReadFile(serviceAccountNamespaceFile); err == nil {
		if ns := strings.TrimSpace(string(b)); ns != "" {
			return ns
		}
	}
	return "trusted-artifact-signer"
}

// newProbeClient returns the HTTP client used for probes. Redirects are not
// followed: a probe judges the endpoint's own response, so a redirect (e.g. to
// a login page that returns 200) must not make a service look healthy.
func newProbeClient(timeout time.Duration) *http.Client {
	c := httpclient.New(timeout, timeout)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// probeURLOverrides reads optional PROBE_URL_<SERVICE> environment variables
// (e.g. PROBE_URL_REKOR). When set, the service is probed at that base URL
// instead of the URL published in the Securesign CR status. This lets a
// deployment probe in-cluster Service URLs rather than the external routes,
// so the check measures the service itself and not the ingress path. The value
// has the same shape as the CR status URL (for TSA it includes
// /api/v1/timestamp).
func probeURLOverrides() map[string]string {
	overrides := map[string]string{}
	for _, spec := range serviceSpecs {
		if spec.urlStatusPath == nil {
			continue
		}
		if v := strings.TrimRight(os.Getenv("PROBE_URL_"+strings.ToUpper(spec.name)), "/"); v != "" {
			overrides[spec.name] = v
		}
	}
	return overrides
}

func (h *healthService) initBuffers() {
	h.buffers = make(map[string]*ringBuffer, len(serviceSpecs))
	for _, spec := range serviceSpecs {
		h.buffers[spec.name] = newRingBuffer(h.historySize, h.failureThreshold, spec.urlStatusPath != nil)
	}
	h.securesignStatus = models.SystemHealthResponseSecuresignStatusUnknown
	h.securesignStatusReason = strptr("no probe round has completed yet")
}

func getKubeConfig() (*rest.Config, error) {
	config, err := rest.InClusterConfig()
	if err == nil {
		return config, nil
	}

	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		kubeconfig = os.ExpandEnv("$HOME/.kube/config")
	}

	return clientcmd.BuildConfigFromFlags("", kubeconfig)
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// Upper bounds for numeric settings, so that a huge value cannot overflow a
// time.Duration (a non-positive ticker interval panics) or exhaust memory.
const (
	maxIntervalSeconds     = 3600
	maxProbeTimeoutSeconds = 300
	maxProbeHistorySize    = 100000
)

// envIntMax is envInt capped at maxValue (logged when the cap applies).
func envIntMax(key string, def, maxValue int) int {
	n := envInt(key, def)
	if n > maxValue {
		log.Printf("health: %s=%d exceeds the maximum %d; using %d", key, n, maxValue, maxValue)
		return maxValue
	}
	return n
}

func (h *healthService) Start(ctx context.Context) {
	if h.trigger == nil {
		h.trigger = make(chan struct{}, 1)
	}
	go func() {
		// Collect immediately without blocking server startup; until the first
		// round completes every service reports unknown.
		h.collect(ctx)

		ticker := time.NewTicker(h.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.stopCh:
				return
			case <-ticker.C:
				h.collect(ctx)
			case <-h.trigger:
				// A Securesign change (e.g. a component condition flipping to
				// False when its pod restarts) is reflected immediately instead
				// of waiting for the next tick.
				h.collect(ctx)
				ticker.Reset(h.interval)
			}
		}
	}()
	go h.watchSecuresign(ctx)
	if h.metrics != nil {
		go h.metrics.run(ctx, h.stopCh)
	}
}

// requestCollect asks the collector for an immediate round. It never blocks;
// a pending request already covers it.
func (h *healthService) requestCollect() {
	select {
	case h.trigger <- struct{}{}:
	default:
	}
}

// watchSecuresign watches the Securesign CR and requests a probe round on every
// change, so short outages reported by the operator (a component condition
// briefly False during a pod restart) are not missed between polling rounds.
// Polling continues regardless; if the watch cannot be established (e.g. the
// ServiceAccount lacks the watch verb) it is retried and logged once.
func (h *healthService) watchSecuresign(ctx context.Context) {
	client := h.dynamicClient.Resource(securesignGVR).Namespace(h.namespace)
	opts := metav1.ListOptions{}
	if h.crName != "" {
		opts.FieldSelector = "metadata.name=" + h.crName
	}
	for {
		// List first to record the current state, then watch from the list's
		// resource version (standard list-then-watch). A watch that ends, or
		// whose resource version expired, starts over with a fresh list.
		if list, err := client.List(ctx, opts); err != nil {
			h.logWatchError(err)
		} else {
			last := make(map[string]string, len(list.Items))
			for i := range list.Items {
				last[list.Items[i].GetName()] = healthSignature(&list.Items[i])
			}
			watchOpts := opts
			watchOpts.ResourceVersion = list.GetResourceVersion()
			if w, err := client.Watch(ctx, watchOpts); err != nil {
				h.logWatchError(err)
			} else {
				h.logWatchError(nil)
				h.drainWatch(ctx, w, last)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-h.stopCh:
			return
		case <-time.After(watchRetryDelay):
		}
	}
}

// drainWatch requests a probe round when a Securesign CR is added or deleted,
// or when its conditions or published URLs change, until the watch ends.
// Updates that do not affect health (e.g. metadata only) are ignored.
func (h *healthService) drainWatch(ctx context.Context, w watch.Interface, last map[string]string) {
	defer w.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.stopCh:
			return
		case ev, ok := <-w.ResultChan():
			if !ok {
				return
			}
			if ev.Type == watch.Error {
				h.logWatchError(apierrors.FromObject(ev.Object))
				return
			}
			obj, ok := ev.Object.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			name := obj.GetName()
			if ev.Type == watch.Deleted {
				delete(last, name)
				h.requestCollect()
				continue
			}
			if sig := healthSignature(obj); sig != last[name] {
				last[name] = sig
				h.requestCollect()
			}
		}
	}
}

// healthSignature summarizes the parts of a Securesign CR that affect health:
// condition types, statuses, reasons and transition times, and the component URLs.
func healthSignature(obj *unstructured.Unstructured) string {
	var parts []string
	if conds, found, _ := unstructured.NestedSlice(obj.Object, "status", "conditions"); found {
		for _, c := range conds {
			if m, ok := c.(map[string]interface{}); ok {
				parts = append(parts, fmt.Sprintf("%v=%v/%v/%v", m["type"], m["status"], m["reason"], m["lastTransitionTime"]))
			}
		}
	}
	for _, spec := range serviceSpecs {
		if spec.urlStatusPath != nil {
			url, _, _ := unstructured.NestedString(obj.Object, spec.urlStatusPath...)
			parts = append(parts, spec.name+"="+url)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// logWatchError logs watch failures when they start or change, and recovery.
func (h *healthService) logWatchError(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg == h.lastWatchErr {
		return
	}
	if err != nil {
		log.Printf("health: cannot watch Securesign CRs, changes are only seen every %s: %v", h.interval, err)
	} else if h.lastWatchErr != "" {
		log.Printf("health: watching Securesign CRs again")
	}
	h.lastWatchErr = msg
}

func (h *healthService) Stop() {
	h.stopOnce.Do(func() { close(h.stopCh) })
}

// crCondition is a status condition of the Securesign CR.
type crCondition struct {
	status             string
	reason             string
	lastTransitionTime *time.Time
}

// collect performs one round of probing for every service and appends the
// results to the ring buffers. It reads the Securesign CR once to obtain both
// condition statuses and endpoint URLs.
//
// Services are probed concurrently, so a round takes as long as the slowest
// probe rather than the sum of all of them, and the whole round (including
// securesignStatus) is published atomically: readers never observe a
// half-finished round.
func (h *healthService) collect(ctx context.Context) {
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	conditions, urls, readErr := h.readSecuresign(readCtx)
	h.logReadError(readErr)
	now := h.now()

	// When the Securesign CR is gone (deleted, or none in the namespace), there
	// is no deployment to probe: report every service unknown instead of
	// probing endpoints left over from the removed deployment.
	absent := isSecuresignAbsent(readErr)

	// When the CR cannot be read for another reason (e.g. a transient API
	// server error), keep probing the endpoints discovered in earlier rounds
	// instead of losing the HTTP-probed services to unknown.
	if readErr != nil && !absent {
		h.mu.RLock()
		for _, spec := range serviceSpecs {
			if buf := h.buffers[spec.name]; buf != nil && spec.urlStatusPath != nil && buf.publicURL != "" {
				urls[spec.name] = buf.publicURL
			}
		}
		h.mu.RUnlock()
	}

	// publicURLs are what the API reports (CR status URLs); targets are what is
	// probed (the PROBE_URL_* override when set, else the public URL).
	publicURLs := make([]string, len(serviceSpecs))
	targets := make([]string, len(serviceSpecs))
	samples := make([]sample, len(serviceSpecs))
	var wg sync.WaitGroup
	for i, spec := range serviceSpecs {
		if spec.urlStatusPath != nil {
			publicURLs[i] = strings.TrimRight(urls[spec.name], "/")
			targets[i] = h.probeURLs[spec.name]
			if targets[i] == "" {
				targets[i] = publicURLs[i]
			}
			if absent {
				targets[i] = ""
			}
		}
		if url := targets[i]; url != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s := h.probeService(ctx, spec, url, now)
				samples[i] = applyOperatorVerdict(s, conditions[spec.condition], spec.condition, readErr)
			}()
		} else {
			// No endpoint to probe (condition-only component, or the URL is not
			// published yet / the CR is unreadable): fall back to the condition.
			samples[i] = conditionSample(conditions[spec.condition], spec.condition, readErr, now)
		}
	}
	wg.Wait()
	completedAt := h.now()
	status, reason := readyState(conditions[readyCondition], readErr)

	h.mu.Lock()
	defer h.mu.Unlock()
	h.securesignStatus = status
	h.securesignStatusReason = reason
	h.lastRoundAt = &completedAt
	for i, spec := range serviceSpecs {
		buf := h.buffers[spec.name]
		if buf == nil {
			continue
		}
		// Keep the last known public URL while the CR is temporarily unreadable;
		// forget it once the CR is gone.
		if publicURLs[i] != "" || readErr == nil || absent {
			buf.publicURL = publicURLs[i]
		}
		if samples[i].rawErr != buf.lastProbeErr {
			if samples[i].rawErr != "" {
				log.Printf("health: %s probe failed: %s", spec.name, samples[i].rawErr)
			} else {
				log.Printf("health: %s probe recovered", spec.name)
			}
			buf.lastProbeErr = samples[i].rawErr
		}
		buf.condition = conditions[spec.condition]
		buf.add(samples[i])
	}
}

// logReadError logs CR read failures when they start or change, and when the
// CR becomes readable again, instead of on every probe round.
func (h *healthService) logReadError(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg == h.lastReadErr {
		return
	}
	if err != nil {
		log.Printf("health: cannot read Securesign CR, reporting unknown: %v", err)
	} else {
		log.Printf("health: Securesign CR is readable again")
	}
	h.lastReadErr = msg
}

// probeService builds a sample from an HTTP probe of spec.probePath under the
// base URL. Only a 2xx response is healthy; redirects are not followed and
// count as failures.
func (h *healthService) probeService(ctx context.Context, spec serviceSpec, url string, now time.Time) sample {
	target := strings.TrimRight(url, "/") + spec.probePath
	latency, statusCode, err := h.probeHTTP(ctx, target)
	s := sample{
		timestamp:  now,
		source:     models.Http,
		status:     models.ServiceHealthStatusUnhealthy,
		latency:    latency,
		hasLatency: err == nil,
		httpStatus: statusCode,
	}
	switch {
	case err != nil:
		s.err = publicProbeError(err)
		s.rawErr = err.Error()
	case statusCode >= 200 && statusCode < 300:
		s.status = models.ServiceHealthStatusHealthy
	case statusCode >= 300 && statusCode < 400:
		s.err = fmt.Sprintf("unexpected redirect (status code %d)", statusCode)
		s.rawErr = fmt.Sprintf("GET %s: %s", target, s.err)
	default:
		s.err = fmt.Sprintf("unexpected status code %d", statusCode)
		s.rawErr = fmt.Sprintf("GET %s: %s", target, s.err)
	}
	return s
}

// applyOperatorVerdict combines an HTTP probe sample with the component's CR
// condition. An explicit False condition means the operator reports the
// component unavailable, so the sample is unhealthy even if the endpoint
// responded (e.g. an old pod still serving during a failed rollout). The probe
// measurements (latency, status code) are kept. A True, Unknown or missing
// condition, or an unreadable CR, leaves the probe result unchanged.
func applyOperatorVerdict(s sample, cond crCondition, condType string, readErr error) sample {
	if readErr != nil || cond.status != "False" {
		return s
	}
	msg := "Securesign condition " + describeCondition(condType, cond)
	if s.err != "" {
		msg += "; probe: " + s.err
	}
	s.status = models.ServiceHealthStatusUnhealthy
	s.operatorFailure = true
	s.err = msg
	return s
}

// publicProbeError maps a probe transport error to a short reason that is safe
// to return to API clients. Go's HTTP errors embed the request URL, which can
// be an internal PROBE_URL_* target, so the raw error is only logged.
func publicProbeError(err error) string {
	var dnsErr *net.DNSError
	var netErr net.Error
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var tlsRecordErr tls.RecordHeaderError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "request timed out"
	case errors.As(err, &dnsErr):
		return "DNS lookup failed"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed by the server"
	case errors.As(err, &unknownAuthority):
		return "TLS error: certificate signed by an unknown authority"
	case errors.As(err, &hostnameErr):
		return "TLS error: certificate does not match the host name"
	case errors.As(err, &certInvalid):
		return "TLS error: invalid certificate"
	case errors.As(err, &tlsRecordErr):
		return "TLS error: endpoint did not speak TLS"
	case errors.Is(err, context.Canceled):
		return "probe cancelled"
	default:
		return "request failed"
	}
}

// conditionSample builds a sample from a Securesign CR condition observation.
// Only an explicit False is a failure; an unreadable CR or a missing or
// Unknown condition yields an unknown sample whose error says which.
func conditionSample(cond crCondition, condType string, readErr error, now time.Time) sample {
	s := sample{
		timestamp: now,
		source:    models.Condition,
		status:    models.ServiceHealthStatusUnknown,
	}
	switch {
	case readErr != nil:
		s.err = "Securesign CR unavailable: " + publicReadError(readErr)
	case cond.status == "True":
		s.status = models.ServiceHealthStatusHealthy
	case cond.status == "False":
		s.status = models.ServiceHealthStatusUnhealthy
		s.operatorFailure = true
		s.err = "Securesign condition " + describeCondition(condType, cond)
	case cond.status == "":
		s.err = fmt.Sprintf("Securesign condition %s not reported", condType)
	default:
		s.err = "Securesign condition " + describeCondition(condType, cond)
	}
	return s
}

// describeCondition renders a condition as "Type=Status (reason: Reason)".
func describeCondition(condType string, cond crCondition) string {
	if cond.reason == "" {
		return condType + "=" + cond.status
	}
	return fmt.Sprintf("%s=%s (reason: %s)", condType, cond.status, cond.reason)
}

func (h *healthService) defaultProbeHTTP(ctx context.Context, url string) (time.Duration, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := h.httpClient.Do(req)
	latency := time.Since(start)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("health: failed to close probe response body for %s: %v", url, err)
		}
	}()
	// Drain (bounded) so the keep-alive connection can be reused by the next
	// probe instead of dialing again.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBodyBytes))
	return latency, resp.StatusCode, nil
}

func (h *healthService) GetSystemHealth(_ context.Context, includeHistory bool) (models.SystemHealthResponse, int, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	services := make([]models.ServiceHealth, 0, len(serviceSpecs))
	for _, spec := range serviceSpecs {
		services = append(services, buildServiceHealth(spec.name, h.buffers[spec.name], includeHistory))
	}

	return models.SystemHealthResponse{
		SecuresignStatus:       h.securesignStatus,
		SecuresignStatusReason: h.securesignStatusReason,
		RekorStatus:            models.SystemHealthResponseRekorStatus(statusOf(services, svcRekor)),
		FulcioStatus:           models.SystemHealthResponseFulcioStatus(statusOf(services, svcFulcio)),
		CtlogStatus:            models.SystemHealthResponseCtlogStatus(statusOf(services, svcCtlog)),
		TrillianStatus:         models.SystemHealthResponseTrillianStatus(statusOf(services, svcTrillian)),
		TsaStatus:              models.SystemHealthResponseTsaStatus(statusOf(services, svcTsa)),
		TufStatus:              models.SystemHealthResponseTufStatus(statusOf(services, svcTuf)),
		Services:               services,
		ProbeIntervalSeconds:   int(h.interval.Seconds()),
		WindowSeconds:          int(h.interval.Seconds()) * h.historySize,
		UpdatedAt:              h.lastRoundAt,
		Metrics:                h.metrics.response(),
		RunbookUrl:             h.runbookURL,
	}, http.StatusOK, nil
}

// buildServiceHealth computes the public per-service metrics from a buffer.
func buildServiceHealth(name string, buf *ringBuffer, includeHistory bool) models.ServiceHealth {
	sh := models.ServiceHealth{
		Name:   models.ServiceHealthName(name),
		Status: models.ServiceHealthStatusUnknown,
	}
	if buf == nil {
		if includeHistory {
			sh.ProbeHistory = &[]models.ProbeSample{}
		}
		return sh
	}

	if buf.condition.reason != "" {
		sh.OperatorConditionReason = strptr(buf.condition.reason)
	}
	sh.OperatorConditionLastTransitionTime = buf.condition.lastTransitionTime
	sh.Probed = buf.probed
	if buf.publicURL != "" {
		url := buf.publicURL
		sh.EndpointUrl = &url
	}
	sh.ConsecutiveFailures = buf.consecutiveFail
	sh.LastStateChange = buf.lastStateChange
	sh.ProbeCount = len(buf.samples)

	sh.Status = buf.status

	var history []models.ProbeSample
	if includeHistory {
		history = make([]models.ProbeSample, 0, len(buf.samples))
	}
	var successes, failures int
	var latencies []float64
	for _, s := range buf.samples {
		ps := models.ProbeSample{
			Timestamp: s.timestamp,
			Status:    models.ProbeSampleStatus(s.status),
			Success:   s.success(),
			Source:    s.source,
		}
		if s.hasLatency {
			ms := float32(s.latency.Seconds() * 1000)
			ps.LatencyMs = &ms
			latencies = append(latencies, float64(ms))
		}
		if s.source == models.Http && s.httpStatus != 0 {
			code := s.httpStatus
			ps.HttpStatusCode = &code
		}
		if s.err != "" {
			e := s.err
			ps.Error = &e
		}
		if includeHistory {
			history = append(history, ps)
		}

		switch s.status {
		case models.ServiceHealthStatusHealthy:
			successes++
			ts := s.timestamp
			sh.LastSuccessfulProbe = &ts
		case models.ServiceHealthStatusUnhealthy:
			failures++
		}
	}
	if includeHistory {
		sh.ProbeHistory = &history
	}

	if n := len(buf.samples); n > 0 {
		ts := buf.samples[n-1].timestamp
		sh.LastProbe = &ts
	}
	// Rates only consider samples with a known outcome; unknown observations
	// are neither successes nor failures.
	if known := successes + failures; known > 0 {
		sh.ErrorRate = f32ptr(float64(failures) / float64(known))
		sh.UptimePercentage = f32ptr(float64(successes) / float64(known) * 100)
	}

	if len(latencies) > 0 {
		sh.LatencyP50Ms = f32ptr(percentile(latencies, 50))
		sh.LatencyP95Ms = f32ptr(percentile(latencies, 95))
		sh.MeanLatencyMs = f32ptr(mean(latencies))
	}

	return sh
}

// readyState maps the Securesign CR Ready condition to securesignStatus and
// the reason it is not healthy. Only True/False are trusted; an unreadable CR
// or a missing or Unknown condition is reported as unknown.
func readyState(cond crCondition, readErr error) (models.SystemHealthResponseSecuresignStatus, *string) {
	switch {
	case readErr != nil:
		return models.SystemHealthResponseSecuresignStatusUnknown, strptr("Securesign CR unavailable: " + publicReadError(readErr))
	case cond.status == "True":
		return models.SystemHealthResponseSecuresignStatusHealthy, nil
	case cond.status == "False":
		return models.SystemHealthResponseSecuresignStatusUnhealthy, strptr(describeCondition(readyCondition, cond))
	case cond.status == "":
		return models.SystemHealthResponseSecuresignStatusUnknown, strptr(readyCondition + " condition not reported")
	default:
		return models.SystemHealthResponseSecuresignStatusUnknown, strptr(describeCondition(readyCondition, cond))
	}
}

// readSecuresign reads the Securesign CR and returns its conditions and the
// per-service endpoint URLs. On error it returns empty maps together with the
// error, so callers report unknown rather than failing.
func (h *healthService) readSecuresign(ctx context.Context) (map[string]crCondition, map[string]string, error) {
	conditions := map[string]crCondition{}
	urls := map[string]string{}

	resource, err := h.getSecuresign(ctx)
	if err != nil {
		return conditions, urls, err
	}

	if rawConditions, found, _ := unstructured.NestedSlice(resource.Object, "status", "conditions"); found {
		for _, c := range rawConditions {
			condMap, ok := c.(map[string]interface{})
			if !ok {
				continue
			}
			condType, _ := condMap["type"].(string)
			condStatus, _ := condMap["status"].(string)
			condReason, _ := condMap["reason"].(string)
			if condType != "" {
				condition := crCondition{status: condStatus, reason: conditionReason(condReason)}
				if raw, ok := condMap["lastTransitionTime"].(string); ok {
					if transition, err := time.Parse(time.RFC3339, raw); err == nil {
						condition.lastTransitionTime = &transition
					}
				}
				conditions[condType] = condition
			}
		}
	}

	for _, spec := range serviceSpecs {
		if spec.urlStatusPath == nil {
			continue
		}
		if url, found, _ := unstructured.NestedString(resource.Object, spec.urlStatusPath...); found {
			urls[spec.name] = url
		}
	}

	return conditions, urls, nil
}

// getSecuresign fetches the configured Securesign CR. When no name is
// configured (TAS_DEPLOYMENT_NAME unset), it uses the only Securesign CR in the
// namespace and fails clearly if there is none or more than one.
func (h *healthService) getSecuresign(ctx context.Context) (*unstructured.Unstructured, error) {
	client := h.dynamicClient.Resource(securesignGVR).Namespace(h.namespace)
	if h.crName != "" {
		resource, err := client.Get(ctx, h.crName, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("get Securesign %s/%s: %w", h.namespace, h.crName, err)
		}
		return resource, nil
	}

	list, err := client.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list Securesign CRs in namespace %s: %w", h.namespace, err)
	}
	switch len(list.Items) {
	case 1:
		return &list.Items[0], nil
	case 0:
		return nil, fmt.Errorf("%w in namespace %s", errNoSecuresign, h.namespace)
	default:
		names := make([]string, 0, len(list.Items))
		for _, item := range list.Items {
			names = append(names, item.GetName())
		}
		sort.Strings(names)
		return nil, fmt.Errorf("%w in namespace %s (%s)", errMultipleSecuresign, h.namespace, strings.Join(names, ", "))
	}
}

// isSecuresignAbsent reports whether a CR read error means the Securesign CR
// does not exist (as opposed to a transient or permission error).
func isSecuresignAbsent(err error) bool {
	return err != nil && (errors.Is(err, errNoSecuresign) || apierrors.IsNotFound(err))
}

var (
	errNoSecuresign       = errors.New("no Securesign CR found")
	errMultipleSecuresign = errors.New("multiple Securesign CRs found; set TAS_DEPLOYMENT_NAME to select one")
)

// publicReadError maps a Securesign CR read error to a short message that is
// safe to return to API clients. The raw error can carry the API server URL,
// namespace and CR names, so it is only written to the log (logReadError).
func publicReadError(err error) string {
	switch {
	case errors.Is(err, errNoSecuresign):
		return "no Securesign CR in the namespace"
	case errors.Is(err, errMultipleSecuresign):
		return "several Securesign CRs in the namespace; set TAS_DEPLOYMENT_NAME to select one"
	case apierrors.IsNotFound(err):
		return "not found; check TAS_DEPLOYMENT_NAME and NAMESPACE"
	case apierrors.IsForbidden(err):
		return "permission denied; the console needs get and list access to securesigns.rhtas.redhat.com"
	case apierrors.IsUnauthorized(err):
		return "not authorized by the Kubernetes API"
	case errors.Is(err, context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return "request timed out"
	case apierrors.IsTooManyRequests(err):
		return "Kubernetes API is throttling requests"
	default:
		return "Kubernetes API request failed; see the console logs for details"
	}
}

// --- numeric helpers ---

// statusOf returns the status of the named service, or unknown if absent.
func statusOf(services []models.ServiceHealth, name string) models.ServiceHealthStatus {
	for _, s := range services {
		if string(s.Name) == name {
			return s.Status
		}
	}
	return models.ServiceHealthStatusUnknown
}

func strptr(s string) *string { return &s }

func f32ptr(v float64) *float32 {
	f := float32(v)
	return &f
}

func mean(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// percentile returns the p-th percentile (0..100) of values using the
// nearest-rank method. values is copied before sorting.
func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := make([]float64, len(values))
	copy(sorted, values)
	sort.Float64s(sorted)
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}
