package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	_ "embed"

	"github.com/go-chi/chi/v5"
	console_errors "github.com/securesign/rhtas-console/internal/errors"
	"github.com/securesign/rhtas-console/internal/models"
	"github.com/securesign/rhtas-console/internal/services"
)

// Handler implements the ServerInterface
type Handler struct {
	artifactService services.ArtifactService
	rekorService    services.RekorService
	trustService    services.TrustService
	healthService   services.HealthService
}

//go:embed openapi/rhtas-console.yaml
var openAPIYaml []byte

func NewHandler(as services.ArtifactService, rs services.RekorService, ts services.TrustService, hs services.HealthService) *Handler {
	return &Handler{
		artifactService: as,
		rekorService:    rs,
		trustService:    ts,
		healthService:   hs,
	}
}

func (h *Handler) GetHealthz(w http.ResponseWriter, r *http.Request) {
	response := map[string]string{"status": "ok"}
	writeJSON(w, http.StatusOK, response)
}

func (h *Handler) PostApiV1ArtifactsVerify(w http.ResponseWriter, r *http.Request) {
	var req models.VerifyArtifactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	resp, err := h.artifactService.VerifyArtifact(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) GetApiV1RekorEntriesUuid(w http.ResponseWriter, r *http.Request) {
	uuid := chi.URLParam(r, "uuid")
	if uuid == "" {
		writeError(w, http.StatusBadRequest, "missing uuid")
		return
	}
	resp, err := h.rekorService.GetRekorEntry(r.Context(), uuid)
	if err != nil {
		writeError(w, http.StatusNotFound, "missing entry")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) GetApiV1RekorPublicKey(w http.ResponseWriter, r *http.Request) {
	resp, err := h.rekorService.GetRekorPublicKey(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) GetApiV1ArtifactsArtifactPolicies(w http.ResponseWriter, r *http.Request) {
	artifact := chi.URLParam(r, "artifact")
	if artifact == "" {
		writeError(w, http.StatusBadRequest, "missing artifact")
		return
	}
	resp, err := h.artifactService.GetArtifactPolicies(r.Context(), artifact)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) GetApiV1TrustConfig(w http.ResponseWriter, r *http.Request) {
	tufRepoUrl := h.trustService.GetTUFRepoURL()
	resp, statusCode, err := h.trustService.GetTrustConfig(r.Context(), tufRepoUrl)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) GetApiV1TrustMetadataInfo(w http.ResponseWriter, r *http.Request) {
	tufRepoUrl := h.trustService.GetTUFRepoURL()
	resp, statusCode, err := h.trustService.GetTrustMetadataInfo(r.Context(), tufRepoUrl)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) GetApiV1TrustTargets(w http.ResponseWriter, r *http.Request) {
	tufRepoUrl := h.trustService.GetTUFRepoURL()
	resp, statusCode, err := h.trustService.GetAllTargets(r.Context(), tufRepoUrl)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) GetApiV1TrustTarget(w http.ResponseWriter, r *http.Request) {
	tufRepoUrl := h.trustService.GetTUFRepoURL()
	target := r.URL.Query().Get("target")
	resp, statusCode, err := h.trustService.GetTarget(r.Context(), tufRepoUrl, target)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) GetApiV1TrustTargetsCertificates(w http.ResponseWriter, r *http.Request) {
	tufRepoUrl := h.trustService.GetTUFRepoURL()
	resp, statusCode, err := h.trustService.GetCertificatesInfo(r.Context(), tufRepoUrl)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) GetApiV1TrustCoverage(w http.ResponseWriter, r *http.Request) {
	resp, statusCode, err := h.trustService.GetTrustCoverage(r.Context(), "", nil, "")
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) GetApiV1SystemHealth(w http.ResponseWriter, r *http.Request) {
	if h.healthService == nil {
		writeError(w, http.StatusServiceUnavailable, "Health service not available")
		return
	}

	includeHistory := false
	if v := r.URL.Query().Get("history"); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid history parameter: must be true or false")
			return
		}
		includeHistory = parsed
	}

	resp, statusCode, err := h.healthService.GetSystemHealth(r.Context(), includeHistory)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, statusCode, resp)
}

func (h *Handler) PostApiV1SystemHealthProbe(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		writeError(w, http.StatusForbidden, "HTTPS is required to request a probe round")
		return
	}
	if h.healthService == nil {
		writeError(w, http.StatusServiceUnavailable, "Health service not available")
		return
	}
	auth := strings.Fields(r.Header.Get("Authorization"))
	if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "Kubernetes bearer token required")
		return
	}

	status, retryAfter := h.healthService.RequestProbe(r.Context(), auth[1])
	switch status {
	case http.StatusAccepted:
		w.WriteHeader(http.StatusAccepted)
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, status, "Invalid Kubernetes bearer token")
	case http.StatusForbidden:
		writeError(w, status, "Permission to request a probe round is required")
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, status, "Manual probe request rate limit exceeded")
	default:
		writeError(w, http.StatusServiceUnavailable, "Health service or Kubernetes authorization is unavailable")
	}
}

func (h *Handler) ServeSwaggerUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	const swaggerHTML = `
<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<title>RHTAS Console Swagger UI</title>
	<link rel="stylesheet" type="text/css" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css" />
	<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
	<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-standalone-preset.js"></script>
</head>
<body>
	<div id="swagger-ui"></div>
	<script>
		window.onload = function() {
			SwaggerUIBundle({
				url: "/rhtas-console.yaml",
				dom_id: '#swagger-ui',
				presets: [
					SwaggerUIBundle.presets.apis,
					SwaggerUIStandalonePreset
				],
				layout: "StandaloneLayout"
			});
		};
	</script>
</body>
</html>
`
	if _, err := w.Write([]byte(swaggerHTML)); err != nil {
		http.Error(w, "failed to write response", http.StatusInternalServerError)
		return
	}
}

func (h *Handler) ServeOpenAPIFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/vnd.oai.openapi;version=3.0.0+yaml")
	if _, err := w.Write(openAPIYaml); err != nil {
		http.Error(w, "failed to write response", http.StatusInternalServerError)
		return
	}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, models.Error{Error: message})
}

func (h *Handler) GetApiV1ArtifactsImage(w http.ResponseWriter, r *http.Request) {

	image := r.URL.Query().Get("uri")
	if image == "" {
		writeError(w, http.StatusBadRequest, "missing image uri")
		return
	}
	username, password, ok := r.BasicAuth()
	if !ok && (username != "" || password != "") {
		writeError(w, http.StatusBadRequest, "invalid authorization header")
		return
	}

	ctx := r.Context()
	response, err := h.artifactService.GetImageMetadata(ctx, image, username, password)

	if err != nil {
		switch {
		case errors.Is(err, console_errors.ErrImageNotFound):
			writeError(w, http.StatusNotFound, console_errors.ErrImageNotFound.Error())
		case errors.Is(err, console_errors.ErrArtifactAuthFailed):
			writeError(w, http.StatusUnauthorized, console_errors.ErrArtifactAuthFailed.Error())
		case errors.Is(err, console_errors.ErrArtifactInvalidImageURI):
			writeError(w, http.StatusBadRequest, console_errors.ErrArtifactInvalidImageURI.Error())
		case errors.Is(err, console_errors.ErrArtifactFailedToFetchImage):
			writeError(w, http.StatusInternalServerError, console_errors.ErrArtifactFailedToFetchImage.Error())
		case errors.Is(err, console_errors.ErrArtifactFailedToComputeDigest):
			writeError(w, http.StatusInternalServerError, console_errors.ErrArtifactFailedToComputeDigest.Error())
		case errors.Is(err, console_errors.ErrArtifactFailedToFetchConfig):
			writeError(w, http.StatusInternalServerError, console_errors.ErrArtifactFailedToFetchConfig.Error())
		case errors.Is(err, console_errors.ErrArtifactConnectionRefused):
			writeError(w, http.StatusServiceUnavailable, console_errors.ErrArtifactConnectionRefused.Error())
		default:
			writeError(w, http.StatusInternalServerError, console_errors.ErrFetchImageMetadataFailed.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, response)
}
