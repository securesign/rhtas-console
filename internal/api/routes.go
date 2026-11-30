package api

import (
	"github.com/go-chi/chi/v5"
	"github.com/securesign/rhtas-console/internal/services"
)

func RegisterRoutes(r *chi.Mux, as services.ArtifactService, rs services.RekorService, ts services.TrustService, hs services.HealthService) {
	handler := NewHandler(as, rs, ts, hs)

	r.Get("/healthz", handler.GetHealthz)
	r.Post("/api/v1/artifacts/verify", handler.PostApiV1ArtifactsVerify)
	r.Get("/api/v1/artifacts/{artifact}/policies", handler.GetApiV1ArtifactsArtifactPolicies)
	r.Get("/api/v1/artifacts/image", handler.GetApiV1ArtifactsImage)
	r.Get("/api/v1/rekor/entries/{uuid}", handler.GetApiV1RekorEntriesUuid)
	r.Get("/api/v1/rekor/public-key", handler.GetApiV1RekorPublicKey)
	r.Get("/api/v1/trust/config", handler.GetApiV1TrustConfig)
	r.Get("/api/v1/trust/metadata-info", handler.GetApiV1TrustMetadataInfo)
	r.Get("/api/v1/trust/targets", handler.GetApiV1TrustTargets)
	r.Get("/api/v1/trust/target", handler.GetApiV1TrustTarget)
	r.Get("/api/v1/trust/targets/certificates", handler.GetApiV1TrustTargetsCertificates)
	r.Get("/api/v1/trust/coverage", handler.GetApiV1TrustCoverage)
	r.Get("/api/v1/system/health", handler.GetApiV1SystemHealth)
	r.Post("/api/v1/system/health/probe", handler.PostApiV1SystemHealthProbe)
	r.Get("/swagger-ui", handler.ServeSwaggerUI)
	r.Get("/rhtas-console.yaml", handler.ServeOpenAPIFile)
}
