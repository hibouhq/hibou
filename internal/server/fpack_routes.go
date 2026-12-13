package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/fpackcas"
)

func fouineCacheNamespaces(r *http.Request) (engineBlake3, rulepackBlake3 string) {
	engineBlake3 = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("engine")))
	if engineBlake3 == "" {
		engineBlake3 = fpackcas.ZeroDigest
	}
	rulepackBlake3 = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("rulepack")))
	if rulepackBlake3 == "" {
		rulepackBlake3 = fpackcas.ZeroDigest
	}
	return engineBlake3, rulepackBlake3
}

func (s *Server) handleGetFouineCachePack(w http.ResponseWriter, r *http.Request) {
	org, repo, _, ok := s.loadAuthorizedRepoWithUser(w, r, false)
	if !ok {
		return
	}
	if !s.enforceTokenCapability(w, r, apitoken.CapUploads, apitoken.AccessRead, org.Slug, repo.Slug) {
		return
	}
	cas := s.fpackCAS()
	if cas == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "fpack object store unavailable")
		return
	}
	digest := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "digest")))
	eng, rpk := fouineCacheNamespaces(r)
	key, err := fpackcas.ObjectKey(org.ID, repo.ID, eng, rpk, digest)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid fpack cache digest or namespace")
		return
	}
	data, err := cas.Get(r.Context(), key, digest)
	if err != nil {
		if errors.Is(err, fpackcas.ErrNotFound) {
			api.JSONError(w, http.StatusNotFound, "fpack not found")
			return
		}
		if errors.Is(err, fpackcas.ErrDigestMismatch) || errors.Is(err, fpackcas.ErrInvalidPack) || errors.Is(err, fpackcas.ErrPackTooLarge) {
			api.JSONError(w, http.StatusBadGateway, "stored fpack failed verification")
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "failed to load fpack")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handlePutFouineCachePack(w http.ResponseWriter, r *http.Request) {
	org, repo, _, ok := s.loadAuthorizedRepoWithUser(w, r, false)
	if !ok {
		return
	}
	if !s.enforceTokenCapability(w, r, apitoken.CapUploads, apitoken.AccessWrite, org.Slug, repo.Slug) {
		return
	}
	refName := strings.TrimSpace(r.Header.Get("X-Hibou-Ref"))
	if refName == "" {
		refName = strings.TrimSpace(r.URL.Query().Get("ref"))
	}
	commit := strings.TrimSpace(r.Header.Get("X-Hibou-Commit"))
	if commit == "" {
		commit = strings.TrimSpace(r.URL.Query().Get("commit"))
	}
	allowed, err := s.fpackWriteAllowed(r.Context(), repo, refName, commit)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to verify fpack write policy")
		return
	}
	if !allowed {
		api.JSONError(w, http.StatusForbidden, "fpack write denied: requires sast_mode=ci on verified default or protected branch head")
		return
	}
	cas := s.fpackCAS()
	if cas == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "fpack object store unavailable")
		return
	}
	digest := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "digest")))
	eng, rpk := fouineCacheNamespaces(r)
	key, err := fpackcas.ObjectKey(org.ID, repo.ID, eng, rpk, digest)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid fpack cache digest or namespace")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, fpackcas.MaxPackBytes+1)
	storedDigest, err := cas.Put(r.Context(), key, digest, r.Body)
	if err != nil {
		if errors.Is(err, fpackcas.ErrDigestMismatch) || errors.Is(err, fpackcas.ErrInvalidPack) || errors.Is(err, fpackcas.ErrDecompressFailed) {
			api.JSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, fpackcas.ErrPackTooLarge) {
			api.JSONError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "failed to store fpack")
		return
	}
	api.JSON(w, http.StatusOK, map[string]string{"digest": storedDigest})
}
