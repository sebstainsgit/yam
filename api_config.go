package main

import (
	"net/http"
)

type stats struct {
	fileserverHits int
	userTotal      int
	yamTotal       int
}

type apiConfig struct {
	stats       stats
	jwtSecret   string
	polkaApiKey string
}

func (cfg *apiConfig) middlewareMetricsInc(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg.stats.fileserverHits++

		next.ServeHTTP(w, r)
	})
}
