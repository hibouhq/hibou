package server

import (
	"embed"
	"net/http"

	httpSwagger "github.com/swaggo/http-swagger/v2"
)

//go:embed swaggerui/index.html swaggerui/swagger-init.js swaggerui/swagger-init.css
var swaggerUIFS embed.FS

// swaggerDocsHandler wraps httpSwagger so index.html loads its bootstrap script
// and base stylesheet as same-origin files rather than inline tags, allowing
// /api/v1/docs/ to enforce script-src 'self' and style-src-elem 'self'.
func swaggerDocsHandler() http.HandlerFunc {
	upstream := httpSwagger.Handler(httpSwagger.URL("/api/v1/docs/doc.json"))
	serveAsset := func(w http.ResponseWriter, name, contentType string) {
		data, err := swaggerUIFS.ReadFile(name)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		switch routePath(r) {
		case "/api/v1/docs/index.html":
			serveAsset(w, "swaggerui/index.html", "text/html; charset=utf-8")
		case "/api/v1/docs/swagger-init.js":
			serveAsset(w, "swaggerui/swagger-init.js", "application/javascript; charset=utf-8")
		case "/api/v1/docs/swagger-init.css":
			serveAsset(w, "swaggerui/swagger-init.css", "text/css; charset=utf-8")
		default:
			upstream.ServeHTTP(w, r)
		}
	}
}
