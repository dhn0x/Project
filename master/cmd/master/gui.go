package main

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// guiHandler serves the statically exported Next.js GUI. Unknown paths get the
// exported 404 page; a missing export gets a hint instead of a bare 404.
func guiHandler(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			httpErr(w, http.StatusNotFound, "no such API route")
			return
		}
		if _, err := os.Stat(filepath.Join(dir, "index.html")); err != nil {
			httpErr(w, http.StatusServiceUnavailable, "web GUI not built: run `cd gui && npm run build`")
			return
		}
		p := filepath.Join(dir, filepath.FromSlash(path.Clean("/"+r.URL.Path)))
		if st, err := os.Stat(p); err != nil || (st.IsDir() && !exists(filepath.Join(p, "index.html"))) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			if b, err := os.ReadFile(filepath.Join(dir, "404.html")); err == nil {
				_, _ = w.Write(b)
			}
			return
		}
		files.ServeHTTP(w, r)
	})
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// securityHeaders adds browser hardening headers to every HTTPS response.
func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

// agentDownloads serves only agent binaries and their checksums from dir, so other
// build output there (such as master.exe) is never public.
func agentDownloads(dir string) http.Handler {
	files := http.StripPrefix("/download/", http.FileServer(http.Dir(dir)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Base(r.URL.Path)
		cli := name == "superpower.exe" || name == "superpower-linux-amd64" || name == "superpower-darwin-arm64" // operator CLI
		if !strings.HasPrefix(name, "superpower-agent") && name != "SHA256SUMS.txt" && !cli {
			http.NotFound(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})
}
