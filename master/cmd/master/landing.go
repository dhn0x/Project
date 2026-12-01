package main

import (
	"embed"
	"net/http"
)

// landingAssets are the SuperPower logo files for the homepage (also the favicon).
//
//go:embed assets/favicon.ico assets/logo.png assets/wordmark.png assets/wordmark-dark.png
var landingAssets embed.FS

// landingPage is the homepage of the agents' port (https://superpower.example.com/):
// the SuperPower logo and "authorized use only" (a bare 404 tends to get unknown domains
// blocked by firewall URL filters). Static: no login, no links, no details.
func landingPage(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=3600")
	setLandingSecurity(h)
	h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write([]byte(landingHTML))
}

// landingAsset serves one embedded logo file, e.g. landingAsset("favicon.ico", "image/x-icon").
func landingAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := landingAssets.ReadFile("assets/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", contentType)
		h.Set("Cache-Control", "public, max-age=86400")
		setLandingSecurity(h)
		_, _ = w.Write(b)
	}
}

func setLandingSecurity(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

// robotsTxt keeps search engines off the whole host.
func robotsTxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
}

const landingHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#00AEEF">
<title>SuperPower</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/logo.png">
<style>
  :root { --bg:#ffffff; --bg2:#eaf7fd; --ink:#10498B; --muted:#5b6f8c; --cyan:#00AEEF; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#07101f; --bg2:#0c1d36; --ink:#e6eefb; --muted:#8ea3c4; }
  }
  html, body { height:100%; margin:0; }
  body { display:flex; align-items:center; justify-content:center; padding:0 16px; text-align:center;
         background: radial-gradient(900px 500px at 50% -10%, var(--bg2), transparent 70%), var(--bg);
         color:var(--ink); font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  img { width:min(360px, 80vw); height:auto; display:block; margin:0 auto 22px; }
  .line { width:56px; height:3px; border-radius:2px; background:var(--cyan); margin:0 auto 18px; }
  h1 { font-size:1.15rem; font-weight:600; letter-spacing:.18em; text-transform:uppercase; margin:0 0 6px; }
  p { color:var(--muted); margin:0; }
</style>
</head>
<body>
<main>
  <picture>
    <source srcset="/wordmark-dark.png" media="(prefers-color-scheme: dark)">
    <img src="/wordmark.png" alt="SuperPower" width="642" height="174">
  </picture>
  <div class="line"></div>
  <h1>SuperPower</h1>
  <p>Private system. Authorized use only.</p>
</main>
</body>
</html>
`
