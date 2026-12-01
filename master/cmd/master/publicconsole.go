package main

import (
	"log"
	"net/http"
	"sync"
	"time"
)

// publicConsoleHandler temporarily serves the console (GUI + API) on the agents'
// port, e.g. for a demo. Agent, installer and enroll routes keep going to amux;
// everything else (the homepage and unknown paths) goes to the console until the
// deadline, after which the port is back to agent routes + the private homepage.
func publicConsoleHandler(amux *http.ServeMux, console http.Handler, until time.Time) http.Handler {
	log.Printf("public console ON on the agents' port until %s", until.Format("15:04:05"))
	var once sync.Once
	time.AfterFunc(time.Until(until), func() {
		once.Do(func() { log.Printf("public console OFF (time limit reached)") })
	})
	landing := map[string]bool{"GET /{$}": true, "GET /robots.txt": true, "GET /favicon.ico": true,
		"GET /logo.png": true, "GET /wordmark.png": true, "GET /wordmark-dark.png": true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if time.Now().Before(until) {
			if _, pattern := amux.Handler(r); pattern == "" || landing[pattern] {
				console.ServeHTTP(w, r)
				return
			}
		}
		amux.ServeHTTP(w, r)
	})
}
