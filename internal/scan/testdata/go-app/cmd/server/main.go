package main

import (
	"net/http"
	"os"

	"github.com/acme/orders-api/v2/internal/handlers"
	"github.com/go-chi/chi/v5"
)

type config struct {
	StripeKey string `envconfig:"STRIPE_SECRET_KEY"`
	Webhook   string `env:"STRIPE_WEBHOOK_SECRET,required"`
}

func main() {
	r := chi.NewRouter()
	r.Get("/healthz", handlers.Health)
	r.Mount("/api/v1", api())

	mux := http.NewServeMux()
	mux.HandleFunc("GET /files/{path...}", handlers.Health)
	mux.Handle("/", r)

	key, _ := os.LookupEnv("JWT_SIGNING_KEY")
	_ = os.Getenv("TEST_DB_PATH")
	_ = key
	http.ListenAndServe(os.Getenv("LISTEN_ADDR"), mux)
}

func api() http.Handler {
	r := chi.NewRouter()
	r.Get("/orders", handlers.Health)
	r.Get("/orders/{id}", handlers.Health)
	r.Post("/orders/{id}/refund", handlers.Health)
	r.Put("/orders/{id}/", handlers.Health) // chi, gin and echo match the slash itself, not a subtree
	mux := http.NewServeMux()
	mux.Handle("/static/", http.FileServer(http.Dir("static"))) // ServeMux serves all under it
	return r
}
