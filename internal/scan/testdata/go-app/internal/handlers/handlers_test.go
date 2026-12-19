package handlers

import (
	"os"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestHealth(t *testing.T) {
	r := chi.NewRouter()
	r.Get("/only-in-tests", Health)
	_ = os.Getenv("TEST_ONLY_SETTING")
}
