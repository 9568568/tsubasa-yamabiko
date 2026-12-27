// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package anew

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AFK-in-RL/tsubasa/internal/update"
)

func TestCustomForkUpdateGuard(t *testing.T) {
	if !update.Disabled() {
		t.Fatal("update.Disabled() = false, want true on custom Yamabiko fork build")
	}

	if _, err := update.Newest(context.Background(), "tsubasa-tun"); err == nil || !strings.Contains(err.Error(), "custom fork build") {
		t.Fatalf("update.Newest err = %v, want custom fork build error", err)
	}

	f := update.Of(t.TempDir() + "/tsubasa-tun")
	if err := f.Get(context.Background(), "tsubasa-tun", "313.99"); err == nil || !strings.Contains(err.Error(), "custom fork build") {
		t.Fatalf("Files.Get err = %v, want custom fork build error", err)
	}

	run := &Run{program: "tsubasa-tun", files: f}
	mux := http.NewServeMux()
	run.Handle(mux, nil)

	// GET /v1/update returns 200 with newer=false and custom_build=true (no red UI errors).
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/update", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/update status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Release     string `json:"release"`
		Newer       bool   `json:"newer"`
		CustomBuild bool   `json:"custom_build"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET /v1/update: %v", err)
	}
	if got.Release != "" || got.Newer || !got.CustomBuild {
		t.Fatalf("GET /v1/update = %+v, want release=\"\" newer=false custom_build=true", got)
	}

	// POST /v1/update refuses with HTTP 400 and clear custom fork error.
	recPost := httptest.NewRecorder()
	mux.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/v1/update", nil))
	if recPost.Code != http.StatusBadRequest {
		t.Fatalf("POST /v1/update status = %d, want 400; body=%s", recPost.Code, recPost.Body.String())
	}
	if !strings.Contains(recPost.Body.String(), "custom fork build") {
		t.Fatalf("POST /v1/update body = %q, want custom fork build message", recPost.Body.String())
	}
}
