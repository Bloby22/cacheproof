package origin_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bloby22/cacheproof/internal/origin"
)

func get(t *testing.T, url, identity string) (http.Header, string) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if identity != "" {
		req.Header.Set("Authorization", "Bearer canary-"+identity)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.Header, string(body)
}

func TestParseMode(t *testing.T) {
	for _, m := range origin.Modes {
		if _, err := origin.ParseMode(string(m)); err != nil {
			t.Errorf("mode %s rejected: %v", m, err)
		}
	}
	if _, err := origin.ParseMode("sometimes-leaky"); err == nil {
		t.Fatal("unknown mode must be rejected")
	}
}

func TestCorrectModeCachesPublicNotPrivate(t *testing.T) {
	srv := httptest.NewServer(origin.New(origin.ModeCorrect).Handler())
	defer srv.Close()

	h1, _ := get(t, srv.URL+"/r?cp_profile=public&cp_run=t1", "alice")
	h2, _ := get(t, srv.URL+"/r?cp_profile=public&cp_run=t1", "bob")
	if h1.Get("X-Cacheproof-Cache") != "miss" || h2.Get("X-Cacheproof-Cache") != "hit" {
		t.Fatalf("public response should be cached: %s then %s",
			h1.Get("X-Cacheproof-Cache"), h2.Get("X-Cacheproof-Cache"))
	}

	_, aliceBody := get(t, srv.URL+"/r?cp_profile=private&cp_run=t1", "alice")
	hBob, bobBody := get(t, srv.URL+"/r?cp_profile=private&cp_run=t1", "bob")
	if hBob.Get("X-Cacheproof-Cache") != "miss" {
		t.Fatal("private response must not be served from the shared cache")
	}
	if !strings.Contains(aliceBody, "canary-alice") || !strings.Contains(bobBody, "canary-bob") {
		t.Fatalf("each identity must get its own body: %q vs %q", aliceBody, bobBody)
	}
}

func TestLeakyPrivateModeServesAcrossIdentities(t *testing.T) {
	srv := httptest.NewServer(origin.New(origin.ModeLeakyPrivate).Handler())
	defer srv.Close()
	get(t, srv.URL+"/r?cp_profile=private&cp_run=t2", "alice")
	_, bobBody := get(t, srv.URL+"/r?cp_profile=private&cp_run=t2", "bob")
	if !strings.Contains(bobBody, "canary-alice") {
		t.Fatalf("leaky mode should serve alice's body to bob, got %q", bobBody)
	}
}
