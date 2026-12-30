package main

import (
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"
)

const sbomReport = "/repos/acme/widget/dependency-graph/sbom/"

// serveSBOM answers the three calls for an SBOM that is ready at once.
func serveSBOM(t *testing.T, w http.ResponseWriter, r *http.Request, sbom any) {
	t.Helper()
	switch {
	case path.Base(r.URL.Path) == "generate-report":
		w.WriteHeader(http.StatusCreated)
		writeJSON(t, w, map[string]any{"sbom_url": "https://api.github.com" + path.Dir(r.URL.Path) + "/fetch-report/some-id"})
	case strings.HasSuffix(r.URL.Path, "/fetch-report/some-id"):
		http.Redirect(w, r, "http://"+r.Host+"/download?sig=secret", http.StatusFound)
	case r.URL.Path == "/download" && r.URL.RawQuery == "sig=secret":
		writeJSON(t, w, sbom)
	default:
		t.Errorf("unexpected request for an SBOM: %s", r.URL.Path)
		http.NotFound(w, r)
	}
}

func sbomTestPlugin(t *testing.T, handler http.HandlerFunc) *GithubReposPlugin {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	plugin := newTestPlugin(t, server.URL)
	plugin.retry = retryPolicy{attempts: 3, baseDelay: time.Millisecond, maxDelay: 5 * time.Millisecond}
	plugin.sbomPolling = sbomPolling{delay: time.Millisecond, maxDelay: 2 * time.Millisecond, timeout: 100 * time.Millisecond}
	return plugin
}

// TestGatherSBOMWaitsForTheReport answers 202 twice, and fails the first download.
func TestGatherSBOMWaitsForTheReport(t *testing.T) {
	fetches, downloads := 0, 0
	plugin := sbomTestPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, sbomReport+"fetch-report/"):
			if fetches++; fetches < 3 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
		case r.URL.Path == "/download":
			if downloads++; downloads < 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		serveSBOM(t, w, r, map[string]any{"spdxVersion": "SPDX-2.3", "packages": []any{map[string]any{"name": "a"}}})
	})

	sbom, err := plugin.GatherSBOM(t.Context(), accessTestRepo())
	if err != nil {
		t.Fatal(err)
	}
	if got := sbom.SBOM.GetSPDXVersion(); got != "SPDX-2.3" || len(sbom.SBOM.Packages) != 1 {
		t.Errorf("got version %q with %d packages, want SPDX-2.3 with 1", got, len(sbom.SBOM.Packages))
	}
	if fetches != 3 || downloads != 2 {
		t.Errorf("got %d fetches and %d downloads, want 3 and 2", fetches, downloads)
	}
}

func TestGatherSBOMWithoutAnSBOM(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		plugin := sbomTestPlugin(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		if sbom, err := plugin.GatherSBOM(t.Context(), accessTestRepo()); sbom != nil || err != nil {
			t.Errorf("%d: got %v and error %v, want neither", code, sbom, err)
		}
	}
}

// TestGatherSBOMReportsWhatFails verifies that an SBOM that GitHub has does not read as none when it cannot
// be fetched, and that the error does not repeat the signature of the download.
func TestGatherSBOMReportsWhatFails(t *testing.T) {
	for name, tc := range map[string]struct {
		failing string
		fail    http.HandlerFunc
		want    string
	}{
		"never ready":      {sbomReport + "fetch-report/some-id", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }, "not generated it after"},
		"fetch refused":    {sbomReport + "fetch-report/some-id", status(t, http.StatusForbidden, "no"), "403"},
		"download refused": {"/download", status(t, http.StatusForbidden, "no"), "403 the download of the SBOM was refused"},
		"download fails":   {"/download", truncatedBody(t), "unexpected EOF"},
		"connection lost":  {"/download", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			plugin := sbomTestPlugin(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.failing {
					tc.fail(w, r)
					return
				}
				serveSBOM(t, w, r, map[string]any{})
			})
			sbom, err := plugin.GatherSBOM(t.Context(), accessTestRepo())
			if err == nil || sbom != nil {
				t.Fatalf("got %v and error %v, want an error alone", sbom, err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "SBOM of acme/widget") {
				t.Errorf("got error %q, want one of acme/widget with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error has the signature of the download: %v", err)
			}
		})
	}
}
