// Package collect has one test that collects everything once, behind harness run.
package collect

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/compliance-framework/plugin-github-repositories/integration/host"
)

func TestMain(m *testing.M) {
	code := m.Run()
	host.Clean()
	os.Exit(code)
}

// TestCollect reads all that the plugin can read, with each way to sign in. It starts nothing itself: harness run gives
// it the address and the credentials, and judges the calls. harness run also refuses every other address, so the plugin's
// modules have to be there already: go mod download at the root of the repo gets them.
func TestCollect(t *testing.T) {
	if os.Getenv("EMU_URL") == "" {
		t.Skip("EMU_URL is not set: harness run sets it")
	}
	folder := func(name string) string {
		dir, err := filepath.Abs(filepath.Join("..", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	policies := host.Policies{Repository: folder("repository"), Dependency: folder("dependency")}
	for name, credentials := range map[string]map[string]string{
		"token": {"token": os.Getenv("EMU_TOKEN")},
		"app": {
			"app_id":           os.Getenv("EMU_APP_ID"),
			"installation_id":  os.Getenv("EMU_INSTALLATION_ID"),
			"private_key_file": os.Getenv("EMU_APP_KEY_FILE"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := map[string]string{"organization": "example-org", "base_url": os.Getenv("EMU_URL"), "dependency_health_enabled": "true"}
			for key, value := range credentials {
				config[key] = value
			}
			result := host.Run(t, config, policies)
			if result.Err != nil {
				t.Fatal(result.Err)
			}
			if len(result.Repositories) == 0 || len(result.Dependencies) == 0 {
				t.Errorf("%d repositories and %d dependencies, want some of both", len(result.Repositories), len(result.Dependencies))
			}
		})
	}
}
