package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v94/github"
	"github.com/hashicorp/go-hclog"
)

func TestValidateBaseURL(t *testing.T) {
	for value, valid := range map[string]bool{
		"":                                  true,
		"https://github.example.com/api/v3": true,
		"http://127.0.0.1:8080/":            true,
		"github.example.com":                false,
		"/api/v3":                           false,
		"ftp://github.example.com":          false,
		"https://user:pass@example.com":     false,
		"https://example.com?a=b":           false,
		"https://example.com/#a":            false,
		"https://exa mple.com":              false,
	} {
		cfg := PluginConfig{AuthConfig: AuthConfig{Token: "t", BaseURL: value}, Organization: "octocat"}
		if err := cfg.Validate(); (err == nil) != valid {
			t.Errorf("base_url %q: error = %v, want valid = %t", value, err, valid)
		}
	}
}

func TestGitHubClientsDefaultToGitHub(t *testing.T) {
	rest, _, err := (&AuthConfig{Token: "t"}).githubClients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := rest.BaseURL(); got != "https://api.github.com/" {
		t.Errorf("REST address = %s", got)
	}
}

// Every client goes to base_url, and so does the exchange of an app's key for a token.
func TestGitHubClientsUseBaseURL(t *testing.T) {
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			writeJSON(t, w, map[string]any{"token": "ghs_abc", "expires_at": time.Now().Add(time.Hour)})
		case strings.HasSuffix(r.URL.Path, "/graphql"):
			writeJSON(t, w, map[string]any{"data": map[string]any{"viewer": map[string]any{"login": "octocat"}}})
		default:
			writeJSON(t, w, map[string]any{"full_name": "acme/widget"})
		}
	}))
	defer server.Close()

	for path, graphql := range map[string]string{"": "/graphql", "/": "/graphql", "/api/v3": "/api/graphql", "/api/v3/": "/api/graphql", "/github": "/github/graphql"} {
		root := strings.TrimSuffix(path, "/")
		for name, cfg := range map[string]AuthConfig{
			"token": {Token: "ghp_abc"},
			"app":   {AppID: "1", InstallationID: "2", PrivateKey: string(testPrivateKey(t))},
		} {
			got = nil
			cfg.BaseURL = server.URL + path
			rest, gql, err := cfg.githubClients(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := rest.Repositories.Get(t.Context(), "acme", "widget"); err != nil {
				t.Fatal(err)
			}
			var q struct{ Viewer struct{ Login string } }
			if err := gql.Query(t.Context(), &q, nil); err != nil {
				t.Fatal(err)
			}
			want := []string{"GET " + root + "/repos/acme/widget", "POST " + graphql}
			if name == "app" {
				want = append([]string{"POST " + root + "/app/installations/2/access_tokens"}, want...)
			}
			if !slices.Equal(got, want) {
				t.Errorf("base_url %q with %s: calls = %q, want %q", path, name, got, want)
			}
		}
	}
}

// pagedServer serves a list in pages of one entry, whatever size the client asks for.
func pagedServer(t *testing.T, pages ...any) *GithubReposPlugin {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := 1
		if v := r.URL.Query().Get("page"); v != "" {
			if err := json.Unmarshal([]byte(v), &page); err != nil {
				t.Error(err)
			}
		}
		if page < len(pages) {
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=%d>; rel="next"`, server.URL, r.URL.Path, page+1))
		}
		writeJSON(t, w, pages[page-1])
	}))
	t.Cleanup(server.Close)
	l := &GithubReposPlugin{Logger: hclog.NewNullLogger(), config: &PluginConfig{}}
	var err error
	if l.githubClient, l.graphqlClient, err = (&AuthConfig{Token: "t", BaseURL: server.URL}).githubClients(t.Context()); err != nil {
		t.Fatal(err)
	}
	return l
}

func widget() *github.Repository {
	return &github.Repository{Name: new("widget"), FullName: new("acme/widget"), Owner: &github.User{Login: new("acme")}}
}

func TestGatherConfiguredWorkflowsReadsEveryPage(t *testing.T) {
	page := func(names ...string) map[string]any {
		list := []map[string]any{}
		for _, name := range names {
			list = append(list, map[string]any{"name": name})
		}
		return map[string]any{"total_count": 2, "workflows": list}
	}
	workflows, err := pagedServer(t, page("ci"), page("release")).GatherConfiguredWorkflows(t.Context(), widget())
	if err != nil {
		t.Fatal(err)
	}
	if len(workflows) != 2 || workflows[1].GetName() != "release" {
		t.Errorf("workflows = %v, want ci and release", workflows)
	}
	// Policies tell an empty list from one that is missing.
	if workflows, err = pagedServer(t, page()).GatherConfiguredWorkflows(t.Context(), widget()); err != nil || workflows == nil || len(workflows) != 0 {
		t.Errorf("workflows = %#v, %v, want an empty list", workflows, err)
	}
}

func TestListRulesForBranchReadsEveryPage(t *testing.T) {
	rule := func(kind string, id int) map[string]any {
		return map[string]any{"type": kind, "ruleset_source_type": "Repository", "ruleset_source": "acme/widget", "ruleset_id": id}
	}
	l := pagedServer(t, []any{rule("deletion", 1)}, []any{rule("deletion", 2), rule("non_fast_forward", 2)})
	rules, err := l.listRulesForBranch(t.Context(), widget(), "main")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.Deletion) != 2 || rules.Deletion[1].RulesetID != 2 || len(rules.NonFastForward) != 1 {
		t.Errorf("rules = %+v, want two deletion rules and one non_fast_forward", rules)
	}
}
