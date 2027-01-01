package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-github/v94/github"
)

// newAccessTestPlugin serves the given GitHub API paths and returns a plugin pointed at them.
// Paths not in routes get 403 Forbidden.
func newAccessTestPlugin(t *testing.T, routes map[string]any) *GithubReposPlugin {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(t, w, map[string]any{"message": "Resource not accessible by integration"})
			return
		}
		writeJSON(t, w, body)
	}))
	t.Cleanup(server.Close)

	plugin := newTestPlugin(t, server.URL)
	plugin.config.Organization = "acme"
	return plugin
}

func accessTestRepo() *github.Repository {
	return &github.Repository{
		Name:     new("widget"),
		FullName: new("acme/widget"),
		Owner:    &github.User{Login: new("acme")},
	}
}

// TestGatherAccessListsReturnEmptyNotNil verifies that a repository or organization with no
// collaborators or teams yields [] (data fetched, nothing there) rather than nil, which policies
// read as "data not available" and skip.
func TestGatherAccessListsReturnEmptyNotNil(t *testing.T) {
	plugin := newAccessTestPlugin(t, map[string]any{
		"/orgs/acme/teams":                 []any{},
		"/repos/acme/widget/collaborators": []any{},
		"/repos/acme/widget/teams":         []any{},
	})
	repo := accessTestRepo()

	orgTeams, err := plugin.GatherOrgTeams(t.Context())
	if err != nil {
		t.Fatalf("GatherOrgTeams returned error: %v", err)
	}
	if orgTeams == nil || len(orgTeams) != 0 {
		t.Fatalf("expected non-nil empty org teams, got %#v", orgTeams)
	}

	collaborators, err := plugin.GatherRepositoryCollaborators(t.Context(), repo)
	if err != nil {
		t.Fatalf("GatherRepositoryCollaborators returned error: %v", err)
	}
	if collaborators == nil || len(collaborators) != 0 {
		t.Fatalf("expected non-nil empty collaborators, got %#v", collaborators)
	}

	repositoryTeams, err := plugin.GatherRepositoryTeams(t.Context(), repo, orgTeams)
	if err != nil {
		t.Fatalf("GatherRepositoryTeams returned error: %v", err)
	}
	if repositoryTeams == nil || len(repositoryTeams) != 0 {
		t.Fatalf("expected non-nil empty repository teams, got %#v", repositoryTeams)
	}

	payload, err := json.Marshal(&SaturatedRepository{
		Settings:        repo,
		OrgTeams:        orgTeams,
		Collaborators:   collaborators,
		RepositoryTeams: repositoryTeams,
	})
	if err != nil {
		t.Fatalf("failed to marshal policy input: %v", err)
	}
	for _, want := range []string{`"org_teams":[]`, `"collaborators":[]`, `"repository_teams":[]`} {
		if !strings.Contains(string(payload), want) {
			t.Errorf("expected policy input to contain %s, got %s", want, payload)
		}
	}
}

// TestGatherAccessListsReturnNilWhenForbidden verifies that a permission error yields nil, so policies
// report the data as unavailable, and an error, so that somebody sees it.
func TestGatherAccessListsReturnNilWhenForbidden(t *testing.T) {
	plugin := newAccessTestPlugin(t, nil)
	repo := accessTestRepo()

	orgTeams, err := plugin.GatherOrgTeams(t.Context())
	if !errors.Is(err, errRefused) {
		t.Fatalf("GatherOrgTeams returned the error %v, want errRefused", err)
	}
	if orgTeams != nil {
		t.Fatalf("expected nil org teams on permission error, got %#v", orgTeams)
	}

	collaborators, err := plugin.GatherRepositoryCollaborators(t.Context(), repo)
	if !errors.Is(err, errRefused) {
		t.Fatalf("GatherRepositoryCollaborators returned the error %v, want errRefused", err)
	}
	if collaborators != nil {
		t.Fatalf("expected nil collaborators on permission error, got %#v", collaborators)
	}

	repositoryTeams, err := plugin.GatherRepositoryTeams(t.Context(), repo, nil)
	if !errors.Is(err, errRefused) {
		t.Fatalf("GatherRepositoryTeams returned the error %v, want errRefused", err)
	}
	if repositoryTeams != nil {
		t.Fatalf("expected nil repository teams on permission error, got %#v", repositoryTeams)
	}

	payload, err := json.Marshal(&SaturatedRepository{
		Settings:        repo,
		OrgTeams:        orgTeams,
		Collaborators:   collaborators,
		RepositoryTeams: repositoryTeams,
	})
	if err != nil {
		t.Fatalf("failed to marshal policy input: %v", err)
	}
	for _, want := range []string{`"org_teams":null`, `"collaborators":null`, `"repository_teams":null`} {
		if !strings.Contains(string(payload), want) {
			t.Errorf("expected policy input to contain %s, got %s", want, payload)
		}
	}
}
