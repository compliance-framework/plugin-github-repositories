package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-github/v93/github"
)

// Many repositories have the same dependency, and one error for it is enough.
func TestUnreadDependencyDataIsNamedOnce(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	plugin := newTestPlugin(t, server.URL)
	dependency := func(name string) *RepositoryDependency {
		dep := newRepositoryDependency(goModuleDependency{Name: name, Version: "v1.0.0", Direct: true})
		resolveDependencyRepository(dep)
		if dep.Repository.Resolved {
			plugin.collectDependencyRepositoryFacts(t.Context(), dep)
		}
		return dep
	}

	seen := map[string]bool{}
	first := unreadDependencyData([]*RepositoryDependency{dependency("github.com/gone/lib"), dependency("golang.org/x/mod")}, seen)
	if len(first) != 1 || !strings.Contains(first[0].Error(), "could not read the repository of the dependency gone/lib") || !isHTTPStatusError(first[0], 404) {
		t.Fatalf("errors = %v, want one with the 404 for gone/lib", first)
	}
	second := unreadDependencyData([]*RepositoryDependency{dependency("github.com/gone/lib/v2"), dependency("github.com/gone/other")}, seen)
	if len(second) != 1 || !strings.Contains(second[0].Error(), "gone/other") {
		t.Fatalf("errors = %v, want one for gone/other only", second)
	}
}

// A repository without a go.mod has no Go code. One whose go.mod is refused may have some.
func TestUnreadGoMod(t *testing.T) {
	for status, want := range map[int]int{http.StatusNotFound: 0, http.StatusForbidden: 1, http.StatusInternalServerError: 1} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "{}", status)
		}))
		repo := &github.Repository{Name: new("target"), FullName: new("source/target"), Owner: &github.User{Login: new("source")}}
		deps, err := newTestPlugin(t, server.URL).gatherRepositoryDependencies(t.Context(), repo, func(*RepositoryDependency) error { return nil })
		server.Close()
		if err != nil || len(deps) != 1 {
			t.Fatalf("%d: %d dependencies and the error %v, want the gap only", status, len(deps), err)
		}
		errs := unreadDependencyData(deps, map[string]bool{})
		if len(errs) != want {
			t.Errorf("%d: errors = %v, want %d", status, errs, want)
		}
		if want == 1 && !strings.Contains(errs[0].Error(), "could not read the go.mod of source/target") {
			t.Errorf("%d: error = %v", status, errs[0])
		}
	}
}
