// Package integration has the tests that run the built plugin against the emulator. Run them with -count=1: Go does not
// see that the plugin changed.
package integration

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-github-repositories/emulator"
	"github.com/compliance-framework/plugin-github-repositories/integration/host"
	"github.com/compliance-framework/plugin-github-repositories/integration/storage"
)

func TestMain(m *testing.M) {
	if err := host.Build(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	kittest.Trap()
	code := m.Run()
	host.Clean()
	os.Exit(code)
}

var (
	repositoryPolicies = host.Policies{Repository: folder("repository")}
	dependencyPolicies = host.Policies{Dependency: folder("dependency")}
)

func folder(name string) string {
	dir, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		panic(err)
	}
	return dir
}

func start(t *testing.T) *kittest.Env {
	return kittest.Start(t, emulator.Contract, emulator.WithStorage(storage.Serve))
}

// config has the plugin collect example-org, with a token unless the options say otherwise.
func config(env *kittest.Env, options map[string]string) map[string]string {
	out := map[string]string{"organization": "example-org", "token": env.Creds.Token, "base_url": env.URL}
	maps.Copy(out, options)
	return out
}

func app(env *kittest.Env) map[string]string {
	return map[string]string{"token": "", "app_id": fmt.Sprint(env.Creds.App.ID), "installation_id": fmt.Sprint(env.Creds.App.InstallationID), "private_key_file": env.Creds.KeyFile}
}

func succeed(t *testing.T, result *host.Result) *host.Result {
	t.Helper()
	if result.Err != nil {
		t.Fatal(result.Err)
	}
	return result
}

// at follows a path such as open_pull_requests.3.reviews in an input, and gives nil where it leads nowhere.
func at(value any, path string) any {
	for part := range strings.SplitSeq(path, ".") {
		switch v := value.(type) {
		case map[string]any:
			value = v[part]
		case []any:
			i := -1
			if _, err := fmt.Sscan(part, &i); err != nil || i < 0 || i >= len(v) {
				return nil
			}
			value = v[i]
		default:
			return nil
		}
	}
	return value
}

// pluck gives a field of every object in a list.
func pluck(value any, field string) string {
	list, _ := value.([]any)
	out := []string{}
	for _, item := range list {
		out = append(out, fmt.Sprint(at(item, field)))
	}
	return strings.Join(out, " ")
}

func want(t *testing.T, what string, got any, want string) {
	t.Helper()
	if fmt.Sprint(got) != want {
		t.Errorf("%s = %v, want %s", what, got, want)
	}
}

func TestRepositories(t *testing.T) {
	for name, credentials := range map[string]func(*kittest.Env) map[string]string{
		"token": func(*kittest.Env) map[string]string { return nil },
		"app":   app,
	} {
		t.Run(name, func(t *testing.T) {
			env := start(t)
			got := succeed(t, host.Run(t, config(env, credentials(env)), repositoryPolicies)).Repositories
			// The archived repositories are left out.
			want(t, "repositories", slices.Sorted(maps.Keys(got)), "[app tools]")

			in := got["app"]
			want(t, "settings", at(in, "settings.full_name"), "example-org/app")
			want(t, "secret scanning", at(in, "settings.security_and_analysis.secret_scanning.status"), "enabled")
			want(t, "workflows", pluck(in["workflows"], "name"), "CI Security Job 1 Job 2")
			want(t, "workflow runs", len(in["workflow_runs"].([]any)), "6")
			want(t, "protected branches", in["protected_branches"], "[main release-1 release-2]")
			want(t, "strict checks of main", at(in, "required_status_checks.main.strict"), "true")
			want(t, "enforced for admins", at(in, "branch_protection_rules.main.enforce_admins.enabled"), "true")
			want(t, "signatures of main", at(in, "effective_branch_rules.main.required_signatures"), "true")
			want(t, "code scanning of main", at(in, "effective_branch_rules.main.code_scanning_tools"), "[CodeQL]")
			want(t, "approvals of main", at(in, "effective_branch_rules.main.required_approving_review_count"), "1")
			want(t, "last release", at(in, "last_release.tag_name"), "v1.4.0")
			want(t, "packages", pluck(at(in, "sbom.sbom.packages"), "name"), "lib mod")
			want(t, "open pull requests", pluck(in["pull_requests"], "title"), "Change 1 Change 2 Bump lib Add the export")
			for field, expected := range map[string]string{"additions": "30", "deletions": "10", "changed_files": "2"} {
				want(t, field+" of a pull request", at(in, "pull_requests.3."+field), expected)
			}
			want(t, "reviews", pluck(at(in, "pull_requests.3.reviews"), "state"), "CHANGES_REQUESTED COMMENTED COMMENTED")
			want(t, "comments of a thread", pluck(at(in, "pull_requests.3.reviews.0.threads.0.comments"), "body"), "Why this? Because Because")
			want(t, "teams", pluck(in["org_teams"], "slug"), "platform security squad-1 squad-2")
			want(t, "members of a team", at(in, "org_teams.0.members"), "[alice member-1 member-2]")
			want(t, "teams of the repository", pluck(in["repository_teams"], "permission"), "admin push push")
			want(t, "direct collaborators", len(in["collaborators"].([]any)), "0")
			want(t, "environments", pluck(in["environments"], "name"), "production staging preview-1 preview-2")
			want(t, "reviewers of production", pluck(at(in, "environments.0.protection_rules.0.reviewers"), "type"), "Team User")
			want(t, "failed deployments", len(in["failed_deployments"].([]any)), "1")

			in = got["tools"]
			want(t, "direct collaborators of tools", pluck(in["collaborators"], "login"), "alice contractor-1 contractor-2")
			for _, field := range []string{"last_release", "sbom"} {
				want(t, field+" of tools", in[field], "<nil>")
			}
		})
	}
}

// The ids of the evidence tell the agent what it has seen before.
func TestEvidenceKeepsItsIDs(t *testing.T) {
	env := start(t)
	first := succeed(t, host.Run(t, config(env, nil), repositoryPolicies)).UUIDs()
	if second := succeed(t, host.Run(t, config(env, nil), repositoryPolicies)).UUIDs(); len(first) != 2 || !slices.Equal(first, second) {
		t.Errorf("ids = %s, then %s, want the same two", first, second)
	}
}

func TestIncludedAndExcludedRepositories(t *testing.T) {
	env := start(t)
	for option, expected := range map[string]string{"included_repositories": "[tools]", "excluded_repositories": "[app]"} {
		result := succeed(t, host.Run(t, config(env, map[string]string{option: "tools"}), repositoryPolicies))
		want(t, option, slices.Sorted(maps.Keys(result.Repositories)), expected)
	}
}

// Lists that are longer than a page: 100 workflows, 50 threads and 50 comments.
func TestLongLists(t *testing.T) {
	env := start(t)
	state := env.State()
	seed := func(resource, parent, key string, change map[string]any) {
		object := maps.Clone(state[resource][key])
		if object == nil {
			t.Fatalf("the baseline has no %s %s", resource, key)
		}
		maps.Copy(object, change)
		text, err := json.Marshal(map[string]any{
			"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "Scenario", "clock": "2026-01-15T12:00:00Z", "metadata": map[string]any{"name": "long", "description": "Lists of several pages"},
			"state": map[string]any{resource: []any{map[string]any{"parent": parent, "repeat": 120, "object": object}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		env.Seed(string(text))
	}
	id := func(resource, key string) map[string]any { return map[string]any{"$id": resource + ":" + key} }
	seed("workflow", "example-org/app", "example-org/app/.github/workflows/ci.yml", map[string]any{"path": ".github/workflows/long-{{n}}.yml", "id": id("workflow", "long-{{n}}")})
	seed("thread", "example-org/app/1", "example-org/app/1/1", map[string]any{"n": "long-{{n}}", "id": id("thread", "example-org/app/1/long-{{n}}")})
	seed("thread_comment", "example-org/app/1/1", "example-org/app/1/1/1", map[string]any{"n": "long-{{n}}", "id": id("thread_comment", "example-org/app/1/1/long-{{n}}")})

	in := succeed(t, host.Run(t, config(env, map[string]string{"included_repositories": "app"}), repositoryPolicies)).Repositories["app"]
	want(t, "workflows", len(in["workflows"].([]any)), "124")
	threads, comments := 0, 0
	for _, record := range env.Transcript() {
		if record.Op == "Query.node" {
			threads++
		}
	}
	if threads < 4 {
		t.Errorf("Query.node was called %d times: the threads and the comments have more than one page each", threads)
	}
	for _, thread := range at(in, "pull_requests.3.reviews.0.threads").([]any) {
		comments = max(comments, len(at(thread, "comments").([]any)))
	}
	want(t, "comments of the long thread", comments, "123")
}

// A limit that leaves pull requests out shows in the input and in each evidence of the repository, and nowhere else.
func TestOpenPullRequestsLimit(t *testing.T) {
	env := start(t)
	for limit, expected := range map[string]struct {
		count  int
		capped bool
	}{"2": {2, true}, "4": {4, false}} {
		result := succeed(t, host.Run(t, config(env, map[string]string{"max_open_pull_requests": limit}), repositoryPolicies))
		in := result.Repositories["app"]
		want(t, "open pull requests with limit "+limit, len(in["pull_requests"].([]any)), fmt.Sprint(expected.count))
		want(t, "capped with limit "+limit, in["pull_requests_capped"], fmt.Sprint(expected.capped))
		want(t, "capped in tools", result.Repositories["tools"]["pull_requests_capped"], "false")
		for _, evidence := range result.Evidence {
			limits := []string{}
			for _, prop := range evidence.GetProps() {
				if prop.GetName() == "open_pull_requests_limit_reached" {
					limits = append(limits, prop.GetValue())
				}
			}
			shown := "[]"
			if expected.capped && evidence.GetLabels()["repository"] == "app" {
				shown = "[" + limit + "]"
			}
			want(t, "limit in the evidence of "+evidence.GetLabels()["repository"], limits, shown)
		}
	}
}

// What the plugin cannot read at all stops the run, and the agent reports it.
func TestFailures(t *testing.T) {
	for _, op := range []string{"repos/list-for-org", "actions/list-repo-workflows", "pulls/list"} {
		t.Run(strings.ReplaceAll(op, "/", "-"), func(t *testing.T) {
			env := start(t)
			env.Faults(contract.Fault{Kind: "server-error", Op: op, Status: http.StatusBadGateway})
			if result := host.Run(t, config(env, nil), repositoryPolicies); result.Err == nil || len(result.Evidence) != 0 {
				t.Errorf("error = %v with %d evidence, want an error and none", result.Err, len(result.Evidence))
			}
		})
	}
}

// Without the branch rules a policy would see violations that are none, so the repository is left out and the run fails.
func TestUnreadableBranchRules(t *testing.T) {
	env := start(t)
	env.Faults(contract.Fault{Kind: "status", Op: "repos/get-branch-rules", Status: http.StatusForbidden})
	result := host.Run(t, config(env, nil), repositoryPolicies)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "example-org/app") || !strings.Contains(result.Err.Error(), "example-org/tools") {
		t.Errorf("error = %v, want one that names both repositories", result.Err)
	}
	want(t, "evidence", len(result.Evidence), "0")
}

// What a policy would take for missing instead of unreadable leaves the repository out, and the run fails. example-org/tools
// has no pull requests and no deployments, so its evidence is there.
func TestUnreadableData(t *testing.T) {
	for op, expected := range map[string]struct {
		fault        contract.Fault
		names        string
		repositories string
	}{
		"Query.nodes":                        {contract.Fault{Kind: "server-error", Status: http.StatusBadGateway}, "size of the pull requests of example-org/app", "[tools]"},
		"pulls/list-reviews":                 {contract.Fault{Kind: "status", Status: http.StatusForbidden}, "reviews of example-org/app", "[tools]"},
		"Query.node":                         {contract.Fault{Kind: "server-error", Status: http.StatusBadGateway}, "review threads of example-org/app", "[tools]"},
		"dependency-graph/fetch-sbom-report": {contract.Fault{Kind: "status", Status: http.StatusForbidden}, "SBOM of example-org/app", "[tools]"},
		"repos/list-deployment-statuses":     {contract.Fault{Kind: "status", Status: http.StatusForbidden}, "statuses of example-org/app", "[tools]"},
		"repos/get-content":                  {contract.Fault{Kind: "status", Status: http.StatusForbidden}, "CODEOWNERS of example-org/tools", "[]"},
	} {
		t.Run(strings.ReplaceAll(op, "/", "-"), func(t *testing.T) {
			env := start(t)
			expected.fault.Op = op
			env.Faults(expected.fault)
			result := host.Run(t, config(env, nil), repositoryPolicies)
			if result.Err == nil || !strings.Contains(result.Err.Error(), expected.names) {
				t.Errorf("error = %v, want one that names the %s", result.Err, expected.names)
			}
			want(t, "repositories", slices.Sorted(maps.Keys(result.Repositories)), expected.repositories)
		})
	}
}

// The policies on access, environments and deployments skip without their data, and the others are still evaluated. A skip
// sends no evidence, so the error is what tells that GitHub refused. example-org/tools has no environments and no
// deployments: that is an empty list, and no refusal.
func TestRefusedData(t *testing.T) {
	refusals := map[string]struct{ field, names string }{
		"repos/list-collaborators":   {"collaborators", "the collaborators of example-org/app"},
		"repos/list-teams":           {"repository_teams", "the teams of example-org/app"},
		"repos/get-all-environments": {"environments", "the environments of example-org/app"},
		"repos/list-deployments":     {"deployments", "the deployments of example-org/app"},
		"teams/list":                 {"org_teams", "the teams of the organization example-org"},
	}
	for op, expected := range refusals {
		t.Run(strings.ReplaceAll(op, "/", "-"), func(t *testing.T) {
			env := start(t)
			env.Faults(contract.Fault{Kind: "status", Op: op, Status: http.StatusForbidden})
			result := host.Run(t, config(env, nil), repositoryPolicies)
			if result.Err == nil || !strings.Contains(result.Err.Error(), "GitHub refused to show "+expected.names) {
				t.Errorf("error = %v, want one that names %s", result.Err, expected.names)
			}
			want(t, "repositories", slices.Sorted(maps.Keys(result.Repositories)), "[app tools]")
			for _, other := range refusals {
				value, there := result.Repositories["tools"][other.field]
				if refused := other.field == expected.field; refused != (value == nil) {
					t.Errorf("%s = %v", other.field, value)
				}
				// The released policy on environments takes null for a pass, and nothing for a skip.
				if other.field == "environments" && there != (expected.field != "environments") {
					t.Errorf("environments are in the input: %v", there)
				}
			}
		})
	}
}

// The teams belong to no repository: policies skip without them, and the run fails.
func TestUnreadableTeamMembers(t *testing.T) {
	env := start(t)
	env.Faults(contract.Fault{Kind: "status", Op: "teams/list-members-in-org", Status: http.StatusForbidden})
	result := host.Run(t, config(env, nil), repositoryPolicies)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "members of team example-org/platform") {
		t.Errorf("error = %v, want one that names the team", result.Err)
	}
	want(t, "repositories", slices.Sorted(maps.Keys(result.Repositories)), "[app tools]")
	want(t, "teams", result.Repositories["app"]["org_teams"], "<nil>")
}

// The dependency policies skip without the data of a dependency. A skip sends no evidence, so the error is what tells of it.
func TestUnreadableDependencies(t *testing.T) {
	lib := map[string]any{"repo": "lib"}
	for name, unreadable := range map[string]struct {
		fault contract.Fault
		names string
	}{
		"refused": {contract.Fault{Op: "repos/get", Status: http.StatusForbidden, Where: lib}, "could not read the repository of the dependency upstream/lib"},
		"gone":    {contract.Fault{Op: "repos/get", Status: http.StatusNotFound, Where: lib}, "could not read the repository of the dependency upstream/lib"},
		"commits": {contract.Fault{Op: "repos/list-commits", Status: http.StatusForbidden, Where: lib}, "could not read the commit of the dependency upstream/lib"},
		"licence": {contract.Fault{Op: "licenses/get-for-repo", Status: http.StatusForbidden, Where: lib}, "could not read the license of the dependency upstream/lib"},
	} {
		t.Run(name, func(t *testing.T) {
			env := start(t)
			unreadable.fault.Kind = "status"
			env.Faults(unreadable.fault)
			result := host.Run(t, config(env, map[string]string{"dependency_health_enabled": "true"}), dependencyPolicies)
			if result.Err == nil || strings.Count(result.Err.Error(), unreadable.names) != 1 {
				t.Errorf("error = %v, want one with %q once", result.Err, unreadable.names)
			}
			if result.Dependencies["app/github.com/upstream/lib"] == nil || result.Dependencies["app/golang.org/x/mod"] == nil {
				t.Errorf("the policies got %v", slices.Sorted(maps.Keys(result.Dependencies)))
			}
		})
	}
}

func TestDependencies(t *testing.T) {
	env := start(t)
	got := succeed(t, host.Run(t, config(env, map[string]string{"dependency_health_enabled": "true", "included_repositories": "app"}), dependencyPolicies)).Dependencies
	want(t, "dependencies", slices.Sorted(maps.Keys(got)), "[app/github.com/upstream/lib app/golang.org/x/mod]")
	dep := at(got["app/github.com/upstream/lib"], "dependency")
	want(t, "declared version", at(dep, "declared_version"), "v1.2.3")
	want(t, "resolved", at(dep, "repository.resolved"), "true")
	want(t, "gaps", at(dep, "collection_status.errors"), "[]")
	want(t, "unresolved", at(got["app/golang.org/x/mod"], "dependency.repository.resolved"), "false")
	want(t, "latest release", at(dep, "health.latest_release.tag"), "v1.2.3")
	want(t, "open pull requests", at(dep, "health.pull_requests.open_count"), "3")
	want(t, "hours to the first interaction", at(dep, "health.pull_requests.median_hours_to_first_interaction"), "10")
}
