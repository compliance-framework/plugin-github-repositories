package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/agent/runner/proto"
	"github.com/google/go-github/v93/github"
)

const (
	rulesPath      = "/repos/acme/widget/rules/branches/main"
	protectionPath = "/repos/acme/widget/branches/main/protection"
)

// branchTestPlugin serves the given handlers; unknown paths get 403. Retries use millisecond waits.
func branchTestPlugin(t *testing.T, routes map[string]http.HandlerFunc) *GithubReposPlugin {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler, ok := routes[r.URL.Path]; ok {
			handler(w, r)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		writeJSON(t, w, map[string]any{"message": "Resource not accessible by integration"})
	}))
	t.Cleanup(server.Close)

	plugin := newTestPlugin(t, server.URL)
	plugin.config.Organization = "acme"
	plugin.retry = retryPolicy{attempts: 3, baseDelay: time.Millisecond, maxDelay: 5 * time.Millisecond}
	return plugin
}

func branchTestRepo() *github.Repository {
	repo := accessTestRepo()
	repo.DefaultBranch = new("main")
	return repo
}

// flaky fails the first n calls with fail, then answers with ok. calls counts every request.
func flaky(n int32, fail, ok http.HandlerFunc) (http.HandlerFunc, *atomic.Int32) {
	calls := &atomic.Int32{}
	return func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= n {
			fail(w, r)
			return
		}
		ok(w, r)
	}, calls
}

func always(fail http.HandlerFunc) (http.HandlerFunc, *atomic.Int32) {
	return flaky(1<<30, fail, nil)
}

// truncatedBody drops the connection mid-response, which the client sees as "unexpected EOF".
func truncatedBody(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n[{\"type\":")
		_ = buf.Flush()
		_ = conn.Close()
	}
}

func status(t *testing.T, code int, message string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		writeJSON(t, w, map[string]any{"message": message})
	}
}

func secondaryRateLimit(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusForbidden)
		writeJSON(t, w, map[string]any{
			"message":           "You have exceeded a secondary rate limit.",
			"documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api#about-secondary-rate-limits",
		})
	}
}

func jsonBody(t *testing.T, value any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, value)
	}
}

// pullRequestRules is a ruleset-only branch: one review required, stale reviews dismissed, one required check.
func pullRequestRules(t *testing.T) http.HandlerFunc {
	return jsonBody(t, []any{
		map[string]any{
			"type": "pull_request",
			"parameters": map[string]any{
				"required_approving_review_count":   1,
				"dismiss_stale_reviews_on_push":     true,
				"require_code_owner_review":         false,
				"require_last_push_approval":        false,
				"required_review_thread_resolution": false,
			},
		},
		map[string]any{
			"type": "required_status_checks",
			"parameters": map[string]any{
				"strict_required_status_checks_policy": true,
				"required_status_checks":               []any{map[string]any{"context": "ci"}},
			},
		},
	})
}

func classicProtection(t *testing.T) http.HandlerFunc {
	return jsonBody(t, map[string]any{
		"required_pull_request_reviews": map[string]any{
			"required_approving_review_count": 2,
			"dismiss_stale_reviews":           true,
		},
	})
}

func transientFailures(t *testing.T) map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"unexpected EOF":       truncatedBody(t),
		"502 Bad Gateway":      status(t, http.StatusBadGateway, "Bad Gateway"),
		"secondary rate limit": secondaryRateLimit(t),
	}
}

// TestGatherEffectiveBranchRulesRetriesTransientFailures verifies a lookup that fails transiently
// and then recovers still reports the branch's rules.
func TestGatherEffectiveBranchRulesRetriesTransientFailures(t *testing.T) {
	for name, fail := range transientFailures(t) {
		t.Run(name, func(t *testing.T) {
			handler, calls := flaky(2, fail, pullRequestRules(t))
			plugin := branchTestPlugin(t, map[string]http.HandlerFunc{rulesPath: handler})

			evidence, err := plugin.GatherEffectiveBranchRules(t.Context(), branchTestRepo(), []string{"main"})
			if err != nil {
				t.Fatalf("GatherEffectiveBranchRules returned error: %v", err)
			}
			main := evidence["main"]
			if main == nil {
				t.Fatalf("expected rules for main, got %#v", evidence)
			}
			if main.RequiredApprovingReviewCount != 1 || !main.DismissStaleReviewsOnPush {
				t.Fatalf("unexpected rules for main: %#v", main)
			}
			if got := calls.Load(); got != 3 {
				t.Fatalf("expected 3 calls, got %d", got)
			}
		})
	}
}

// TestGatherEffectiveBranchRulesFailsWhenLookupKeepsFailing verifies a lookup that never recovers
// is returned as an error instead of leaving the branch out of the map.
func TestGatherEffectiveBranchRulesFailsWhenLookupKeepsFailing(t *testing.T) {
	for name, fail := range transientFailures(t) {
		t.Run(name, func(t *testing.T) {
			handler, calls := always(fail)
			plugin := branchTestPlugin(t, map[string]http.HandlerFunc{rulesPath: handler})

			evidence, err := plugin.GatherEffectiveBranchRules(t.Context(), branchTestRepo(), []string{"main"})
			if err == nil {
				t.Fatalf("expected an error, got evidence %#v", evidence)
			}
			if evidence != nil {
				t.Fatalf("expected no evidence on error, got %#v", evidence)
			}
			if !strings.Contains(err.Error(), `acme/widget branch "main"`) {
				t.Fatalf("expected error to name the repo and branch, got %v", err)
			}
			if got := calls.Load(); got != 3 {
				t.Fatalf("expected 3 calls, got %d", got)
			}
		})
	}
}

// TestGatherEffectiveBranchRulesNonTransientErrors verifies 404 still skips the branch, and 401/403
// are returned as errors with a permission hint; neither is retried.
func TestGatherEffectiveBranchRulesNonTransientErrors(t *testing.T) {
	t.Run("404 skips the branch", func(t *testing.T) {
		handler, calls := always(status(t, http.StatusNotFound, "Branch not found"))
		plugin := branchTestPlugin(t, map[string]http.HandlerFunc{rulesPath: handler})

		evidence, err := plugin.GatherEffectiveBranchRules(t.Context(), branchTestRepo(), []string{"main"})
		if err != nil {
			t.Fatalf("GatherEffectiveBranchRules returned error: %v", err)
		}
		if evidence == nil || len(evidence) != 0 {
			t.Fatalf("expected an empty map, got %#v", evidence)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected 1 call, got %d", got)
		}
	})

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code)+" is an error", func(t *testing.T) {
			handler, calls := always(status(t, code, "Resource not accessible by integration"))
			plugin := branchTestPlugin(t, map[string]http.HandlerFunc{rulesPath: handler})

			evidence, err := plugin.GatherEffectiveBranchRules(t.Context(), branchTestRepo(), []string{"main"})
			assertPermissionError(t, err)
			if evidence != nil {
				t.Fatalf("expected nil evidence on permission error, got %#v", evidence)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("expected 1 call, got %d", got)
			}
		})
	}
}

// TestGetBranchProtectionRetriesTransientFailures verifies classic protection and ruleset checks
// are both collected when either lookup recovers after a retry.
func TestGetBranchProtectionRetriesTransientFailures(t *testing.T) {
	for name, fail := range transientFailures(t) {
		for _, failing := range []string{protectionPath, rulesPath} {
			t.Run(name+" on "+failing, func(t *testing.T) {
				routes := map[string]http.HandlerFunc{
					protectionPath: classicProtection(t),
					rulesPath:      pullRequestRules(t),
				}
				handler, calls := flaky(2, fail, routes[failing])
				routes[failing] = handler
				plugin := branchTestPlugin(t, routes)

				protection, checks, err := plugin.GetBranchProtectionAndRequiredStatusCheck(t.Context(), branchTestRepo(), "main")
				if err != nil {
					t.Fatalf("GetBranchProtectionAndRequiredStatusCheck returned error: %v", err)
				}
				if protection.GetRequiredPullRequestReviews().RequiredApprovingReviewCount != 2 {
					t.Fatalf("expected classic protection, got %#v", protection)
				}
				if checks == nil || checks.Checks == nil || len(*checks.Checks) != 1 {
					t.Fatalf("expected ruleset status checks, got %#v", checks)
				}
				if got := calls.Load(); got != 3 {
					t.Fatalf("expected 3 calls, got %d", got)
				}
			})
		}
	}
}

// TestGetBranchProtectionFailsWhenLookupKeepsFailing verifies a classic protection or rules lookup
// that never recovers is returned as an error instead of nil protection.
func TestGetBranchProtectionFailsWhenLookupKeepsFailing(t *testing.T) {
	for name, fail := range transientFailures(t) {
		for _, failing := range []string{protectionPath, rulesPath} {
			t.Run(name+" on "+failing, func(t *testing.T) {
				routes := map[string]http.HandlerFunc{
					protectionPath: classicProtection(t),
					rulesPath:      pullRequestRules(t),
				}
				handler, calls := always(fail)
				routes[failing] = handler
				plugin := branchTestPlugin(t, routes)

				protection, checks, err := plugin.GetBranchProtectionAndRequiredStatusCheck(t.Context(), branchTestRepo(), "main")
				if err == nil {
					t.Fatalf("expected an error, got protection %#v checks %#v", protection, checks)
				}
				if !strings.Contains(err.Error(), `acme/widget branch "main"`) {
					t.Fatalf("expected error to name the repo and branch, got %v", err)
				}
				if got := calls.Load(); got != 3 {
					t.Fatalf("expected 3 calls, got %d", got)
				}
			})
		}
	}
}

// TestGetBranchProtectionNonTransientErrors verifies an unprotected or missing branch still yields
// no classic protection without failing, a permission error is returned with a hint, and neither
// is retried.
func TestGetBranchProtectionNonTransientErrors(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"branch not protected": status(t, http.StatusNotFound, "Branch not protected"),
		"branch not found":     status(t, http.StatusNotFound, "Branch not found"),
	}
	for name, fail := range cases {
		t.Run(name, func(t *testing.T) {
			handler, calls := always(fail)
			plugin := branchTestPlugin(t, map[string]http.HandlerFunc{
				protectionPath: handler,
				rulesPath:      pullRequestRules(t),
			})

			protection, checks, err := plugin.GetBranchProtectionAndRequiredStatusCheck(t.Context(), branchTestRepo(), "main")
			if err != nil {
				t.Fatalf("GetBranchProtectionAndRequiredStatusCheck returned error: %v", err)
			}
			if protection != nil {
				t.Fatalf("expected no classic protection, got %#v", protection)
			}
			if checks == nil || checks.Checks == nil || len(*checks.Checks) != 1 {
				t.Fatalf("expected ruleset status checks, got %#v", checks)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("expected 1 call, got %d", got)
			}
		})
	}

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run("protection "+http.StatusText(code)+" is an error", func(t *testing.T) {
			handler, calls := always(status(t, code, "Resource not accessible by integration"))
			plugin := branchTestPlugin(t, map[string]http.HandlerFunc{
				protectionPath: handler,
				rulesPath:      pullRequestRules(t),
			})

			protection, checks, err := plugin.GetBranchProtectionAndRequiredStatusCheck(t.Context(), branchTestRepo(), "main")
			assertPermissionError(t, err)
			if protection != nil || checks != nil {
				t.Fatalf("expected no data on permission error, got %#v / %#v", protection, checks)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("expected 1 call, got %d", got)
			}
		})
	}

	t.Run("rules 404 is skipped", func(t *testing.T) {
		plugin := branchTestPlugin(t, map[string]http.HandlerFunc{
			protectionPath: classicProtection(t),
			rulesPath:      status(t, http.StatusNotFound, "Branch not found"),
		})
		protection, checks, err := plugin.GetBranchProtectionAndRequiredStatusCheck(t.Context(), branchTestRepo(), "main")
		if err != nil {
			t.Fatalf("GetBranchProtectionAndRequiredStatusCheck returned error: %v", err)
		}
		if protection == nil || checks != nil {
			t.Fatalf("expected classic protection only, got %#v / %#v", protection, checks)
		}
	})

	t.Run("rules 403 is an error", func(t *testing.T) {
		plugin := branchTestPlugin(t, map[string]http.HandlerFunc{
			protectionPath: classicProtection(t),
			rulesPath:      status(t, http.StatusForbidden, "Resource not accessible by integration"),
		})
		_, _, err := plugin.GetBranchProtectionAndRequiredStatusCheck(t.Context(), branchTestRepo(), "main")
		assertPermissionError(t, err)
	})
}

// assertPermissionError checks err is a branch lookup permission error naming the repo, branch
// and the permission to grant.
func assertPermissionError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected a permission error, got nil")
	}
	for _, want := range []string{`acme/widget branch "main"`, "Administration: read"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected error to contain %q, got %v", want, err)
		}
	}
}

// TestGatherBranchProtectionsFailsWhenDefaultBranchLookupFails verifies the default-branch
// fallback fails the gather too, instead of dropping the default branch.
func TestGatherBranchProtectionsFailsWhenDefaultBranchLookupFails(t *testing.T) {
	handler, _ := always(status(t, http.StatusBadGateway, "Bad Gateway"))
	plugin := branchTestPlugin(t, map[string]http.HandlerFunc{
		protectionPath: status(t, http.StatusNotFound, "Branch not protected"),
		rulesPath:      handler,
	})

	names, protections, checks, err := plugin.GatherBranchProtections(t.Context(), branchTestRepo(), nil)
	if err == nil {
		t.Fatal("expected an error from the default-branch fallback")
	}
	if !strings.Contains(err.Error(), `listing rules for acme/widget branch "main"`) {
		t.Fatalf("expected the default branch rules lookup error, got %v", err)
	}
	if names != nil || protections != nil || checks != nil {
		t.Fatalf("expected no data on error, got %#v / %#v / %#v", names, protections, checks)
	}
}

type recordingAPIHelper struct {
	evidenceCalls atomic.Int32
	mu            sync.Mutex
	repositories  []string // the "repository" label of every evidence sent
}

func (h *recordingAPIHelper) CreateEvidence(_ context.Context, evidences []*proto.Evidence) error {
	h.evidenceCalls.Add(1)
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, evidence := range evidences {
		h.repositories = append(h.repositories, evidence.GetLabels()["repository"])
	}
	return nil
}

func (h *recordingAPIHelper) UpsertRiskTemplates(context.Context, string, []*proto.RiskTemplate) error {
	return nil
}

func (h *recordingAPIHelper) UpsertSubjectTemplates(context.Context, []*proto.SubjectTemplate) error {
	return nil
}

// TestEvalFailsWithoutEvidenceWhenBranchLookupFails verifies that the observed failure (a
// ruleset-protected main whose rules lookup keeps failing) fails the run and sends no evidence,
// rather than evaluating main as unprotected.
func TestEvalFailsWithoutEvidenceWhenBranchLookupFails(t *testing.T) {
	for _, failing := range []string{protectionPath, rulesPath} {
		t.Run(failing, func(t *testing.T) {
			handler, _ := always(truncatedBody(t))
			routes := map[string]http.HandlerFunc{
				"/orgs/acme/repos": jsonBody(t, []any{map[string]any{
					"name": "widget", "full_name": "acme/widget", "default_branch": "main",
					"owner": map[string]any{"login": "acme"},
				}}),
				"/repos/acme/widget/actions/workflows": jsonBody(t, map[string]any{"total_count": 0, "workflows": []any{}}),
				"/repos/acme/widget/actions/runs":      jsonBody(t, map[string]any{"total_count": 0, "workflow_runs": []any{}}),
				"/repos/acme/widget/branches":          jsonBody(t, []any{map[string]any{"name": "main", "protected": true}}),
				protectionPath:                         status(t, http.StatusNotFound, "Branch not protected"),
				rulesPath:                              pullRequestRules(t),
			}
			routes[failing] = handler
			plugin := branchTestPlugin(t, routes)
			apiHelper := &recordingAPIHelper{}

			resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{"/policies/github-repository-policies.tar.gz"}}, apiHelper)
			if err == nil {
				t.Fatal("expected Eval to fail")
			}
			if resp.GetStatus() != proto.ExecutionStatus_FAILURE {
				t.Fatalf("expected FAILURE status, got %v", resp.GetStatus())
			}
			if !strings.Contains(err.Error(), `acme/widget branch "main"`) {
				t.Fatalf("expected the branch lookup error, got %v", err)
			}
			if got := apiHelper.evidenceCalls.Load(); got != 0 {
				t.Fatalf("expected no evidence to be sent, got %d CreateEvidence calls", got)
			}
		})
	}
}

// TestRetryGitHubStopsWhenContextIsDone verifies the backoff wait respects cancellation.
func TestRetryGitHubStopsWhenContextIsDone(t *testing.T) {
	plugin := newTestPlugin(t, "http://unused")
	plugin.retry = retryPolicy{attempts: 5, baseDelay: time.Hour, maxDelay: time.Hour}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	transient := &github.ErrorResponse{Response: &http.Response{StatusCode: http.StatusBadGateway}}
	calls := 0
	start := time.Now()
	_, err := retryGitHub(ctx, plugin, "test", nil, func() (struct{}, error) {
		calls++
		return struct{}{}, transient
	})
	if !errors.Is(err, transient) {
		t.Fatalf("expected the last error, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 call before the context expired, got %d", calls)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("retry did not stop on context deadline (took %s)", elapsed)
	}
}

// writeBranchRulesPolicy writes a repository policy that produces evidence for every repo it sees.
func writeBranchRulesPolicy(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "github-repository-policies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("failed to create policy dir: %v", err)
	}
	rego := []byte(`package compliance_framework.branch_requires_pr_approvals

title := "Protected branches require PR approvals"
description := "Every protected branch requires at least one approving review."

violation[{"id": "branch_requires_pr_approvals"}] if {
	some branch in input.protected_branches
	object.get(object.get(input.effective_branch_rules, branch, {}), "required_approving_review_count", 0) < 1
}
`)
	if err := os.WriteFile(filepath.Join(dir, "branch_requires_pr_approvals.rego"), rego, 0o644); err != nil {
		t.Fatalf("failed to write policy: %v", err)
	}
	return dir
}

// evalRepoRoutes serves everything Eval needs for a repository whose main branch is protected by
// a ruleset; the caller overrides the protection or rules route to make it fail.
func evalRepoRoutes(t *testing.T, routes map[string]http.HandlerFunc, name string) {
	prefix := "/repos/acme/" + name
	routes[prefix+"/actions/workflows"] = jsonBody(t, map[string]any{"total_count": 0, "workflows": []any{}})
	routes[prefix+"/actions/runs"] = jsonBody(t, map[string]any{"total_count": 0, "workflow_runs": []any{}})
	routes[prefix+"/branches"] = jsonBody(t, []any{map[string]any{"name": "main", "protected": true}})
	routes[prefix+"/branches/main/protection"] = status(t, http.StatusNotFound, "Branch not protected")
	routes[prefix+"/rules/branches/main"] = pullRequestRules(t)
	routes[prefix+"/pulls"] = jsonBody(t, []any{})
	routes[prefix+"/releases/latest"] = status(t, http.StatusNotFound, "Not Found")
	for _, path := range defaultCodeOwnerPaths {
		routes[prefix+"/contents/"+path] = status(t, http.StatusNotFound, "Not Found")
	}
}

// TestEvalSkipsReposWithFailedBranchLookupsAndReportsAll verifies a repo whose branch lookups fail
// (after retries, or for lack of permission) is skipped without evidence, the remaining repos are
// still evaluated, and the returned error names every failed repo. alpha fails in the protection
// gather on a 502, beta on a 403, and delta only in the effective-rules gather (its default
// branch, develop, is not protected, so only GatherEffectiveBranchRules reads its rules).
func TestEvalSkipsReposWithFailedBranchLookupsAndReportsAll(t *testing.T) {
	routes := map[string]http.HandlerFunc{}
	var repos []any
	for _, name := range []string{"alpha", "beta", "gamma", "delta"} {
		evalRepoRoutes(t, routes, name)
		defaultBranch := "main"
		if name == "delta" {
			defaultBranch = "develop"
		}
		repos = append(repos, map[string]any{
			"name": name, "full_name": "acme/" + name, "default_branch": defaultBranch,
			"owner": map[string]any{"login": "acme"},
		})
	}
	routes["/orgs/acme/repos"] = jsonBody(t, repos)
	alphaRules, alphaCalls := always(status(t, http.StatusBadGateway, "Bad Gateway"))
	routes["/repos/acme/alpha/rules/branches/main"] = alphaRules
	routes["/repos/acme/beta/branches/main/protection"] = status(t, http.StatusForbidden, "Resource not accessible by integration")
	routes["/repos/acme/delta/rules/branches/develop"] = truncatedBody(t)
	plugin := branchTestPlugin(t, routes)
	apiHelper := &recordingAPIHelper{}

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{writeBranchRulesPolicy(t)}}, apiHelper)
	if resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Fatalf("expected FAILURE status, got %v (error %v)", resp.GetStatus(), err)
	}
	if err == nil {
		t.Fatal("expected Eval to return the failed repositories")
	}
	for _, want := range []string{
		`listing rules for acme/alpha branch "main"`,
		`getting branch protection for acme/beta branch "main"`,
		"Administration: read",
		`listing rules for acme/delta branch "develop"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected error to contain %q, got %v", want, err)
		}
	}
	if got := alphaCalls.Load(); got != 3 {
		t.Errorf("expected alpha's rules lookup to be retried 3 times, got %d", got)
	}
	if len(apiHelper.repositories) == 0 {
		t.Fatal("expected evidence for the healthy repository gamma, got none")
	}
	for _, repo := range apiHelper.repositories {
		if repo != "gamma" {
			t.Fatalf("expected evidence only for gamma, got evidence for %q (all: %v)", repo, apiHelper.repositories)
		}
	}
}
