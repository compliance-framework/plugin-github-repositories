package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/compliance-framework/agent/runner/proto"
	"github.com/google/go-github/v94/github"
	"github.com/hashicorp/go-hclog"
	"github.com/shurcooL/githubv4"
)

// TestGatherOpenPullRequestsStopsAtTheLimit serves 250 open pull requests on three pages.
func TestGatherOpenPullRequestsStopsAtTheLimit(t *testing.T) {
	const total = 250
	for limit, want := range map[int]struct {
		count, calls int
		capped       bool
	}{
		1:     {1, 1, true},
		100:   {100, 1, true},
		150:   {150, 2, true},
		249:   {249, 3, true},
		total: {total, 3, false},
		1000:  {total, 3, false},
	} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			calls := 0
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if got := r.URL.Query().Get("page"); got != fmt.Sprint(calls) {
					t.Errorf("call %d asked for page %q", calls, got)
				}
				var page []any
				for n := (calls-1)*100 + 1; n <= min(calls*100, total); n++ {
					page = append(page, map[string]any{"number": n})
				}
				if calls*100 < total {
					w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=%d>; rel="next"`, server.URL, r.URL.Path, calls+1))
				}
				writeJSON(t, w, page)
			}))
			defer server.Close()
			plugin := newTestPlugin(t, server.URL)
			plugin.config.maxOpenPullRequests = limit

			prs, capped, err := plugin.GatherOpenPullRequests(t.Context(), accessTestRepo())
			if err != nil {
				t.Fatal(err)
			}
			if len(prs) != want.count || capped != want.capped || calls != want.calls {
				t.Errorf("got %d pull requests, capped %t, in %d calls; want %+v", len(prs), capped, calls, want)
			}
		})
	}
}

func TestConfigureMaxOpenPullRequests(t *testing.T) {
	for value, want := range map[string]int{"": 100, "250": 250, "0": -1, "-5": -1, "all": -1, "1.5": -1} {
		t.Run(value, func(t *testing.T) {
			plugin := &GithubReposPlugin{Logger: hclog.NewNullLogger()}
			_, err := plugin.Configure(&proto.ConfigureRequest{Config: map[string]string{"token": "t", "organization": "acme", "max_open_pull_requests": value}})
			if want < 0 {
				if err == nil {
					t.Error("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := plugin.config.maxOpenPullRequests; got != want {
				t.Errorf("got %d, want %d", got, want)
			}
		})
	}
}

// TestFetchSizes asks for 150 pull requests, which takes two calls, and wants an error when GitHub leaves one out:
// policies would take it for one without changes.
func TestFetchSizes(t *testing.T) {
	for name, missing := range map[string]string{"all": "", "one is missing": "PR_120"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var body struct {
					Variables struct {
						IDs []string `json:"ids"`
					} `json:"variables"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				var nodes []any
				for _, id := range body.Variables.IDs {
					if id == missing {
						nodes = append(nodes, nil)
						continue
					}
					var n int
					_, _ = fmt.Sscanf(id, "PR_%d", &n)
					nodes = append(nodes, map[string]any{"number": n, "additions": n, "deletions": 1, "changedFiles": 2})
				}
				writeJSON(t, w, map[string]any{"data": map[string]any{"nodes": nodes}})
			}))
			defer server.Close()
			plugin := newTestPlugin(t, server.URL)
			plugin.graphqlClient = githubv4.NewEnterpriseClient(server.URL, server.Client())
			prs := make([]*github.PullRequest, 150)
			for i := range prs {
				prs[i] = &github.PullRequest{Number: new(i + 1), NodeID: new(fmt.Sprintf("PR_%d", i+1))}
			}

			err := plugin.fetchSizes(t.Context(), prs)
			if (err != nil) != (missing != "") {
				t.Fatalf("error = %v", err)
			}
			if calls != 2 {
				t.Errorf("%d calls, want 2", calls)
			}
			for i, pr := range prs {
				if err == nil && (pr.GetAdditions() != i+1 || pr.GetDeletions() != 1 || pr.GetChangedFiles() != 2) {
					t.Errorf("pull request %d has +%d -%d in %d files", i+1, pr.GetAdditions(), pr.GetDeletions(), pr.GetChangedFiles())
				}
			}
		})
	}
}
