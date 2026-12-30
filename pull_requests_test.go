package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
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
