package conformance

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/shurcooL/githubv4"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-github-repositories/emulator"
)

type threadsPage struct {
	Nodes    []struct{ ID string }
	PageInfo struct {
		HasNextPage bool
		EndCursor   string
	}
}

// TestThreadPages goes through the threads of a pull request and the comments of a thread, in pages of every size.
//
// harness-workaround: graphql-pages-below-an-interface. The conformance driver finds no connection below Query.node,
// because its type is the interface Node, so the scope says pagination: none and this test looks at the pages.
func TestThreadPages(t *testing.T) {
	env := kittest.Start(t, emulator.Contract, emulator.Register)
	c := githubv4.NewEnterpriseClient(env.GraphQLURL, &http.Client{Transport: &bearer{env.Creds.Token, http.DefaultTransport}})
	pull, thread := kit.NodeID("pull", "example-org/app/1"), kit.NodeID("thread", "example-org/app/1/1")
	for name, list := range map[string]struct {
		want []string
		read func(ctx context.Context, first int, after *githubv4.String) (threadsPage, error)
	}{
		"threads": {ids("thread", "example-org/app/1/1", "example-org/app/1/21", "example-org/app/1/22"), func(ctx context.Context, first int, after *githubv4.String) (threadsPage, error) {
			var q struct {
				Node struct {
					PullRequest struct {
						ReviewThreads threadsPage `graphql:"reviewThreads(first: $first, after: $after)"`
					} `graphql:"... on PullRequest"`
				} `graphql:"node(id: $id)"`
			}
			err := c.Query(ctx, &q, map[string]any{"id": githubv4.ID(pull), "first": githubv4.Int(first), "after": after})
			return q.Node.PullRequest.ReviewThreads, err
		}},
		"comments": {ids("thread_comment", "example-org/app/1/1/1", "example-org/app/1/1/21", "example-org/app/1/1/22"), func(ctx context.Context, first int, after *githubv4.String) (threadsPage, error) {
			var q struct {
				Node struct {
					Thread struct {
						Comments threadsPage `graphql:"comments(first: $first, after: $after)"`
					} `graphql:"... on PullRequestReviewThread"`
				} `graphql:"node(id: $id)"`
			}
			err := c.Query(ctx, &q, map[string]any{"id": githubv4.ID(thread), "first": githubv4.Int(first), "after": after})
			return q.Node.Thread.Comments, err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			for size := 1; size <= len(list.want)+1; size++ {
				var got []string
				var after *githubv4.String
				for calls := 1; ; calls++ {
					page, err := list.read(t.Context(), size, after)
					if err != nil {
						t.Fatal(err)
					}
					if len(page.Nodes) != min(size, len(list.want)-len(got)) {
						t.Fatalf("size %d: page %d has %d items", size, calls, len(page.Nodes))
					}
					for _, node := range page.Nodes {
						got = append(got, node.ID)
					}
					if !page.PageInfo.HasNextPage {
						break
					}
					after = githubv4.NewString(githubv4.String(page.PageInfo.EndCursor))
				}
				if slices.SortFunc(got, cmp.Compare[string]); !slices.Equal(got, list.want) {
					t.Errorf("size %d: got %s, want %s", size, strings.Join(got, " "), strings.Join(list.want, " "))
				}
			}
		})
	}
}

func ids(resource string, keys ...string) (out []string) {
	for _, key := range keys {
		out = append(out, kit.NodeID(resource, key))
	}
	slices.Sort(out)
	return out
}
