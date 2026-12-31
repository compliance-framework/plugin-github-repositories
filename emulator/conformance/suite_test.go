// Package conformance drives the emulator with go-github, as the plugin does.
package conformance

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v93/github"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"

	emulator "github.com/compliance-framework/plugin-github-repositories/emulator"
)

type client = *github.Client

func newClient(e conformance.Endpoint) (client, error) {
	transport := http.RoundTripper(&bearer{e.Auth.Token, e.Transport})
	if e.Auth.Kind == "github-app" {
		app, err := ghinstallation.New(e.Transport, e.Auth.App.ID, e.Auth.App.InstallationID, e.Auth.App.Key)
		if err != nil {
			return nil, err
		}
		app.BaseURL = strings.TrimSuffix(e.URL, "/")
		transport = app
	}
	return github.NewClient(github.WithHTTPClient(&http.Client{Transport: transport}), github.WithURLs(&e.URL, &e.URL))
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// document asks for what the two queries of the plugin ask for: the threads of a pull request, and the comments of a thread.
const document = `query($id: ID!, $threads: Int, $threadsAfter: String, $comments: Int, $commentsAfter: String) {
	node(id: $id) {
		... on PullRequest {
			reviewThreads(first: $threads, after: $threadsAfter) {
				nodes { id isResolved comments(first: 50) { nodes { ...comment } pageInfo { hasNextPage endCursor } } }
				pageInfo { hasNextPage endCursor }
			}
		}
		... on PullRequestReviewThread {
			comments(first: $comments, after: $commentsAfter) { nodes { ...comment } pageInfo { hasNextPage endCursor } }
		}
	}
}
fragment comment on PullRequestReviewComment {
	id body url author { login } diffHunk path position originalPosition replyTo { id } pullRequestReview { id } createdAt updatedAt
}`

type binding = func(context.Context, client, conformance.Input) (conformance.Output, error)

// call is a binding for a method of go-github.
func call[T any](do func(context.Context, client, conformance.Input) (T, *github.Response, error)) binding {
	return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		value, resp, err := do(ctx, c, in)
		return conformance.Out(value, conformance.NextPage(resp)), err
	}
}

func page(in conformance.Input) github.ListOptions {
	return github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")}
}

// repo gives the owner and the name of the repository that a call is about.
func repo(in conformance.Input) (string, string) { return in.Path("owner"), in.Path("repo") }

var bindings = map[string]conformance.Call[client]{
	"repos/list-for-org": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Repository, *github.Response, error) {
		return c.Repositories.ListByOrg(ctx, in.Path("org"), &github.RepositoryListByOrgOptions{ListOptions: page(in)})
	}),
	"repos/get": call(func(ctx context.Context, c client, in conformance.Input) (*github.Repository, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.Get(ctx, owner, name)
	}),
	"repos/get-content": call(func(ctx context.Context, c client, in conformance.Input) (*github.RepositoryContent, *github.Response, error) {
		owner, name := repo(in)
		file, _, resp, err := c.Repositories.GetContents(ctx, owner, name, in.Path("path"), &github.RepositoryContentGetOptions{Ref: in.Query("ref")})
		return file, resp, err
	}),
	"repos/get-latest-release": call(func(ctx context.Context, c client, in conformance.Input) (*github.RepositoryRelease, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.GetLatestRelease(ctx, owner, name)
	}),
	"repos/list-commits": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.RepositoryCommit, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.ListCommits(ctx, owner, name, &github.CommitsListOptions{SHA: in.Query("sha"), ListOptions: page(in)})
	}),
	"licenses/get-for-repo": call(func(ctx context.Context, c client, in conformance.Input) (*github.RepositoryLicense, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.License(ctx, owner, name)
	}),
	"dependency-graph/generate-sbom-report": call(func(ctx context.Context, c client, in conformance.Input) (*github.SBOMGeneration, *github.Response, error) {
		owner, name := repo(in)
		return c.DependencyGraph.GenerateSBOM(ctx, owner, name)
	}),
	"dependency-graph/fetch-sbom-report": call(func(ctx context.Context, c client, in conformance.Input) (string, *github.Response, error) {
		owner, name := repo(in)
		_, address, resp, err := c.DependencyGraph.FetchSBOM(ctx, owner, name, in.Path("sbom_uuid"), nil)
		return address, resp, err
	}),
	"teams/list": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Team, *github.Response, error) {
		opts := page(in)
		return c.Teams.ListTeams(ctx, in.Path("org"), &opts)
	}),
	"teams/list-members-in-org": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.User, *github.Response, error) {
		return c.Teams.ListTeamMembersBySlug(ctx, in.Path("org"), in.Path("team_slug"), &github.TeamListTeamMembersOptions{Role: in.Query("role"), ListOptions: page(in)})
	}),
	"repos/list-collaborators": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.User, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.ListCollaborators(ctx, owner, name, &github.ListCollaboratorsOptions{Affiliation: in.Query("affiliation"), ListOptions: page(in)})
	}),
	"repos/list-deploy-keys": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Key, *github.Response, error) {
		owner, name := repo(in)
		opts := page(in)
		return c.Repositories.ListKeys(ctx, owner, name, &opts)
	}),
	"repos/list-teams": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Team, *github.Response, error) {
		owner, name := repo(in)
		opts := page(in)
		return c.Repositories.ListTeams(ctx, owner, name, &opts)
	}),
	"actions/list-repo-workflows": call(func(ctx context.Context, c client, in conformance.Input) (*github.Workflows, *github.Response, error) {
		owner, name := repo(in)
		opts := page(in)
		return c.Actions.ListWorkflows(ctx, owner, name, &opts)
	}),
	"actions/list-workflow-runs-for-repo": call(func(ctx context.Context, c client, in conformance.Input) (*github.WorkflowRuns, *github.Response, error) {
		owner, name := repo(in)
		return c.Actions.ListRepositoryWorkflowRuns(ctx, owner, name, &github.ListWorkflowRunsOptions{Branch: in.Query("branch"), ListOptions: page(in)})
	}),
	"repos/list-branches": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Branch, *github.Response, error) {
		owner, name := repo(in)
		opts := &github.BranchListOptions{ListOptions: page(in)}
		if protected, ok := in.Value("protected").(bool); ok {
			opts.Protected = &protected
		}
		return c.Repositories.ListBranches(ctx, owner, name, opts)
	}),
	"repos/get-branch-protection": call(func(ctx context.Context, c client, in conformance.Input) (*github.Protection, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.GetBranchProtection(ctx, owner, name, in.Path("branch"))
	}),
	"repos/get-branch-rules": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		// go-github sorts the rules by their type, so there is no list to compare with the answer.
		owner, name := repo(in)
		opts := page(in)
		_, resp, err := c.Repositories.ListRulesForBranch(ctx, owner, name, in.Path("branch"), &opts)
		return conformance.Out(nil, conformance.NextPage(resp)), err
	},
	"repos/list-deployments": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Deployment, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.ListDeployments(ctx, owner, name, &github.DeploymentsListOptions{ListOptions: page(in)})
	}),
	"repos/list-deployment-statuses": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.DeploymentStatus, *github.Response, error) {
		owner, name := repo(in)
		opts := page(in)
		return c.Repositories.ListDeploymentStatuses(ctx, owner, name, int64(in.Int("deployment_id")), &opts)
	}),
	"repos/get-all-environments": call(func(ctx context.Context, c client, in conformance.Input) (*github.EnvResponse, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.ListEnvironments(ctx, owner, name, &github.EnvironmentListOptions{ListOptions: page(in)})
	}),
	"repos/get-environment": call(func(ctx context.Context, c client, in conformance.Input) (*github.Environment, *github.Response, error) {
		owner, name := repo(in)
		return c.Repositories.GetEnvironment(ctx, owner, name, in.Path("environment_name"))
	}),
	"pulls/list": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.PullRequest, *github.Response, error) {
		owner, name := repo(in)
		return c.PullRequests.List(ctx, owner, name, &github.PullRequestListOptions{State: in.Query("state"), ListOptions: page(in)})
	}),
	"pulls/list-reviews": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.PullRequestReview, *github.Response, error) {
		owner, name := repo(in)
		opts := page(in)
		return c.PullRequests.ListReviews(ctx, owner, name, in.Int("pull_number"), &opts)
	}),
	"issues/list-for-repo": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.Issue, *github.Response, error) {
		owner, name := repo(in)
		since, _ := time.Parse(time.RFC3339, in.Query("since"))
		return c.Issues.ListByRepo(ctx, owner, name, &github.IssueListByRepoOptions{
			State: in.Query("state"), Sort: in.Query("sort"), Direction: in.Query("direction"), Since: since, ListOptions: page(in),
		})
	}),
	"issues/list-comments": call(func(ctx context.Context, c client, in conformance.Input) ([]*github.IssueComment, *github.Response, error) {
		owner, name := repo(in)
		return c.Issues.ListComments(ctx, owner, name, in.Int("issue_number"), &github.IssueListCommentsOptions{ListOptions: page(in)})
	}),
	"Query.node":  conformance.Query[client](document),
	"Query.nodes": conformance.Query[client](`query($ids: [ID!]!) { nodes(ids: $ids) { ... on PullRequest { id number additions deletions changedFiles } } }`),
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[client]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
