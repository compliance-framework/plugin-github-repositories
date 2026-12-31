// Package handlers answers the operations that plugin-github-repositories needs, with one file for each area of the API.
//
// A handler refuses a credential by the permission that GitHub documents for a fine-grained token at its operation.
package handlers

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// Register adds every handler. storage has the files that GitHub does not serve from its API; without one, the addresses of
// their downloads lead nowhere. The kit answers apps/create-installation-access-token itself, because it makes the tokens.
func Register(s *kit.Server, storage Storage) {
	if storage == nil {
		storage = noStorage
	}
	s.Handle("repos/list-for-org", listRepositories)
	s.Handle("repos/get", getRepository)
	s.Handle("repos/get-content", getContent)
	s.Handle("repos/get-latest-release", getLatestRelease)
	s.Handle("repos/list-commits", listCommits)
	s.Handle("licenses/get-for-repo", getLicence)
	sboms := newReports(storage)
	s.Handle("dependency-graph/generate-sbom-report", sboms.generate)
	s.Handle("dependency-graph/fetch-sbom-report", sboms.fetch)

	s.Handle("teams/list", listTeams)
	s.Handle("teams/list-members-in-org", listTeamMembers)
	s.Handle("repos/list-collaborators", listCollaborators)
	s.Handle("repos/list-deploy-keys", listDeployKeys)
	s.Handle("repos/list-teams", listRepositoryTeams)

	s.Handle("actions/list-repo-workflows", listWorkflows)
	s.Handle("actions/list-workflow-runs-for-repo", listWorkflowRuns)

	s.Handle("repos/list-branches", listBranches)
	s.Handle("repos/get-branch-protection", getBranchProtection)
	s.Handle("repos/get-branch-rules", getBranchRules)

	s.Handle("repos/list-deployments", listDeployments)
	s.Handle("repos/list-deployment-statuses", listDeploymentStatuses)
	s.Handle("repos/get-all-environments", listEnvironments)
	s.Handle("repos/get-environment", getEnvironment)

	s.Handle("pulls/list", listPulls)
	s.Handle("pulls/list-reviews", listReviews)
	s.Handle("issues/list-for-repo", listIssues)
	s.Handle("issues/list-comments", listIssueComments)

	s.Field("Query.node", node)
	s.Field("Query.nodes", nodes)
	s.Field("PullRequest.reviewThreads", reviewThreads)
	s.Field("PullRequestReviewThread.comments", threadComments)
	s.Field("PullRequestReviewComment.author", commentAuthor)
	s.Field("PullRequestReviewComment.replyTo", commentReplyTo)
	s.Field("PullRequestReviewComment.pullRequestReview", commentReview)
}

// repository gives the key of the repository that a request is about. A credential without the permission is refused.
func repository(r *kit.Request, permission string) (string, error) {
	key := r.Path["owner"] + "/" + r.Path["repo"]
	if _, ok := r.Store.Get("repository", key); !ok {
		return "", kit.NotFound()
	}
	if !r.Actor.Can(permission, "read") {
		return "", kit.Forbidden()
	}
	return key, nil
}

// stored lists the objects of a parent that keep holds for, without the fields that are the emulator's own.
func stored(r *kit.Request, resource, parent string, keep func(kit.Object) bool) []kit.Object {
	out := []kit.Object{}
	for _, o := range r.Store.List(resource, parent) {
		if keep == nil || keep(o) {
			out = append(out, r.Store.Public(resource, o))
		}
	}
	return out
}

// one answers with a stored object, or with 404.
func one(r *kit.Request, resource, key string) (*kit.Response, error) {
	o, ok := r.Store.Get(resource, key)
	if !ok {
		return nil, kit.NotFound()
	}
	return kit.JSON(http.StatusOK, r.Store.Public(resource, o)), nil
}

// newestFirst orders objects by a time in them. Those of the same time stay as they are.
func newestFirst(objects []kit.Object, field string) []kit.Object {
	slices.SortStableFunc(objects, func(a, b kit.Object) int { return -compare(a, b, field) })
	return objects
}

func compare(a, b kit.Object, field string) int {
	return cmp.Compare(fmt.Sprint(a[field]), fmt.Sprint(b[field]))
}
