package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"

	"github.com/google/go-github/v93/github"
)

const maxEnvironmentDetailConcurrency = 5

// errRefused marks data that GitHub does not let the credential read. The repository is evaluated without it: policies
// skip, which sends no evidence, so the run has to end with the error for anybody to see why.
var errRefused = errors.New("GitHub refused")

func refusedError(what string, err error) error {
	return fmt.Errorf("%w to show the %s: %w", errRefused, what, err)
}

// GatherRepositoryCollaborators returns direct collaborators and their repository permissions.
func (l *GithubReposPlugin) GatherRepositoryCollaborators(ctx context.Context, repo *github.Repository) ([]*RepositoryCollaborator, error) {
	owner := repo.GetOwner().GetLogin()
	name := repo.GetName()
	opts := &github.ListCollaboratorsOptions{
		Affiliation: "direct",
		ListOptions: github.ListOptions{PerPage: 100, Page: 1},
	}

	collaborators := []*RepositoryCollaborator{} // [] when there are none: policies read null as "couldn't fetch" and skip.
	for {
		users, resp, err := l.githubClient.Repositories.ListCollaborators(ctx, owner, name, opts)
		if err != nil {
			if isPermissionError(err) {
				return nil, refusedError("collaborators of "+repo.GetFullName(), err)
			}
			return nil, err
		}

		for _, user := range users {
			if user == nil {
				continue
			}
			collaborators = append(collaborators, &RepositoryCollaborator{
				Login:       user.GetLogin(),
				RoleName:    user.GetRoleName(),
				Permissions: permissionsFromStruct(user.GetPermissions()),
			})
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	return collaborators, nil
}

// GatherDeployKeys returns the deploy keys of a repository, and nil with an error when not all of them could be read.
func (l *GithubReposPlugin) GatherDeployKeys(ctx context.Context, repo *github.Repository) ([]*DeployKey, error) {
	opts := &github.ListOptions{PerPage: 100}
	deployKeys := []*DeployKey{}
	for {
		req, err := l.githubClient.NewRequest(ctx, "GET", fmt.Sprintf("repos/%s/%s/deploy-keys?per_page=%d&page=%d", repo.GetOwner().GetLogin(), repo.GetName(), opts.PerPage, max(opts.Page, 1)), nil)
		if err != nil {
			return nil, err
		}
		var keys []*github.Key
		resp, err := l.githubClient.Do(req, &keys)
		if err != nil {
			return nil, fmt.Errorf("failed to list the deploy keys of %s: %w", repo.GetFullName(), err)
		}
		for _, key := range keys {
			deployKeys = append(deployKeys, &DeployKey{ID: key.GetID(), Title: key.GetTitle(), ReadOnly: key.GetReadOnly()})
		}
		if resp.NextPage == 0 {
			return deployKeys, nil
		}
		opts.Page = resp.NextPage
	}
}

// GatherRepositoryTeams returns teams with repository access and resolves known team members.
func (l *GithubReposPlugin) GatherRepositoryTeams(ctx context.Context, repo *github.Repository, orgTeams []*OrgTeam) ([]*RepositoryTeam, error) {
	owner := repo.GetOwner().GetLogin()
	name := repo.GetName()
	opts := &github.ListOptions{PerPage: 100, Page: 1}
	orgTeamMembers := orgTeamMembersBySlug(orgTeams)

	teams := []*RepositoryTeam{} // [] when there are none: policies read null as "couldn't fetch" and skip.
	for {
		ghTeams, resp, err := l.githubClient.Repositories.ListTeams(ctx, owner, name, opts)
		if err != nil {
			if isPermissionError(err) {
				return nil, refusedError("teams of "+repo.GetFullName(), err)
			}
			return nil, err
		}

		for _, team := range ghTeams {
			if team == nil {
				continue
			}
			teams = append(teams, &RepositoryTeam{
				ID:          team.GetID(),
				Name:        team.GetName(),
				Slug:        team.GetSlug(),
				Permission:  team.GetPermission(),
				Permissions: copyPermissions(team.GetPermissions()),
				Members:     membersForOrgTeam(orgTeamMembers, team.GetSlug()),
			})
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	return teams, nil
}

// GatherRepositoryEnvironments returns GitHub environments enriched with protection details.
func (l *GithubReposPlugin) GatherRepositoryEnvironments(ctx context.Context, repo *github.Repository) ([]*RepositoryEnvironment, error) {
	owner := repo.GetOwner().GetLogin()
	name := repo.GetName()
	opts := &github.EnvironmentListOptions{ListOptions: github.ListOptions{PerPage: 100, Page: 1}}

	environments := []*RepositoryEnvironment{} // [] when there are none: without the field, they could not be read.
	for {
		envResp, resp, err := l.githubClient.Repositories.ListEnvironments(ctx, owner, name, opts)
		if err != nil {
			if isPermissionError(err) {
				return nil, refusedError("environments of "+repo.GetFullName(), err)
			}
			return nil, err
		}

		if envResp != nil {
			environments = append(environments, l.repositoryEnvironmentsFromGitHub(ctx, repo, envResp.Environments)...)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	return environments, nil
}

// GatherEffectiveBranchRules returns effective ruleset evidence for protected and default branches.
func (l *GithubReposPlugin) GatherEffectiveBranchRules(ctx context.Context, repo *github.Repository, branches []string) (map[string]*BranchRuleEvidence, error) {
	targets := map[string]struct{}{}
	for _, branch := range branches {
		if branch != "" {
			targets[branch] = struct{}{}
		}
	}
	if def := repo.GetDefaultBranch(); def != "" {
		targets[def] = struct{}{}
	}

	evidence := make(map[string]*BranchRuleEvidence, len(targets))
	for branch := range targets {
		rules, err := l.listRulesForBranch(ctx, repo, branch)
		if err != nil {
			if isHTTPStatusError(err, 404) {
				l.Logger.Debug("Effective branch rules fetch skipped for missing branch", "repo", repo.GetFullName(), "branch", branch, "error", err)
				continue
			}
			if isHTTPStatusError(err, 401, 403) {
				return nil, l.branchPermissionError(repo, branch, err)
			}
			// Leaving the branch out would read as "no rules" to policies and produce false
			// violations, so fail the repository's evaluation instead.
			return nil, err
		}
		evidence[branch] = branchRuleEvidenceFromGitHub(rules)
	}

	return evidence, nil
}

// branchLookupPermissionHint names the permission that branch protection and ruleset lookups need.
const branchLookupPermissionHint = "the GitHub token or app needs Administration: read on the repository to read branch protection and rulesets"

// branchPermissionError logs a 401/403 from a branch protection or ruleset lookup and returns it
// as an error: evaluating the branch with no rules would report false violations.
func (l *GithubReposPlugin) branchPermissionError(repo *github.Repository, branch string, err error) error {
	l.Logger.Error("No permission to read branch protection or rulesets", "repo", repo.GetFullName(), "branch", branch, "hint", branchLookupPermissionHint, "error", err)
	return fmt.Errorf("%w (%s)", err, branchLookupPermissionHint)
}

// listRulesForBranch returns the rules that apply to branch, retrying transient failures.
// Errors are wrapped with the repository and branch; callers still match status codes with
// isHTTPStatusError.
func (l *GithubReposPlugin) listRulesForBranch(ctx context.Context, repo *github.Repository, branch string) (*github.BranchRules, error) {
	owner := repo.GetOwner().GetLogin()
	name := repo.GetName()
	rules, err := retryGitHub(ctx, l, "ListRulesForBranch", []any{"repo", repo.GetFullName(), "branch", branch}, func() (*github.BranchRules, error) {
		all := &github.BranchRules{}
		opts := &github.ListOptions{PerPage: 100, Page: 1}
		for {
			rules, resp, err := l.githubClient.Repositories.ListRulesForBranch(ctx, owner, name, branch, opts)
			if err != nil {
				return nil, err
			}
			appendBranchRules(all, rules)
			if resp == nil || resp.NextPage == 0 {
				return all, nil
			}
			opts.Page = resp.NextPage
		}
	})
	if err != nil {
		return nil, fmt.Errorf("listing rules for %s branch %q: %w", repo.GetFullName(), branch, err)
	}
	return rules, nil
}

// appendBranchRules adds the rules of a page to those of the pages before it. BranchRules has a
// list for each type of rule, and nothing else.
func appendBranchRules(all, page *github.BranchRules) {
	if page == nil {
		return
	}
	to, from := reflect.ValueOf(all).Elem(), reflect.ValueOf(page).Elem()
	for i := range to.NumField() {
		to.Field(i).Set(reflect.AppendSlice(to.Field(i), from.Field(i)))
	}
}

func (l *GithubReposPlugin) repositoryEnvironmentsFromGitHub(ctx context.Context, repo *github.Repository, environments []*github.Environment) []*RepositoryEnvironment {
	owner := repo.GetOwner().GetLogin()
	name := repo.GetName()
	details := make([]*github.Environment, len(environments))

	var wg sync.WaitGroup
	jobs := make(chan int)
	workers := min(maxEnvironmentDetailConcurrency, len(environments))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				env := environments[i]
				if env == nil {
					continue
				}

				detail, _, err := l.githubClient.Repositories.GetEnvironment(ctx, owner, name, env.GetName())
				if err != nil {
					l.Logger.Trace("Repository environment detail fetch failed", "repo", repo.GetFullName(), "environment", env.GetName(), "error", err)
					detail = env
				}
				details[i] = detail
			}
		}()
	}

	for i, env := range environments {
		if env == nil {
			continue
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	out := make([]*RepositoryEnvironment, 0, len(details))
	for _, detail := range details {
		env := repositoryEnvironmentFromGitHub(detail)
		if env == nil {
			continue
		}
		out = append(out, env)
	}
	return out
}

func branchRuleEvidenceFromGitHub(rules *github.BranchRules) *BranchRuleEvidence {
	evidence := &BranchRuleEvidence{}
	if rules == nil {
		return evidence
	}

	evidence.RequiredSignatures = len(rules.RequiredSignatures) > 0
	for _, rule := range rules.RequiredDeployments {
		if rule == nil {
			continue
		}
		evidence.RequiredDeployments = append(evidence.RequiredDeployments, rule.Parameters.RequiredDeploymentEnvironments...)
	}
	for _, rule := range rules.CodeScanning {
		if rule == nil {
			continue
		}
		for _, tool := range rule.Parameters.CodeScanningTools {
			if tool == nil {
				continue
			}
			evidence.CodeScanningTools = append(evidence.CodeScanningTools, tool.Tool)
		}
	}
	for _, rule := range rules.PullRequest {
		if rule == nil {
			continue
		}
		if rule.Parameters.RequiredApprovingReviewCount > evidence.RequiredApprovingReviewCount {
			evidence.RequiredApprovingReviewCount = rule.Parameters.RequiredApprovingReviewCount
		}
		if rule.Parameters.DismissStaleReviewsOnPush {
			evidence.DismissStaleReviewsOnPush = true
		}
		if rule.Parameters.RequireCodeOwnerReview {
			evidence.RequireCodeOwnerReview = true
		}
	}

	return evidence
}

func repositoryEnvironmentFromGitHub(env *github.Environment) *RepositoryEnvironment {
	if env == nil {
		return nil
	}

	out := &RepositoryEnvironment{
		ID:              env.GetID(),
		Name:            env.GetName(),
		URL:             env.GetURL(),
		HTMLURL:         env.GetHTMLURL(),
		WaitTimer:       env.GetWaitTimer(),
		CanAdminsBypass: env.GetCanAdminsBypass(),
		Reviewers:       reviewersFromEnvReviewers(env.Reviewers),
	}
	if env.DeploymentBranchPolicy != nil {
		out.DeploymentBranchPolicy = &EnvironmentBranchPolicy{
			ProtectedBranches:    env.DeploymentBranchPolicy.GetProtectedBranches(),
			CustomBranchPolicies: env.DeploymentBranchPolicy.GetCustomBranchPolicies(),
		}
	}
	for _, rule := range env.ProtectionRules {
		protectionRule := protectionRuleFromGitHub(rule)
		if protectionRule == nil {
			continue
		}
		out.ProtectionRules = append(out.ProtectionRules, protectionRule)
	}

	return out
}

func protectionRuleFromGitHub(rule *github.ProtectionRule) *EnvironmentProtectionRule {
	if rule == nil {
		return nil
	}

	out := &EnvironmentProtectionRule{
		ID:                rule.GetID(),
		Type:              rule.GetType(),
		WaitTimer:         rule.GetWaitTimer(),
		PreventSelfReview: rule.GetPreventSelfReview(),
	}
	for _, reviewer := range rule.Reviewers {
		requiredReviewer := reviewerFromRequiredReviewer(reviewer)
		if requiredReviewer == nil {
			continue
		}
		out.Reviewers = append(out.Reviewers, requiredReviewer)
	}

	return out
}

func reviewersFromEnvReviewers(reviewers []*github.EnvReviewers) []*EnvironmentReviewer {
	out := make([]*EnvironmentReviewer, 0, len(reviewers))
	for _, reviewer := range reviewers {
		if reviewer == nil {
			continue
		}
		out = append(out, &EnvironmentReviewer{
			Type: reviewer.GetType(),
			ID:   reviewer.GetID(),
		})
	}
	return out
}

func reviewerFromRequiredReviewer(reviewer *github.RequiredReviewer) *EnvironmentReviewer {
	if reviewer == nil {
		return nil
	}

	out := &EnvironmentReviewer{Type: reviewer.GetType()}
	switch r := reviewer.Reviewer.(type) {
	case *github.User:
		out.ID = r.GetID()
		out.Login = r.GetLogin()
		out.Name = r.GetName()
	case github.User:
		out.ID = r.GetID()
		out.Login = r.GetLogin()
		out.Name = r.GetName()
	case *github.Team:
		out.ID = r.GetID()
		out.Slug = r.GetSlug()
		out.Name = r.GetName()
	case github.Team:
		out.ID = r.GetID()
		out.Slug = r.GetSlug()
		out.Name = r.GetName()
	}
	return out
}

func orgTeamMembersBySlug(orgTeams []*OrgTeam) map[string][]string {
	members := make(map[string][]string, len(orgTeams))
	for _, team := range orgTeams {
		if team == nil || team.Slug == "" {
			continue
		}
		members[team.Slug] = append([]string{}, team.Members...)
	}
	return members
}

func membersForOrgTeam(orgTeamMembers map[string][]string, slug string) []string {
	if members, ok := orgTeamMembers[slug]; ok {
		return append([]string{}, members...)
	}
	return nil
}

func permissionsFromStruct(in *github.RepositoryPermissions) map[string]bool {
	if in == nil {
		return nil
	}
	out := make(map[string]bool, 5)
	for key, value := range map[string]*bool{
		"admin":    in.Admin,
		"maintain": in.Maintain,
		"push":     in.Push,
		"triage":   in.Triage,
		"pull":     in.Pull,
	} {
		if value != nil {
			out[key] = *value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func copyPermissions(in map[string]bool) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
