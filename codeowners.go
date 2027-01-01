package main

import (
	"context"
	"fmt"

	"github.com/google/go-github/v94/github"
)

var defaultCodeOwnerPaths = []string{
	"CODEOWNERS",
	".github/CODEOWNERS",
	"docs/CODEOWNERS",
}

// FetchCodeOwners attempts to retrieve the CODEOWNERS file for the repository.
// It returns nil when the repository has none. A file that cannot be read is an error, a
// permission error included: policies would report a missing file otherwise.
func (l *GithubReposPlugin) FetchCodeOwners(ctx context.Context, repo *github.Repository) (*github.RepositoryContent, error) {
	owner := repo.GetOwner().GetLogin()
	name := repo.GetName()

	for _, path := range defaultCodeOwnerPaths {
		file, err := retryGitHub(ctx, l, "GetContents", []any{"repo", repo.GetFullName(), "path", path}, func() (*github.RepositoryContent, error) {
			file, _, _, err := l.githubClient.Repositories.GetContents(ctx, owner, name, path, nil)
			return file, err
		})
		if err != nil {
			if isHTTPStatusError(err, 404) {
				continue
			}
			return nil, fmt.Errorf("reading %s of %s: %w", path, repo.GetFullName(), err)
		}
		if file != nil {
			return file, nil
		}
	}

	return nil, nil
}
