package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"time"

	"github.com/google/go-github/v94/github"
)

// sbomPolling bounds how the plugin waits for GitHub to generate an SBOM.
type sbomPolling struct {
	delay    time.Duration // wait before the second fetch; doubles for each later one
	maxDelay time.Duration // cap on a single wait
	timeout  time.Duration // for one SBOM in all
}

// GitHub usually needs 2 to 7 seconds, and the repositories wait one after the other.
var defaultSBOMPolling = sbomPolling{delay: time.Second, maxDelay: 3 * time.Second, timeout: 2 * time.Minute}

// sbomDownloadClient has no credentials: the address of a report is signed, and its host is not GitHub's API.
var sbomDownloadClient = &http.Client{Timeout: 2 * time.Minute}

// GatherSBOM returns the repository SBOM, or nil when GitHub has none or access to the dependency graph
// is missing. An SBOM that GitHub has and that cannot be read is an error.
func (l *GithubReposPlugin) GatherSBOM(ctx context.Context, repo *github.Repository) (*github.SBOM, error) {
	owner, name := repo.GetOwner().GetLogin(), repo.GetName()
	id, err := l.requestSBOM(ctx, owner, name)
	if err != nil {
		// Permissions errors should be treated as safe here
		// The policy will fail anyways if no sbom exists.
		if isPermissionError(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("requesting the SBOM of %s: %w", repo.GetFullName(), err)
	}
	sbom, err := l.fetchSBOM(ctx, owner, name, id)
	if err != nil {
		return nil, fmt.Errorf("fetching the SBOM of %s: %w", repo.GetFullName(), err)
	}
	return sbom, nil
}

// requestSBOM has GitHub generate an SBOM, and returns the id to fetch it with.
func (l *GithubReposPlugin) requestSBOM(ctx context.Context, owner, repo string) (string, error) {
	generation, err := retryGitHub(ctx, l, "GenerateSBOM", []any{"owner", owner, "repo", repo}, func() (*github.SBOMGeneration, error) {
		generation, _, err := l.githubClient.DependencyGraph.GenerateSBOM(ctx, owner, repo)
		return generation, err
	})
	if err != nil {
		return "", err
	}
	address, err := url.Parse(generation.GetSBOMURL())
	if err != nil || address.Path == "" {
		return "", fmt.Errorf("GitHub gave no address for the SBOM: %q", generation.GetSBOMURL())
	}
	return path.Base(address.Path), nil
}

// fetchSBOM waits until GitHub has generated the SBOM, and downloads it.
func (l *GithubReposPlugin) fetchSBOM(ctx context.Context, owner, repo, id string) (*github.SBOM, error) {
	polling := l.sbomPolling
	if polling.timeout == 0 {
		polling = defaultSBOMPolling
	}
	logArgs := []any{"owner", owner, "repo", repo}
	deadline := time.Now().Add(polling.timeout)
	for delay := polling.delay; ; delay = min(2*delay, polling.maxDelay) {
		address, err := retryGitHub(ctx, l, "FetchSBOM", logArgs, func() (string, error) {
			_, address, _, err := l.githubClient.DependencyGraph.FetchSBOM(ctx, owner, repo, id, nil)
			return address, err
		})
		if err == nil {
			return retryGitHub(ctx, l, "DownloadSBOM", logArgs, func() (*github.SBOM, error) {
				return downloadSBOM(ctx, address)
			})
		}
		var accepted *github.AcceptedError
		if !errors.As(err, &accepted) {
			return nil, err
		}
		if time.Now().Add(delay).After(deadline) {
			return nil, fmt.Errorf("GitHub had not generated it after %s", polling.timeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// downloadSBOM reads a report from its temporary address. Whoever has that address can read the report, so
// the errors, which reach the log and the agent, have its host only.
func downloadSBOM(ctx context.Context, address string) (*github.SBOM, error) {
	signed, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("GitHub gave an invalid address for the download of the SBOM")
	}
	host := &url.URL{Scheme: signed.Scheme, Host: signed.Host}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fmt.Errorf("the address for the download of the SBOM at %s is not valid", host)
	}
	resp, err := sbomDownloadClient.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, &url.Error{Op: "Get", URL: host.String(), Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &github.ErrorResponse{
			Response: &http.Response{StatusCode: resp.StatusCode, Request: &http.Request{Method: http.MethodGet, URL: host}},
			Message:  "the download of the SBOM was refused",
		}
	}
	var info *github.SBOMInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("decoding the SBOM from %s: %w", host, err)
	}
	return &github.SBOM{SBOM: info}, nil
}
