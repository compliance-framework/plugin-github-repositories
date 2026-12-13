package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/google/go-github/v93/github"
)

// retryPolicy bounds how often and how long a GitHub lookup is retried after a transient failure.
type retryPolicy struct {
	attempts  int           // total calls, including the first
	baseDelay time.Duration // wait before the first retry; doubles for each later one
	maxDelay  time.Duration // cap on any single wait, including Retry-After and rate-limit resets
}

// defaultGitHubRetryPolicy keeps the waits short so a flaky connection delays a run a little
// instead of stalling it: about 3s per lookup for network errors and 5xx, at most 2 x maxDelay
// when GitHub asks us to wait (Retry-After or a rate-limit reset).
var defaultGitHubRetryPolicy = retryPolicy{
	attempts:  3,
	baseDelay: time.Second,
	maxDelay:  10 * time.Second,
}

func (l *GithubReposPlugin) githubRetryPolicy() retryPolicy {
	if l.retry.attempts > 0 {
		return l.retry
	}
	return defaultGitHubRetryPolicy
}

// retryGitHub runs call, retrying transient GitHub failures (network errors, 5xx, 429 and
// rate limits) with a bounded backoff that stops when ctx is done. Any other error, or the
// last transient one, is returned to the caller unchanged. logArgs identify the lookup in
// the Warn log written for each retry.
func retryGitHub[T any](ctx context.Context, l *GithubReposPlugin, op string, logArgs []any, call func() (T, error)) (T, error) {
	policy := l.githubRetryPolicy()
	delay := policy.baseDelay
	for attempt := 1; ; attempt++ {
		result, err := call()
		if err == nil || attempt >= policy.attempts || ctx.Err() != nil || !isTransientGitHubError(err) {
			return result, err
		}

		wait := min(max(delay, rateLimitWait(err)), policy.maxDelay)
		l.Logger.Warn("GitHub lookup failed, retrying",
			append([]any{"operation", op, "attempt", attempt, "max_attempts", policy.attempts, "retry_in", wait, "error", err}, logArgs...)...)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, err
		case <-timer.C:
		}
		delay *= 2
	}
}

// isTransientGitHubError reports whether err is worth retrying: the request may succeed if sent
// again. Cancellation, permission errors and 404s are not transient.
func isTransientGitHubError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	var rateLimitErr *github.RateLimitError
	var abuseErr *github.AbuseRateLimitError
	if errors.As(err, &rateLimitErr) || errors.As(err, &abuseErr) {
		return true
	}

	var responseErr *github.ErrorResponse
	if errors.As(err, &responseErr) {
		if responseErr.Response == nil {
			return false
		}
		status := responseErr.Response.StatusCode
		return status >= http.StatusInternalServerError || status == http.StatusTooManyRequests
	}

	// A connection dropped mid-response surfaces as an (unexpected) EOF, either from the
	// transport (wrapped in *url.Error) or from decoding a truncated body.
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	var urlErr *url.Error
	var netErr net.Error
	return errors.As(err, &urlErr) || errors.As(err, &netErr)
}

// rateLimitWait returns how long GitHub asked us to wait before retrying, or 0 if it did not say.
func rateLimitWait(err error) time.Duration {
	var abuseErr *github.AbuseRateLimitError
	if errors.As(err, &abuseErr) && abuseErr.RetryAfter != nil {
		return *abuseErr.RetryAfter
	}
	var rateLimitErr *github.RateLimitError
	if errors.As(err, &rateLimitErr) {
		return max(time.Until(rateLimitErr.Rate.Reset.Time), 0)
	}
	return 0
}
