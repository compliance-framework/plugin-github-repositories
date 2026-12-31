# Compliance Framework - GitHub Repository Plugin

Fetches information regarding the repository, including

- Repository metadata and settings
- Configured workflows
- Recent workflow runs
- Optional direct Go dependency health and supply-chain visibility facts

This plugin is intended to be run as part of an aggregate agent, and will execute the policy suite for each repository.

## Authentication

The plugin authenticates with a token (a fine-grained personal access token, for example) or as a
[GitHub App](#github-app-authentication) installation. Either needs at minimum the following
read-only permissions:

- Actions (read-only) - Used to pull workflow jobs and success
- Administration (read-only) - Used to check configuration and rulesets for a repository
- Contents (read-only) - Used to read the `CODEOWNERS` file, and `go.mod` when dependency health collection is enabled
- Deployments (read-only) - Used to read deployments and their statuses
- Metadata (read-only) - Required by GitHub
- Pull Requests (read-only) - Used to pull PRs and status
- Secret scanning alerts (read-only) - Used to check if secrets have been found
- Secret scanning push protection bypass requests (read-only) - Used to check the process of any bypass requests
- Members (read-only, an organization permission) - Used to read teams and their members

When dependency health collection is enabled, the token also uses repository contents, Actions, pull requests, license, and dependency graph/SBOM APIs against resolved public GitHub dependency repositories. Missing permissions or unavailable upstream data for resolved dependency repositories are recorded in `input.dependency.collection_status`. The policies are still evaluated, and [the run ends with an error](#data-that-cannot-be-read).

### Data that cannot be read

A policy cannot tell "there are no reviews" from "the reviews could not be read". So when branch protection, rulesets, the size of a pull request, its reviews, review threads, deployment statuses, `CODEOWNERS` or an SBOM that GitHub has of a repository cannot be read, for lack of a permission or because GitHub keeps failing, the plugin skips that repository, goes on with the others, and ends the run with an error that names each of them. When the teams of the organization or the members of one cannot be read, `input.org_teams` is null for all repositories, and the run ends with an error too.

When GitHub refuses the collaborators, teams, deployments or environments of a repository, the plugin still evaluates it, and ends the run with an error that names what was refused. `input.collaborators`, `input.repository_teams`, `input.deployments` and `input.failed_deployments` are null then, and `input.environments` is not there. An empty list means that there are none.

When data of a dependency's repository, or the `go.mod` of a repository, cannot be read, the policies on dependencies are evaluated without it, and the run ends with an error that names it. A repository without a `go.mod` is no error. A dependency whose repository is private or gone is one, because GitHub answers both in the same way.

### SBOMs

GitHub generates an SBOM when the plugin asks for it, which usually takes 2 to 7 seconds, and the plugin waits up to two minutes. That is for each repository, one after the other, and for each dependency when dependency health collection is enabled, unless `dependency_health_collect_sbom` is `"false"`. The report is then downloaded from a storage address that GitHub gives, on a host other than `api.github.com`, such as one below `blob.core.windows.net`. Allow HTTPS to it where a firewall limits outgoing connections. The plugin sends no credential there.

## Configuration

```yaml
plugins:
  github_repos:
    token: "gh-pat-abc123"
    # Or authenticate as a GitHub App instead of setting token (see below):
    # app_id: "123456"
    # installation_id: "78901234"
    # private_key_file: /etc/ccf/github-app.pem
    # The root of GitHub's REST API, when that is not https://api.github.com (see below)
    # base_url: https://github.example.com/api/v3
    # Organization which you want to check the repos of
    organization: octocat
    # The following items are mutually exclusive, so cannot be set together. If neither are set, all repos are
    # pulled and tested, otherwise the selection is chosen below
    # Alternatively, these can be limited via the PAT configuration
    included_repositories: foo,bar,baz
    excluded_repositories: quix,quiz
    # How many open pull requests to read per repository (see below)
    max_open_pull_requests: "100"
    # Optional dependency health collection. Disabled by default to avoid extra GitHub API usage.
    dependency_health_enabled: "false"
    dependency_health_max_dependencies: "50"
    dependency_health_closed_pr_lookback_days: "180"
    dependency_health_include_unresolved: "true"
    dependency_health_collect_sbom: "true"
    dependency_health_pr_interaction_sample_size: "20"
```

`max_open_pull_requests` is a whole number of at least 1. The plugin reads the newest open pull requests, with the number of changed lines and files (`additions`, `deletions` and `changed_files`), their reviews and review threads, which costs several API calls for each. When a repository has more, the plugin logs a warning, `input.pull_requests_capped` is true, and each evidence of the repository has the property `open_pull_requests_limit_reached` with the limit.

Dependency health collection currently parses direct `go.mod` dependencies only. It resolves module paths that start with `github.com/{owner}/{repo}` and collects public upstream repository health signals.
Dependency policies are now evaluated using policy behavior metadata from the request (`dependency` behavior), and dependency inputs expose repository/dependency context under `input.dependency` and `input.repository` with request policy data available at `input.policy_data`. This can add several GitHub API calls per direct dependency, so enable it only for policy collections that need dependency evidence.

Policy input migration: use request `policy_data` for new policy-specific inputs. The legacy plugin config key `policy_input` is still accepted as a JSON string fallback when request `policy_data` is not provided, and repository policy evaluation exposes the same data under both `input.policy_data` and the legacy `input.policy_input` key for compatibility. If both `policy_data` and `policy_input` are provided, `policy_data` is used.


### GitHub App authentication

Instead of a token, the plugin can authenticate as a GitHub App installed on the organization.
Organizations can govern apps centrally, and the plugin only ever holds short-lived
installation tokens, which it renews as they expire.

1. Create a GitHub App (organization *Settings → Developer settings → GitHub Apps*) with the
   read-only repository permissions listed above, and generate a private key for it.
2. Install the app on the organization, for all repositories or the ones the plugin checks.
3. Configure the plugin with the app's ID, the installation's ID (the number at the end of the
   installation's settings URL) and the private key:

```yaml
plugins:
  github_repos:
    app_id: "123456"
    installation_id: "78901234"
    # The PEM file the app's "Generate a private key" downloads (preferred), or
    private_key_file: /etc/ccf/github-app.pem
    # the key inline, as PEM or base64-encoded PEM (e.g. from an environment variable)
    # private_key: "LS0tLS1CRUdJTi..."
    organization: octocat
```

A `token`, when set, takes precedence over the app settings.

### Another GitHub address

`base_url` sends every call to another address than `https://api.github.com`: REST, GraphQL, and the
exchange of a GitHub App's key for a token. The token goes to that address too, so use `https` for
anything that is not on the same machine.

- For GitHub Enterprise Server it is `https://HOST/api/v3`, and GraphQL is then at `https://HOST/api/graphql`.
- For any other address, such as the [emulator](emulator/README.md), GraphQL is at `/graphql` below it.

Dependency health looks up `github.com/{owner}/{repo}` modules at the same address.

## Testing

Nothing here needs a GitHub token.

```shell
go test ./...                            # the unit tests
go -C integration test -count=1 ./...    # the built plugin against an emulator of the GitHub API
make emulator-conformance                # does the emulator answer as GitHub's specifications say?
e2e/check.sh collect "$(mktemp -d)"      # does the plugin read everything, to the last page of every list?
```

[`emulator/`](emulator/README.md) answers the calls that the plugin makes.

The scenarios on which each policy has to pass and fail are with the policies, in `scenarios/` of
[plugin-github-repositories-policies](https://github.com/compliance-framework/plugin-github-repositories-policies),
[-pr-policies](https://github.com/compliance-framework/plugin-github-repositories-pr-policies),
[-custom-policies](https://github.com/compliance-framework/plugin-github-repositories-custom-policies) and
[-dependency-policies](https://github.com/compliance-framework/plugin-github-repositories-dependency-policies). The CI job
`ci / policies` runs this plugin and this emulator with them. To do the same with a checkout of such a repo beside this one:

```shell
go -C emulator tool harness policy test --repo "$PWD/../plugin-github-repositories-policies" --plugin "$PWD"
```

When a change here has to change what a policy says, open the pull request here first. Then name its commit in
`scenarios/plugin.yaml` of the policies' pull request, and merge that one before this one.

## Policies

When writing OPA/Rego policies for this plugin, they must be added under the `compliance_framework` Rego package:

```rego
# deny_critical_severity.rego
# package compliance_framework.[YOUR_RULE_PATH]
package compliance_framework.deny_critical_severity
```

## Releases

This plugin is released using GoReleaser to build binaries, and GOOCI to upload artifacts to OCI,
which will ensure a binary is built for most OS and Architecture combinations.

You can find the binaries on each release of this plugin in the GitHub Releases page.

You can find the OCI implementations in the GitHub Packages page.
