# GitHub API emulator

A small server that answers the GitHub API operations this plugin calls, from made-up organizations. It is for testing the plugin without a GitHub organization or a real credential. It is written on the [CCF plugin harness](https://github.com/compliance-framework/ccf-plugin-harness), and is a Go module of its own, so the plugin's build does not include it.

```shell
make emulator-run            # serves http://127.0.0.1:18090, and writes the credentials to emulator/creds.json
make emulator-conformance    # checks the answers against GitHub's published specifications
```

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation, with one file for each area of the API |
| `harness.yaml` | What GitHub's specifications leave out: addresses, the form of errors, rate limits, and which objects the emulator stores |
| `scenarios/baseline.yaml` | The data that the emulator starts with |
| `conformance/` | Checks of the answers, made with go-github and githubv4, the client libraries that the plugin uses |
| `emulator.go`, `cmd/` | The package that ties the parts together, and its main package |
| `scope.json` | **Generated, do not edit.** The operations, credentials and faults to cover |
| `spec/`, `spec.lock` | **Generated, do not edit.** The parts of GitHub's REST and GraphQL specifications that the scope needs, with their licences, their source and their checksums |

Outside this folder, `integration/` runs the built plugin against the emulator, and `e2e/` says how the plugin is configured to run against it. The scenarios for the policies are with the policies (see [Testing](../README.md#testing)).

## Data

- `example-org/app` is a repository that every policy passes.
- `example-org/tools` differs from it in most things: it is public, has no licence, no release and no SBOM, and users have access without a team.
- `example-org/attic` and two like it are archived, so the plugin leaves them out.
- `upstream/lib` is a dependency in the `go.mod` of `app`.
- `other-org` is there so that a list that mixes up organizations is noticed.

Most lists have more than one entry, so that the conformance suite can read them in pages. Times are given as so long before the start of the emulator, because the policies ask how old something is.

## Known differences from GitHub

- **Order and filters that are ignored.** `repos/list-for-org` and `pulls/list` always have the newest first and ignore `sort` and `direction`. `pulls/list` also ignores `head` and `base`. `actions/list-workflow-runs-for-repo` knows `branch`, `event` and `status` only, and `repos/list-commits` knows `sha` only. The plugin sends none of the others.
- **Files.** `repos/get-content` has files of the default branch, and answers 404 for a folder.
- **Permissions.** Each operation asks for the permission that GitHub documents for a fine-grained token. What a credential without *administration* does not see of a repository is prose in GitHub's documentation: the emulator leaves out `security_and_analysis`.
- **Rate limits.** The emulator counts nothing. A fault in a scenario or a test plays a limit.
- **SBOM reports.** The first call that fetches a report after one that asks for it gets 202, and the next one the redirect. The redirect leads to a storage host, which is not GitHub's API and which this emulator does not play: nobody answers there. `go run ./emulator` in `integration/` serves this emulator with such a host, on 127.0.0.1, which refuses a request that has a credential. The proxy of the harness does not see those downloads.
- **Pages of review threads.** The conformance driver does not find a connection below `Query.node`, so `TestThreadPages` in `conformance/` reads those pages.
