# Scenarios for the policies

`scenarios/<policy repo>/<check>/` has scenarios for each policy that this plugin feeds. The policy passes on `pass.yaml` and fails on `fail.yaml`, and other files are for further cases, such as data that nobody could read. A scenario says what is different from [the emulator's baseline](../emulator/scenarios/baseline.yaml), and what the policy has to make of it. `<check>` is the last part of the policy's package, and `checks.json` lists the policies of the repo with their violations.

`policy-check.sh` sends each scenario through the emulator, the built plugin and the real agent to the policy:

```shell
git clone https://github.com/compliance-framework/plugin-github-repositories-pr-policies ../pr-policies
e2e/policy-check.sh plugin-github-repositories-pr-policies ../pr-policies/policies repository
```

It needs Go, and `harness` and `harness-policy` in `PATH`. Both are in the archive of [the harness release](https://github.com/compliance-framework/ccf-plugin-harness/releases) that `emulator/go.mod` names. The last argument is a run of `plugin.yaml`: `repository` signs in with a token, `app` as a GitHub App, and `dependency` is for the dependency policies.

A new or changed policy needs its scenarios and its entry in `checks.json` here.

`pr_review_coverage` has no `fail.yaml`. The policy goes by the number of changed lines, which GitHub leaves out of the list of pull requests that the plugin reads, so today it passes every pull request.
