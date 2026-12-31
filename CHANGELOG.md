# Changelog

## [0.13.1](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.13.0...v0.13.1) (2026-12-31)


### Bug Fixes

* end with an error when the data of a dependency cannot be read ([#74](https://github.com/compliance-framework/plugin-github-repositories/issues/74)) ([f0e23e0](https://github.com/compliance-framework/plugin-github-repositories/commit/f0e23e06ee427fb24b5a84b582ff7302fdb1d093))

## [0.13.0](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.12.2...v0.13.0) (2026-12-30)


### Features

* add base_url, and test the plugin against the emulator ([#64](https://github.com/compliance-framework/plugin-github-repositories/issues/64)) ([e7b197f](https://github.com/compliance-framework/plugin-github-repositories/commit/e7b197fb9cbe2ee53aa4a1f16a4eb66827939a56))
* add max_open_pull_requests ([#67](https://github.com/compliance-framework/plugin-github-repositories/issues/67)) ([144d454](https://github.com/compliance-framework/plugin-github-repositories/commit/144d4540d208f48ddaaa679bd9d4571e80e8673e))
* read SBOMs with GitHub's report endpoints ([#68](https://github.com/compliance-framework/plugin-github-repositories/issues/68)) ([2454f66](https://github.com/compliance-framework/plugin-github-repositories/commit/2454f66caf6c02afb03294952e9931cbc9461230))


### Bug Fixes

* **deps:** bump agent to v0.10.0 ([#62](https://github.com/compliance-framework/plugin-github-repositories/issues/62)) ([ff94279](https://github.com/compliance-framework/plugin-github-repositories/commit/ff94279e8880c3202189862f971f49036a533d3c))
* **deps:** update module golang.org/x/mod to v0.44.0 ([#61](https://github.com/compliance-framework/plugin-github-repositories/issues/61)) ([adf5eec](https://github.com/compliance-framework/plugin-github-repositories/commit/adf5eeca84d78c6e62260e7231f342c5ae49d730))
* **deps:** update security fixes (gomod) [security] ([#58](https://github.com/compliance-framework/plugin-github-repositories/issues/58)) ([8fe6854](https://github.com/compliance-framework/plugin-github-repositories/commit/8fe68547ed5d68f4f05c182783907cf5a5ab33cf))
* don't evaluate with missing branch rules when GitHub lookups fail ([#60](https://github.com/compliance-framework/plugin-github-repositories/issues/60)) ([341c7d5](https://github.com/compliance-framework/plugin-github-repositories/commit/341c7d5cc00286fc12ff81916c2f05acfe9d7368))
* end with an error when GitHub refuses access data, environments or deployments ([#72](https://github.com/compliance-framework/plugin-github-repositories/issues/72)) ([f018d87](https://github.com/compliance-framework/plugin-github-repositories/commit/f018d8783820a0df3b3710a19a60fdc5c67673ff))
* read how much each open pull request changes ([#71](https://github.com/compliance-framework/plugin-github-repositories/issues/71)) ([881ba7d](https://github.com/compliance-framework/plugin-github-repositories/commit/881ba7d74a3575578d52f5b0e35d9e0dc62a87d7))
* skip a repository whose data cannot be read, and report it ([#66](https://github.com/compliance-framework/plugin-github-repositories/issues/66)) ([2c05259](https://github.com/compliance-framework/plugin-github-repositories/commit/2c05259a400231416569c9ca73481172ce1d7575))

## [0.12.2](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.12.1...v0.12.2) (2026-12-08)


### Bug Fixes

* send [] instead of null when a repository has no collaborators or teams ([#55](https://github.com/compliance-framework/plugin-github-repositories/issues/55)) ([7a22fc3](https://github.com/compliance-framework/plugin-github-repositories/commit/7a22fc3535c931ea1d4719ac010aee256b195638))

## [0.12.1](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.12.0...v0.12.1) (2026-12-02)


### Bug Fixes

* **deps:** bump agent to v0.9.7 ([#54](https://github.com/compliance-framework/plugin-github-repositories/issues/54)) ([4a3fa08](https://github.com/compliance-framework/plugin-github-repositories/commit/4a3fa080a597439560714dc0656b6aa9410d39e5))
* **deps:** update go toolchain directive to v1.27.4 [security] ([#49](https://github.com/compliance-framework/plugin-github-repositories/issues/49)) ([9feb39f](https://github.com/compliance-framework/plugin-github-repositories/commit/9feb39f4665dfb53b889025fb8ac39d73456ea59))
* **deps:** update module golang.org/x/crypto to v0.59.0 [security] ([#51](https://github.com/compliance-framework/plugin-github-repositories/issues/51)) ([5309da6](https://github.com/compliance-framework/plugin-github-repositories/commit/5309da6a5b53ba0b352e0e48d9a64857fb51a987))
* **deps:** update module golang.org/x/mod to v0.43.0 ([#53](https://github.com/compliance-framework/plugin-github-repositories/issues/53)) ([0b07ab8](https://github.com/compliance-framework/plugin-github-repositories/commit/0b07ab8bd6e951c42f8dabe865664706dd9d954e))
* **deps:** update module golang.org/x/oauth2 to v0.38.0 ([#52](https://github.com/compliance-framework/plugin-github-repositories/issues/52)) ([7a6cf08](https://github.com/compliance-framework/plugin-github-repositories/commit/7a6cf081effde20357fdf243ad5ef3212376fd7a))

## [0.12.0](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.11.0...v0.12.0) (2026-11-02)


### Features

* GitHub App authentication ([#43](https://github.com/compliance-framework/plugin-github-repositories/issues/43)) ([65774a2](https://github.com/compliance-framework/plugin-github-repositories/commit/65774a2cb6fe069f3652e978904c976670fae349))


### Bug Fixes

* **deps:** build with the go1.26.10 toolchain so Renovate can ship Go security fixes ([#45](https://github.com/compliance-framework/plugin-github-repositories/issues/45)) ([2d7eded](https://github.com/compliance-framework/plugin-github-repositories/commit/2d7eded4c7c49b2dea8aeeec7f8097975258e722))
* **deps:** bump agent to v0.9.6 ([#48](https://github.com/compliance-framework/plugin-github-repositories/issues/48)) ([49d2b87](https://github.com/compliance-framework/plugin-github-repositories/commit/49d2b874408a052017cdae0b7771eb7a2fc1bd30))

## [0.11.0](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.10.0...v0.11.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **deps:** `UsersService.Unsuspend` now takes an `UnsuspendUserRequest` body argument.
    - refactor!: Pass repository creation by value
    ([#&#8203;4616](https://redirect.github.com/google/go-github/issues/4616))
    `RepositoriesService.Create` now requires a
    `CreateRepositoryRequest` value instead of a `*Repository`.
    - refactor!: Rename `LockIssueOptions`,
    `PullRequestBranchUpdateOptions`, and `UserSuspendOptions` to
    `...Request` and pass them by value
    ([#&#8203;4612](https://redirect.github.com/google/go-github/issues/4612))
    `LockIssueOptions`, `PullRequestBranchUpdateOptions`,
    and `UserSuspendOptions` are renamed to `LockIssueRequest`,
    `UpdatePullRequestBranchRequest`, and `SuspendUserRequest` and are
    passed by value to `IssuesService.Lock`,
    `PullRequestsService.UpdateBranch`, and `UsersService.Suspend`;
    `LockIssueRequest.LockReason` is now `*string`.
    - refactor!: Pass the Projects v2 item body types by value and rename
    them to `...Request`
    ([#&#8203;4609](https://redirect.github.com/google/go-github/issues/4609))
    `AddProjectItemOptions` and `UpdateProjectItemOptions`
    are renamed to `AddProjectItemRequest` and `UpdateProjectItemRequest`
    and passed by value; `AddProjectItemRequest.Type` is no longer a
    pointer; `UpdateProjectItemOptions.Archived` is removed.
    - refactor!: Rename `RepositoryCreateForkOptions` and
    `RepositoryAddCollaboratorOptions` to `...Request` and pass them by
    value
    ([#&#8203;4607](https://redirect.github.com/google/go-github/issues/4607))
    `RepositoryCreateForkOptions` and
    `RepositoryAddCollaboratorOptions` are renamed to `CreateForkRequest`
    and `AddCollaboratorRequest`; `RepositoriesService.CreateFork` and
    `RepositoriesService.AddCollaborator` now take them by value instead of
    by pointer; `CreateForkRequest.Organization`, `CreateForkRequest.Name`,
    `CreateForkRequest.DefaultBranchOnly` and
    `AddCollaboratorRequest.Permission` are now pointers.
    - refactor!: Pass the Teams body types by value and rename them to
    `...Request`
    ([#&#8203;4606](https://redirect.github.com/google/go-github/issues/4606))
    `TeamAddTeamMembershipOptions`,
    `TeamAddTeamRepoOptions` and `TeamProjectOptions` are renamed to
    `AddTeamMembershipRequest`, `AddTeamRepoRequest` and
    `AddTeamProjectRequest`; `TeamsService.AddTeamMembershipByID`,
    `AddTeamMembershipBySlug`, `AddTeamRepoByID`, `AddTeamRepoBySlug`,
    `AddTeamProjectByID` and `AddTeamProjectBySlug` now take them by value
    instead of by pointer; `AddTeamMembershipRequest.Role` and
    `AddTeamRepoRequest.Permission` are now `*string`.
    - refactor!: Pass the secret scanning body types by value and rename
    them to `...Request`
    ([#&#8203;4548](https://redirect.github.com/google/go-github/issues/4548))
    `SecretScanningAlertUpdateOptions` and
    `SecretScanningPatternConfigsUpdateOptions` are renamed to
    `UpdateSecretScanningAlertRequest` and
    `UpdateSecretScanningPatternConfigsRequest`;
    `SecretScanningService.UpdateAlert`, `UpdatePatternConfigsForEnterprise`
    and `UpdatePatternConfigsForOrg` now take them by value;
    `UpdateSecretScanningAlertRequest.State` is now `*string`.
    - fix!: Match request body fields to the OpenAPI schemas
    ([#&#8203;4581](https://redirect.github.com/google/go-github/issues/4581))
    Many required request body fields are now passed by
    value.
    - fix!: Send credentials only to configured origins
    ([#&#8203;4564](https://redirect.github.com/google/go-github/issues/4564))
    Credentials are sent only to a client's configured API
    and upload origins — every other destination, including a redirect hop,
    goes out unauthenticated. A request body aimed outside those origins is
    refused. `BasicAuthTransport` and `UnauthenticatedRateLimitedTransport`
    gained `AllowedOrigins`, which GitHub Enterprise users must set.
    - refactor!: Pass org invitation requests by value
    ([#&#8203;4551](https://redirect.github.com/google/go-github/issues/4551))
    `OrganizationsService.CreateOrgInvitation` now takes
    `CreateOrgInvitationRequest` (by value);
    `CreateOrgInvitationRequest.TeamID` is now `TeamIDs`.

### Bug Fixes

* **deps:** bump agent to v0.9.3, workflows to v1.7.0 ([#39](https://github.com/compliance-framework/plugin-github-repositories/issues/39)) ([b53f42f](https://github.com/compliance-framework/plugin-github-repositories/commit/b53f42f55711862be4a336eb0f32a432e338c0ea))
* **deps:** bump agent to v0.9.4 ([#42](https://github.com/compliance-framework/plugin-github-repositories/issues/42)) ([d3030e0](https://github.com/compliance-framework/plugin-github-repositories/commit/d3030e0031a6f4eeb8bacfff94acecebfa203b10))
* **deps:** update all non-major dependencies ([#37](https://github.com/compliance-framework/plugin-github-repositories/issues/37)) ([b3768fa](https://github.com/compliance-framework/plugin-github-repositories/commit/b3768fa81c4dacbb49e2c91c3a9a7a261fcf2e00))
* **deps:** update module github.com/google/go-github/v71 to v93 ([#40](https://github.com/compliance-framework/plugin-github-repositories/issues/40)) ([f471139](https://github.com/compliance-framework/plugin-github-repositories/commit/f471139b91601a0691dbaf44a64e5532c62ca1de))
* **deps:** update module golang.org/x/net to v0.62.0 [security] ([#41](https://github.com/compliance-framework/plugin-github-repositories/issues/41)) ([abf3b5a](https://github.com/compliance-framework/plugin-github-repositories/commit/abf3b5a8d784123cbd63a51f87e7802a3dcd31ae))

## [0.10.0](https://github.com/compliance-framework/plugin-github-repositories/compare/v0.9.0...v0.10.0) (2026-10-14)


### Features

* depend on compliance-framework/agent v0.8.0-rc4 ([8d5ac78](https://github.com/compliance-framework/plugin-github-repositories/commit/8d5ac78fb38795f68239f1a308a994a5085d2da9))


### Bug Fixes

* **deps:** bump agent to v0.9.2 ([#36](https://github.com/compliance-framework/plugin-github-repositories/issues/36)) ([7f15c61](https://github.com/compliance-framework/plugin-github-repositories/commit/7f15c61b3f6c226df456ea052b10612098cb6485))
* **deps:** bump compliance-framework/agent to v0.9.1 ([#24](https://github.com/compliance-framework/plugin-github-repositories/issues/24)) ([451c664](https://github.com/compliance-framework/plugin-github-repositories/commit/451c664560ae281432681355b60476b826525145))
* **deps:** update module golang.org/x/crypto to v0.56.0 [security] ([#28](https://github.com/compliance-framework/plugin-github-repositories/issues/28)) ([9eb759d](https://github.com/compliance-framework/plugin-github-repositories/commit/9eb759df16d7ad4f6fd805c3e9f9704092bf8a84))
* **deps:** update security fixes (gomod) [security] ([#35](https://github.com/compliance-framework/plugin-github-repositories/issues/35)) ([540387c](https://github.com/compliance-framework/plugin-github-repositories/commit/540387c901eea1d185b5b16be38d20cdebc98470))
