# Publishing to NuGet

This fork is published to nuget.org as **`FluentModbus.Secure`** (the id `FluentModbus` belongs to
the original author). The assembly name and namespace stay `FluentModbus` for source compatibility.

## How a release is authorised

No long-lived NuGet API key is stored anywhere. The publish job uses nuget.org **Trusted
Publishing**: it presents a GitHub OIDC token, and nuget.org hands out a key that is valid for
this one run if the token matches the policy configured on nuget.org (repository owner,
repository, workflow file `build-and-publish.yml` and, if set, the environment).

A package version on nuget.org cannot be replaced. The workflow therefore puts these checks
before the push:

- Only tags that start with `v` start a release.
- The job `release_gate` fails unless the tagged commit is on `dev` and the tag is `v` followed
  by the version in `version.json` (for example `v5.3.0-preview`).
- The publish job runs in the environment `nuget` and needs the jobs `build`, `test` and
  `release_gate`.
- The push to nuget.org comes before the GitHub release and fails if the version exists already.

### Settings outside of the repository's files

The checks above are part of the workflow file, and a tag can point to a commit with a different
workflow file. What stops that is configured in GitHub and on nuget.org, not in this repository:

1. **Environment `nuget`** (*Settings → Environments*): add *Required reviewers*, so that a
   release waits for an approval, and restrict *Deployment branches and tags* to the tag pattern
   `v*`. Without these rules the environment exists but does not hold anything back.
2. **Tag ruleset** (*Settings → Rules → Rulesets*): restrict who may create, update and delete
   tags matching `v*`.
3. **Branch ruleset for `dev`**: at least block force pushes and deletion.
4. **nuget.org policy** (*Account → Trusted Publishing*): enter `nuget` as the environment. Then
   only a job that runs in this environment, and therefore only one that passed its rules, gets a
   key. Whether a policy without an environment accepts a job that runs in one is not documented;
   check the policy before the first release with this workflow.

## Releasing a version

The version comes from `version.json`. Metadata comes from `solution.json`.

1. Set the version in `version.json` (each nuget.org version must be unique), for example
   `5.3.0`, or keep `"suffix": "preview"` for a pre-release.
2. Add the section for the version to `CHANGELOG.md` and commit both to `dev`.
3. Create and push the tag that names this version:
   ```bash
   git tag v5.3.0-preview
   git push origin v5.3.0-preview
   ```
   `build/release.py` does the same and takes the tag message from `CHANGELOG.md`. It reads the
   GitHub token from the environment variable `GITHUB_TOKEN`.
4. The `Build and Publish` workflow builds, tests, checks the tag, waits for the approval of the
   environment (if configured), pushes `FluentModbus.Secure.<version>.nupkg` to nuget.org and
   creates the GitHub release.

Pushes to `dev` and pull requests only build and test; they do **not** publish.

## Local check

```bash
dotnet build -c Release src/FluentModbus/FluentModbus.csproj
ls artifacts/package/release/   # -> FluentModbus.Secure.<version>.nupkg
```
