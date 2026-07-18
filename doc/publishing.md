# Publishing to NuGet

This fork is published to nuget.org as **`FluentModbus.Secure`** (the id `FluentModbus` belongs to
the original author). The assembly name and namespace stay `FluentModbus` for source compatibility.

## One-time setup

1. **NuGet API key** – sign in at [nuget.org](https://www.nuget.org) → *Account → API Keys → Create*.
   - Scope: *Push* → *Push new packages and package versions*.
   - Glob pattern: `FluentModbus.Secure` (or `FluentModbus.*`).
2. **GitHub secret** – in the repo: *Settings → Secrets and variables → Actions → New repository secret*
   - Name: `NUGET_API_KEY`, value: the key from step 1.

## Releasing a version

The version comes from `version.json` (currently `5.2.0-preview`). Metadata comes from `solution.json`.

1. Bump `version.json` (each nuget.org version must be unique), e.g. `5.3.0` or keep the
   `"suffix": "preview"` for pre-releases.
2. Commit the bump.
3. Create and push a **tag** – this triggers the publish job:
   ```bash
   git tag v5.3.0-preview
   git push origin v5.3.0-preview
   ```
4. The `Build and Publish` workflow builds, tests, packs `FluentModbus.Secure.<version>.nupkg`,
   creates a GitHub Release, and pushes to nuget.org (`--skip-duplicate`).

Pushes to `dev`/`master` only build and test; they do **not** publish.

## Local check

```bash
dotnet build -c Release src/FluentModbus/FluentModbus.csproj
ls artifacts/package/release/   # -> FluentModbus.Secure.<version>.nupkg
```
