# Supply-chain scoping reference

## Identifiers and where versions are resolved
| Ecosystem | Lockfile / manifest | Hook that executes on install | Cache locations |
|---|---|---|---|
| npm/yarn/pnpm | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` (`integrity` sha512) | `preinstall`, `install`, `postinstall`, `prepare` | `~/.npm/_cacache`, `~/.yarn/cache`, `~/.local/share/pnpm/store` |
| PyPI | `requirements*.txt` (with `--hash`), `poetry.lock`, `Pipfile.lock`, `uv.lock` | `setup.py` on sdist install; `.pth` files execute at interpreter start | `~/.cache/pip`, `site-packages` |
| RubyGems | `Gemfile.lock` | native extension build (`extconf.rb`) | `~/.gem`, `vendor/bundle` |
| NuGet | `packages.lock.json` | MSBuild `.targets/.props` in package; legacy `install.ps1` | `~/.nuget/packages` |
| Maven/Gradle | `pom.xml`, `gradle.lockfile` | Plugins execute at build time | `~/.m2/repository`, `~/.gradle/caches` |
| Cargo | `Cargo.lock` | `build.rs`, proc macros | `~/.cargo/registry` |
| Go | `go.sum` | none at fetch; `go generate`/tests at build | `$GOPATH/pkg/mod` |
| Container | Dockerfile `FROM`, image digest | entrypoint at run; RUN at build | registry, node image cache |
| GitHub Actions | `uses: owner/action@ref` in `.github/workflows/*.yml` | Every job using it | Hosted runners: ephemeral; self-hosted: `_work/_actions` |
| GitLab CI | `include:` remote/project/template, images | Every job | runner cache |

Tag references (`@v4`, `@main`, `latest`, caret ranges) may have resolved to the malicious content during
the window even if the repo text never changed. Resolved SHA/version lives in build logs or lockfiles.

## Quick search commands (run on a checkout or SBOM export, read-only)
```bash
# all repos: lockfiles referencing the bad package/version
grep -rEn '"<pkg>"|<pkg>@<badver>|<pkg>==<badver>' --include='*lock*' --include='*.txt' --include='*.toml' .
# GitHub Actions references
grep -rEn 'uses:\s*<owner>/<action>@' .github/workflows/
# CycloneDX SBOM (jq)
jq -r '.components[] | select(.name=="<pkg>") | "\(.name)@\(.version) \(.purl)"' sbom.cdx.json
# SPDX SBOM
jq -r '.packages[] | select(.name=="<pkg>") | "\(.name)@\(.versionInfo)"' sbom.spdx.json
```

## Secrets in scope by environment
| Environment | Typical secrets the payload can reach |
|---|---|
| GitHub-hosted runner | Job env secrets, `GITHUB_TOKEN` (scope = workflow `permissions`), OIDC token request if `id-token: write`, secrets in runner process memory |
| Self-hosted runner | All of the above + anything on the host (cloud instance role via IMDS, docker creds, kubeconfig, other jobs' leftovers), persistence possible |
| GitLab runner | `CI_JOB_TOKEN`, masked/protected variables in scope, registry creds |
| Developer laptop | `~/.aws/credentials`, `~/.azure`, `~/.config/gcloud`, `~/.ssh`, `~/.npmrc`, `~/.pypirc`, `~/.docker/config.json`, `~/.kube/config`, `.env` files, browser cookies/passwords, crypto wallets, git credential helper |

## Clean-state criteria before closing
- All `executed_*` consumers: secrets rotated and confirmed revoked; hosts rebuilt or verified clean.
- No package published by the org in the window without verification.
- Artifacts in production rebuilt from verified source with matching provenance.
- Pins and registry blocks in place; IOC blocks for at least 90 days.
