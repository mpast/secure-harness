# Dependency ecosystem selection

Lockfiles are parsed as text. No manager, auditor, shim (including Corepack), or project wrapper (such as `yarnPath`, `mvnw`, or `gradlew`) is invoked, and nothing is installed, restored, built, or resolved. Those tools honor configuration from the target, which can run code or redirect credentials.

Coordinates are shared only when the lockfile shows a public registry. That evidence is target-controlled, so the person still reviews the list before approving.

| Ecosystem | Input | Shared by default | Official format source |
| --- | --- | --- | --- |
| npm | `package-lock.json` v2+, `npm-shrinkwrap.json` | Entries resolved from registry.npmjs.org | [npm](https://docs.npmjs.com/cli/configuring-npm/package-lock-json/) |
| Yarn | `yarn.lock` | Classic entries from the public registries; modern entries are held back | [Yarn](https://classic.yarnpkg.com/lang/en/docs/yarn-lock/) |
| pnpm | `pnpm-lock.yaml` | Held back: origin is not recorded | [pnpm](https://pnpm.io/git#lockfiles) |
| Python | `uv.lock` | Entries from pypi.org | [uv](https://docs.astral.sh/uv/concepts/projects/layout/) |
| Python | `poetry.lock`, `Pipfile.lock`, pinned `requirements*.txt` | Held back: origin is not recorded | [pip](https://pip.pypa.io/en/stable/reference/requirements-file-format/) |
| Rust | `Cargo.lock` | Entries from crates.io | [Cargo](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html) |
| Ruby | `Gemfile.lock` | Entries from rubygems.org | [Bundler](https://bundler.io/man/bundle-lock.1.html) |
| PHP | `composer.lock` | Entries with Packagist provenance | [Composer](https://getcomposer.org/doc/01-basic-usage.md#installing-dependencies) |
| Go | `go.mod` requirements; not the selected build graph | Held back: modules may be private | [Go](https://go.dev/ref/mod#go-mod-file) |
| Bun | `bun.lock` | Held back: origin is not recorded | [Bun](https://bun.sh/docs/install/lockfile) |
| .NET | `packages.lock.json` | Held back: origin is not recorded | [NuGet](https://learn.microsoft.com/en-us/nuget/consume-packages/package-references-in-project-files#locking-dependencies) |
| Java, Kotlin | `gradle.lockfile` | Held back: origin is not recorded | [Gradle](https://docs.gradle.org/current/userguide/dependency_locking.html) |
| Maven, `packages.config`, `bun.lockb` | Not supported | Nothing; reported as a gap | None |

A manifest without a lockfile is reported as a gap. Top-level requirements and `go.mod` do not prove transitive coverage.
