# Contributing

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), and CI
rejects any that do not:

```text
<type>(<optional scope>): <description in lower case>

<optional body: what changed and why>
```

| Type | Use it for |
|---|---|
| `feat` | A new capability for users |
| `fix` | A bug fix |
| `docs` | Documentation only |
| `test` | Tests only |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `build` | Build system, Dockerfile, dependencies |
| `ci` | CI and release workflows |
| `chore` | Anything else that does not touch shipped code |
| `revert` | Reverting a previous commit |

Add `!` after the type (`feat!:`) for a breaking change.

## Before opening a pull request

```sh
gofmt -l .
go vet ./...
go test -race ./...
```
