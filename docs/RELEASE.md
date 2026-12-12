# Release Process

This project uses a repeatable release flow to keep PyPI, git tags, containers, and footer metadata in sync.

## 1. Preconditions

- Working tree is clean: `git status -sb`
- On `main` (or release branch that will be merged to `main`)
- Tests pass:
  - `make test` — fast unit suite (`tests/unit/`, ~3 min). Sufficient for
    most releases.
  - `make test-all` — full suite including `tests/integration/` (~18 min)
    when changes touch DB, OAuth flows, or MCP proxy paths covered there.
    The `make` test targets use `venv/bin/pytest` when it exists (the venv has
    the dev extras, including the MCP SDK 2.x that `tests/contract` needs);
    the system `pytest` may carry an older SDK and fail at collection.
  - `make conformance` — the official MCP conformance suite against a temporary
    gateway (needs Docker). Run it when a change touches the MCP endpoint or
    the proxy. Known failures and how to update the suite:
    `tests/conformance/README.md`.

## 2. Bump Version

Update both files to the same version:

- `pyproject.toml`
- `src/authmcp_gateway/__init__.py`

Example: `1.2.19 -> 1.2.20`

## 2b. Update CHANGELOG

Add a new entry to `CHANGELOG.md` for the new version. Follow the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) sections
(`### Security / Added / Changed / Fixed / Removed`) and add the link
reference at the bottom of the file:

```
[X.Y.Z]: https://github.com/loglux/authmcp-gateway/releases/tag/vX.Y.Z
```

This is the user-visible release record on PyPI / GitHub — commit messages
alone are not discoverable.

## 3. Commit And Push

```bash
git add pyproject.toml src/authmcp_gateway/__init__.py
git commit -m "Bump version to 1.2.20"
git push
```

If the release contains code changes, include those files in the same release commit.

## 4. Build Artifacts

```bash
./venv/bin/python -m build --no-isolation
```

Expected output in `dist/`:

- `authmcp_gateway-<version>.tar.gz`
- `authmcp_gateway-<version>-py3-none-any.whl`

## 5. Publish To PyPI

```bash
./venv/bin/python -m twine upload dist/authmcp_gateway-<version>*
```

Notes:

- If `twine` is missing: `./venv/bin/pip install twine`
- Verify release page exists on PyPI after upload.

## 6. Tag Release

```bash
git tag v<version>
git push --tags
```

## 7. Rebuild/Restart Container With Commit Hash

Footer shows `vX.Y.Z (commit)` only if `GIT_COMMIT` is injected at build/start time.

```bash
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose build
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose up -d
```

## 8. Post-Release Verification

Service health:

```bash
curl -i http://localhost:9105/health
```

Container runtime metadata:

```bash
docker exec authmcp-gateway sh -lc 'echo GIT_COMMIT=$GIT_COMMIT; python - <<\"PY\"\nfrom authmcp_gateway import __version__\nprint(__version__)\nPY'
```

Expected:

- Health endpoint returns `200`
- App version equals released version
- `GIT_COMMIT` equals current short git hash

## Optional Shortcut: Makefile

The repo ships a `Makefile` with the build/upload/tag flow:

```bash
make build           # rebuild CSS + build sdist/wheel
make publish         # build + upload to PyPI
make tag             # push git tag v$(VERSION) and create its GitHub Release from CHANGELOG
make docker-release  # rebuild & restart container with current GIT_COMMIT (Step 7)
```

Run `make help` to see all targets (format, lint, test, docker-up, etc.).
