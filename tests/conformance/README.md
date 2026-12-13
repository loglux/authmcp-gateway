# MCP conformance

The official suite,
[`@modelcontextprotocol/conformance`](https://github.com/modelcontextprotocol/conformance),
run against the suite's own reference server behind a temporary gateway, once
for MCP 2025-11-25 and once for 2026-07-28. The backend has the tools, resources
and prompts the suite asks for, so for 2025-11-25 (which it passes completely
when tested directly) a failure here is the gateway's. For 2026-07-28 the
reference server still fails some checks itself; the baseline marks those.

```bash
make conformance                                   # this checkout (needs Docker)
./scripts/conformance.sh --url http://host/mcp     # any other server, no auth
```

The throwaway gateway runs with the 2026-07-28 path switched on
(`MCP_2026_07_28=true`) and with authentication off (the suite cannot send a
token), so authentication is covered by the project's own tests, not here.

## Expected failures

`expected-<revision>.yml` lists, check by check, what fails and why. A run fails
on a failure that is not listed, and on a listed check that passes, so the lists
cannot go stale. SHOULD-level warnings count as failures.

The 2026-07-28 list is the work list for serving that revision.

## Updating the suite

`package-lock.json` pins the version, so a new release cannot break an
unrelated change. The weekly `Conformance (latest)` workflow says when a newer
one is out and whether the gateway still passes. To move to it:

```bash
cd tests/conformance
npm install --ignore-scripts --save-exact --save-dev @modelcontextprotocol/conformance@<version>
rm -rf node_modules && cd ../.. && make conformance
```
