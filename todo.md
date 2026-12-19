# TODO

## Next

- [ ] Bound regex scope evaluation time; the current length limit does not prevent backtracking stalls.
- [ ] Run a fresh Kali/Linux smoke test: installed tools, Discovery/Enumeration, normalization, evidence and proxy behavior.
- [ ] Verify pywebview native-window startup on supported desktops.

## Workflows and evidence

- [ ] Discovery -> Enumeration handoff. Keep Attack modules outside automated chains; launch them manually through target input or asset-list actions.
- [ ] Runs: manual bulk Send to discovery/enumeration tools with compatible outputs and linked provenance.
- [ ] Parent workflow manifests: child runs, stage status, cancellation, failure and retry.
- [ ] Saved discovery/enumeration workflows with explicit inputs/outputs.
- [ ] Tags, editable notes, JSON/CSV export and in-app project backup.
- [ ] Page observations/relationships inside the Evidence inspector.

## Integrations

- [ ] HTTP workbench — requests, history, editing and resend.
- [ ] Request/response comparison — difflib.
- [ ] Katana — live crawling.
- [ ] Arjun — hidden-parameter discovery.
- [ ] Native hidden-input discovery — Param Miner equivalent.
    - [ ] Multi tool module with ffuf maybe
- [ ] Interactsh — OAST sessions and callback correlation.
- [ ] JWT workbench — PyJWT.
- [ ] GraphQL Voyager — schema visualization.
- [ ] Concurrency testing — asyncio-based tooling.

## Validation

- [ ] Exposure, injection and SSRF/parser validation profiles.
- [ ] Evidence-selected Nuclei templates with pinned versions/hashes and template provenance.
- [ ] Credential/session modeling, identity comparisons and request-diff evidence for authentication/authorization testing.
- [ ] Later browser/client-side coverage: XSS, DOM, CORS, clickjacking and OAuth.

## Scale (when profiling warrants it)

- [ ] Assets keyset pagination, Findings SQL paging and SQLite FTS search.
- [ ] Evaluate virtualized lists before increasing the 50-row page size.
- [ ] Stream imports in recoverable chunks with defined rollback/resume behavior.
- [ ] Index scope matchers; move large reevaluations into background jobs.
- [ ] Reconciled persistent run index for large run histories.

## Later versions

- [ ] ZAP API: engine/session/context/authentication/policy management and traffic/alert import into the native HTTP workspace; ZAP UI fallback.

## Later decisions

- [ ] Linux packaging beyond source/virtualenv installation.
- [ ] Multi-process/collaboration support and project locking.
- [ ] Retention, cleanup and archival controls.
- [ ] Public adapter API and versioned tool packs; dependency isolation where needed.
