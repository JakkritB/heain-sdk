# heain-sdk

Shared, public HTTP/mTLS client for any [HEAIN](https://heainframework.org)
Layer 3 Application Profile module (`heain-job`, `heain-image`,
`heain-video`, `heain-access`, ...) to talk to a `heain-core` node.

## What this is — and isn't

- **It is** the wire contract (request/response shapes) and a plain
  HTTP/mTLS client for `heain-core`'s existing P1-P4 endpoints
  (`/ingest`, `/dispatch`, `/execute`, `/staging/...`).
- **It is not**, and never will be, a copy of any part of `heain-core`
  itself. `heain-core` is a separate, private repository; this package
  only knows how to *call* it over the network, the same way any
  external client of a public HTTP API would.

Every Layer 3 module repo under [heainframework](https://github.com/heainframework)
imports this package instead of writing its own client, so the client
code is written once and the wire contract stays consistent across every
module.

## Usage

```go
import "github.com/heainframework/heain-sdk/coreclient"

client, err := coreclient.New("https://your-heain-core-node:8443", coreclient.TLSConfig{
    ClientCertFile: "dev-client.crt",
    ClientKeyFile:  "dev-client.key",
    CAFile:         "ca.crt",
    ServerName:     "your-heain-core-node",
})
```

See `coreclient/client.go` for the full method list (`Ingest`, `Dispatch`,
`Execute`, `ConfirmRetrieval`, `RequestErasure`).

## Getting a certificate

Running against a real `heain-core` deployment requires an mTLS client
certificate issued by that deployment's own CA — a runtime trust
relationship, separate from this repository's source code. See
[heainframework.org](https://heainframework.org) for how to get one for
the public sandbox.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).

## heain-sdk v1 (rebuilt 2026-10-05, Step 3)

The old `jobclient` and `coreclient` packages talked to heain-job directly over plain HTTP, without going through heain-core. They are removed; their last state is tagged `legacy-v0`. The `capacity` package (live RAM/GPU probe) stays.

heain-sdk v1 is the universal library an app uses to connect to heain-core through the App API (spec `02-app-api.md`), over mTLS 1.3 with its own app certificate.

| Package | What it does |
|---|---|
| `manifest` | Loads `heain-app.yaml` or `.json` (same schema), with unknown fields refused. Validates the spec 01 §4 rules, the same ones core applies, and checks `app.sdk`. |
| `provision` | Obtains the app certificate through core's provisioning flow: token → CSR → probation → confirm. |
| `core` | The App API client (TLS 1.3, the core's node id verified) and its error type. |
| `heain` | `Start` loads and validates the manifest; **an invalid manifest never starts**. It then checks that the certificate CN is `<app-id>.<instance-id>`, checks the core's API version, registers and keeps the registration alive. `WaitActive` waits for an Approver to admit a new app or version, and `Close` deregisters. |
| `examples/hello` | The smallest app; used by the live tests. |

**Decided 2026-10-05:**
- Manifests may be YAML or JSON.
- `uses[]` is enforced by the SDK (slice 3b).
- Reasoning records are signed over RFC 8785 (JCS) (slice 3b).
- `factors` is required for `role: decision` (slice 3b).

Live test: `bash scripts/live_3a.sh` runs against a real heain-core node and needs `~/heain-core`.

## Step 3b: serving, calling, reasoning records (2026-10-05)

| API (package `heain`) | What it does |
|---|---|
| `App.NewServer`, `Server.Handle` / `HandleFunc`, `Serve`, `ListenAndServe` | Serves the app's `execution: direct` endpoints over mTLS 1.3. Callers must present an app certificate (OU `heain-sdk-client`). Only endpoints declared in the manifest can be handled, and `Serve` refuses to start until every declared endpoint has a handler. |
| (automatic) formal audit | Every call to a `formal: true` endpoint produces **exactly one** audit event in core (`app.event`): outcome `ok`, `error:<status>` or `refused:...`, with the caller, method, path, status and the ids of its reasoning records. Non-formal endpoints produce none. If core cannot record the event, the answer is withheld (`503 audit_unavailable`). |
| (automatic) lanes | A capability with a `lane` requires `X-Heain-Lane` to match. A trace id seen in one lane of a `lanes.unlinkable` pair is refused in the other (`lane_violation`), and the refused id is not written into that lane's audit. |
| `App.Reason(ctx, Decision)` | Writes an AI reasoning record (spec 04) to core: the input as SHA-256 only (raw input never leaves the app), model from the manifest, `factors` required for `role: decision`, signed over RFC 8785 (JCS) with the app key. `VerifyRecord` checks a signature. An `ai.used` capability whose record is required that answers without one is refused (`500 reasoning_record_missing`). |
| `App.Discover`, `App.Call(ctx, CallSpec)` | Calls another app: only a dependency declared in `uses[]` (checked before any network call, `ErrNotDeclared`), resolved through core discovery (cached 10 s, round robin), over mTLS with the callee's certificate checked to be exactly `<app-id>.<instance-id>` of the discovered instance. The trace id is carried on, except into a different lane, where a fresh one is started. |
| `TraceID`, `Lane`, `Caller`, `WithTrace` | The request's trace, lane and calling app instance. |
| `examples/greeter`, `examples/greeter-caller` | A server with formal and non-formal endpoints, an AI capability and two unlinkable lanes, and an app that calls it. |

Live test: `bash scripts/live_3b.sh` (needs `~/heain-core`).

Known limit: the app-side server checks that the caller's certificate chains to the deployment CA and is an app certificate, but not core's revocation list; core's own endpoints do check it.

## Step 3c: jobs, P5, P7, offline mode and journal (2026-10-05)

| API (package `heain`) | What it does |
|---|---|
| `App.Submit(ctx, JobRequest)` | Submits a job for an `execution: job` capability (P1). The capability must be declared in `uses[]` (checked before any call). A transient failure is retried with the same `Idempotency-Key`, so the job is queued at most once. |
| `App.Job`, `App.WaitJob`, `App.ConfirmRetrieval`, `App.RequestErasure` | Status and output (submitter only); P4 disposal and erasure. |
| `App.NewWorker`, `Worker.Handle(capability, handler)`, `Worker.Run` | The pull model: claims jobs from the core on the app's own node (long poll), runs the handler under the lease (ctx ends with it; the payload is zeroed afterwards), then completes or fails. `Permanent(err)` = not retryable; any other error is retried by core (`p3.max_retry`, then the Approver). For a formal capability **each attempt is audited once**; if the event cannot be written the attempt fails (retryable) instead of delivering. An AI capability that requires a record and has none fails with `reasoning_record_missing`. A handler panic fails the attempt (retryable). |
| `App.Propose`, `App.PolicyStatus`, `App.WaitPolicy` | P5 for app-defined actions: `AUTO_APPROVED`, `WAITING_APPROVAL` → `APPROVED` / `DENIED`. Thresholds are policy, never set by the app. |
| `App.Broadcast` | P7 discovery, always through P5 (`KNOWLEDGE_UPDATE`); core sanitizes an approved payload. |
| `App.FetchMode`, `App.CurrentMode`, `App.OnModeChange`, `App.AllowedNow` | The node's mode (`normal` / `standalone`, polled every 5 s by default) and a callback on change. While standalone, `AllowedNow` follows core: the manifest's `offline.allowed` (absent = all) minus the admin's `offline.policy` deny list. The server refuses other capabilities (`409 standalone_not_allowed`, audited) and the Worker does not claim them. |
| `App.Journal(ctx, kind, lane, data)`, `App.JournalProgress` | The app's own domain events in the node's offline journal. `app_seq` comes from a durable counter in `Options.StateDir` (default: the key file's directory), reserved before sending: a retry reuses its number, a restart never does. Formal calls need no journal call: core journals their audit events while standalone. |
| `examples/worker`, `examples/ops` | A job worker (text.upper allowed offline, text.tone with AI records) and a command-line app for jobs, P5, P7, mode and journal. |

Live test: `bash scripts/live_3c.sh` (needs `~/heain-core`, ~6 min).

Known limit (core, by design): on a Worker node an app certificate is checked with the Master; cut off, the node falls back to its escrowed copy of the Master's state (`escrow.sync_interval`, default 10 s). An app enrolled less than that before a partition cannot work on the island.

## Step 3d: peer certificate status (2026-10-05)

- **Revocation:** the app-side server and `App.Call` now check the other app's certificate with core (`GET /v1/app/certs/{serial}`, core 1.3) besides the chain and the app OU. A revoked, expired or out-of-probation certificate is refused (`403 certificate_revoked` on the server; an error on the calling side). Answers are cached for `RevocationTTL` (10 s, as core caches the Master's answer). **Fail closed:** if core cannot answer, the call is refused (`503 revocation_unavailable`).
- Needs heain-core with Step 3d (it reports `core_version` 1.3.0).
- Core's P3 `/execute` (the legacy `/ingest` path) now hands jobs to apps through the App API, so an SDK `Worker` also runs those jobs, with no change in the app.

Live test: `bash scripts/live_3d.sh` (needs `~/heain-core`).

## Step 3e-2: conformance suite (2026-10-06)

An app is done only when it passes the conformance suite (spec 05):

```
go build -o /tmp/heain-conformance ./conformance/cmd/heain-conformance
/tmp/heain-conformance run --app ./conformance/refapp --core ~/heain-core --out ./conformance-report
```

- **What it does:** builds heain-core and the harness from source (static), the app from its own `Dockerfile`, and runs them with Docker Compose. Every image is `FROM scratch`, so nothing is pulled. Phase *single* (one core node) runs C1–C9 and C11–C14; phase *offline* (G ← S1, G ← W through a proxy the driver cuts) runs C10. Exit code 0 = pass; `report.json`, `report.txt` and the containers' logs are written to `--out`.
- **How the app is run — the container contract** (`heain.StartFromEnv`): the app reads `HEAIN_MANIFEST`, `HEAIN_INSTANCE`, `HEAIN_CORE_URL`, `HEAIN_CORE_ID`, `HEAIN_CA`, `HEAIN_STATE_DIR`, `HEAIN_ENDPOINT_BASE`, `HEAIN_LISTEN`, and enrolls through provisioning from `HEAIN_ENROLL_TOKEN` (+ `HEAIN_CHAIN`, `HEAIN_ENROLL_CORE_URL/ID`) when it has no certificate yet. The manifest is validated before enrolment. The app runs in its core's network namespace (C13: job claims only from the node).
- **What the app ships — `conformance.yaml`** beside its manifest: `manifest`, optional `prebuild` (run before `docker build`, with `CGO_ENABLED=0`), `port`, one sample request per endpoint (`method`, `path`, `body`, `expect`, `secret`), one sample job per job capability (`capability`, `payload`, `expect_output`, `delivery`), and optional `p5` / `p7` triggers. See `conformance/refapp/`.
- **Reference app `conformance/refapp`:** formal and non-formal endpoints, an AI endpoint and an AI job with signed records and a model hash, two unlinkable lanes, jobs, P5, P7, an app-to-app call through discovery, offline rules and its own journal events. It passes C1–C14.
- **Found by C10 and fixed in the SDK:** an app learns the node's mode by polling (5 s), so right after a partition it could still serve a capability that is not allowed offline. The server now re-reads the mode from core first when its copy is older than `ModeFreshness` (1 s) — only for capabilities not allowed offline.
- **Known gap reported by the suite:** C9 "data classes never leave their declared scope" is reported as *skip*: core does not filter discovery by zone yet.

## Step 3e-3: the conformance suite without Docker (2026-10-06)

**Author decision (2026-10-06):** Docker was only an example in the design. Developers build and package apps in their own way, so nothing in heain requires Docker — **this replaces the Docker Compose harness of 3e-2.**

```
go build -o /tmp/heain-conformance ./conformance/cmd/heain-conformance
/tmp/heain-conformance run --app ./conformance/refapp --core ~/heain-core --out ./conformance-report
```

- The suite builds heain-core and runs its nodes as **processes on this machine** (ports 28100–28110). The app reaches its core over loopback, as on a real node.
- The app is built and started with **its own commands** in `conformance.yaml`: `build` (optional) and `start` (required, foreground) — a binary, an interpreter, or `docker run ...` if the developer wants. The suite sets the `HEAIN_*` variables (`heain.StartFromEnv` reads them; apps in other languages will read them through heain-agent). Apps that persist outside `HEAIN_STATE_DIR` list those directories in `data_dirs` (C14).
- The app is controlled with signals: SIGTERM (graceful leave), SIGSTOP/SIGCONT (missed heartbeats), and a second start with a broken manifest (C1).
- **C13:** a claim through this machine's LAN address is refused (`locality_violation`); in the offline phase every byte between W and G passes the suite's proxy, which looks for the test data in clear. **C10:** the proxy is cut and healed by the suite.
- No Dockerfile is needed; `conformance/refapp` has none.

## Step 4a: dependency patterns and companion apps (2026-10-06)

- **`uses[]` patterns** (decided 2026-10-06 for orchestrators such as heain-job, which serve modules they cannot list in advance): `app` and each capability may contain `*`, e.g. `{app: "*", capabilities: ["*.split", "*.unit", "*.merge"]}`. `App.Call` and `App.Submit` match against them; the manifest check refuses anything but names and `*`. Conformance C12 uses the same matching.
- **Conformance companions:** `conformance.yaml` may list `companions:` — directories of other apps the app under test needs (each with its own `conformance.yaml`). The suite builds, enrolls and starts them alongside the app (not under test), on the same node.

## Step 4a-2: per-job retries and lease extension (2026-10-06)

Uses two controls added to heain-core in Step 4a-2:
- **`JobRequest.MaxAttempts`** (sent as `max_attempts`): lowers the deployment's `p3.max_retry` for one job; `1` = at most one automatic attempt — if it fails or its lease runs out, the job stops (`retries_exhausted`) and an Approver decides (P5). For exactly-once / transactional work. `0` (default) = the policy value; negative is refused before any call.
- **The Worker extends leases:** while a handler runs, the Worker calls `POST /v1/app/jobs/{ticket}/extend` about every third of the lease, asking for the same length again (core caps it at `dispatch.lease_max`). The handler's ctx ends only when an extension is refused or core cannot be reached before the lease runs out. `ctx.Deadline()` is not moved by extensions. `Worker.FixedLease = true` turns this off.

## Step 4b-1: data keys and node-local data (2026-10-06)

- **`App.DataKey(ctx, name)`** returns a 256-bit data key held by heain-core's KMS (`POST /v1/app/keys`, create-or-get; every instance of the app on the node gets the same key). It is cached in memory only — never write it to disk. **`App.Sealer(ctx, name)`** / **`NewSealer(key)`**: AES-256-GCM, `Seal(plaintext, aad)` → nonce‖ciphertext, `Open(sealed, aad)` (`ErrOpen` for a wrong key, aad or tampered data). **`App.DestroyDataKey(ctx, name)`** crypto-shreds the key in core; data sealed under it can never be opened again, and a later `DataKey(name)` makes a new key. This is how an app meets `encrypted_at_rest: true` for what it persists (spec 00 §3).
- **`Manifest.NodeLocalCapabilities()`** lists the capabilities that handle a `sovereignty: node-local` data class. Core admits their providers only from its own node and never moves their work elsewhere.
- **Conformance:** C9 now checks, for an app with node-local data, that registering its manifest from another host is refused (`locality_violation`); the old "known core gap" skip is gone. Harness fixes: C2 sends the identity checks with the first endpoint's own method (a `PUT`-only endpoint answered 405 before), and C12 no longer counts the app's own `App.Audit` events as calls to itself.

## Step 4c-1: independent audit (2026-10-06)

- **`App.AuditRecords(ctx, from, limit)`** reads the node's audit chain (`GET /v1/app/audit/records`): each `AuditRecord` has `Seq`, `PrevHash`, `Hash`, core's `Ciphertext` and the decrypted `Event`, and the page has core's `Head`. Core serves only apps listed in its `audit.readers` policy (else `403 audit_reader_not_allowed`).
- **`VerifyAuditRecords(prevHash, recs)`** recomputes every link (`AuditChainHash(prev, seq, ciphertext)` = SHA-256(prev ‖ seq_be64 ‖ ciphertext)) and returns the last hash, or `ErrAuditChain`.
- **`App.SignDigest(sha256)`**, **`App.CertificatePEM()`**, **`VerifyDigest(certPEM, digest, sig)`**: sign and verify with the app key (ECDSA or RSA), e.g. checkpoint roots.
- **Conformance:** a query string in a `conformance.yaml` path is no longer part of the endpoint match (`GET /v1/records?actor=…` matches `GET /v1/records`).
- **`CallSpec.Timeout`** (Step 4g, 2026-10-06): a direct call is bounded by `CallSpec.Timeout`, default `DefaultCallTimeout` (30 s, as before). Calls that move large data -- heain-job calling a module's split or merge of a long video -- set a longer one.

## Step 4.6a-2: people through a gateway app (2026-10-07)

heain-core 4.6a lets people reach apps through a gateway app (heain-gateway). The author decided: the manifest declares which endpoints may be public, and P5 approves exposing them; the user reaches the app as a signed assertion; the gateway checks roles, and the app checks data-level rights.

- **Manifest:** `endpoints[].public: true` marks an endpoint people may reach. Declaring it exposes nothing; core's `gateway.exposures`, approved through P5, does.
- **In the app:** `heain.UserOf(ctx)` is the signed-in person of the request (`ID`, `Name`, `Roles`, `AuthMethod`, `Session`, `Gateway`, `HasRole`), or nil for a call from an app or an anonymous route. Data-level checks ("is this record theirs?") are the app's.
- **What the server checks** (`X-Heain-User`, before the handler runs):
  - the caller is an instance of a gateway app (core's `/v1/app/info` → `user_assertion_issuers`, cached 15 s);
  - the assertion is signed with the key of the certificate the call came with;
  - it is for this app, this method and path, and this trace id;
  - it is at most 2 minutes old, and each id is used only once;
  - the endpoint is declared public.

  A refusal is `401 user_assertion_invalid` (audited for a formal endpoint).
- **Audit:** the formal event carries `user` and the whole signed `user_assertion`. `heain.ParseUserAssertion` + `heain.VerifyUserAssertion(u, gatewayCert)` prove later who acted.
- **For a gateway app:**
  - `App.GatewayRoutes(ctx)`: the exposed routes, with their roles, rate, auth and live instances.
  - `App.AppClient(app, instance)`: an mTLS client that only talks to that instance.
  - `App.SignUserAssertion(UserAssertion{aud, method, path, trace, sub, roles, amr, sid})`: the header value.

## Step 4.6d-1: data-subject rights (2026-10-07)

heain-consent (Step 4.6d) carries out a person's access, portability and erasure requests in every app that holds personal data. The author decided on a shared capability that heain-consent finds through core's discover.

- **Declare it** (an app that holds personal data):
  - the capability `subject.rights` (version 1, direct);
  - `POST /v1/subject-rights/export` and `POST /v1/subject-rights/erase`;
  - in code, `srv.HandleSubjectRights(heain.SubjectRights{Export, Erase})`.
- **The request** (`heain.SubjectRequest`):
  - `request`, `subject` (heain-consent's opaque id), and every identifier heain-consent knows: `gateway_user`, `email`, `phone`, or `<app>:<kind>`;
  - `dry_run` (erase: answer, change nothing);
  - `override`: an approved `RETENTION_OVERRIDE`, so what was held is erased too.
- **Matching:** `r.Has(kind, value)` and `r.Values(kind)` compare in normal form (`heain.NormalizeIdentifier`: e-mail lower-cased, phone `+` and digits).
- **The answers:**
  - export: `{items: [{kind, id, data}]}`;
  - erase: `{erased: [...], held: [{kind, id, reason, until}]}`. An erase answer never carries data; the SDK strips it.
- **Something kept after its identifiers are erased:** remember `r.Subject` with it, so the override pass still finds it.
- **Who may call:** only heain-consent (`SubjectRights.Callers` to change); other apps get 403. Bodies are validated (1–64 identifiers, kinds `[a-z0-9_.-]`) before the app sees them.
- **`CallSpec.Instance`:** a direct call to one chosen instance of an app, for work that must reach every instance (heain-consent calls each `subject.rights` instance).

## Step 4.6e-2: models from the registry (2026-10-07)

heain-model (Step 4.6e) is the model registry; the weights live in heain-files. The author decided that apps pull and verify, and that an unregistered hash is reported, not blocked.

- **`App.Model(ctx, name, dir)`:**
  - asks heain-model which version this instance runs (production, or a canary for a share of instances);
  - downloads it from heain-files on this node, chunk by chunk, into `dir` (default `<state>/models`), reusing a verified copy;
  - checks the sha256 and the size against the registry. A file that does not match is refused and not kept.

  Put `art.SHA256` and `art.Runtime` in `Decision.ModelSHA256` / `Runtime` so the AI record names the weights. Declare `uses: heain-model [model.resolve]` and `heain-files [files.read]`. `App.ResolveModel` only asks.
- **`App.Broadcasts(ctx, after, limit)`:** the P7 traffic this node received from this app's instances elsewhere (core Step 4.6e `GET /v1/app/broadcasts`; RAW in the zone, DISTILLED and its rule from other zones). Each entry has a sequence number; the node's log is in memory and starts empty when the node starts.
- **`Requirements.Node`:** a job only the named node's app may lease, either the submitting node or a farm Worker (core Step 4.6e). heain-model uses it to send a model's chunks to the node that keeps a copy.

## Step 4.6h-1: report sources (2026-10-07)

heain-report (Step 4.6h) makes reports and dashboards. The author decided that it never reads another app's store: an app that holds data offers aggregates through a shared capability, groups smaller than a report's `min_group` are hidden, and rows come only for a run an Approver approved (P5).

- **The contract:** declare `report.source` (version 1, execution direct) with `GET /v1/report-source/datasets` (formal: false) and `POST /v1/report-source/query` (formal: true). In code, `srv.HandleReportSource(heain.ReportSource{Datasets, Query})`.
- **A dataset:** `ReportDataset{Name, Dimensions, Measures [{Name, Agg: count | sum | min | max, Unit}], Detail}`. `ValidateReportDatasets` checks it when the handler is registered.
- **A query:** `ReportQuery{Report, Run, Dataset, From, To, GroupBy, Filter, Measures, Detail, DetailAction, MaxRows}`. The answer is `ReportResult{Groups [{Keys, Count, Values}], Rows, Truncated}`. `Count` is the number of records in a group; heain-report uses it to hide small groups.
- **What the SDK checks first:**
  - only heain-report may call (`ReportSource.Callers` to change); other apps get 403;
  - the window, the dimensions, the filter and the measures must belong to the dataset;
  - detail needs a dataset that gives it and the run's P5 action;
  - rows are dropped from an answer that was not for detail and cut at `MaxRows` (at most 10000).
- **Helpers:**
  - `NewReportAggregator(d, q)`, then `Add(t, dims, values, row)` for each record and `Result()`, for apps that keep records in a plain store;
  - `MergeReportGroups` adds up answers from several instances (counts and sums add, min and max compare).

## Step 5d: heain-agent (2026-10-08)

[heain-agent](https://github.com/heainframework/heain-agent) is heain-sdk run as a sidecar, for apps in other languages. A manifest may name it (`app.sdk: {name: heain-agent, version: ">=1.0.0"}`); `StartFromEnv` accepts that as it accepts `heain-sdk-go` (`heain.AgentName`, `heain.AgentVersion`), since the agent enforces the same rules.

## Stage B-1a: zone keys and zone discovery (2026-10-08)

The author decided that an app may keep its data on every node of its zone (a Master's farm), never across zones (P7), and that only sealed data travels. Core keeps zone app keys for this; the SDK gives:

- **`App.ZoneKey(ctx, name)`** (and `ZoneSealer`): a data key that every instance of the app on every node of the zone gets. The zone's Master is its custodian; each node keeps its own copy, so a node cut off from its Master keeps opening its data. Asking for a key this node does not hold yet needs the Master (503 `zone_unavailable`, retryable). Only an app whose manifest declares a data class wider than `node-local` may ask (403 `sovereignty_violation`).
- **`App.DestroyZoneKey(ctx, name)`**: crypto-shred on the custodian first, then on every node through tombstones (matched by the key's fingerprint, so a key made again under the same name is not destroyed). A cached copy lives at most `ZoneKeyTTL` (60 s) in a process.
- **`App.DiscoverZone(ctx, capability, version)`**: instances on every node of the zone, each with its `Node`; `complete` is false when a node could not be asked.
- **`CallSpec.Scope = heain.ScopeZone`**: `Call` finds the callee with `DiscoverZone`.

## Stage B-1c: zonesync (2026-10-08)

Package `zonesync` is the network side of keeping an app's data the same on every node of its zone, the mechanism heain-database and heain-gateway share (author decision 2026-10-08):

- The app seals its records under a zone key and keeps its own change log (`zonesync.Log`: `Epoch`, `Changes`, `Last`, `Apply`); the SDK adds no storage dependency.
- `zonesync.Handler(app, log)` serves the log to other instances of the same app only (403 otherwise).
- `zonesync.Puller` finds the other instances with zone discovery and pulls their logs (`Once`, `Run`); newer wins, by the write's time, then its origin.
- `Puller.Poke` asks every other instance to pull now (`PokeHandler` serves it), for revocations that must not wait for the next round.

Stage B-1d (2026-10-08): `core.Info` (`App.Core.Info`) carries `ZoneMaster`, the node id of this node's zone Master (this node's own id when it is the Master), from core's `GET /v1/app/info` `zone_master`. heain-audit uses it to send its checkpoints to the heain-audit there.

Stage B-1e (2026-10-08), large data by reference:
- `App.Stream(ctx, CallSpec, header, body)`: a direct call with the same checks as `Call`, streamed both ways -- the request body is sent as it is read, request headers such as `Range` pass through, and the answer comes back unread (`*Stream`, with the `Instance` that answered; close it). `CallSpec.Timeout` bounds the whole call when set; otherwise only the context does.
- `heain.StreamBody(w)`, called by a handler before it writes, sends the answer as it is written instead of after the handler returns; the formal audit event is written at the first byte or status (detail `streamed: true`), and if it cannot be the caller gets 503 `audit_unavailable` and nothing else. Used by heain-files for file content.
- Conformance C11: after core restarts, the suite waits until the companions are discoverable again before calling the app.

## Apps as container images in the conformance suite (CineNexus Pro case study, step 2a, 2026-10-09)

Docker stays optional (author decision 2026-10-06): an app may start with any command. An app packaged as an image can also let the suite run the image itself, so the host actions keep their meaning inside a container:

- **`conformance.yaml` (or any file named with `--conf`)** may hold `container: {image, dockerfile, context, run_args}`. With `dockerfile` the suite builds the image from the app directory after `build`; without it the image must exist. `start`, when given, overrides the image's command.
- **How the suite runs it:** `<engine> run --rm --init --network host --user <uid>:<gid>`, the work directory mounted at the same path (every `HEAIN_*` path stays valid), `HEAIN_*` passed by name, a path outside the work directory (a companion's manifest) mounted read-only.
- **Host actions:** SIGTERM and SIGKILL become `kill`; SIGSTOP and SIGCONT become `pause` and `unpause` (a stopped `docker run` client would not freeze the app).
- **Shared engines:** every container carries `heain.conformance=<pid>` and is removed when the run ends; nothing else on the engine is touched.
- **Engine:** `docker`, or `HEAIN_CONTAINER_ENGINE=podman`.
- **Example:** heain-agent `examples/python-ref` with `conformance.docker.yaml`: `heain-conformance run --app examples/python-ref --conf conformance.docker.yaml`.

## v1.1: core's certificate expired while its zone is cut off (heain-core C2, 2026-10-17)

- **What core tells an app:** in the answer to registration and every heartbeat, core may include `safety`, which carries `expired_max_s` (`security.safety_expired_max`) and the app's capabilities listed in `license.safety_capabilities`. Core includes it only for an app that has such a capability.
- **What the SDK does with it:**
  - It keeps the value in the state directory, so it survives a restart.
  - When core's short-lived node certificate has expired, the SDK still accepts it for up to `expired_max_s` after it expired. This happens because the certificate cannot be renewed while the zone is cut off from the Primary.
  - It accepts such a certificate only when the chain verifies at the certificate's last valid second, and logs every certificate it accepts this way.
- **Everything else is unchanged:**
  - An app without a safety capability never accepts an expired certificate.
  - The core API also gives `App.CoreExpiredTolerance()`, `core.Client.SetExpiredTolerance` and `core.VerifyCore`.
- **SDK version:** `SDKVersion` is now 1.1.0. Manifests that require `>=1.0.0` still accept it.

## v1.2: pruned audit records (heain-core C3, 2026-10-17)

- **Pruned records:** core can now delete the content of old audit records under `audit.retention`. A pruned record keeps its link (`seq`, `prev_hash`, `hash`) and its time, category and action, and comes with `"pruned": true`.
- **What the SDK does:** `VerifyAuditRecords` accepts a pruned record by its link: its `prev_hash` must be the previous record's hash, and its hash becomes the next record's `prev_hash`. Its content cannot be checked, because it is gone. `AuditRecord.Pruned` says which records these are.
- **Everything else is unchanged:** a record without the marker whose content does not match its hash is still refused.
- **SDK version:** `SDKVersion` is now 1.2.0. Manifests that require `>=1.0.0` still accept it.

## heain-sdk 1.3: sealed data (heain-core C10, 2026-10-28)

Some data must exist but must not be readable without a decision: individual votes, health results. `DataKey` hands the key to the app, so the app can always read what it sealed. Sealed data does not: the key stays in core.

- `App.Seal(ctx, name, scope, lane, []SealInput)` seals up to 1000 records; store the returned `SealedRecord`s with their ids. A record is bound to its id, name and scope.
- `App.OpenSealed(ctx, name, grant, reader, records)` opens them under a grant: a `Proposal` the app made, of a type core's `seal.policies` lists for `<app>/<name>`, approved and unexpired, whose data names `scope` and `readers`. Core refuses (403 `seal_open_refused`) a waiting, denied or expired grant, one of another app or type, a reader it does not name or who is recused from the matter (`p5.recusals`), a scope it does not cover, or more distinct records than `max_records_per_grant`. Every opening is audited by core and listed by `App.SealOpenings`.
- `App.DestroySealKey` crypto-shreds the key on this node; core refuses (409 `seal_held`) while a legal hold names the data.
- When the node dies, the node that takes over its role inherits its seal keys (escrow) and opens its records under a grant decided there.

## heain-sdk 1.4: public statements (heain-core C11, 2026-10-29)

Some statements must be checkable by anyone, with no certificate: a lot's commitment, a signed result, the root of the receipts. Core puts them on the node's public log and proves each one is there, unchanged, at its place.

- `App.PublishStatement(ctx, capability, kind, content)` publishes one (JSON, at most 64 KB). Core accepts only a kind its `public.statements` (P5) lists for the app, only from a capability on a listed lane, never lane identity, within `per_hour`. A published statement cannot be taken back.
- `heain.CheckPublicStatement(ctx, httpClient, base, seq, caPEM)` reads statement `seq` from a node's public listener (`-public-addr`, plain HTTP) and verifies it: the exact bytes hash to the leaf, the inclusion path leads to the head's root, the head is signed by the node's key whose certificate chains to `caPEM` and names the node. Get the CA from `GET /v1/public/ca` and compare its fingerprint with the one announced elsewhere.
- `heain.VerifyPublicStatement(raw, inclusion, head, caPEM)` does the same on data already fetched. It reports whether the head carries a time-stamp; verifying the token itself is left to the caller (for example `openssl ts -verify`).

## heain-sdk 1.5: "cannot check now" is not "revoked" (heain-core C13, 2026-11-01)

A node of heain-core checks an app certificate it did not issue by asking upward. When it cannot ask and has no usable last answer, core 1.3 with C13 answers 503 `cert_unverifiable` (retryable) with `Retry-After`, not 403, and `GET /v1/app/certs/{serial}` says `"known": false`. The app is still refused (fail closed); it is told to wait, not that its certificate is bad.

- `core.ErrCertUnverifiable`: `errors.Is(err, core.ErrCertUnverifiable)` matches such a refusal; `core.Error.RetryAfter` carries the wait.
- `Client.SetCertUnverifiableRetries(n)`: send the call again up to n times, each after core's `Retry-After` (bounded by the call's context). Default 0: the error is returned at once.
- A peer whose certificate core cannot check now is refused as `revocation_unavailable` (503), not `certificate_revoked`, and the answer is not cached.

## heain-sdk 1.6: custodians of sealed data (heain-core C12, 2026-11-05)

A seal policy of heain-core may name custodians: `seal.policies["<app>/<name>"].custodians = {"k": 3, "holders": [{"id", "cert_pem"}, ...]}`. Records sealed under it open only when k of the holders take part: core seals under a public key per scope, splits the private key k of n among the holders (each share encrypted to the holder's certificate) and wipes it. No node keeps a key that opens these records.

- An app seals and opens as before (`App.Seal`, `App.OpenSealed`). The answer of `Seal` names the custodians; `OpenSealed` is refused 403 `custodians_short` until k holders have sent their shares for the grant.
- `custody.Client.TakePart(ctx, grant, approve)` is a holder's part: it reads the holder's shares of the keys the grant covers from the node, decrypts them with the holder's key on its own machine, encrypts them again to that node (the key on the TLS connection) for that grant, sends them, and approves the grant when `approve` is set. A share sent for one grant opens nothing under another.
- `heain-custodian` (cmd/heain-custodian) does the same from the command line: `heain-custodian -core https://node:8443 -server-name <node> -cert org-a.pem -key org-a.key -ca ca.pem -grant <action id>`.

## heain-sdk 1.10: how many items one approval touches (heain-core C53, 2026-12-30)

- **Why:** in case I15 (blast radius) heain-agent 0.1.2 refused a manifest that names `count_param` (the manifest type knew no such field), so an app behind the agent could not declare it, core had no count to require, the Approver saw none, `p5.bulk` could not hold a large delete, and the receipt carried no count (findings F1–F3).
- **Now:**
  - `manifest.P5Action` has `CountParam` (`count_param`, checked as core checks it) and `AllowEmpty` (`allow_empty`), and `Irreversible()` (declared `reversible: false`).
  - `PolicyResult.Count` and `Receipt.Count`: the count core read from `params[count_param]`.
  - `CheckCount(receipt, matched, required)`: the app that carries out the action refuses a set larger than the receipt's count (`ErrReceiptCount`); `required` also refuses a receipt with no count.
  - `App.PolicyResult(ctx, id, affected)`: `POST /v1/app/policy/{id}/result`, what the action did, once; core raises `p5_over_scope` when it is over the count.
- **SDK version:** `SDKVersion` is now 1.10.0 and `AgentVersion` 1.4.0.
- **Test:** `heain/c53_test.go`, `TestC53Declarations` in `manifest/c29_test.go`.

## heain-sdk 1.9: where a broadcast came from (heain-core C39, 2026-12-10)

- **Why:** an app that learns from P7 (HEAIN Steward's regional master) must count different owners, not lessons. Before C39 it could not tell which node a lesson came from, and an origin written into the payload could be forged.
- **Now:** `Broadcast` carries what core sets:
  - `OriginNodeID`: the node that sent it, for the RAW form only (within the zone)
  - `OriginZoneID`: its zone
  - `OriginScope`: that node's `p7.share_scope` when it was sent (`none`, `zone` or `global`)
  - All three are empty from a core before C39.
- **SDK version:** `SDKVersion` is now 1.9.0 and `AgentVersion` 1.3.0.
- **Test:** the broadcasts part of `TestModelAndBroadcasts` checks the three fields.

## heain-sdk 1.8: a non-formal answer while core is unreachable (heain-core C38, 2026-12-07)

- **Why:** in the Steward MD case (T9) the node of a platform was stopped for two minutes. Every endpoint of the app answered `503 revocation_unavailable`, even a page that only reads, because the caller's certificate status could not be checked with core.
- **Now:** an endpoint that is **not formal** may serve a peer whose certificate core said was valid within `RevocationStaleTTL`, while core cannot be reached.
  - `RevocationStaleTTL` defaults to 5 minutes; 0 turns this off.
  - Formal endpoints still fail closed, and their audit needs core anyway.
  - A peer core said was revoked is never served from the cache.
  - A peer core said it cannot check (heain-core C13) is not served from the cache either.
- **SDK version:** `SDKVersion` is now 1.8.0 and `AgentVersion` 1.2.0.
- **Test:** `TestStalePeerStatus`.

## heain-sdk 1.7: signed P5 receipts, amounts from params, declared action types (heain-core C29, 2026-12-07)

- **Manifest:** `p5_actions` (C29-c), `alerts` (C26), `config_reads` (C31) and a capability's `purpose`, checked as heain-core checks them. Before 1.7 a manifest with any of them was refused by the SDK as unknown fields.
  - `p5_actions[]`: `type`, `category`, `kind` (PROTECTIVE, OPERATION, PRICE_CHANGE, POLICY_CHANGE), `value_class` (A, B, C; not given = A), `reversible`, `amount_param`. A PROTECTIVE action must be class C.
  - `Manifest.P5ActionFor(type)`, `P5Action.Class()`.
- **`Proposal.Params`** (C29-b): the action's parameters as a JSON object, sent as they are. Core keeps them with `params_sha256` and, for a type with `amount_param`, reads the value from them (`Proposal.Value` is then not used).
  - `PolicyResult` carries `value_class`, `params_sha256`, `value` and `reason` when core sets them.
  - `Propose` sends the declared category when `Category` is empty and the type is in `p5_actions`.
- **`App.PolicyReceipt(ctx, actionID, params, tenant)`** (C29-a): `POST /v1/app/policy/{id}/receipt` for an approved proposal of this instance, with the same params. Returns `Receipt`: the compact JWS (EdDSA, `typ: heain-receipt`, `kid: <tenant>:<n>`) in the form of steward-adapter-sdk, with `route` (AUTO, APPROVE, K_OF_N), `k`, `approved_by`, `valid_until`, `uses`. Each receipt counts as one use of the approval. A system outside the tree checks it with `GET /t/<tenant>/keys.json` on core's public listener.
- **Tests:** `TestCoreDeclarations` (manifest) and `TestProposeParamsAndReceipt` (heain).
- **SDK version:** `SDKVersion` is now 1.7.0 and `AgentVersion` 1.1.0 (heain-agent with the C29 routes). Manifests that require `>=1.0.0` still accept it.
