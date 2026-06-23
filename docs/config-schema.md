# cooldeps configuration schema (normative, language-agnostic)

This is the **canonical specification** of cooldeps' configuration, written so any
port (the Go reference, a TypeScript implementation, etc.) can be **bit-for-bit
compatible**: given the same environment variables and the same `policy.yaml`, two
conformant implementations must produce the **same gate decision** for the same
package version.

The Go reference implementation lives in `internal/config` (process config) and
`internal/policy` (gate policy). Where this document and the code disagree, the
code is the source of truth — please file an issue so this doc can be corrected.

There are **two independent configuration surfaces**:

1. **Process configuration** — *how the server runs* (listen address, upstreams,
   cache tuning). Supplied via **environment variables**. §1.
2. **Gate policy** — *how install requests are judged* (cooldown window, licenses,
   CVEs, overrides). Supplied via a **YAML file** (`policy.yaml`). §2.

§3 defines the shared value grammars (duration, byte size, boolean) that both
surfaces and all ports must parse identically. §4 defines the decision &
freshness semantics a port must replicate. §5 is a conformance checklist. §6 is
a machine-readable JSON Schema for `policy.yaml`.

---

## 1. Process configuration (environment variables)

All process configuration is read from environment variables. Every variable is
optional and falls back to the default below.

| Variable | Type (§3) | Default | Constraints | Meaning |
|---|---|---|---|---|
| `ADDR` | string | `:8080` | `host:port`, port required | TCP listen address. |
| `NPM_UPSTREAM` | URL | `https://registry.npmjs.org` | absolute `http`/`https` with host | npm registry origin. |
| `PYPI_UPSTREAM` | URL | `https://pypi.org` | absolute `http`/`https` with host | PyPI origin. |
| `GO_UPSTREAM` | URL | `https://proxy.golang.org` | absolute `http`/`https` with host | Go module proxy origin. |
| `DATA_DIR` | path | `/data` | — | Root for the metadata DB and artifact cache. |
| `POLICY_PATH` | path | _(unset)_ | — | Path to `policy.yaml`. Resolution: §2.1. |
| `CACHE_ARTIFACTS` | boolean | `true` | — | Enable the on-disk artifact cache. |
| `ARTIFACT_DIR` | path | `<DATA_DIR>/artifacts` | — | Override the artifact cache directory. |
| `ARTIFACT_MAX_BYTES` | size | `40GiB` | `>= 1` when `CACHE_ARTIFACTS` | LRU cap for the artifact cache. |
| `COOLDEPS_PUBLIC_URL` | URL | _(derived from request)_ | absolute `http`/`https` with host (when set) | Base used to rewrite npm tarball URLs back through the proxy. |
| `STATUS_ENABLED` | boolean | `false` | — | Expose `GET /status` (version + counters). Disabled ⇒ `404`. |
| `VULN_TTL` | duration | `6h` | `>= 0` | How long an OSV/CVE result is cached before re-query. |
| `META_NOTFOUND_REFRESH` | duration | `30m` | `>= 0` | How long a "version not known upstream yet" record is trusted before re-checking. §4.4. |
| `META_TTL` | duration | `0` | `>= 0` | Re-fetch *found* metadata after this to catch license drift. `0` = cache forever. §4.4. |
| `FETCH_CONCURRENCY` | integer | `8` | `>= 1` | Max concurrent upstream metadata/vuln fetches per request. |
| `LOG_LEVEL` | enum | `info` | `debug`\|`info`\|`warn`\|`error` | Log verbosity. |

### 1.1 Loading rules (REQUIRED behavior)

A conformant port MUST:

1. **Fail loud on malformed values.** If a variable is set but unparseable for its
   type (e.g. `FETCH_CONCURRENCY=abc`, `VULN_TTL=6hours`, `META_TTL=lots`), it is
   an error — do **not** silently fall back to the default.
2. **Report every problem at once.** Collect all malformed-value and validation
   errors and report them together, rather than failing on the first.
3. **Validate the assembled config** (the "Constraints" column) and treat any
   violation as a startup error.
4. **Exit non-zero without serving** if there is any error. (The reference logs
   `"invalid configuration"` and exits 1.)

An **empty string** is treated as "unset" (use the default), not as a malformed
value.

---

## 2. Gate policy (`policy.yaml`)

The policy is a YAML document. All keys are optional; an omitted key takes the
default below, which is also the **built-in policy** used when no file is loaded.

```yaml
license:
  allow: [MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC]  # SPDX ids
  block: [GPL-3.0, AGPL-3.0]
  warnOnUnknown: true        # unknown/missing license => warn (not block)

releaseAge:
  minDays: 14                # the cooldown window
  warnOnly: false            # true => warn instead of block when too fresh
  blockOnUnknown: false      # true => block versions with no known release date

cve:
  maxSeverity: HIGH          # block when a vuln >= this band is present; "" disables CVE checks
  warnOnly: false            # true => warn instead of block
  fetchSeverity: true        # resolve CVSS/GHSA bands for advisories with hits

failOpen: false              # external APIs unreachable => false: BLOCK, true: WARN/allow

overrides:
  allow: []                  # pin exact packages to ALLOW (bypass the gate)
  block: []                  # pin exact packages to BLOCK (incident response)
```

### 2.0 Field reference

| Path | Type | Default | Notes |
|---|---|---|---|
| `license.allow` | string[] | `[MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC]` | SPDX identifiers. A version whose license is outside `allow` (and is known) is blocked. |
| `license.block` | string[] | `[GPL-3.0, AGPL-3.0]` | Explicit deny list; checked even if also in `allow`. |
| `license.warnOnUnknown` | boolean | `true` | When upstream reports no license: `true` ⇒ warn, `false` ⇒ block. |
| `releaseAge.minDays` | integer | `14` | `>= 0`. Versions younger than this (now − publishDate) are blocked (the cooldown). |
| `releaseAge.warnOnly` | boolean | `false` | `true` ⇒ a too-fresh version warns instead of blocks. |
| `releaseAge.blockOnUnknown` | boolean | `false` | `true` ⇒ block when no release date is known. |
| `cve.maxSeverity` | enum | `HIGH` | One of `NONE`,`LOW`,`MEDIUM`,`HIGH`,`CRITICAL` (case-insensitive; `MODERATE`=`MEDIUM`). Empty string `""` **disables** CVE checks entirely. |
| `cve.warnOnly` | boolean | `false` | `true` ⇒ an offending CVE warns instead of blocks. |
| `cve.fetchSeverity` | boolean | `true` | `false` ⇒ skip CVSS resolution; every advisory counts as `Unknown` (which is fail-safe — see §4.2). |
| `failOpen` | boolean | `false` | Behavior when deps.dev/OSV are unreachable. §4.3. |
| `overrides.allow` | pin[] | `[]` | Pins forced to ALLOW. §2.2. |
| `overrides.block` | pin[] | `[]` | Pins forced to BLOCK. §2.2. |

### 2.1 Policy file resolution

1. If `POLICY_PATH` is set: load that file. A read error (other than "not found")
   is fatal.
2. If `POLICY_PATH` is set but the file does **not exist**: use the built-in
   defaults. *(The reference also auto-discovers `<DATA_DIR>/policy.yaml` when
   `POLICY_PATH` is unset.)*
3. Otherwise: use the built-in defaults.

### 2.2 Loading & validation rules (REQUIRED behavior)

1. **Reject unknown fields.** Parsing MUST fail on any key not in the schema
   above (a typo like `releaseAge.minDay` must error, not silently leave the
   cooldown at its default). The Go reference uses YAML strict decoding.
2. **Apply defaults before decode.** Start from the built-in default policy and
   overlay the file, so a partial file only overrides what it specifies.
3. **Validate** and treat any violation as fatal:
   - `cve.maxSeverity`, if non-empty, must be a recognized band.
   - `releaseAge.minDays` must be `>= 0`.
   - No override entry may be empty/blank.

### 2.3 Override pin grammar

An override entry is a string in one of these forms (most-specific to least):

| Form | Example | Matches |
|---|---|---|
| `ecosystem:name@version` | `npm:left-pad@1.3.0` | that exact version in that ecosystem |
| `ecosystem:name` | `pypi:requests` | every version of that package in that ecosystem |
| `name@version` | `left-pad@1.3.0` | that version in **any** ecosystem |
| `name` | `left-pad` | every version of that name in **any** ecosystem |

Parsing rules a port MUST follow:

- **Ecosystem prefix** is the text before the first `:`, matched
  **case-insensitively** against `npm`, `pypi`, `go`. If it isn't one of those,
  there is no ecosystem prefix (the `:` is treated as part of the remainder).
- **Version** is the text after the **last** `@`. A **leading** `@` is part of
  the name, not a separator — so scoped npm names work: `@types/node@1.2.3`
  ⇒ name `@types/node`, version `1.2.3`; `@types/node` ⇒ name, any version.
- **Names are compared case-insensitively** (normalized to lowercase on both the
  pin and the request).
- Empty/blank version or ecosystem means "any".

---

## 3. Value grammars (shared, REQUIRED)

These types must parse identically across ports. They follow the Go reference's
parsers; a TypeScript port should reimplement them (do **not** assume the host
language's native parsing matches).

### 3.1 boolean
Accepted (case-sensitive, matching Go's `strconv.ParseBool`):
`1`, `t`, `T`, `TRUE`, `true`, `True` ⇒ **true**;
`0`, `f`, `F`, `FALSE`, `false`, `False` ⇒ **false**.
Anything else is a malformed value (§1.1). Empty ⇒ default.

### 3.2 integer
Base-10 signed integer (e.g. `8`, `0`, `-1`). Range constraints are applied in
validation, not parsing. Empty ⇒ default.

### 3.3 duration
Go `time.ParseDuration` syntax: a possibly-signed decimal with a unit suffix,
optionally chained. Units: `ns`, `us` (or `µs`), `ms`, `s`, `m`, `h`.
Examples: `6h`, `30m`, `90s`, `1.5h`, `2h45m`, `0`. No bare numbers (a unit is
required, except `0`). Empty ⇒ default.

### 3.4 size (bytes)
A decimal number with an **optional**, **case-insensitive** unit suffix:

| Suffix | Multiplier |
|---|---|
| _(none)_ | 1 (raw bytes) |
| `KB` / `MB` / `GB` / `TB` | 1e3 / 1e6 / 1e9 / 1e12 |
| `KiB` / `MiB` / `GiB` / `TiB` | 2^10 / 2^20 / 2^30 / 2^40 |

The numeric part may be fractional (`1.5GiB`). The result is truncated to an
integer number of bytes. Examples: `40GiB`, `500MB`, `1048576`. Empty ⇒ default.

### 3.5 URL
An absolute URL with scheme `http` or `https` and a non-empty host.

### 3.6 SPDX license identifier
A license is matched against `allow`/`block` as an SPDX id or a simple SPDX
**expression** (`OR`/`AND` with parentheses). The reference uses a simplified
evaluator, not a full SPDX parser; a port should match its behavior for the
common cases (single ids, `A OR B`, `(A AND B) OR C`).

### 3.7 severity band
Ordered, worst-last: `NONE` < `LOW` < `MEDIUM` < `HIGH` < `CRITICAL` < **`Unknown`**.
Parsed case-insensitively; `MODERATE` is an alias for `MEDIUM`. Any unrecognized
value (including empty in a *vuln record*) is `Unknown`, which sorts **above
CRITICAL** so an unscored advisory is always at least as bad as the threshold
(fail-safe).

---

## 4. Decision & freshness semantics (REQUIRED)

The decision is computed per (ecosystem, name, version). To be compatible a port
must reproduce all of the following.

### 4.1 Decision ladder
Three decisions, ordered `allow < warn < block`. Each check (license, releaseAge,
cve) emits a decision; the final decision is the **maximum**, and **all** reasons
accumulate (checks only ever escalate).

### 4.2 Check semantics
- **releaseAge**: if the publish date is known and `now − publishDate < minDays`
  ⇒ block (or warn if `warnOnly`). If unknown ⇒ block iff `blockOnUnknown`.
- **license**: known license in `block` ⇒ block; not in `allow` ⇒ block; unknown
  ⇒ warn or block per `warnOnUnknown`.
- **cve**: skipped entirely if `cve.maxSeverity == ""`. Otherwise any advisory
  with `severity AtLeast maxSeverity` ⇒ block (or warn if `warnOnly`). An
  `Unknown` severity counts as offending (fail-safe).

> **Verdicts are not cached — only the raw metadata is.** The releaseAge
> comparison uses `now` at evaluation time, so a too-fresh version becomes allowed
> automatically once it crosses `minDays`, with no re-fetch. A port MUST recompute
> the decision each request rather than caching the decision.

### 4.3 Overrides & degraded mode
- **Overrides are evaluated first and win.** If a `block` pin matches ⇒ block; else
  if an `allow` pin matches ⇒ allow. `block` beats `allow` when both match.
- **Degraded** (external metadata APIs unreachable): if a matching override pin
  exists, honor it (an emergency allow still lets its version through; an incident
  block still holds). Otherwise the verdict is `warn`/allow when `failOpen: true`,
  or `block` when `failOpen: false`.

### 4.4 Cache freshness (the "when do we look again" rules)
- **Metadata, version found** (publish date + license): cached **forever** by
  default, because the publish date is immutable. If `META_TTL > 0`, re-fetch once
  `now − fetchedAt >= META_TTL` to pick up a license correction. If that refresh
  **fails**, serve the stale row rather than going degraded (the publish date
  can't have changed).
- **Metadata, version not found upstream yet** (just-published / pseudo-version):
  re-check once `now − fetchedAt >= META_NOTFOUND_REFRESH` (default `30m`).
- **Vuln results**: cached with TTL `VULN_TTL` (default `6h`); stale ⇒ re-query.
  A *transient* severity-lookup failure must **not** be persisted (so one OSV blip
  doesn't cache an over-blocking `Unknown` for hours).
- **Artifacts**: immutable by URL; never time-expired, only LRU-evicted at the
  `ARTIFACT_MAX_BYTES` cap.

---

## 5. Conformance checklist

A port is compatible if it:

- [ ] reads every variable in §1 with the stated defaults and constraints;
- [ ] parses boolean/integer/duration/size/URL exactly per §3;
- [ ] fails loud (collect-all, exit non-zero) on malformed/invalid config (§1.1);
- [ ] loads `policy.yaml` with defaults-overlay + **unknown-field rejection** + validation (§2.2);
- [ ] implements the override pin grammar including scoped npm names (§2.3);
- [ ] applies the decision ladder, check semantics, override precedence, and degraded posture (§4.1–4.3);
- [ ] treats `Unknown` severity and unknown license as fail-safe (§3.7, §4.2);
- [ ] recomputes verdicts per request and applies the freshness rules (§4.4).

---

## 6. JSON Schema for `policy.yaml`

A machine-readable schema (Draft 2020-12) for validation/editor tooling. It
covers structure and enums; the cross-field semantics in §4 are not expressible
in JSON Schema and must be implemented in code.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/hashtagcyber/cooldeps/policy.schema.json",
  "title": "cooldeps gate policy",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "license": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "allow": { "type": "array", "items": { "type": "string" } },
        "block": { "type": "array", "items": { "type": "string" } },
        "warnOnUnknown": { "type": "boolean" }
      }
    },
    "releaseAge": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "minDays": { "type": "integer", "minimum": 0 },
        "warnOnly": { "type": "boolean" },
        "blockOnUnknown": { "type": "boolean" }
      }
    },
    "cve": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "maxSeverity": {
          "comment": "Matching is case-insensitive in code (e.g. 'high' is valid); this enum lists the canonical forms. Empty string disables CVE checks.",
          "enum": ["", "NONE", "LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"]
        },
        "warnOnly": { "type": "boolean" },
        "fetchSeverity": { "type": "boolean" }
      }
    },
    "failOpen": { "type": "boolean" },
    "overrides": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "allow": { "type": "array", "items": { "type": "string", "minLength": 1 } },
        "block": { "type": "array", "items": { "type": "string", "minLength": 1 } }
      }
    }
  }
}
```
