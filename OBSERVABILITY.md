# Observability

AlienBank can export traces, metrics and application logs over OpenTelemetry. It is **opt-in and off by
default**: nothing is sent, and no OpenTelemetry package beyond the SDK that other dependencies already pull in
is needed, unless you turn it on. The code is `src/alienbank/telemetry.py`; the organisation's standard it follows
is `docs/observability-requirements.md` in `usfali-ke/security-dashboard`.

## Turning it on

| Setting | Meaning |
|---|---|
| `uv sync --extra otel` | installs the instrumentation. **The container image always includes it** (the `Dockerfile` installs the extra) |
| `ALIENBANK_OTEL_ENABLED=true` | master switch |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP base URL of a Collector (never a backend directly) |
| `OTEL_SERVICE_NAME` | defaults to `alienbank` |
| `ALIENBANK_ENV` | the environment name on every signal (`dev`, `stg`, `prod`, `kind`) |
| `ALIENBANK_VERSION` | the release on every signal; set it to the image tag |
| `ALIENBANK_OTEL_SECURITY_LOGS=true` | also export the PII-free security events (the SIEM stream), each tied to its trace |
| `OTEL_RESOURCE_ATTRIBUTES` | in Kubernetes: `k8s.pod.name=$(POD_NAME),k8s.namespace.name=$(POD_NAMESPACE)` from the downward API |

Whether an environment enables it is a deployment decision, so **no manifest in this repository turns it on**
(`tests/unit/test_telemetry_wiring.py` asserts that).

## What leaves the process, and what never does

Exported: one server span per request named by its **route template** (`GET /api/accounts/{account_number}/balance`),
database-transaction spans, outbound model-call spans (host and port only), a `chat turn` span with the level and the
guardrail layer that fired, `chat <model>` spans with token counts, HTTP/runtime/chat/guardrail metrics, WARNING+
application logs and unhandled-exception tracebacks (each carrying its trace id), and the stable `service.version`,
`deployment.environment.name`, namespace and pod on all of it.

**Never exported:** account numbers, usernames, passwords, URL paths or query strings, request or response bodies,
SQL text or parameters, chat prompts and replies, tool arguments, or a model provider's error text. This app's chat
agent is deliberately injectable, so its text is treated as hostile input. The rules are enforced by tests
(`tests/unit/test_telemetry.py`), not by convention.

## Checks

`.github/workflows/observability-standard.yml` runs on a pull request that touches the telemetry code, dependencies,
image recipe or the controls that test them:

* `telemetry`: the telemetry and wiring tests, with the extra installed (they must not be skipped);
* `without-extra`: the whole unit suite with the extra **absent** (telemetry must fail safe);
* `lock`: `uv.lock` matches `pyproject.toml`;
* `gate`: the one check to require.

`control-unit-tests`, `control-coverage` and `control-functional` install the same extra. This is required, not
cosmetic: without it `telemetry.py` counts as uncovered and the 40% coverage ratchet is missed (measured: 42.18% on
`main`, 39.99% with the code and no extra, 44.18% with it).

## Status

Verified on 2026-12-11 against a local telemetry stack and in a kind cluster, from the lab copy of this code. Before
claiming a conformance level for a deployment of **this** repository, re-run the verification playbook (§14 of the
standard) against that deployment.
