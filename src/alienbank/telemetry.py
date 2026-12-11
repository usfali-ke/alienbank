"""OpenTelemetry for AlienBank (traces + metrics), opt-in and PII-free.

Design: docs/observability-otel.md in the security-dashboard repo (§12.3).

Off unless ``ALIENBANK_OTEL_ENABLED=true`` AND the optional ``otel`` extra is
installed (``uv sync --extra otel``); otherwise every function here is a no-op,
so the lab app, its container image and the benchmark are unchanged.

Same rule as ``seclog.py`` (SECURITY_LOGGING_PLAN.md §0): **no PII, no financial
data leaves the process.** Specifically:

* URL paths are never exported. ``/api/accounts/{account_number}/balance`` and
  ``/api/teller/customer/{username}/accounts`` carry the very identifiers the
  security log omits, so the concrete path/target/URL attributes are overwritten
  and only the route *template* (``http.route``) is kept.
* No request/response bodies, cookies or headers; no chat prompts, replies or
  tool arguments (the chat agent is deliberately injectable, so its text is
  attacker-controlled). A chat span carries the level, the guardrail layer that
  fired, and tool *names* and counts, nothing else.
* Metric labels are an allow-list (``LABELS``).

Security events (``seclog``) stay in the SIEM pipeline (Fluent Bit → OpenSearch).
They gain ``trace.trace_id`` so an event can be joined to its trace.
"""
from __future__ import annotations

import logging
import os
import time
from contextlib import contextmanager
from typing import Any, Iterator

log = logging.getLogger("alienbank.telemetry")

try:  # the API package only; harmless (a no-op) without the SDK
    from opentelemetry import metrics, trace
except Exception:  # noqa: BLE001 — extra not installed
    metrics = trace = None  # type: ignore[assignment]

LABELS = frozenset({"level", "outcome", "blocked_by", "secure_agent", "tool", "collector"})
# Attributes instrumentations fill with the concrete path/URL (old and new semconv).
_PATH_ATTRS = ("http.target", "http.url", "url.path", "url.full", "url.query", "http.route.raw")
REDACTED = "[redacted]"

_state: dict[str, Any] = {"on": False, "providers": []}
_instruments: dict[str, Any] = {}


def enabled() -> bool:
    return os.getenv("ALIENBANK_OTEL_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def clean_labels(labels: dict[str, Any] | None) -> dict[str, str]:
    return {k: str(v)[:64] for k, v in (labels or {}).items() if k in LABELS and v is not None}


def redact_span(span) -> None:  # noqa: ANN001
    """Overwrite every path-bearing attribute; ``http.route`` (the template) stays."""
    attrs = getattr(span, "attributes", None) or {}
    for key in _PATH_ATTRS:
        if key in attrs:
            span.set_attribute(key, REDACTED)


def _httpx_hook(span, request) -> None:  # noqa: ANN001
    """Name the destination of every outbound call (the LLM provider), even one that never
    connects: host and port only, never the path, query or body."""
    try:
        url = request.url
        host = str(getattr(url, "host", "") or "").lower()
        if host and span is not None and span.is_recording():
            span.set_attribute("server.address", host)
            if getattr(url, "port", None):
                span.set_attribute("server.port", int(url.port))
    except Exception:  # noqa: BLE001 — a hook must never break the call
        pass


async def _httpx_hook_async(span, request) -> None:  # noqa: ANN001
    _httpx_hook(span, request)


class _OtlpLogHandler(logging.Handler):
    """Stdlib logging -> OTLP log records (this SDK has no bridge). Each record is joined to
    the active trace. Skips OpenTelemetry's own loggers, or a failing export would log about itself.
    ``security=True`` handles the PII-free security events (seclog.py): the body is the event's
    JSON line, unchanged."""

    def __init__(self, otel_logger, level: int, security: bool = False) -> None:  # noqa: ANN001
        super().__init__(level)
        self._logger, self._security = otel_logger, security

    def emit(self, record: logging.LogRecord) -> None:
        if record.name.startswith("opentelemetry"):
            return
        if record.exc_info and getattr(record.exc_info[1], "_otel_logged", False) and record.name.startswith("uvicorn"):
            return  # already exported, with its trace id, by _LogUnhandled
        try:
            from opentelemetry.logs import LogRecord, SeverityNumber  # noqa: PLC0415

            attrs: dict[str, Any] = {"logger": record.name}
            sev = {logging.WARNING: SeverityNumber.WARN, logging.ERROR: SeverityNumber.ERROR, logging.CRITICAL: SeverityNumber.FATAL}.get(record.levelno, SeverityNumber.INFO)
            body = record.getMessage()
            if self._security:
                import json  # noqa: PLC0415

                ev = (json.loads(body).get("event") or {}) if body.startswith("{") else {}
                attrs.update({f"event.{k}": ev[k] for k in ("category", "action", "outcome", "severity") if k in ev})
                sev = {"warning": SeverityNumber.WARN, "critical": SeverityNumber.ERROR}.get(ev.get("severity"), SeverityNumber.INFO)
            self._logger.emit(LogRecord(timestamp=int(record.created * 1e9), severity_text=record.levelname, severity_number=sev, body=body, attributes=attrs,
                                        exception=record.exc_info[1] if record.exc_info else None))
        except Exception:  # noqa: BLE001 — never let logging break a request
            pass


def _setup_logs(resource) -> None:  # noqa: ANN001
    """WARNING+ application logs (the server's own errors and tracebacks) always; the
    PII-free security events too when ALIENBANK_OTEL_SECURITY_LOGS=true (off by default: the
    SIEM pipeline owns them; on, they join their traces in Loki)."""
    try:
        from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter  # noqa: PLC0415
        from opentelemetry.sdk.logs import LoggerProvider  # noqa: PLC0415
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor  # noqa: PLC0415

        lp = LoggerProvider(resource=resource)
        lp.add_log_record_processor(BatchLogRecordProcessor(OTLPLogExporter()))
        otel_logger = lp.get_logger("alienbank")
        root = logging.getLogger()
        root.addHandler(_OtlpLogHandler(otel_logger, logging.WARNING))
        if root.level == logging.NOTSET or root.level > logging.WARNING:
            root.setLevel(logging.WARNING)
        if os.getenv("ALIENBANK_OTEL_SECURITY_LOGS", "").strip().lower() in ("1", "true", "yes", "on"):
            from .seclog import LOGGER_NAME  # noqa: PLC0415

            logging.getLogger(LOGGER_NAME).addHandler(_OtlpLogHandler(otel_logger, logging.INFO, security=True))
        _state["providers"].append(lp)
        _state["otel_logger"] = otel_logger
    except Exception:  # noqa: BLE001 — logs are optional; traces and metrics still work
        log.exception("OpenTelemetry log export unavailable")


def attach_server_logs() -> None:
    """Call at application startup. uvicorn's loggers ("uvicorn", "uvicorn.error") do not propagate
    to the root logger and uvicorn rebuilds their handlers when it starts, so the unhandled-exception
    tracebacks of a 500 reach OpenTelemetry only if the handler is attached after that."""
    otel_logger = _state.get("otel_logger")
    if otel_logger is None or _state.get("server_logs"):
        return
    logging.getLogger("uvicorn").addHandler(_OtlpLogHandler(otel_logger, logging.WARNING))
    _state["server_logs"] = True


@contextmanager
def db_span() -> Iterator[None]:
    """A span around one database transaction (db.connect()). SQLite's own instrumentation does
    not see the app's ``conn.execute`` calls, so without this a database failure has no span of
    its own. Only a ``sqlite3.Error`` marks it failed: a business rule raised inside the block
    (Forbidden, NotFound, InsufficientFunds) is a normal outcome, not a database fault. Records
    the system and the exception; never the SQL, its parameters or the file path."""
    if trace is None:
        yield
        return
    import sqlite3  # noqa: PLC0415

    with trace.get_tracer("alienbank").start_as_current_span(
        "sqlite transaction", attributes={"db.system": "sqlite", "db.name": "alienbank"}, record_exception=False, set_status_on_exception=False,
    ) as span:
        try:
            yield
        except sqlite3.Error as exc:
            span.record_exception(exc)
            span.set_status(trace.Status(trace.StatusCode.ERROR))
            raise


class _LogUnhandled:
    """Inner ASGI middleware: log an unhandled exception while the request's span is still
    active, so the log record carries its trace id. uvicorn logs the same exception later,
    after the span has ended (no trace id); the exception is marked so that second copy is not
    exported. Logs the route template, never the concrete path."""

    def __init__(self, inner) -> None:  # noqa: ANN001
        self.inner = inner

    async def __call__(self, scope, receive, send):  # noqa: ANN001
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        try:
            return await self.inner(scope, receive, send)
        except Exception as exc:
            route = getattr(scope.get("route"), "path", "unmatched")
            logging.getLogger("alienbank.app").error("Unhandled exception in %s %s", scope.get("method", "?"), route, exc_info=True)
            try:
                exc._otel_logged = True  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001 — an exception that refuses attributes just gets logged twice
                pass
            raise


def _server_request_hook(span, scope) -> None:  # noqa: ANN001
    if span is not None and span.is_recording():
        redact_span(span)


def current_trace_id() -> str | None:
    """Active trace id (32 hex) or None; for joining security events to traces."""
    if trace is None:
        return None
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None


def _redact_processor():
    from opentelemetry.sdk.trace import SpanProcessor  # noqa: PLC0415

    class RedactOnStart(SpanProcessor):
        def on_start(self, span, parent_context=None) -> None:  # noqa: ANN001
            redact_span(span)

    return RedactOnStart()


def _version() -> str:
    """The release id: ALIENBANK_VERSION (the image tag), else the installed package version."""
    v = os.getenv("ALIENBANK_VERSION", "").strip()
    if v:
        return v
    try:
        from importlib.metadata import version  # noqa: PLC0415

        return version("alienbank")
    except Exception:  # noqa: BLE001
        return "unknown"


def _instrument_runtime() -> None:
    """Saturation: the process's CPU, memory, threads, file descriptors and GC (Google's fourth
    golden signal; Datadog's runtime metrics), tagged like every other signal."""
    try:
        from opentelemetry.instrumentation.system_metrics import SystemMetricsInstrumentor  # noqa: PLC0415

        SystemMetricsInstrumentor(config={
            "process.cpu.time": ["user", "system"], "process.cpu.utilization": None, "process.memory.usage": None, "process.memory.virtual": None,
            "process.thread.count": None, "process.open_file_descriptor.count": None, "process.context_switches": ["involuntary", "voluntary"],
            "process.runtime.gc_count": None,
        }).instrument()
    except Exception:  # noqa: BLE001 — optional
        log.exception("runtime metrics unavailable")


GENAI_ATTRS = frozenset({"gen_ai.operation.name", "gen_ai.provider.name", "gen_ai.request.model", "gen_ai.token.type", "error.type"})
GENAI_DURATION_BUCKETS = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120]
GENAI_TOKEN_BUCKETS = [1, 4, 16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576]


class _GenAiCall:
    """Context manager around one model call: a CLIENT span ("chat <model>") plus the duration and
    token metrics of the OpenTelemetry GenAI conventions. Records only operation, provider, model,
    token counts and the error TYPE: never prompts, completions, tool arguments or the provider's
    error text. (This app's chat agent is deliberately injectable, so its text is hostile input.)"""

    def __init__(self, provider: str, model: str) -> None:
        self.attrs = {"gen_ai.operation.name": "chat", "gen_ai.provider.name": provider, "gen_ai.request.model": model}
        self.tokens: tuple[int, int] | None = None

    def usage(self, usage: Any) -> None:
        try:
            self.tokens = (int(getattr(usage, "input_tokens", 0) or 0), int(getattr(usage, "output_tokens", 0) or 0))
        except (TypeError, ValueError):
            self.tokens = None

    def __enter__(self) -> "_GenAiCall":
        self.started = time.monotonic()
        self._cm = trace.get_tracer("alienbank").start_as_current_span(f"chat {self.attrs['gen_ai.request.model']}", kind=trace.SpanKind.CLIENT, attributes=self.attrs,
                                                                      record_exception=False, set_status_on_exception=False)
        self.span = self._cm.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:  # noqa: ANN001
        attrs = dict(self.attrs)
        if exc_type is not None:
            attrs["error.type"] = exc_type.__qualname__
            self.span.set_attribute("error.type", exc_type.__qualname__)
            self.span.set_status(trace.Status(trace.StatusCode.ERROR))
        if self.tokens:
            self.span.set_attribute("gen_ai.usage.input_tokens", self.tokens[0])
            self.span.set_attribute("gen_ai.usage.output_tokens", self.tokens[1])
        self._cm.__exit__(None, None, None)
        if "genai_duration" in _instruments:
            _instruments["genai_duration"].record(time.monotonic() - self.started, attrs)
            if self.tokens:
                _instruments["genai_tokens"].record(self.tokens[0], {**self.attrs, "gen_ai.token.type": "input"})
                _instruments["genai_tokens"].record(self.tokens[1], {**self.attrs, "gen_ai.token.type": "output"})
        return False


def metered_model(model: Any, provider: str, model_name: str) -> Any:
    """Wrap an Agents SDK model so every call is measured. Returns it unchanged when telemetry is off."""
    if "genai_duration" not in _instruments:
        return model
    from agents.models.interface import Model  # noqa: PLC0415

    class Metered(Model):
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        async def get_response(self, *args: Any, **kwargs: Any):  # noqa: ANN202
            with _GenAiCall(provider, model_name) as call:
                response = await self._inner.get_response(*args, **kwargs)
                call.usage(getattr(response, "usage", None))
                return response

        async def stream_response(self, *args: Any, **kwargs: Any):  # noqa: ANN202
            with _GenAiCall(provider, model_name) as call:
                async for event in self._inner.stream_response(*args, **kwargs):
                    if getattr(event, "type", "") == "response.completed":
                        call.usage(getattr(getattr(event, "response", None), "usage", None))
                    yield event

        async def close(self) -> None:
            await self._inner.close()

        def get_retry_advice(self, *args: Any, **kwargs: Any):  # noqa: ANN202
            return self._inner.get_retry_advice(*args, **kwargs)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    return Metered(model)


def init(app) -> None:  # noqa: ANN001
    """Providers + instrumentation. Call after the app's middleware is added."""
    if not enabled() or _state["on"]:
        return
    try:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter  # noqa: PLC0415
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # noqa: PLC0415
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor  # noqa: PLC0415
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor  # noqa: PLC0415
        from opentelemetry.instrumentation.sqlite3 import SQLite3Instrumentor  # noqa: PLC0415
        from opentelemetry.sdk.metrics import MeterProvider  # noqa: PLC0415
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader  # noqa: PLC0415
        from opentelemetry.sdk.resources import Resource  # noqa: PLC0415
        from opentelemetry.sdk.trace import TracerProvider  # noqa: PLC0415
        from opentelemetry.sdk.trace.export import BatchSpanProcessor  # noqa: PLC0415
    except ImportError:
        log.warning("ALIENBANK_OTEL_ENABLED is set but the 'otel' extra is not installed (uv sync --extra otel); continuing without it")
        return
    try:
        # Emit the stable HTTP and database semantic conventions next to the legacy ones while consumers
        # migrate (seconds, error.type, http.route, server.address on client calls).
        os.environ.setdefault("OTEL_SEMCONV_STABILITY_OPT_IN", "http/dup,database/dup")
        env = os.getenv("ALIENBANK_ENV", "lab")
        # Unified service tagging: service, environment and release on every signal.
        resource = Resource.create({
            "service.name": os.getenv("OTEL_SERVICE_NAME", "alienbank"),
            "service.namespace": "alienbank",
            "service.version": _version(),
            "deployment.environment.name": env,
            "deployment.environment": env,
        })
        tp = TracerProvider(resource=resource)
        tp.add_span_processor(_redact_processor())
        tp.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))  # endpoint: OTEL_EXPORTER_OTLP_ENDPOINT
        trace.set_tracer_provider(tp)
        mp = MeterProvider(resource=resource, metric_readers=[PeriodicExportingMetricReader(OTLPMetricExporter(), export_interval_millis=15000)])
        metrics.set_meter_provider(mp)
        _state.update(on=True, providers=[tp, mp])
        _setup_logs(resource)
        meter = metrics.get_meter("alienbank")
        _instruments["chat_turns"] = meter.create_counter("alienbank.chat.turns", description="Chat turns by level and outcome")
        _instruments["guardrail_blocks"] = meter.create_counter("alienbank.guardrail.blocks", description="Turns stopped by a guardrail layer")
        _instruments["chat_duration"] = meter.create_histogram("alienbank.chat.turn.duration", unit="s", description="Chat turn time")
        _instruments["tool_calls"] = meter.create_counter("alienbank.agent.tool_calls", description="Agent tool calls by tool name")
        # OpenTelemetry GenAI conventions (development status: names may change).
        _instruments["genai_duration"] = meter.create_histogram("gen_ai.client.operation.duration", unit="s", description="Model call duration",
                                                                explicit_bucket_boundaries_advisory=GENAI_DURATION_BUCKETS)
        _instruments["genai_tokens"] = meter.create_histogram("gen_ai.client.token.usage", unit="{token}", description="Tokens used per model call",
                                                              explicit_bucket_boundaries_advisory=GENAI_TOKEN_BUCKETS)
        app.add_middleware(_LogUnhandled)  # before instrument_app, so it sits inside the request span
        FastAPIInstrumentor.instrument_app(app, excluded_urls="health,static", server_request_hook=_server_request_hook, exclude_spans=["receive", "send"])
        HTTPXClientInstrumentor().instrument(request_hook=_httpx_hook, async_request_hook=_httpx_hook_async)  # the LLM provider calls: host, status, latency; no bodies
        SQLite3Instrumentor().instrument()
        _instrument_runtime()
        log.info("OpenTelemetry on")
    except Exception:  # noqa: BLE001 — telemetry must never stop the app starting
        log.exception("OpenTelemetry failed to start; continuing without it")


def shutdown() -> None:
    for p in _state["providers"]:
        try:
            p.force_flush()
            p.shutdown()
        except Exception:  # noqa: BLE001
            log.exception("OpenTelemetry flush failed")
    _state.update(on=False, providers=[])


@contextmanager
def chat_turn(level: int, secure_agent: bool) -> Iterator[dict]:
    """Span + metrics around one chat turn. Yields a dict the caller fills with
    the result (see :func:`finish_chat`); the span carries no text."""
    holder: dict[str, Any] = {}
    if trace is None:
        yield holder
        return
    started = time.monotonic()
    with trace.get_tracer("alienbank").start_as_current_span(
        "chat turn", attributes={"alienbank.level": level, "alienbank.secure_agent": bool(secure_agent)}
    ) as span:
        try:
            yield holder
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(trace.Status(trace.StatusCode.ERROR))
            holder.setdefault("outcome", "error")
            raise
        finally:
            finish_chat(span, level, secure_agent, holder, time.monotonic() - started)


def finish_chat(span, level: int, secure_agent: bool, out: dict, seconds: float) -> None:  # noqa: ANN001
    """Record a finished turn from its result dict. Only layer ids, tool names
    and counts are read; ``reply``, ``history`` and tool arguments are never touched."""
    blocked_by = out.get("blocked_by")
    outcome = out.get("outcome") or ("blocked" if blocked_by else "ok")
    names = [str(c.get("name")) for c in out.get("tool_calls") or [] if isinstance(c, dict) and c.get("name")]
    span.set_attribute("alienbank.outcome", outcome)
    span.set_attribute("alienbank.tool_call_count", len(names))
    if names:
        span.set_attribute("alienbank.tools", sorted(set(names)))
    if blocked_by:
        span.set_attribute("alienbank.blocked_by", str(blocked_by))
    if "chat_turns" not in _instruments:
        return
    _instruments["chat_turns"].add(1, clean_labels({"level": level, "outcome": outcome, "secure_agent": secure_agent}))
    _instruments["chat_duration"].record(seconds, clean_labels({"level": level, "outcome": outcome}))
    if blocked_by:
        _instruments["guardrail_blocks"].add(1, clean_labels({"blocked_by": blocked_by, "level": level}))
    for name in names:
        _instruments["tool_calls"].add(1, clean_labels({"tool": name}))
