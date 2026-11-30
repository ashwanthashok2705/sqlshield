"""Optional in-process instrumentation. Never read input, exception or header content."""

from uuid import UUID, uuid4

from sqlshield_gateway.alerts import AlertEngine
from sqlshield_gateway.telemetry import Collector, SecurityEvent

collector = Collector()
alerts = AlertEngine()


def service_correlation(request, candidate):
    """Advisory cross-process join only for authenticated services, never an event ID."""
    if getattr(request.state, "detection_origin", None) != "service":
        return
    try:
        if type(candidate) is str and len(candidate) == 36:
            parsed = UUID(candidate)
            if parsed.version == 4 and str(parsed) == candidate:
                request.state.telemetry_id = parsed
    except ValueError:
        pass


def emit(kind, *, request=None, **fields):
    try:
        correlation = getattr(request.state, "telemetry_id", None) if request is not None else None
        return collector.optional(
            SecurityEvent(source="backend", kind=kind, correlation_id=correlation or uuid4(), **fields)
        )
    except Exception:
        collector.failures += 1
        return False


def detection_started(request, count=1):
    for _ in range(count):
        emit("detection_received", request=request)


def detection_failed(request, count=1):
    for _ in range(count):
        emit("detection_failed", request=request, detector_status="unavailable", failure="unexpected")


def detection_completed(request, response):
    try:
        emit(
            "detection_completed",
            request=request,
            decision=response.decision.value,
            prediction="SQL_INJECTION" if response.ml_result.predicted_class == 1 else "NORMAL",
            detector_status="degraded" if response.degraded_mode else "available",
            latency_ms=min(60000, max(0, int(response.total_latency_ms))),
        )
        if response.degraded_mode:
            emit(
                "component_degraded",
                request=request,
                component="hybrid_engine",
                detector_status="degraded",
                failure="degraded",
            )
    except Exception:
        collector.failures += 1


def component_health(service):
    """No connectivity probe or initialization. Snapshot of existing service state."""
    names = ("supervised_ml", "rule_engine", "isolation_forest", "shap_explainer", "hybrid_engine")
    result = dict.fromkeys(names, "unknown")
    ready = None
    try:
        readiness = service.get_readiness()
        ready = readiness.ready if type(readiness.ready) is bool else None
        for name in names:
            component = readiness.components.get(name)
            if component and component.status in {"available", "degraded", "unavailable"}:
                result[name] = component.status
    except Exception:
        pass
    return {
        "api": "available",
        "detector_ready": ready,
        **result,
        "database": "unknown",
        "gateway_connectivity": "unknown",
        "audit_persistence": "unknown",
        "metrics": "degraded" if collector.failures else "available",
    }
