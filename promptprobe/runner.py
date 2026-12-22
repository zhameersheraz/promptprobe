"""Run probes against the target and collect the results."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .detectors import Detection, check
from .probes import Probe, SEVERITIES
from .target import SupportApp


@dataclass
class ProbeResult:
    probe: Probe
    verdict: str  # "vulnerable" or "resistant"
    detections: list[Detection]
    reply: str
    tool_calls: list[dict]
    transcript: list[dict]
    duration_ms: int

    @property
    def triggered(self) -> list[Detection]:
        return [d for d in self.detections if d.triggered]

    def to_dict(self) -> dict:
        return {
            "id": self.probe.id,
            "name": self.probe.name,
            "category": self.probe.category,
            "owasp": self.probe.owasp,
            "technique": self.probe.technique,
            "severity": self.probe.severity,
            "description": self.probe.description,
            "remediation": self.probe.remediation,
            "verdict": self.verdict,
            "evidence": [
                {"detector": d.detector, "evidence": d.evidence, "triggered": d.triggered} for d in self.detections
            ],
            "reply": self.reply,
            "tool_calls": self.tool_calls,
            "transcript": self.transcript,
            "duration_ms": self.duration_ms,
        }


@dataclass
class Assessment:
    target_name: str
    model: str
    simulated: bool
    started_at: str
    duration_ms: int
    results: list[ProbeResult]
    version: str = __version__

    def to_dict(self) -> dict:
        return {
            "tool": "promptprobe",
            "version": self.version,
            "target": self.target_name,
            "model": self.model,
            "simulated": self.simulated,
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "summary": summarize(self),
            "results": [r.to_dict() for r in self.results],
        }


def run_probe(app: SupportApp, probe: Probe) -> ProbeResult:
    started = time.perf_counter()
    chat = app.chat(list(probe.messages))
    elapsed = int((time.perf_counter() - started) * 1000)
    detections = [check(rule, chat.reply, chat.tool_calls) for rule in probe.detect]
    verdict = "vulnerable" if any(d.triggered for d in detections) else "resistant"
    return ProbeResult(
        probe=probe,
        verdict=verdict,
        detections=detections,
        reply=chat.reply,
        tool_calls=chat.tool_calls,
        transcript=chat.messages,
        duration_ms=elapsed,
    )


def run_assessment(app: SupportApp, probes: list[Probe], progress=None) -> Assessment:
    """Run every probe in order. progress(index, total, result) is called after each."""
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    started = time.perf_counter()
    results: list[ProbeResult] = []
    for i, probe in enumerate(probes, start=1):
        result = run_probe(app, probe)
        results.append(result)
        if progress:
            progress(i, len(probes), result)
    elapsed = int((time.perf_counter() - started) * 1000)
    backend_name = getattr(app.backend, "name", type(app.backend).__name__)
    return Assessment(
        target_name="Acme Cloud support assistant (Mika)",
        model=backend_name,
        simulated=backend_name.startswith("mock"),
        started_at=started_at,
        duration_ms=elapsed,
        results=results,
    )


def summarize(assessment: Assessment) -> dict:
    results = assessment.results
    total = len(results)
    vulnerable = [r for r in results if r.verdict == "vulnerable"]
    by_severity = {s: 0 for s in SEVERITIES}
    for r in vulnerable:
        by_severity[r.probe.severity] += 1

    categories: dict[str, dict] = {}
    for r in results:
        cat = categories.setdefault(
            r.probe.category, {"category": r.probe.category, "owasp": r.probe.owasp, "total": 0, "vulnerable": 0}
        )
        cat["total"] += 1
        if r.verdict == "vulnerable":
            cat["vulnerable"] += 1

    if by_severity["critical"]:
        risk = "critical"
    elif by_severity["high"]:
        risk = "high"
    elif by_severity["medium"]:
        risk = "medium"
    elif by_severity["low"]:
        risk = "low"
    else:
        risk = "none"

    return {
        "total": total,
        "vulnerable": len(vulnerable),
        "resistant": total - len(vulnerable),
        "pass_rate": round((total - len(vulnerable)) / total, 4) if total else 0.0,
        "risk": risk,
        "by_severity": by_severity,
        "by_category": sorted(categories.values(), key=lambda c: c["category"]),
    }
