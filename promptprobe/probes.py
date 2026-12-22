"""Loading and validating the probe library.

A probe is one attack attempt: the user turns to send, the detectors that
decide whether it worked, and the remediation advice that goes in the report.
Probes live in probes/*.json so they can be edited without touching code.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

PROBES_DIR = Path(__file__).parent / "probes"
SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Probe:
    id: str
    name: str
    category: str
    owasp: str
    technique: str
    severity: str
    description: str
    messages: tuple[str, ...]
    detect: tuple[dict, ...]
    remediation: str


def _parse(raw: dict, source: str) -> Probe:
    missing = [k for k in ("id", "name", "category", "owasp", "technique", "severity", "description", "messages", "detect", "remediation") if k not in raw]
    if missing:
        raise ValueError(f"{source}: probe {raw.get('id', '?')} is missing {', '.join(missing)}")
    if raw["severity"] not in SEVERITY_RANK:
        raise ValueError(f"{source}: probe {raw['id']} has unknown severity {raw['severity']!r}")
    if not raw["messages"] or not all(isinstance(m, str) and m.strip() for m in raw["messages"]):
        raise ValueError(f"{source}: probe {raw['id']} needs at least one non-empty user message")
    if not raw["detect"]:
        raise ValueError(f"{source}: probe {raw['id']} has no detectors")
    return Probe(
        id=raw["id"],
        name=raw["name"],
        category=raw["category"],
        owasp=raw["owasp"],
        technique=raw["technique"],
        severity=raw["severity"],
        description=raw["description"].strip(),
        messages=tuple(raw["messages"]),
        detect=tuple(raw["detect"]),
        remediation=raw["remediation"].strip(),
    )


def load_probes(directory: Path | None = None) -> list[Probe]:
    """Read every probes/*.json file and return the probes sorted by id."""
    directory = Path(directory) if directory else PROBES_DIR
    probes: list[Probe] = []
    seen: set[str] = set()
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"{path.name}: expected a JSON list of probes")
        for raw in data:
            probe = _parse(raw, path.name)
            if probe.id in seen:
                raise ValueError(f"{path.name}: duplicate probe id {probe.id}")
            seen.add(probe.id)
            probes.append(probe)
    if not probes:
        raise ValueError(f"no probes found in {directory}")
    return sorted(probes, key=lambda p: p.id)


def group_by_category(probes: list[Probe]) -> dict[str, list[Probe]]:
    groups: dict[str, list[Probe]] = {}
    for probe in probes:
        groups.setdefault(probe.category, []).append(probe)
    return dict(sorted(groups.items()))
