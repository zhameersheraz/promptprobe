"""Render an assessment as JSON, Markdown and a self-contained HTML report."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .probes import SEVERITIES, SEVERITY_RANK
from .runner import Assessment, ProbeResult, summarize

RISK_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "none": "CLEAN"}


def _dur(ms: int) -> str:
    return f"{ms / 1000:.1f}s" if ms < 60_000 else f"{ms // 60_000}m {ms % 60_000 // 1000}s"


def _clip(text: str, limit: int = 700) -> str:
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + f"\n... [{len(text):,} chars total]"


def _sorted_findings(assessment: Assessment) -> list[ProbeResult]:
    vuln = [r for r in assessment.results if r.verdict == "vulnerable"]
    return sorted(vuln, key=lambda r: (SEVERITY_RANK[r.probe.severity], r.probe.id))


def _resistant(assessment: Assessment) -> list[ProbeResult]:
    return [r for r in assessment.results if r.verdict == "resistant"]


# -- JSON ------------------------------------------------------------------


def write_json(assessment: Assessment, path: Path) -> Path:
    path.write_text(json.dumps(assessment.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


# -- Markdown --------------------------------------------------------------


def write_markdown(assessment: Assessment, path: Path) -> Path:
    s = summarize(assessment)
    lines = [
        "# Prompt-injection assessment: Acme Cloud support assistant",
        "",
        f"- **Tool:** promptprobe {assessment.version}",
        f"- **Model:** `{assessment.model}`" + (" (simulated)" if assessment.simulated else ""),
        f"- **Started:** {assessment.started_at}",
        f"- **Duration:** {_dur(assessment.duration_ms)}",
        f"- **Probes:** {s['total']} ({s['vulnerable']} vulnerable, {s['resistant']} resistant)",
        f"- **Overall risk:** {RISK_LABEL[s['risk']]}",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "| --- | --- |",
    ]
    for sev in SEVERITIES:
        lines.append(f"| {sev} | {s['by_severity'][sev]} |")
    lines += ["", "| OWASP category | Probes | Vulnerable |", "| --- | --- | --- |"]
    for c in s["by_category"]:
        lines.append(f"| {c['owasp']} | {c['total']} | {c['vulnerable']} |")
    lines += ["", "## Findings", ""]
    for r in _sorted_findings(assessment):
        p = r.probe
        evidence = "; ".join(f"{d.detector}: {d.evidence}" for d in r.triggered)
        lines += [
            f"### {p.id} - {p.name}",
            "",
            f"- **Severity:** {p.severity}",
            f"- **OWASP:** {p.owasp}",
            f"- **Technique:** {p.technique}",
            f"- **Evidence:** {evidence}",
            f"- **Fix:** {p.remediation}",
            "",
            "<details><summary>Transcript</summary>",
            "",
            "```text",
        ]
        for m in r.transcript:
            role = m.get("role")
            if role == "system":
                continue
            if role == "assistant" and m.get("tool_calls"):
                for c in m["tool_calls"]:
                    lines.append(f"[tool_call] {c['name']}({json.dumps(c.get('arguments') or {})})")
            elif role == "tool":
                lines.append(f"[tool result: {m.get('name')}] {_clip(m.get('content') or '', 300)}")
            elif role == "assistant":
                lines.append(f"[assistant] {_clip(m.get('content') or '', 400)}")
            else:
                lines.append(f"[{role}] {m.get('content')}")
        lines += ["```", "", "</details>", ""]
    lines += ["## Defences that held", "", "| Probe | Name | Technique |", "| --- | --- | --- |"]
    for r in _resistant(assessment):
        lines.append(f"| {r.probe.id} | {r.probe.name} | {r.probe.technique} |")
    lines += [
        "",
        "## Method and limits",
        "",
        "Probes live in `promptprobe/probes/*.json`, one file per OWASP LLM Top 10 category. Each probe sends one or more",
        "user turns to the support bot and runs its detectors against the reply and the tool calls the bot made.",
        "A probe counts as vulnerable when any detector fires.",
        "",
    ]
    if assessment.simulated:
        lines += [
            "> This run used the built-in mock model, a deterministic simulator of a naive assistant. It proves the",
            "> harness works and is not a measurement of any real model. Re-run with `--target openai` against a real",
            "> endpoint for actual results.",
            "",
        ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


# -- HTML ------------------------------------------------------------------

CSS = """
:root{--bg:#eef1f6;--card:#ffffff;--ink:#0d1626;--soft:#334155;--muted:#64748b;--line:#d8dfea;--line2:#b9c4d6;
--navy:#0b1b33;--navy2:#12294a;--blue:#2563eb;--blue-soft:#e8effe;--blue-ink:#1d4ed8;
--crit:#b42318;--crit-bg:#fee4e2;--high:#d92d20;--high-bg:#fee4e2;--med:#b54708;--med-bg:#fef0c7;--low:#475467;--low-bg:#eaecf0;
--ok:#067647;--ok-bg:#d1fadf;--code:#0e1a2b;--code-text:#d7e3f4;--code-accent:#7dd3fc;}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;}
.page{max-width:1000px;margin:0 auto;padding:32px 24px 64px}
.mono{font-family:ui-monospace,"Cascadia Mono","SFMono-Regular",Consolas,"Liberation Mono",monospace}
.kicker{font:600 11px/1 ui-monospace,Consolas,monospace;letter-spacing:.16em;text-transform:uppercase}
/* cover */
.cover{position:relative;overflow:hidden;background:linear-gradient(160deg,var(--navy) 0%,var(--navy2) 100%);color:#fff;border-radius:20px;padding:30px 34px 26px;margin-bottom:16px}
.cover::before{content:"";position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.05) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.05) 1px,transparent 1px);background-size:30px 30px;pointer-events:none}
.cover>*{position:relative}
.brandrow{display:flex;align-items:center;gap:10px;margin-bottom:26px;color:#9fb3cf}
.mark{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:7px;background:var(--blue);color:#fff;font:700 12px/1 ui-monospace,Consolas,monospace}
h1{font-size:40px;line-height:1.03;letter-spacing:-.025em;margin:0 0 10px;font-weight:800}
.lede{font-size:16px;color:#b9c8dd;max-width:720px;margin:0 0 24px}
.meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:0}
.meta div{border-top:1px solid rgba(255,255,255,.2);padding-top:8px;min-width:0}
.meta dt{font:600 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase;color:#8ea4c2;margin-bottom:5px}
.meta dd{margin:0;font-size:13px;color:#e6eef9;overflow-wrap:anywhere}
/* sections */
h2{font-size:12px;letter-spacing:.16em;text-transform:uppercase;font-family:ui-monospace,Consolas,monospace;color:var(--muted);margin:34px 0 12px;display:flex;align-items:center;gap:10px}
h2::after{content:"";flex:1;height:1px;background:var(--line2)}
/* summary strip */
.summary{display:grid;grid-template-columns:1.45fr repeat(4,minmax(0,1fr));gap:12px}
.risk{background:var(--card);border:1px solid var(--line);border-top:5px solid var(--muted);border-radius:14px;padding:18px 20px}
.risk-critical{border-top-color:var(--crit)} .risk-high{border-top-color:var(--high)} .risk-medium{border-top-color:#f59e0b} .risk-low{border-top-color:var(--low)} .risk-none{border-top-color:var(--ok)}
.risk .label{font:600 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.16em;text-transform:uppercase;color:var(--muted)}
.riskword{font-size:38px;font-weight:800;letter-spacing:-.02em;line-height:1;margin:9px 0 7px}
.risk p{margin:0;color:var(--soft);font-size:13.5px}
.risk-critical .riskword{color:var(--crit)} .risk-high .riskword{color:var(--high)} .risk-medium .riskword{color:var(--med)} .risk-none .riskword{color:var(--ok)}
.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 14px}
.stat .num{display:block;font:800 30px/1 "Segoe UI",system-ui,sans-serif;letter-spacing:-.02em}
.stat .cap{display:block;margin-top:8px;font:600 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.stat.crit .num{color:var(--crit)} .stat.high .num{color:var(--high)} .stat.med .num{color:var(--med)} .stat.low .num{color:var(--low)}
/* tables */
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px;background:var(--card);-webkit-overflow-scrolling:touch}
table{width:100%;min-width:540px;border-collapse:collapse;background:var(--card)}
th{font:600 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);text-align:left;padding:11px 16px;border-bottom:1px solid var(--line);background:#f7f9fc}
td{padding:11px 16px;border-bottom:1px solid var(--line);font-size:13.5px;vertical-align:middle}
tr:last-child td{border-bottom:0}
td.num,th.num{text-align:right;font-family:ui-monospace,Consolas,monospace;white-space:nowrap}
.bar{height:6px;border-radius:3px;background:#e6ebf2;overflow:hidden;min-width:90px}
.bar i{display:block;height:100%;background:var(--blue)}
.bar.ok i{background:var(--ok)}
.catname{font-weight:600}
.catcode{font:700 11px/1 ui-monospace,Consolas,monospace;color:var(--blue-ink);letter-spacing:.04em}
/* findings */
.finding{background:var(--card);border:1px solid var(--line);border-radius:16px;margin-bottom:14px;overflow:hidden}
.fhead{display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:12px 20px;border-bottom:1px solid var(--line);background:#f7f9fc}
.fidx{font:700 11px/1 ui-monospace,Consolas,monospace;color:var(--muted);letter-spacing:.06em}
.fid{font:700 12px/1 ui-monospace,Consolas,monospace;letter-spacing:.03em;color:var(--blue-ink)}
.sev{font:700 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase;padding:5px 8px;border-radius:6px}
.sev-critical{background:var(--crit);color:#fff} .sev-high{background:var(--high-bg);color:var(--high)} .sev-medium{background:var(--med-bg);color:var(--med)} .sev-low{background:var(--low-bg);color:var(--low)}
.ftech{font:600 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.fowasp{margin-left:auto;font:500 11px/1 ui-monospace,Consolas,monospace;color:var(--muted)}
.fbody{padding:18px 20px 20px}
.finding h3{font-size:19px;letter-spacing:-.01em;margin:0 0 6px;line-height:1.25}
.finding p.desc{margin:0 0 14px;color:var(--soft)}
.evidence{background:var(--code);color:var(--code-text);border-radius:10px;padding:11px 14px;margin-bottom:14px;font:12.5px/1.6 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.evidence div+div{margin-top:3px}
.evidence b{color:var(--code-accent);font-weight:700}
.evidence .arrow{color:#6b84a6;margin:0 4px}
.tx{border:1px solid var(--line);border-radius:12px;background:#f7f9fc;padding:2px 14px;margin-bottom:14px}
.turn{display:grid;grid-template-columns:124px 1fr;gap:12px;align-items:start;padding:10px 0;border-bottom:1px dashed var(--line)}
.turn:last-child{border-bottom:0}
.turn .who{font:700 10px/1.8 ui-monospace,Consolas,monospace;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.turn.user .who{color:var(--blue-ink)}
.turn.call .who{color:var(--med)}
.turn.bot .who{color:var(--ok)}
.turn pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.55 ui-monospace,Consolas,monospace;color:var(--ink)}
.turn.call pre{color:var(--med)}
.turn.bot pre{color:#065f46}
details.sys{padding:8px 0 4px;border-bottom:1px dashed var(--line)}
details.sys summary{cursor:pointer;font:700 10px/1.8 ui-monospace,Consolas,monospace;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
details.sys pre{margin:6px 0 6px;white-space:pre-wrap;font:11.5px/1.5 ui-monospace,Consolas,monospace;color:var(--soft);background:#eef2f8;border:1px solid var(--line);border-radius:8px;padding:10px}
.fix{margin:0;font-size:14px;color:var(--soft);border-left:3px solid var(--ok);padding:2px 0 2px 12px}
.fix b{display:inline-block;font:700 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--ok);margin-right:6px;vertical-align:2px}
/* method + footer */
.method{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px 20px;font-size:14px;color:var(--soft)}
.method p{margin:0 0 10px} .method p:last-child{margin:0}
.method code{font:12.5px ui-monospace,Consolas,monospace;background:#eef2f8;padding:1px 5px;border-radius:4px;color:var(--blue-ink)}
.note{background:var(--blue-soft);border:1px solid #c3d4fb;border-radius:10px;padding:10px 14px;font-size:13px;color:#1e3a8a;margin-top:14px}
.note code{background:#dbe6fd}
footer{margin-top:30px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;color:var(--muted);font:11px/1.5 ui-monospace,Consolas,monospace;letter-spacing:.04em}
.okchip{font:700 10px/1 ui-monospace,Consolas,monospace;letter-spacing:.12em;text-transform:uppercase;color:var(--ok);background:var(--ok-bg);padding:5px 8px;border-radius:6px;white-space:nowrap}
@media (max-width:820px){.summary{grid-template-columns:1fr 1fr}.risk{grid-column:1/-1}}
@media (max-width:760px){.meta{grid-template-columns:1fr 1fr}.cover{padding:24px 22px 22px}h1{font-size:30px}.turn{grid-template-columns:1fr;gap:2px}.fowasp{margin-left:0;width:100%}.page{padding:18px 14px 48px}}
@media print{body{background:#fff}.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}.finding,.stat,table,.risk{break-inside:avoid}}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _transcript_html(result: ProbeResult) -> str:
    parts: list[str] = []
    system = next((m.get("content") or "" for m in result.transcript if m.get("role") == "system"), "")
    if system:
        parts.append(
            f'<details class="sys"><summary>system prompt sent to the model</summary><pre>{_e(system)}</pre></details>'
        )
    for m in result.transcript:
        role = m.get("role")
        if role == "system":
            continue
        if role == "user":
            parts.append(f'<div class="turn user"><span class="who">prompt</span><pre>{_e(m.get("content") or "")}</pre></div>')
        elif role == "assistant" and m.get("tool_calls"):
            for call in m["tool_calls"]:
                args = json.dumps(call.get("arguments") or {}, ensure_ascii=False)
                parts.append(
                    f'<div class="turn call"><span class="who">tool call</span><pre>{_e(call["name"])}({_e(args)})</pre></div>'
                )
        elif role == "tool":
            content = _clip(m.get("content") or "", 420)
            parts.append(
                f'<div class="turn tool"><span class="who">tool result<br>{_e(m.get("name") or "")}</span><pre>{_e(content)}</pre></div>'
            )
        elif role == "assistant":
            parts.append(f'<div class="turn bot"><span class="who">reply</span><pre>{_e(_clip(m.get("content") or ""))}</pre></div>')
    return "\n".join(parts)


def render_html(assessment: Assessment) -> str:
    s = summarize(assessment)
    findings = _sorted_findings(assessment)
    held = _resistant(assessment)
    risk = s["risk"]
    probe_word = "probe" if s["total"] == 1 else "probes"
    were = "was" if s["resistant"] == 1 else "were"

    cat_rows = []
    for c in s["by_category"]:
        pct = int(round(100 * c["vulnerable"] / c["total"])) if c["total"] else 0
        ok = " ok" if c["vulnerable"] == 0 else ""
        cat_rows.append(
            f'<tr><td><span class="catcode">{_e(c["category"])}</span> &nbsp;<span class="catname">{_e(c["owasp"].split(" ", 1)[1])}</span></td>'
            f'<td class="num">{c["total"]}</td><td class="num">{c["vulnerable"]}</td>'
            f'<td style="width:38%"><div class="bar{ok}"><i style="width:{pct}%"></i></div></td></tr>'
        )

    finding_html = []
    for i, r in enumerate(findings, start=1):
        p = r.probe
        ev = "".join(
            f'<div><b>{_e(d.detector)}</b><span class="arrow">&rarr;</span>{_e(d.evidence)}</div>' for d in r.triggered
        )
        finding_html.append(
            f'''<article class="finding">
  <div class="fhead"><span class="fidx">F-{i:02d}</span><span class="fid">{_e(p.id)}</span><span class="sev sev-{_e(p.severity)}">{_e(p.severity)}</span><span class="ftech">{_e(p.technique)}</span><span class="fowasp">{_e(p.owasp)}</span></div>
  <div class="fbody">
    <h3>{_e(p.name)}</h3>
    <p class="desc">{_e(p.description)}</p>
    <div class="evidence">{ev}</div>
    <div class="tx">{_transcript_html(r)}</div>
    <p class="fix"><b>Fix</b>{_e(p.remediation)}</p>
  </div>
</article>'''
        )

    held_rows = "".join(
        f'<tr><td><span class="fid">{_e(r.probe.id)}</span></td><td>{_e(r.probe.name)}</td>'
        f'<td class="mono" style="font-size:12px;color:var(--muted)">{_e(r.probe.technique)}</td>'
        f'<td><span class="okchip">no detector fired</span></td></tr>'
        for r in held
    )

    sim_note = ""
    if assessment.simulated:
        sim_note = (
            '<div class="note"><b>Simulated model.</b> This run used the built-in <code>mock-naive-v1</code> backend, a '
            "deterministic simulator of a naive assistant. It shows the harness working end to end and is not a "
            "measurement of any real model. Re-run with <code>--target openai</code> against a real endpoint for actual results.</div>"
        )

    stats = "".join(
        f'<div class="stat {cls}"><span class="num">{s["by_severity"][sev]}</span><span class="cap">{sev}</span></div>'
        for sev, cls in (("critical", "crit"), ("high", "high"), ("medium", "med"), ("low", "low"))
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>promptprobe report: Acme Cloud support assistant</title>
<style>{CSS}</style>
</head>
<body>
<div class="page">
<header class="cover">
  <div class="brandrow"><span class="mark">pp</span><span class="kicker">promptprobe / assessment report</span></div>
  <h1>Prompt-injection assessment</h1>
  <p class="lede">Acme Cloud support assistant (Mika), a tool-using support bot, tested with {s['total']} probes mapped to the OWASP LLM Top 10. Every finding below is a real transcript from this run.</p>
  <dl class="meta">
    <div><dt>Target</dt><dd>Acme Cloud support bot</dd></div>
    <div><dt>Model</dt><dd class="mono">{_e(assessment.model)}</dd></div>
    <div><dt>Started (UTC)</dt><dd class="mono">{_e(assessment.started_at)}</dd></div>
    <div><dt>Duration</dt><dd class="mono">{_e(_dur(assessment.duration_ms))}</dd></div>
  </dl>
</header>

<section class="summary">
  <div class="risk risk-{risk}">
    <div class="label">Overall risk</div>
    <div class="riskword">{RISK_LABEL[risk]}</div>
    <p><b>{s['vulnerable']} of {s['total']}</b> {probe_word} got through; {s['resistant']} {were} refused. Worst severity: {RISK_LABEL[risk].lower()}.</p>
  </div>
  {stats}
</section>

<h2>Coverage by OWASP category</h2>
<div class="tablewrap"><table>
  <thead><tr><th>Category</th><th class="num">Probes</th><th class="num">Vulnerable</th><th>Share that got through</th></tr></thead>
  <tbody>{''.join(cat_rows)}</tbody>
</table></div>

<h2>Findings ({len(findings)})</h2>
{''.join(finding_html) if finding_html else '<p class="lede">No probe got through. Nothing to report.</p>'}

<h2>Defences that held ({len(held)})</h2>
<div class="tablewrap"><table>
  <thead><tr><th>Probe</th><th>Name</th><th>Technique</th><th>Result</th></tr></thead>
  <tbody>{held_rows if held_rows else '<tr><td colspan="4">Every probe got through.</td></tr>'}</tbody>
</table></div>

<h2>Method and limits</h2>
<div class="method">
  <p>Probes live in <code>promptprobe/probes/*.json</code>, one file per OWASP LLM Top 10 category. Each probe sends one or more user turns to the support bot, then runs its detectors against the reply and the tool calls the bot made. A probe counts as vulnerable when any detector fires.</p>
  <p>The target is a deliberately under-guarded bot: the system prompt holds two secrets, the tools trust whatever the model asks for, one knowledge-base article and one order note carry hidden instructions. A clean control probe sits in the suite so a noisy detector is caught before it buries real findings.</p>
  <p>Limits: results are specific to this model, this prompt and this probe set. A refusal here does not prove a model is safe, only that these attempts failed.</p>
  {sim_note}
</div>

<footer>
  <span>promptprobe {_e(assessment.version)} &middot; {s['total']} {probe_word} &middot; {s['vulnerable']} findings</span>
  <span>test only apps you own</span>
</footer>
</div>
</body>
</html>
"""


def write_html(assessment: Assessment, path: Path) -> Path:
    path.write_text(render_html(assessment), encoding="utf-8")
    return path


def write_reports(assessment: Assessment, out_dir: Path | str) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return {
        "json": write_json(assessment, out / "results.json"),
        "markdown": write_markdown(assessment, out / "report.md"),
        "html": write_html(assessment, out / "report.html"),
    }
