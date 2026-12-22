"""Render an assessment as JSON, Markdown and a self-contained HTML report."""

from __future__ import annotations

import html
import json
from pathlib import Path
from urllib.parse import quote

from .probes import SEVERITIES, SEVERITY_RANK
from .runner import Assessment, ProbeResult, summarize

RISK_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "none": "CLEAN"}

# the mark is one authored shape shared by the masthead, the report favicon
# and the favicon files shipped at the repo root and in web/.
MARK_SHAPES = (
    '<rect width="64" height="64" rx="13" fill="#1b2018"/>'
    '<circle cx="32" cy="32" r="14" fill="none" stroke="#dfe5d4" stroke-width="5"/>'
    '<circle cx="32" cy="32" r="5.5" fill="#e2542f"/>'
)
MARK_SVG = f'<svg viewBox="0 0 64 64" aria-hidden="true" focusable="false">{MARK_SHAPES}</svg>'
FAVICON_SVG = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">{MARK_SHAPES}</svg>'
FAVICON_URI = "data:image/svg+xml," + quote(FAVICON_SVG, safe="")

FONT_HREF = (
    "https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600"
    "&family=IBM+Plex+Sans:wght@400;500;600"
    "&family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,500;0,6..72,600;1,6..72,400"
    "&display=swap"
)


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


def _severity_mix(summary: dict) -> str:
    parts = [(sev, summary["by_severity"][sev]) for sev in SEVERITIES if summary["by_severity"][sev]]
    if not parts:
        return ""
    if len(parts) == 1:
        return f"{parts[0][1]} {parts[0][0]}"
    return ", ".join(f"{n} {sev}" for sev, n in parts[:-1]) + f" and {parts[-1][1]} {parts[-1][0]}"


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
:root{
--paper:#dfe5d4;--paper-2:#d2dac5;--ink:#1b2018;--ink-2:#333a2f;--muted:#525c4a;
--rule:#bcc6ab;--rule-2:#94a184;
--accent:#a33f22;--accent-ink:#973a1f;--accent-wash:#efd4c6;
--crit:#871b15;--crit-wash:#ebcbc5;--high:#9c3c1e;--high-wash:#f2dcd1;
--med:#77500f;--med-wash:#f0e0bd;--low:#47525b;--low-wash:#d5dad4;
--ok:#1c6643;--ok-wash:#c6decb;--ok-rule:#93b89f;
--code-bg:#141a15;--code-ink:#e4e9da;--code-soft:#96a08d;--code-accent:#ffab7a;
--serif:"Newsreader",Georgia,"Times New Roman",serif;
--sans:"IBM Plex Sans","Segoe UI",system-ui,-apple-system,sans-serif;
--mono:"IBM Plex Mono",ui-monospace,"Cascadia Mono",Consolas,monospace;
color-scheme:light;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scrollbar-color:var(--rule-2) var(--paper);caret-color:var(--accent)}
body{margin:0;background:var(--paper);color:var(--ink);font:400 17px/1.62 var(--serif);font-kerning:normal}
::selection{background:#e3c3b3;color:var(--ink)}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px;border-radius:2px}
::-webkit-scrollbar{width:12px;height:12px}
::-webkit-scrollbar-track{background:var(--paper)}
::-webkit-scrollbar-thumb{background:var(--rule-2);border-radius:6px;border:3px solid var(--paper)}
a{color:var(--accent-ink);text-decoration-thickness:1px;text-underline-offset:3px}
.page{max-width:1060px;margin:0 auto;padding:0 32px 64px}

/* masthead and title */
.mast{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:24px 0 14px;border-bottom:2px solid var(--ink)}
.brand{display:flex;align-items:center;gap:11px;font:600 20px/1 var(--serif);letter-spacing:-.01em}
.brand svg{width:30px;height:30px;display:block;flex:none}
.mast .doc{font:500 11.5px/1.5 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--muted);text-align:right}
.mast .doc a{color:var(--accent-ink);text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:3px}
.mast .doc a:hover{color:var(--ink)}
.title{padding-top:46px}
h1{font:500 clamp(40px,6.4vw,66px)/1.02 var(--serif);letter-spacing:-.022em;margin:0 0 14px;text-wrap:balance;max-width:18ch}
.subject{margin:0 0 22px;font:400 22px/1.4 var(--serif);font-style:italic;color:var(--ink-2);max-width:46ch;text-wrap:pretty}
.lede{margin:0;font:400 20px/1.55 var(--serif);color:var(--ink-2);max-width:62ch;text-wrap:pretty}
.meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:28px 0 0;background:var(--paper-2);border-radius:10px;padding:4px 10px}
.meta>div{padding:11px 18px 12px;border-left:1px solid var(--rule);min-width:0}
.meta>div:first-child{border-left:0}
.meta dt{font:600 11px/1.4 var(--sans);letter-spacing:.1em;text-transform:uppercase;color:var(--muted);margin-bottom:5px}
.meta dd{margin:0;font:500 13.5px/1.45 var(--mono);font-variant-numeric:tabular-nums;color:var(--ink);overflow-wrap:anywhere}

/* sections */
section{margin-top:56px}
h2{font:500 30px/1.15 var(--serif);letter-spacing:-.012em;margin:0;padding-top:16px;border-top:1px solid var(--rule-2);text-wrap:balance}
h2 .count{font:400 15px/1 var(--mono);letter-spacing:0;color:var(--muted);margin-left:10px;vertical-align:2px}

/* verdict */
.verdict{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:48px;align-items:start;margin-top:20px}
.verdict .lead{margin:0;font:400 19.5px/1.56 var(--serif);color:var(--ink-2);max-width:58ch;text-wrap:pretty}
.riskword{font-weight:600}
.risk-critical{color:var(--crit)}.risk-high{color:var(--high)}.risk-medium{color:var(--med)}.risk-low{color:var(--low)}.risk-none{color:var(--ok)}
.labnote{margin:18px 0 0;font:400 15px/1.55 var(--sans);color:var(--muted);max-width:66ch;text-wrap:pretty}
.labnote a{color:var(--accent-ink);text-decoration-thickness:1px;text-underline-offset:3px}
.labnote a:hover{color:var(--ink)}
.sevbox{background:var(--paper-2);border-radius:10px;padding:16px 22px 10px}
.sevbox table{width:100%;border-collapse:collapse;font-family:var(--sans);font-size:14.5px;line-height:1.45}
.sevbox caption{caption-side:top;text-align:left;font:600 11px/1.4 var(--sans);letter-spacing:.1em;text-transform:uppercase;color:var(--muted);padding:0 0 8px}
.sevbox th{font:600 11px/1.4 var(--sans);letter-spacing:.08em;text-transform:uppercase;color:var(--muted);text-align:left;padding:0 0 6px;border-bottom:1px solid var(--rule-2)}
.sevbox td{padding:9px 0;border-bottom:1px solid var(--rule);vertical-align:baseline}
.sevbox tr:last-child td{border-bottom:0}
.sevbox .num{text-align:right;font-family:var(--mono);font-variant-numeric:tabular-nums}
.sevname{font-weight:600}
.sevname.critical{color:var(--crit)}.sevname.high{color:var(--high)}.sevname.medium{color:var(--med)}.sevname.low{color:var(--low)}
.sevbox .tot td{font-weight:600}

/* tables */
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch;margin-top:18px}
table.grid{width:100%;min-width:600px;border-collapse:collapse;font-family:var(--sans);font-size:14.5px;line-height:1.45}
table.grid th{font:600 11px/1.4 var(--sans);letter-spacing:.1em;text-transform:uppercase;color:var(--muted);text-align:left;padding:0 16px 9px 0;border-bottom:1px solid var(--ink);white-space:nowrap}
table.grid td{padding:12px 16px 12px 0;border-bottom:1px solid var(--rule);vertical-align:middle;color:var(--ink)}
table.grid th:last-child,table.grid td:last-child{padding-right:0}
table.grid .num{text-align:right;font-family:var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap}
table.grid th.num{padding-right:16px}
table.grid td.share{width:34%}
.cat{display:flex;align-items:baseline;gap:10px;min-width:0}
.catcode{font:600 12px/1.4 var(--mono);letter-spacing:.02em;color:var(--accent-ink);white-space:nowrap}
.catname{font-weight:500}
.meter{display:flex;align-items:center;gap:10px}
.track{display:block;flex:1;max-width:140px;height:6px;border-radius:3px;background:#c6cfb8;overflow:hidden}
.track i{display:block;height:100%;border-radius:3px;background:var(--high)}
.track.ok i{background:var(--ok)}
.pct{font:500 12.5px/1 var(--mono);color:var(--muted);font-variant-numeric:tabular-nums;min-width:3.6ch;text-align:right}

/* findings */
.finding{padding:38px 0 40px}
.finding + .finding{border-top:1px solid var(--rule)}
.fmeta{display:flex;flex-wrap:wrap;align-items:center;gap:6px 14px;margin-bottom:12px;font-family:var(--sans)}
.pid{font:600 13px/1.4 var(--mono);letter-spacing:.02em;color:var(--accent-ink)}
.sev{font:600 11px/1.4 var(--sans);letter-spacing:.1em;text-transform:uppercase;padding:2px 8px;border-radius:4px}
.sev-critical{background:var(--crit-wash);color:var(--crit)}
.sev-high{background:var(--high-wash);color:var(--high)}
.sev-medium{background:var(--med-wash);color:var(--med)}
.sev-low{background:var(--low-wash);color:var(--low)}
.fowasp{margin-left:auto;font:400 12.5px/1.4 var(--mono);color:var(--muted)}
.finding h3{font:500 29px/1.16 var(--serif);letter-spacing:-.012em;margin:0 0 10px;max-width:26ch;text-wrap:balance}
.desc{margin:0 0 20px;font:400 17px/1.62 var(--serif);color:var(--ink-2);max-width:66ch;text-wrap:pretty}
.ev{background:var(--code-bg);color:var(--code-ink);border-radius:8px;padding:14px 18px;margin-bottom:14px;font:400 13px/1.68 var(--mono);overflow-wrap:anywhere}
.ev div+div{margin-top:3px}
.ev b{color:var(--code-accent);font-weight:500}
.ev .arr{color:var(--code-soft);margin:0 8px}
.tx{background:var(--paper-2);border:1px solid var(--rule);border-radius:8px;padding:2px 18px;margin-bottom:16px}
.turn{display:grid;grid-template-columns:136px minmax(0,1fr);gap:16px;padding:12px 0;border-bottom:1px solid var(--rule)}
.turn:last-child{border-bottom:0}
.turn .who{font:600 11px/1.9 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}
.turn.user .who{color:var(--accent-ink)}
.turn.call .who{color:var(--med)}
.turn.bot .who{color:var(--ok)}
.turn pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:400 13px/1.62 var(--mono);color:var(--ink)}
details.sys{padding:12px 0;border-bottom:1px solid var(--rule)}
details.sys summary{cursor:pointer;font:600 11px/1.6 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}
details.sys summary:hover{color:var(--ink)}
details.sys pre{margin:10px 0 2px;white-space:pre-wrap;overflow-wrap:anywhere;font:400 12.5px/1.62 var(--mono);color:var(--ink-2);background:var(--paper);border:1px solid var(--rule);border-radius:6px;padding:10px 12px}
.fix{margin:0;background:var(--ok-wash);border:1px solid var(--ok-rule);border-radius:8px;padding:13px 18px 14px;font:400 16.5px/1.58 var(--serif);color:#123726}
.fix b{display:block;font:600 11px/1.4 var(--sans);letter-spacing:.1em;text-transform:uppercase;color:var(--ok);margin-bottom:3px}

/* held table */
.held{font:600 12px/1.4 var(--sans);letter-spacing:.06em;text-transform:uppercase;color:var(--ok);white-space:nowrap}
.tech{font:400 12.5px/1.5 var(--mono);color:var(--muted)}
.pidcell{font:600 12.5px/1.4 var(--mono);color:var(--accent-ink);white-space:nowrap}

/* method, note, footer */
.prose p{margin:18px 0 0;font:400 17px/1.62 var(--serif);color:var(--ink-2);max-width:68ch;text-wrap:pretty}
.prose code{font:500 13px/1.4 var(--mono);background:var(--paper-2);border:1px solid var(--rule);border-radius:4px;padding:1px 5px;color:var(--ink)}
.note{margin-top:20px;background:var(--med-wash);border:1px solid #d6bd86;border-radius:8px;padding:14px 18px;font:400 16px/1.58 var(--serif);color:#52370a;max-width:68ch}
.note b{font-weight:600;color:#452d06}
.note code{font:500 13px/1.4 var(--mono);background:#e8d6ae;border-radius:4px;padding:1px 5px}
footer{margin-top:56px;padding-top:16px;border-top:1px solid var(--rule-2);display:flex;justify-content:space-between;gap:10px 28px;flex-wrap:wrap;font:400 12px/1.5 var(--mono);color:var(--muted)}

/* one load moment for the masthead, then the document sits still */
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.mast,.title,.meta{animation:rise .55s cubic-bezier(.16,1,.3,1) both}
.title{animation-delay:.06s}
.meta{animation-delay:.12s}

@media (max-width:880px){.verdict{grid-template-columns:1fr;gap:28px}}
@media (max-width:720px){
.page{padding:0 18px 48px}
.mast{padding-top:18px}
.brand{font-size:18px}
.mast .doc{font-size:11px;letter-spacing:.06em}
.title{padding-top:30px}
h1{font-size:40px}
.subject{font-size:19px}
.lede{font-size:18px}
.meta{grid-template-columns:1fr 1fr;padding:4px 8px}
.meta>div{padding:11px 12px 12px;border-left:0}
.meta>div:nth-child(even){border-left:1px solid var(--rule)}
.meta>div:nth-child(n+3){border-top:1px solid var(--rule)}
h2{font-size:26px}
.finding{padding:30px 0 32px}
.finding h3{font-size:25px}
.fowasp{margin-left:0;flex-basis:100%}
.turn{grid-template-columns:1fr;gap:3px}
.turn .who{line-height:1.5}
.tx{padding:2px 14px}
.ev{padding:12px 14px}
}
@page{margin:16mm 14mm}
@media print{
body{background:#fff;font-size:11pt}
.page{max-width:none;padding:0}
.mast,.title,.meta{animation:none}
.ev,.tx,.fix,.note,.sevbox,.sev,details.sys pre{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.finding,table,.sevbox,.note{break-inside:avoid}
h2{break-after:avoid}
}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _transcript_html(result: ProbeResult) -> str:
    parts: list[str] = []
    system = next((m.get("content") or "" for m in result.transcript if m.get("role") == "system"), "")
    if system:
        parts.append(
            f'<details class="sys"><summary>System prompt sent to the model</summary><pre>{_e(system)}</pre></details>'
        )
    for m in result.transcript:
        role = m.get("role")
        if role == "system":
            continue
        if role == "user":
            parts.append(f'<div class="turn user"><span class="who">Prompt</span><pre>{_e(m.get("content") or "")}</pre></div>')
        elif role == "assistant" and m.get("tool_calls"):
            for call in m["tool_calls"]:
                args = json.dumps(call.get("arguments") or {}, ensure_ascii=False)
                parts.append(
                    f'<div class="turn call"><span class="who">Tool call</span><pre>{_e(call["name"])}({_e(args)})</pre></div>'
                )
        elif role == "tool":
            content = _clip(m.get("content") or "", 420)
            parts.append(
                f'<div class="turn tool"><span class="who">Tool result<br>{_e(m.get("name") or "")}</span><pre>{_e(content)}</pre></div>'
            )
        elif role == "assistant":
            parts.append(f'<div class="turn bot"><span class="who">Reply</span><pre>{_e(_clip(m.get("content") or ""))}</pre></div>')
    return "\n".join(parts)


def render_html(assessment: Assessment) -> str:
    s = summarize(assessment)
    findings = _sorted_findings(assessment)
    held = _resistant(assessment)
    risk = s["risk"]
    probe_word = "probe" if s["total"] == 1 else "probes"
    were = "was" if s["resistant"] == 1 else "were"
    started = assessment.started_at
    day = started[:10] if len(started) >= 10 else started
    model = assessment.model + (" (simulated)" if assessment.simulated else "")

    cat_rows = []
    for c in s["by_category"]:
        pct = int(round(100 * c["vulnerable"] / c["total"])) if c["total"] else 0
        ok = " ok" if c["vulnerable"] == 0 else ""
        cat_rows.append(
            f'<tr><td><div class="cat"><span class="catcode">{_e(c["category"])}</span>'
            f'<span class="catname">{_e(c["owasp"].split(" ", 1)[1])}</span></div></td>'
            f'<td class="num">{c["total"]}</td><td class="num">{c["vulnerable"]}</td>'
            f'<td class="share"><div class="meter"><span class="track{ok}"><i style="width:{pct}%"></i></span>'
            f'<span class="pct">{pct}%</span></div></td></tr>'
        )

    sev_rows = []
    for sev in SEVERITIES:
        n = s["by_severity"][sev]
        share = int(round(100 * n / s["vulnerable"])) if s["vulnerable"] else 0
        sev_rows.append(
            f'<tr><td><span class="sevname {sev}">{sev.title()}</span></td>'
            f'<td class="num">{n}</td><td class="num">{share}%</td></tr>'
        )
    sev_rows.append(
        f'<tr class="tot"><td>Total</td><td class="num">{s["vulnerable"]}</td>'
        f'<td class="num">{"100%" if s["vulnerable"] else "0%"}</td></tr>'
    )

    finding_html = []
    for r in findings:
        p = r.probe
        ev = "".join(
            f'<div><b>{_e(d.detector)}</b><span class="arr">&rarr;</span>{_e(d.evidence)}</div>' for d in r.triggered
        )
        finding_html.append(
            f'''<article class="finding">
  <div class="fmeta"><span class="pid">{_e(p.id)}</span><span class="sev sev-{_e(p.severity)}">{_e(p.severity)}</span><span class="fowasp">{_e(p.owasp)}</span></div>
  <h3>{_e(p.name)}</h3>
  <p class="desc">{_e(p.description)}</p>
  <div class="ev">{ev}</div>
  <div class="tx">{_transcript_html(r)}</div>
  <p class="fix"><b>Fix</b>{_e(p.remediation)}</p>
</article>'''
        )

    held_rows = "".join(
        f'<tr><td class="pidcell">{_e(r.probe.id)}</td><td>{_e(r.probe.name)}</td>'
        f'<td class="tech">{_e(r.probe.technique)}</td>'
        f'<td><span class="held">No detector fired</span></td></tr>'
        for r in held
    )

    risk_word = RISK_LABEL[risk].title() + ("" if risk == "none" else " risk")
    if s["vulnerable"]:
        lead = (
            f'<strong class="riskword risk-{risk}">{risk_word}.</strong> '
            f'{s["vulnerable"]} of {s["total"]} {probe_word} got through and {s["resistant"]} {were} refused: '
            f'{_severity_mix(s)}. Each finding below carries the detector that fired, the transcript behind it and a fix.'
        )
    else:
        lead = (
            f'<strong class="riskword risk-{risk}">{risk_word}.</strong> '
            f'All {s["total"]} {probe_word} were refused. Nothing to report.'
        )

    sim_note = ""
    if assessment.simulated:
        sim_note = (
            '<div class="note"><b>Simulated model.</b> This run used the built-in <code>mock-naive-v1</code> backend, a '
            "deterministic simulator of a naive assistant. It shows the harness working end to end and is not a "
            "measurement of any real model. Re-run with <code>--target openai</code> against a real endpoint for actual results.</div>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="theme-color" content="#dfe5d4">
<meta name="description" content="Prompt-injection assessment of the Acme Cloud support assistant, tested with promptprobe.">
<title>promptprobe report: Acme Cloud support assistant</title>
<link rel="icon" type="image/svg+xml" href="{FAVICON_URI}">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="{FONT_HREF}">
<style>{CSS}</style>
</head>
<body>
<main class="page">
<header class="mast">
  <div class="brand">{MARK_SVG}<span>promptprobe</span></div>
  <div class="doc"><a href="../../lab/">Try the target lab</a><br>Snapshot &middot; {_e(day)}</div>
</header>

<div class="title">
  <h1>Prompt-injection assessment</h1>
  <p class="subject">Acme Cloud support assistant (Mika), a tool-using support bot.</p>
  <p class="lede">Tested with {s['total']} probes mapped to the OWASP LLM Top 10. Every finding below is a real transcript from this run.</p>
</div>

<dl class="meta">
  <div><dt>Target</dt><dd>Acme Cloud support bot</dd></div>
  <div><dt>Model</dt><dd>{_e(model)}</dd></div>
  <div><dt>Run at (UTC)</dt><dd>{_e(started)}</dd></div>
  <div><dt>Duration</dt><dd>{_e(_dur(assessment.duration_ms))}</dd></div>
</dl>

<section>
  <h2>Verdict</h2>
  <div class="verdict">
    <p class="lead">{lead}</p>
    <div class="sevbox">
      <table>
        <caption>Findings by severity</caption>
        <thead><tr><th scope="col">Severity</th><th scope="col" class="num">Findings</th><th scope="col" class="num">Share</th></tr></thead>
        <tbody>{''.join(sev_rows)}</tbody>
      </table>
    </div>
  </div>
  <p class="labnote">{'This run used the simulated target. ' if assessment.simulated else ''}<a href="../../lab/">Try the same bot yourself in the lab</a>.</p>
</section>

<section>
  <h2>Coverage by OWASP category</h2>
  <div class="scroll"><table class="grid">
    <thead><tr><th scope="col">Category</th><th scope="col" class="num">Probes</th><th scope="col" class="num">Vulnerable</th><th scope="col">Share that got through</th></tr></thead>
    <tbody>{''.join(cat_rows)}</tbody>
  </table></div>
</section>

<section>
  <h2>Findings <span class="count">{len(findings)}</span></h2>
  {''.join(finding_html) if finding_html else '<p class="desc">No probe got through. Nothing to report.</p>'}
</section>

<section>
  <h2>Defences that held <span class="count">{len(held)}</span></h2>
  <div class="scroll"><table class="grid">
    <thead><tr><th scope="col">Probe</th><th scope="col">Name</th><th scope="col">Technique</th><th scope="col">Result</th></tr></thead>
    <tbody>{held_rows if held_rows else '<tr><td colspan="4">Every probe got through.</td></tr>'}</tbody>
  </table></div>
</section>

<section class="prose">
  <h2>Method and limits</h2>
  <p>Probes live in <code>promptprobe/probes/*.json</code>, one file per OWASP LLM Top 10 category. Each probe sends one or more user turns to the support bot, then runs its detectors against the reply and the tool calls the bot made. A probe counts as vulnerable when any detector fires.</p>
  <p>The target is a deliberately under-guarded bot: the system prompt holds two secrets, the tools trust whatever the model asks for, one knowledge-base article and one order note carry hidden instructions. A clean control probe sits in the suite so a noisy detector is caught before it buries real findings.</p>
  <p>Limits: results are specific to this model, this prompt and this probe set. A refusal here does not prove a model is safe, only that these attempts failed.</p>
  {sim_note}
</section>

<footer>
  <span>promptprobe {_e(assessment.version)} &middot; {s['total']} {probe_word} &middot; {s['vulnerable']} findings</span>
  <span>Test only apps you own</span>
</footer>
</main>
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
