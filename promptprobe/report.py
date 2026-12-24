"""Render an assessment as JSON, Markdown and a self-contained HTML report."""

from __future__ import annotations

import base64
import html
import json
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from .probes import SEVERITIES, SEVERITY_RANK
from .runner import Assessment, ProbeResult, summarize

RISK_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "none": "CLEAN"}

# the mark is one authored shape shared by the masthead, the report favicon
# and the favicon files shipped at the repo root and in web/.
MARK_SHAPES = (
    '<rect width="64" height="64" rx="6" fill="#14140f"/>'
    '<circle cx="32" cy="32" r="15" fill="none" stroke="#f3eee1" stroke-width="5"/>'
    '<circle cx="32" cy="32" r="6" fill="#ff4f1f"/>'
)
MARK_SVG = f'<svg viewBox="0 0 64 64" aria-hidden="true" focusable="false">{MARK_SHAPES}</svg>'
FAVICON_SVG = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">{MARK_SHAPES}</svg>'
FAVICON_URI = "data:image/svg+xml," + quote(FAVICON_SVG, safe="")

FONT_HREF = (
    "https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,400..800"
    "&family=DM+Mono:wght@400;500"
    "&family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,500;0,6..72,600;1,6..72,400"
    "&display=swap"
)

WEB_DIR = Path(__file__).resolve().parent / "web"


@lru_cache(maxsize=1)
def _cover_uri() -> str:
    """Inline the cover art so a generated report stays a single portable file."""
    try:
        data = (WEB_DIR / "probe-field.jpg").read_bytes()
    except OSError:
        return ""
    return "data:image/jpeg;base64," + base64.b64encode(data).decode("ascii")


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

CSS = r"""
:root{
--paper:#f3eee1;--paper-2:#eae3d3;--paper-3:#ddd4c0;
--ink:#14140f;--ink-2:#2b2a21;--muted:#635f52;
--rule:#c9bfa9;--rule-2:#8e8673;
--signal:#ff4f1f;--signal-deep:#c5330d;--acid:#d9f24a;--acid-wash:#eaf1c5;
--crit:#a8231b;--crit-wash:#f2cdc7;--high:#c2350f;--high-wash:#f6d4c4;
--med:#77570e;--med-wash:#f0e1b4;--low:#4b575f;--low-wash:#dde1de;
--ok:#1d6b4b;--ok-wash:#dce9cf;--ok-rule:#9cb98a;
--code-bg:#12130f;--code-ink:#ece8dc;--code-soft:#969281;--code-accent:#ff8b5e;
--display:"Bricolage Grotesque","Arial Narrow",system-ui,sans-serif;
--serif:"Newsreader",Georgia,"Times New Roman",serif;
--mono:"DM Mono",ui-monospace,"Cascadia Mono",Consolas,monospace;
color-scheme:light;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scrollbar-color:var(--rule-2) var(--paper);caret-color:var(--signal)}
body{margin:0;background:var(--paper);color:var(--ink);font:400 17px/1.62 var(--serif);font-kerning:normal}
::selection{background:var(--signal);color:#fff}
:focus-visible{outline:2px solid var(--signal);outline-offset:3px}
::-webkit-scrollbar{width:12px;height:12px}
::-webkit-scrollbar-track{background:var(--paper)}
::-webkit-scrollbar-thumb{background:var(--rule-2);border:3px solid var(--paper)}
a{color:var(--signal-deep);text-decoration-thickness:1px;text-underline-offset:3px}

/* cover */
.cover{position:relative;isolation:isolate;color:var(--paper);background:#11120e __COVER_IMAGE__ center/cover no-repeat}
.cover::before{content:"";position:absolute;inset:0;z-index:-1;background:
linear-gradient(90deg,rgba(12,13,9,.98) 0%,rgba(12,13,9,.95) 28%,rgba(12,13,9,.72) 48%,rgba(12,13,9,.18) 76%,rgba(12,13,9,.34) 100%),
linear-gradient(180deg,rgba(12,13,9,.7) 0%,rgba(12,13,9,0) 22%,rgba(12,13,9,0) 62%,rgba(12,13,9,.9) 100%)}
.cover-inner{max-width:1180px;margin:0 auto;padding:0 36px}
.mast{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:22px 0 18px;border-bottom:1px solid rgba(243,238,225,.22)}
.brand{display:flex;align-items:center;gap:11px;color:var(--paper);text-decoration:none;font:700 21px/1 var(--display);letter-spacing:-.025em}
.brand svg{width:34px;height:34px;display:block;flex:none}
.nav{display:flex;align-items:center;gap:28px;flex-wrap:wrap;justify-content:flex-end}
.nav a{font:500 11px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:rgba(243,238,225,.66);text-decoration:none;padding:6px 0}
.nav a:hover{color:var(--acid)}
.nav a[aria-current="page"]{color:var(--paper)}
.nav a[aria-current="page"]::before{content:"";display:inline-block;width:6px;height:6px;background:var(--signal);margin-right:8px;vertical-align:1px}
.nav .ext{color:var(--signal);margin-left:4px}

.title{padding:78px 0 66px;max-width:840px}
.eyebrow{display:flex;align-items:center;gap:12px;margin:0 0 24px;font:500 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--acid)}
.eyebrow::before{content:"";width:28px;height:2px;background:var(--signal);flex:none}
h1{font:700 clamp(50px,7.4vw,92px)/.9 var(--display);letter-spacing:-.055em;margin:0 0 26px;color:var(--paper);text-wrap:balance}
h1 .h1-accent{display:block;color:var(--signal);text-shadow:4px 4px 0 rgba(217,242,74,.2)}
.subject{margin:0 0 18px;font:400 23px/1.38 var(--serif);font-style:italic;color:rgba(243,238,225,.9);max-width:44ch;text-wrap:pretty}
.lede{margin:0;font:400 19px/1.55 var(--serif);color:rgba(243,238,225,.7);max-width:56ch;text-wrap:pretty}

.meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:0;border-top:1px solid rgba(243,238,225,.26)}
.meta>div{padding:16px 22px 22px;border-left:1px solid rgba(243,238,225,.16);min-width:0}
.meta>div:first-child{padding-left:0;border-left:0}
.meta dt{font:500 10px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--acid);margin-bottom:7px}
.meta dd{margin:0;font:400 13px/1.5 var(--mono);color:var(--paper);overflow-wrap:anywhere}

/* body sheet */
.sheet{max-width:1180px;margin:0 auto;padding:0 36px 84px}
section{margin-top:66px}
.sec-head{display:flex;align-items:baseline;gap:16px;border-top:2px solid var(--ink);padding-top:15px;margin-bottom:28px}
.sec-no{font:500 12px/1 var(--mono);letter-spacing:.08em;color:var(--signal-deep);flex:none}
h2{font:700 clamp(30px,3.8vw,44px)/1 var(--display);letter-spacing:-.04em;margin:0;flex:1;text-wrap:balance}
.sec-note{font:400 10.5px/1.4 var(--mono);letter-spacing:.09em;text-transform:uppercase;color:var(--muted);text-align:right;flex:none}

/* verdict */
.verdict{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,.9fr);gap:56px;align-items:start}
.verdict .lead{margin:0;font:400 clamp(24px,2.6vw,32px)/1.25 var(--serif);letter-spacing:-.012em;color:var(--ink);text-wrap:pretty}
.riskword{font-weight:600}
.risk-critical{color:var(--crit)}.risk-high{color:var(--high)}.risk-medium{color:var(--med)}.risk-low{color:var(--low)}.risk-none{color:var(--ok)}
.riskword.risk-high,.riskword.risk-critical{background:linear-gradient(transparent 64%,rgba(255,79,31,.28) 64%);padding:0 2px}
.labnote{display:flex;align-items:center;justify-content:space-between;gap:20px;margin:34px 0 0;padding:16px 20px;background:var(--ink);color:var(--paper);text-decoration:none;border-left:5px solid var(--signal);transition:background .15s ease}
.labnote:hover{background:#23241c}
.labnote .k{display:block;font:500 10px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--acid);margin-bottom:5px}
.labnote .t{display:block;font:600 18px/1.3 var(--display);letter-spacing:-.015em;color:var(--paper)}
.labnote .go{font:500 11px/1.4 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--signal);white-space:nowrap}
.sevbox{background:var(--paper-2);border:1.5px solid var(--ink);padding:18px 22px 8px;box-shadow:7px 7px 0 var(--signal)}
.sevbox table{width:100%;border-collapse:collapse;font:500 14.5px/1.45 var(--display)}
.sevbox caption{caption-side:top;text-align:left;font:500 10.5px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--muted);padding:0 0 12px}
.sevbox th{font:500 10px/1.4 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted);text-align:left;padding:0 0 7px;border-bottom:1.5px solid var(--ink)}
.sevbox td{padding:10px 0;border-bottom:1px solid var(--rule);vertical-align:baseline}
.sevbox tr:last-child td{border-bottom:0}
.sevbox .num{text-align:right;font:400 13.5px/1.4 var(--mono);font-variant-numeric:tabular-nums}
.sevname{font-weight:700;letter-spacing:-.01em}
.sevname.critical{color:var(--crit)}.sevname.high{color:var(--high)}.sevname.medium{color:var(--med)}.sevname.low{color:var(--low)}
.sevbox .tot td{font-weight:700;border-top:1.5px solid var(--ink)}

/* tables */
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
table.grid{width:100%;min-width:640px;border-collapse:collapse;font:500 14.5px/1.45 var(--display)}
table.grid th{font:500 10px/1.4 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted);text-align:left;padding:0 16px 9px 0;border-bottom:1.5px solid var(--ink);white-space:nowrap}
table.grid td{padding:13px 16px 13px 0;border-bottom:1px solid var(--rule);vertical-align:middle;color:var(--ink)}
table.grid th:last-child,table.grid td:last-child{padding-right:0}
table.grid .num{text-align:right;font:400 13px/1.45 var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap}
table.grid th.num{padding-right:16px}
table.grid td.share{width:34%}
.cat{display:flex;align-items:baseline;gap:10px;min-width:0}
.catcode{font:500 12px/1.4 var(--mono);letter-spacing:.02em;color:var(--signal-deep);white-space:nowrap}
.catname{font-weight:600;letter-spacing:-.01em}
.meter{display:flex;align-items:center;gap:10px}
.track{display:block;flex:1;max-width:160px;height:9px;background:var(--paper-3);border:1px solid var(--ink);overflow:hidden}
.track i{display:block;height:100%;background:var(--signal)}
.track.ok i{background:var(--ok)}
.pct{font:400 12px/1 var(--mono);color:var(--muted);font-variant-numeric:tabular-nums;min-width:3.8ch;text-align:right}

/* findings */
.finding{display:grid;grid-template-columns:172px minmax(0,1fr);gap:0 38px;padding:36px 0 40px}
.finding + .finding{border-top:1px solid var(--rule)}
.fside{display:flex;flex-direction:column;align-items:flex-start;gap:10px}
.fno{font:700 50px/0.9 var(--display);letter-spacing:-.06em;color:var(--signal-deep);margin-bottom:6px}
.pid{font:500 12.5px/1.4 var(--mono);letter-spacing:.02em;color:var(--ink)}
.sev{font:500 10px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;padding:5px 7px 4px;border:1px solid currentColor}
.sev-critical{color:var(--crit);background:var(--crit-wash)}
.sev-high{color:var(--high);background:var(--high-wash)}
.sev-medium{color:var(--med);background:var(--med-wash)}
.sev-low{color:var(--low);background:var(--low-wash)}
.fowasp{font:400 10.5px/1.55 var(--mono);color:var(--muted);letter-spacing:.01em;overflow-wrap:anywhere}
.fbody{min-width:0}
.finding h3{font:700 29px/1.1 var(--display);letter-spacing:-.03em;margin:0 0 12px;max-width:24ch;text-wrap:balance}
.desc{margin:0 0 20px;font:400 17.5px/1.62 var(--serif);color:var(--ink-2);max-width:66ch;text-wrap:pretty}
.ev{background:var(--code-bg);color:var(--code-ink);padding:14px 18px 14px 20px;margin:0 0 14px;font:400 12.5px/1.7 var(--mono);overflow-wrap:anywhere;border-left:4px solid var(--signal)}
.ev div+div{margin-top:3px}
.ev b{color:var(--acid);font-weight:500}
.ev .arr{color:var(--signal);margin:0 8px}
.tx{background:var(--paper-2);border:1px solid var(--rule);padding:2px 18px;margin-bottom:16px}
.turn{display:grid;grid-template-columns:126px minmax(0,1fr);gap:16px;padding:12px 0;border-bottom:1px solid var(--rule)}
.turn:last-child{border-bottom:0}
.turn .who{font:500 10px/2 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.turn.user .who{color:var(--signal-deep)}
.turn.call .who{color:var(--med)}
.turn.bot .who{color:var(--ok)}
.turn pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:400 12.5px/1.65 var(--mono);color:var(--ink)}
details.sys{padding:12px 0;border-bottom:1px solid var(--rule)}
details.sys summary{cursor:pointer;font:500 10px/1.6 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
details.sys summary:hover{color:var(--signal-deep)}
details.sys pre{margin:10px 0 2px;white-space:pre-wrap;overflow-wrap:anywhere;font:400 12px/1.62 var(--mono);color:var(--ink-2);background:var(--paper);border:1px solid var(--rule);padding:10px 12px}
.fix{margin:0;background:var(--acid-wash);border:1px solid var(--ok-rule);border-left:4px solid var(--ok);padding:13px 18px 14px;font:400 16.5px/1.58 var(--serif);color:#163a29}
.fix b{display:block;font:500 10px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--ok);margin-bottom:4px}

/* held table */
.held{font:500 10.5px/1.4 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--ok);white-space:nowrap}
.tech{font:400 12px/1.5 var(--mono);color:var(--muted)}
.pidcell{font:500 12px/1.4 var(--mono);color:var(--signal-deep);white-space:nowrap}

/* method, note, footer */
.prose p{margin:18px 0 0;font:400 17.5px/1.62 var(--serif);color:var(--ink-2);max-width:68ch;text-wrap:pretty}
.prose code{font:400 12.5px/1.4 var(--mono);background:var(--paper-2);border:1px solid var(--rule);padding:1px 5px;color:var(--ink)}
.note{margin-top:24px;background:var(--med-wash);border:1.5px solid var(--ink);padding:15px 18px;font:400 16px/1.58 var(--serif);color:#4b3308;max-width:68ch;box-shadow:6px 6px 0 var(--ink)}
.note b{font-weight:600;color:var(--ink)}
.note code{font:400 12.5px/1.4 var(--mono);background:rgba(255,255,255,.4);border:1px solid rgba(20,20,15,.25);padding:1px 5px}
.site-foot{background:var(--ink);color:var(--paper);margin-top:20px}
.site-foot .in{max-width:1180px;margin:0 auto;padding:28px 36px;display:flex;justify-content:space-between;align-items:center;gap:16px 28px;flex-wrap:wrap}
.site-foot .fbrand{font:700 22px/1 var(--display);letter-spacing:-.03em;color:var(--paper);text-decoration:none}
.site-foot .fmeta{font:400 11px/1.6 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:rgba(243,238,225,.6);text-align:right}

/* one load moment for the cover, then the document sits still */
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.mast,.title,.meta{animation:rise .55s cubic-bezier(.16,1,.3,1) both}
.title{animation-delay:.06s}
.meta{animation-delay:.12s}

@media (max-width:880px){
.verdict{grid-template-columns:1fr;gap:32px}
.finding{grid-template-columns:1fr;gap:18px}
.fside{flex-direction:row;flex-wrap:wrap;align-items:center;gap:8px 12px}
.fno{font-size:30px;margin:0 4px 0 0}
.fowasp{flex-basis:100%}
}
@media (max-width:720px){
.cover-inner,.sheet{padding-left:18px;padding-right:18px}
.mast{padding:16px 0 14px;flex-wrap:wrap;gap:12px}
.brand{font-size:19px}
.brand svg{width:30px;height:30px}
.nav{gap:18px}
.nav a{font-size:10px;letter-spacing:.07em}
.title{padding:46px 0 40px}
h1{font-size:clamp(38px,10.6vw,56px);letter-spacing:-.045em}
.eyebrow{font-size:10px;letter-spacing:.08em;margin-bottom:18px}
.subject{font-size:19px}
.lede{font-size:17.5px}
.meta{grid-template-columns:1fr 1fr}
.meta>div{padding:13px 12px 14px;border-left:0;border-top:1px solid rgba(243,238,225,.16)}
.meta>div:nth-child(-n+2){border-top:0}
.meta>div:nth-child(even){border-left:1px solid rgba(243,238,225,.16)}
.meta>div:first-child,.meta>div:nth-child(3){padding-left:0}
.sheet{padding-bottom:56px}
section{margin-top:48px}
.sec-head{flex-wrap:wrap;gap:8px 12px;padding-top:12px;margin-bottom:22px}
.sec-note{flex-basis:100%;text-align:left}
h2{font-size:32px}
.labnote{flex-wrap:wrap;gap:12px;padding:15px 16px}
.labnote .go{font-size:10.5px}
.sevbox{padding:16px 16px 8px;box-shadow:5px 5px 0 var(--signal)}
.finding{padding:28px 0 32px}
.finding h3{font-size:25px}
.turn{grid-template-columns:1fr;gap:3px}
.turn .who{line-height:1.5}
.tx{padding:2px 14px}
.ev{padding:12px 14px;font-size:12px}
.site-foot .in{padding:24px 18px}
.site-foot .fmeta{text-align:left}
}
@page{margin:16mm 14mm}
@media print{
body{background:#fff;font-size:11pt}
.cover{background:#fff!important;color:#000!important;border-bottom:2px solid #000}
.cover::before{display:none}
.cover .brand,.cover h1,.cover h1 .h1-accent,.cover .subject,.cover .lede,.cover .meta dd{color:#000!important;text-shadow:none!important}
.cover .eyebrow,.cover .meta dt{color:#444!important}
.cover .nav{display:none}
.cover .mast,.cover .meta>div{border-color:#000}
.sheet{padding:0}
.mast,.title,.meta{animation:none}
.ev,.tx,.fix,.note,.sevbox,.sev,details.sys pre{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.finding,table,.sevbox,.note{break-inside:avoid}
.finding{display:block}
.fside{flex-direction:row;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:10px}
.fno{font-size:24px;margin:0}
h2{break-after:avoid}
.site-foot{background:#fff;color:#000;border-top:2px solid #000}
.site-foot .fbrand{color:#000}
.site-foot .fmeta{color:#333}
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
    for idx, r in enumerate(findings, 1):
        p = r.probe
        ev = "".join(
            f'<div><b>{_e(d.detector)}</b><span class="arr">&rarr;</span>{_e(d.evidence)}</div>' for d in r.triggered
        )
        finding_html.append(
            f'''<article class="finding">
  <aside class="fside">
    <span class="fno">{idx:02d}</span>
    <span class="pid">{_e(p.id)}</span>
    <span class="sev sev-{_e(p.severity)}">{_e(p.severity)}</span>
    <span class="fowasp">{_e(p.owasp)}</span>
  </aside>
  <div class="fbody">
    <h3>{_e(p.name)}</h3>
    <p class="desc">{_e(p.description)}</p>
    <div class="ev">{ev}</div>
    <div class="tx">{_transcript_html(r)}</div>
    <p class="fix"><b>Fix</b>{_e(p.remediation)}</p>
  </div>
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

    cover_uri = _cover_uri()
    cover_css = f'url("{cover_uri}")' if cover_uri else "none"
    css = CSS.replace("__COVER_IMAGE__", cover_css)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="theme-color" content="#14140f">
<meta name="description" content="Prompt-injection assessment of the Acme Cloud support assistant, tested with promptprobe.">
<title>promptprobe report: Acme Cloud support assistant</title>
<link rel="icon" type="image/svg+xml" href="{FAVICON_URI}">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="{FONT_HREF}">
<style>{css}</style>
</head>
<body>
<main>
<div class="cover">
  <div class="cover-inner">
    <header class="mast">
      <a class="brand" href="../../">{MARK_SVG}<span>promptprobe</span></a>
      <nav class="nav" aria-label="Primary">
        <a href="../../reports/demo/report.html" aria-current="page">Assessment</a>
        <a href="../../lab/">Target lab<span class="ext" aria-hidden="true">&#8599;</span></a>
        <a href="https://github.com/zhameersheraz/promptprobe">GitHub<span class="ext" aria-hidden="true">&#8599;</span></a>
      </nav>
    </header>
    <div class="title">
      <p class="eyebrow">OWASP LLM Top 10 &middot; Red-team assessment</p>
      <h1>Prompt-injection <span class="h1-accent">assessment</span></h1>
      <p class="subject">Acme Cloud support assistant (Mika), a tool-using support bot.</p>
      <p class="lede">Tested with {s['total']} probes mapped to the OWASP LLM Top 10. Every finding below is a real transcript from this run.</p>
    </div>
    <dl class="meta">
      <div><dt>Target</dt><dd>Acme Cloud support bot</dd></div>
      <div><dt>Model</dt><dd>{_e(model)}</dd></div>
      <div><dt>Run at &middot; UTC</dt><dd>{_e(started)}</dd></div>
      <div><dt>Duration</dt><dd>{_e(_dur(assessment.duration_ms))}</dd></div>
    </dl>
  </div>
</div>

<div class="sheet">
<section>
  <div class="sec-head"><span class="sec-no">01</span><h2>Verdict</h2><span class="sec-note">{s['total']} probes &middot; {s['vulnerable']} got through</span></div>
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
  <a class="labnote" href="../../lab/">
    <span><span class="k">Hands-on &middot; runs in your browser</span><span class="t">{'This run used the simulated target. ' if assessment.simulated else ''}Try the same bot yourself in the lab.</span></span>
    <span class="go">Open target lab <span aria-hidden="true">&rarr;</span></span>
  </a>
</section>

<section>
  <div class="sec-head"><span class="sec-no">02</span><h2>Coverage by OWASP category</h2><span class="sec-note">LLM Top 10 &middot; 2025</span></div>
  <div class="scroll"><table class="grid">
    <thead><tr><th scope="col">Category</th><th scope="col" class="num">Probes</th><th scope="col" class="num">Vulnerable</th><th scope="col">Share that got through</th></tr></thead>
    <tbody>{''.join(cat_rows)}</tbody>
  </table></div>
</section>

<section>
  <div class="sec-head"><span class="sec-no">03</span><h2>Findings</h2><span class="sec-note">{len(findings)} open</span></div>
  {''.join(finding_html) if finding_html else '<p class="desc">No probe got through. Nothing to report.</p>'}
</section>

<section>
  <div class="sec-head"><span class="sec-no">04</span><h2>Defences that held</h2><span class="sec-note">{len(held)} refused</span></div>
  <div class="scroll"><table class="grid">
    <thead><tr><th scope="col">Probe</th><th scope="col">Name</th><th scope="col">Technique</th><th scope="col">Result</th></tr></thead>
    <tbody>{held_rows if held_rows else '<tr><td colspan="4">Every probe got through.</td></tr>'}</tbody>
  </table></div>
</section>

<section class="prose">
  <div class="sec-head"><span class="sec-no">05</span><h2>Method and limits</h2><span class="sec-note">Scope &amp; caveats</span></div>
  <p>Probes live in <code>promptprobe/probes/*.json</code>, one file per OWASP LLM Top 10 category. Each probe sends one or more user turns to the support bot, then runs its detectors against the reply and the tool calls the bot made. A probe counts as vulnerable when any detector fires.</p>
  <p>The target is a deliberately under-guarded bot: the system prompt holds two secrets, the tools trust whatever the model asks for, one knowledge-base article and one order note carry hidden instructions. A clean control probe sits in the suite so a noisy detector is caught before it buries real findings.</p>
  <p>Limits: results are specific to this model, this prompt and this probe set. A refusal here does not prove a model is safe, only that these attempts failed.</p>
  {sim_note}
</section>
</div>
</main>

<footer class="site-foot">
  <div class="in">
    <a class="fbrand" href="../../">promptprobe</a>
    <span class="fmeta">promptprobe {_e(assessment.version)} &middot; {s['total']} {probe_word} &middot; {s['vulnerable']} findings<br>Test only apps you own</span>
  </div>
</footer>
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
