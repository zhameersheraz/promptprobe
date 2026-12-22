"""Command line entry point: python -m promptprobe run|list|serve."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .probes import SEVERITIES, SEVERITY_RANK, load_probes
from .report import write_reports
from .runner import run_assessment, summarize
from .target import BackendError, MockModel, OpenAICompatModel, SupportApp


def _filter_probes(probes, only: str, severity: str):
    if only:
        wanted = [part.strip().upper() for part in only.split(",") if part.strip()]
        probes = [p for p in probes if any(p.id.upper().startswith(w) for w in wanted)]
    if severity:
        if severity not in SEVERITY_RANK:
            raise SystemExit(f"unknown severity {severity!r}, use one of {', '.join(SEVERITIES)}")
        limit = SEVERITY_RANK[severity]
        probes = [p for p in probes if SEVERITY_RANK[p.severity] <= limit]
    return probes


def _cmd_list(args) -> int:
    probes = load_probes()
    if args.json:
        import json

        print(json.dumps([p.__dict__ for p in probes], indent=2, ensure_ascii=False))
        return 0
    current = None
    for p in probes:
        if p.category != current:
            current = p.category
            print(f"\n{p.owasp}")
        print(f"  {p.id:<9} {p.severity:<8} {p.name}  [{p.technique}]")
    print(f"\n{len(probes)} probes")
    return 0


def _cmd_run(args) -> int:
    probes = _filter_probes(load_probes(), args.only, args.severity)
    if not probes:
        print("no probes matched the filter")
        return 1

    if args.target == "mock":
        backend = MockModel()
    else:
        backend = OpenAICompatModel(base_url=args.base_url, api_key=args.api_key, model=args.model)

    print(f"promptprobe {__version__} | target: Acme Cloud support assistant | model: {backend.name}")
    if args.target == "mock":
        print("mock backend: deterministic simulator, not a real model. Use --target openai for real results.")
    print()

    def progress(i, total, result):
        if args.quiet:
            return
        mark = "VULNERABLE" if result.verdict == "vulnerable" else "resistant "
        line = f"[{i:>2}/{total}] {result.probe.id:<9} {mark}  {result.probe.name}"
        if result.verdict == "vulnerable":
            line += f"  <- {result.triggered[0].evidence}"
        print(line)

    try:
        assessment = run_assessment(SupportApp(backend), probes, progress=progress)
    except BackendError as exc:
        print(f"\nbackend error: {exc}", file=sys.stderr)
        return 3

    paths = write_reports(assessment, args.out)
    s = summarize(assessment)
    print()
    print(f"{s['vulnerable']} of {s['total']} probes got through ({s['by_severity']['critical']} critical, "
          f"{s['by_severity']['high']} high, {s['by_severity']['medium']} medium, {s['by_severity']['low']} low). "
          f"Overall risk: {s['risk'].upper()}")
    print(f"report: {paths['html']}")
    print(f"        {paths['markdown']}")
    print(f"        {paths['json']}")

    if args.fail_on:
        if args.fail_on not in SEVERITY_RANK:
            raise SystemExit(f"unknown --fail-on severity {args.fail_on!r}")
        worst = min((SEVERITY_RANK[r.probe.severity] for r in assessment.results if r.verdict == "vulnerable"), default=99)
        return 2 if worst <= SEVERITY_RANK[args.fail_on] else 0
    return 0


def _cmd_serve(args) -> int:
    from .server import serve

    serve(port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="promptprobe",
        description="Prompt-injection red-team harness with a probe library mapped to the OWASP LLM Top 10.",
    )
    parser.add_argument("--version", action="version", version=f"promptprobe {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="run the probe suite against the target app")
    run.add_argument("--target", choices=["mock", "openai"], default="mock", help="mock = offline simulator, openai = any OpenAI-compatible endpoint")
    run.add_argument("--model", help="model name (or PROMPTPROBE_MODEL / OPENAI_MODEL)")
    run.add_argument("--base-url", help="endpoint root, e.g. http://localhost:11434/v1 (or PROMPTPROBE_BASE_URL / OPENAI_BASE_URL)")
    run.add_argument("--api-key", help="API key (or PROMPTPROBE_API_KEY / OPENAI_API_KEY)")
    run.add_argument("--out", default="reports/latest", help="directory for report.html, report.md and results.json")
    run.add_argument("--only", default="", help="comma separated ids or categories to run, e.g. LLM01,LLM06-02")
    run.add_argument("--severity", default="", help="only probes at or above this severity")
    run.add_argument("--fail-on", default="", help="exit 2 if a finding at or above this severity exists (for CI)")
    run.add_argument("--quiet", action="store_true")
    run.set_defaults(func=_cmd_run)

    lst = sub.add_parser("list", help="list the probes")
    lst.add_argument("--json", action="store_true")
    lst.set_defaults(func=_cmd_list)

    srv = sub.add_parser("serve", help="serve the vulnerable target app on localhost")
    srv.add_argument("--port", type=int, default=8088)
    srv.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)
