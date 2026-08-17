"""MORTIS report export — JSON, Markdown, HTML, SARIF. Author: hassanazeem2."""

import json
from datetime import datetime
from html import escape
from pathlib import Path
from rich.console import Console
from rich.prompt import Prompt

from core.case_store import get_findings, load_case, list_cases
from core.session import get_case_id
from core.version import __version__, __author__, __repo__


def export_menu(config: dict, console: Console):
    findings = get_findings()
    console.print("[red]━━━ EXPORT REPORT ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/red]")
    console.print()
    console.print(f"[dim red]  Case: {get_case_id()} · {len(findings)} finding(s) on record[/dim red]")
    console.print()
    console.print("[red]  [1][/red] [red]Export as JSON[/red]")
    console.print("[red]  [2][/red] [red]Export as Markdown[/red]")
    console.print("[red]  [3][/red] [red]Export as HTML[/red]")
    console.print("[red]  [4][/red] [red]Export as SARIF (GitHub Security)[/red]")
    console.print("[red]  [0][/red] [dim red]Back[/dim red]")
    console.print()

    choice = Prompt.ask("[red]mortis/export[/red]", default="0")
    console.print()

    if choice == "1":
        export_json(findings, console)
    elif choice == "2":
        export_markdown(findings, console)
    elif choice == "3":
        export_html(findings, console)
    elif choice == "4":
        export_sarif(findings, console)


def _export_path(ext: str) -> Path:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Path.home() / f"mortis_report_{get_case_id()}_{timestamp}.{ext}"


def _build_report(findings: list) -> dict:
    case = load_case()
    return {
        "case_id": get_case_id(),
        "generated": datetime.now().isoformat(),
        "tool": f"MORTIS v{__version__} — AWS Credential Forensics Engine",
        "author": __author__,
        "repository": __repo__,
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
        "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
        "key_health": case.get("key_health", {}),
        "autopsies": case.get("autopsies", []),
        "past_cases": list_cases()[:10],
        "findings": findings,
    }


def export_json(findings: list | None, console: Console):
    findings = findings if findings is not None else get_findings()
    path = _export_path("json")
    report = _build_report(findings)

    with open(path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    console.print(f"[red]  ✓ JSON exported:[/red] [bold red]{path}[/bold red]")
    console.print()


def export_markdown(findings: list | None, console: Console):
    findings = findings if findings is not None else get_findings()
    path = _export_path("md")
    report = _build_report(findings)

    lines = [
        "# MORTIS — Forensic Report",
        f"**Case ID:** {report['case_id']}",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}",
        f"**Author:** {__author__}",
        "",
        "## Summary",
        f"- **Total Findings:** {report['total_findings']}",
        f"- **Critical:** {report['critical']}",
        f"- **High:** {report['high']}",
        "",
    ]

    if report["key_health"]:
        lines.append("## Key Health")
        lines.append("")
        for key_id, health in report["key_health"].items():
            lines.append(f"- `{key_id}` — {health.get('status', 'unknown')}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")

    for i, finding in enumerate(findings, 1):
        sev = finding.get("severity", "UNKNOWN")
        lines.append(f"### {i}. {finding.get('type', 'Unknown')} — {sev}")
        for k, v in finding.items():
            if k not in ("type", "severity"):
                lines.append(f"- **{k}:** {v}")
        lines.append("")

    with open(path, "w") as f:
        f.write("\n".join(lines))

    console.print(f"[red]  ✓ Markdown exported:[/red] [bold red]{path}[/bold red]")
    console.print()


def _html(value) -> str:
    return escape(str(value if value is not None else ""))


def _render_autopsies(autopsies: list) -> str:
    sections = []
    for autopsy in autopsies:
        timeline = autopsy.get("timeline") or []
        max_events = max((day.get("events", 0) for day in timeline), default=1) or 1
        timeline_rows = "".join(
            f"""
            <div class="timeline-row">
              <time>{_html(day.get('date', 'Unknown'))}</time>
              <div class="timeline-track">
                <span style="width: {min(100, (day.get('events', 0) / max_events) * 100):.1f}%"></span>
              </div>
              <strong>{_html(day.get('events', 0))}</strong>
              <small>{f"⚠ {_html(day.get('suspicious', 0))}" if day.get('suspicious') else ""}</small>
            </div>"""
            for day in timeline
        )

        service_cards = []
        for service in autopsy.get("blast_radius") or []:
            action_rows = "".join(
                f"""
                <li>
                  <span>{_html(action.get('action', 'Unknown'))}</span>
                  <strong>{_html(action.get('calls', 0))}</strong>
                  <small>{_html(action.get('risk_note', '—'))}</small>
                </li>"""
                for action in service.get("actions") or []
            )
            service_cards.append(f"""
              <article class="service-card">
                <h4>{_html(service.get('service', 'Other'))}<span>{_html(service.get('total_calls', 0))} calls</span></h4>
                <ul>{action_rows}</ul>
              </article>""")

        sources = ", ".join(_html(ip) for ip in autopsy.get("source_ips") or []) or "None recorded"
        sections.append(f"""
        <section class="autopsy">
          <div class="section-heading">
            <div>
              <p class="eyebrow">CloudTrail investigation</p>
              <h2>{_html(autopsy.get('key_id', 'Unknown key'))}</h2>
            </div>
            <span class="recorded">Recorded {_html(autopsy.get('recorded_at', 'Unknown'))}</span>
          </div>
          <div class="autopsy-stats">
            <div><strong>{_html(autopsy.get('total_events', 0))}</strong><span>Total events</span></div>
            <div><strong>{_html(autopsy.get('suspicious_events', 0))}</strong><span>Suspicious</span></div>
            <div><strong>{_html(autopsy.get('active_window_days', '—'))}</strong><span>Active days</span></div>
            <div><strong>{_html(len(autopsy.get('source_ips') or []))}</strong><span>Source IPs</span></div>
          </div>
          <p class="sources"><strong>Observed sources:</strong> {sources}</p>
          <div class="forensic-grid">
            <div class="panel">
              <h3>Activity timeline</h3>
              <p class="hint">Daily CloudTrail volume; warnings mark suspicious activity.</p>
              <div class="timeline">
                {timeline_rows or '<p class="empty">Timeline unavailable for this legacy case record.</p>'}
              </div>
            </div>
            <div class="panel">
              <h3>Blast radius</h3>
              <p class="hint">AWS services and API calls observed for this credential.</p>
              <div class="services">
                {''.join(service_cards) or '<p class="empty">Blast-radius details unavailable for this legacy case record.</p>'}
              </div>
            </div>
          </div>
        </section>""")
    return "".join(sections)


def export_html(findings: list | None, console: Console):
    findings = findings if findings is not None else get_findings()
    path = _export_path("html")
    report = _build_report(findings)

    rows = ""
    for f in findings:
        rows += f"""
        <tr>
          <td>{_html(f.get('type', ''))}</td>
          <td class="sev-{_html(f.get('severity', 'LOW').lower())}">{_html(f.get('severity', ''))}</td>
          <td>{_html(f.get('repo', f.get('bucket', '')))}</td>
          <td>{_html(f.get('file', f.get('key', '')))}</td>
          <td>{_html(f.get('exposure_days', '—'))}</td>
          <td>{_html(f.get('risk_score', '—'))}</td>
        </tr>"""

    autopsies = _render_autopsies(report["autopsies"])
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>MORTIS Report — {_html(report['case_id'])}</title>
  <style>
    :root {{ color-scheme: dark; --red: #ff5656; --muted: #9b9292; --line: #352929; --panel: #171313; }}
    * {{ box-sizing: border-box; }}
    body {{ font-family: Inter, ui-sans-serif, system-ui, sans-serif; background: #0d0b0b; color: #eee8e8; margin: 0; }}
    main {{ width: min(1200px, calc(100% - 2rem)); margin: 0 auto; padding: 3rem 0 5rem; }}
    h1 {{ color: var(--red); margin-bottom: 0.25rem; }}
    h2, h3, h4, p {{ margin-top: 0; }}
    .meta, .hint, .recorded {{ color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border: 1px solid #333; padding: 0.6rem; text-align: left; }}
    th {{ background: #1a0000; color: #ff6666; }}
    tr:nth-child(even) {{ background: #111; }}
    .sev-critical {{ color: #ff4444; font-weight: bold; }}
    .sev-high {{ color: #ff8844; }}
    .stats, .autopsy-stats {{ display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }}
    .stat, .autopsy-stats div {{ background: var(--panel); padding: 1rem 1.5rem; border-left: 3px solid #8b0000; min-width: 130px; }}
    .autopsy {{ margin-top: 3rem; padding-top: 2rem; border-top: 1px solid var(--line); }}
    .section-heading {{ display: flex; justify-content: space-between; gap: 1rem; align-items: end; }}
    .section-heading h2 {{ margin-bottom: 0; overflow-wrap: anywhere; }}
    .eyebrow {{ color: var(--red); text-transform: uppercase; letter-spacing: .12em; font-size: .72rem; font-weight: 700; margin-bottom: .35rem; }}
    .autopsy-stats div {{ display: grid; gap: .25rem; flex: 1; }}
    .autopsy-stats strong {{ color: var(--red); font-size: 1.5rem; }}
    .autopsy-stats span, .sources, .hint {{ color: var(--muted); font-size: .85rem; }}
    .forensic-grid {{ display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, .9fr); gap: 1rem; margin-top: 1.5rem; }}
    .panel {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 1.25rem; }}
    .timeline {{ display: grid; gap: .65rem; margin-top: 1.25rem; }}
    .timeline-row {{ display: grid; grid-template-columns: 6.5rem minmax(80px, 1fr) 2rem 3rem; gap: .65rem; align-items: center; font-size: .78rem; }}
    .timeline-track {{ height: .65rem; border-radius: 1rem; background: #2a2020; overflow: hidden; }}
    .timeline-track span {{ display: block; height: 100%; min-width: 3px; border-radius: inherit; background: linear-gradient(90deg, #7d1515, var(--red)); }}
    .timeline-row small {{ color: #ff9b6b; }}
    .services {{ display: grid; gap: .75rem; margin-top: 1.25rem; }}
    .service-card {{ border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }}
    .service-card h4 {{ display: flex; justify-content: space-between; background: #201616; padding: .75rem; margin: 0; }}
    .service-card h4 span {{ color: var(--muted); font-size: .75rem; font-weight: 500; }}
    .service-card ul {{ list-style: none; padding: 0; margin: 0; }}
    .service-card li {{ display: grid; grid-template-columns: minmax(0, 1fr) 2rem; gap: .5rem; padding: .55rem .75rem; border-top: 1px solid var(--line); font-size: .8rem; }}
    .service-card li small {{ grid-column: 1 / -1; color: var(--muted); }}
    .empty {{ color: var(--muted); font-style: italic; }}
    @media (max-width: 760px) {{
      .forensic-grid {{ grid-template-columns: 1fr; }}
      .section-heading {{ align-items: start; flex-direction: column; }}
      .timeline-row {{ grid-template-columns: 5.5rem minmax(60px, 1fr) 2rem; }}
      .timeline-row small {{ grid-column: 2 / -1; }}
    }}
  </style>
</head>
<body>
<main>
  <h1>MORTIS Forensic Report</h1>
  <p class="meta">Case {_html(report['case_id'])} · {_html(report['generated'][:19])} UTC · {_html(__author__)} · v{_html(__version__)}</p>
  <div class="stats">
    <div class="stat"><strong>{report['total_findings']}</strong><br>Findings</div>
    <div class="stat"><strong>{report['critical']}</strong><br>Critical</div>
    <div class="stat"><strong>{report['high']}</strong><br>High</div>
  </div>
  <table>
    <thead><tr><th>Type</th><th>Severity</th><th>Source</th><th>Location</th><th>Exposed (days)</th><th>Risk</th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="6">No findings recorded</td></tr>'}</tbody>
  </table>
  {autopsies}
</main>
</body>
</html>"""

    with open(path, "w") as f:
        f.write(html)

    console.print(f"[red]  ✓ HTML exported:[/red] [bold red]{path}[/bold red]")
    console.print()


def export_sarif(findings: list | None, console: Console):
    findings = findings if findings is not None else get_findings()
    path = _export_path("sarif.json")

    results = []
    for i, f in enumerate(findings):
        level = "error" if f.get("severity") == "CRITICAL" else "warning"
        location = f.get("file") or f.get("key") or "unknown"
        results.append({
            "ruleId": f.get("type", "secret").replace(" ", "_").upper(),
            "level": level,
            "message": {"text": f"{f.get('type')} detected in {location}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": location},
                    "region": {"startLine": f.get("line", 1)},
                }
            }],
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "MORTIS",
                    "version": __version__,
                    "informationUri": __repo__,
                }
            },
            "results": results,
        }],
    }

    with open(path, "w") as f:
        json.dump(sarif, f, indent=2)

    console.print(f"[red]  ✓ SARIF exported:[/red] [bold red]{path}[/bold red]")
    console.print()
