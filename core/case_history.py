"""View saved investigation case history. Author: hassanazeem2."""

from rich.console import Console
from rich.table import Table
from rich import box

from core.case_store import list_cases, load_case


def view_case_history(console: Console):
    console.print("[red]━━━ CASE HISTORY ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/red]")
    console.print()

    cases = list_cases()
    if not cases:
        console.print("[dim red]  No saved cases yet. Run a scan to create one.[/dim red]")
        console.print()
        return

    table = Table(box=box.SIMPLE_HEAVY, border_style="red", header_style="bold red")
    table.add_column("CASE ID", style="red", min_width=22)
    table.add_column("FINDINGS", style="red", width=10)
    table.add_column("UPDATED", style="dim red", min_width=20)

    for case_id in cases[:15]:
        case = load_case(case_id)
        findings = len(case.get("findings", []))
        updated = case.get("updated", "—")[:19].replace("T", " ")
        table.add_row(case_id, str(findings), updated)

    console.print(table)
    console.print()
    console.print(f"[dim red]  Cases stored at ~/.mortis/cases/ · by hassanazeem2[/dim red]")
    console.print()
