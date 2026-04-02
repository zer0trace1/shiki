from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Optional

import requests
import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

app = typer.Typer(
    help="SHIKI - ATT&CK technique lookup CLI",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
VERSION = "0.1.0"

ATTACK_INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"

CACHE_DIR = Path.home() / ".cache" / "shiki"
ATTACK_CACHE_FILE = CACHE_DIR / "enterprise_attack.json"
ATTACK_META_FILE = CACHE_DIR / "enterprise_attack.meta.json"

CACHE_TTL_SECONDS = 60 * 60 * 24  # 24h

DEFAULT_HEADERS = {
    "User-Agent": "SHIKI/0.1",
    "Accept": "application/json",
}

TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def validate_technique_id(value: str) -> str:
    technique_id = value.strip().upper()
    if not TECHNIQUE_PATTERN.match(technique_id):
        raise typer.BadParameter("Introduce una técnica válida, por ejemplo: T1059 o T1059.001")
    return technique_id


def safe_get(url: str, *, params: Optional[dict[str, Any]] = None) -> requests.Response:
    response = requests.get(
        url,
        params=params,
        headers=DEFAULT_HEADERS,
        timeout=30,
    )
    response.raise_for_status()
    return response


def ensure_cache_dir() -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)


def is_cache_fresh(path: Path, ttl_seconds: int = CACHE_TTL_SECONDS) -> bool:
    return path.exists() and (time.time() - path.stat().st_mtime) < ttl_seconds


def find_enterprise_versions(obj: Any) -> Optional[list[dict[str, Any]]]:
    if isinstance(obj, dict):
        if obj.get("name") == "Enterprise ATT&CK" and isinstance(obj.get("versions"), list):
            return obj["versions"]
        for value in obj.values():
            result = find_enterprise_versions(value)
            if result:
                return result
    elif isinstance(obj, list):
        for item in obj:
            result = find_enterprise_versions(item)
            if result:
                return result
    return None


def latest_version_entry(entries: list[dict[str, Any]]) -> dict[str, Any]:
    def sort_key(item: dict[str, Any]) -> tuple[str, str]:
        return (str(item.get("modified", "")), str(item.get("version", "")))

    return sorted(entries, key=sort_key, reverse=True)[0]


def load_attack_dataset() -> tuple[dict[str, Any], dict[str, Any]]:
    ensure_cache_dir()

    if is_cache_fresh(ATTACK_CACHE_FILE) and ATTACK_META_FILE.exists():
        return (
            json.loads(ATTACK_CACHE_FILE.read_text(encoding="utf-8")),
            json.loads(ATTACK_META_FILE.read_text(encoding="utf-8")),
        )

    index_payload = safe_get(ATTACK_INDEX_URL).json()
    versions = find_enterprise_versions(index_payload)
    if not versions:
        raise ValueError("No se pudo localizar la colección Enterprise ATT&CK en el índice.")

    latest = latest_version_entry(versions)
    dataset_url = latest.get("url")
    if not dataset_url:
        raise ValueError("No se pudo obtener la URL del dataset Enterprise ATT&CK.")

    dataset = safe_get(dataset_url).json()

    ATTACK_CACHE_FILE.write_text(json.dumps(dataset), encoding="utf-8")
    ATTACK_META_FILE.write_text(json.dumps(latest), encoding="utf-8")

    return dataset, latest


def extract_external_id(obj: dict[str, Any]) -> Optional[str]:
    for ref in obj.get("external_references", []):
        external_id = ref.get("external_id")
        if external_id and str(external_id).upper().startswith("T"):
            return str(external_id).upper()
    return None


def find_technique(dataset: dict[str, Any], technique_id: str) -> Optional[dict[str, Any]]:
    for obj in dataset.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if extract_external_id(obj) == technique_id:
            return obj
    return None


def humanize_tactic(phase_name: str) -> str:
    return phase_name.replace("-", " ").title()


def extract_tactics(technique: dict[str, Any]) -> list[str]:
    result: list[str] = []
    for phase in technique.get("kill_chain_phases", []):
        if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name"):
            result.append(humanize_tactic(str(phase["phase_name"])))
    return sorted(set(result))


def shorten(text: str, limit: int = 500) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def make_technique_table(
    *,
    technique_id: str,
    attack_version: Optional[str],
    attack_modified: Optional[str],
    technique: dict[str, Any],
) -> Table:
    table = Table(title="SHIKI Technique", box=box.ROUNDED, show_lines=False)
    table.add_column("Campo", style="cyan", no_wrap=True)
    table.add_column("Valor", style="white")

    table.add_row("Technique ID", technique_id)
    table.add_row("Nombre", str(technique.get("name", "-")))
    table.add_row("ATT&CK version", str(attack_version or "-"))
    table.add_row("ATT&CK modified", str(attack_modified or "-"))
    table.add_row("Sub-technique", str(bool(technique.get("x_mitre_is_subtechnique", False))))
    table.add_row("Plataformas", ", ".join(technique.get("x_mitre_platforms", [])) or "-")
    table.add_row("Tácticas", ", ".join(extract_tactics(technique)) or "-")

    return table


def make_description_panel(technique: dict[str, Any]) -> Panel:
    description = technique.get("description") or "No description available."
    return Panel.fit(
        shorten(str(description), 700),
        title="Description",
        border_style="cyan",
    )


@app.command()
def version() -> None:
    """Muestra la versión de SHIKI."""
    console.print(f"[bold cyan]SHIKI[/bold cyan] v{VERSION}")


@app.command()
def technique(
    value: str = typer.Argument(..., help="Técnica ATT&CK, por ejemplo T1059 o T1059.001"),
) -> None:
    """Busca una técnica ATT&CK y muestra su contexto."""
    technique_id = validate_technique_id(value)

    console.print(
        Panel.fit(
            f"[bold white]SHIKI[/bold white] → analizando [cyan]{technique_id}[/cyan]",
            border_style="cyan",
        )
    )

    try:
        attack_dataset, attack_meta = load_attack_dataset()
    except requests.RequestException as exc:
        console.print(f"[red]Error consultando ATT&CK:[/red] {exc}")
        raise typer.Exit(code=1)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    technique_obj = find_technique(attack_dataset, technique_id)
    if not technique_obj:
        console.print(f"[red]No se encontró la técnica {technique_id} en Enterprise ATT&CK.[/red]")
        raise typer.Exit(code=1)

    console.print()
    console.print(
        make_technique_table(
            technique_id=technique_id,
            attack_version=attack_meta.get("version"),
            attack_modified=attack_meta.get("modified"),
            technique=technique_obj,
        )
    )

    console.print()
    console.print(make_description_panel(technique_obj))

    console.print()
    console.print("[dim]Sigma mapping desactivado en v0.1 para mantener SHIKI ligero.[/dim]")


if __name__ == "__main__":
    app()