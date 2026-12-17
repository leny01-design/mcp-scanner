#!/usr/bin/env python3
import json, re, sys, datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

RULES = {
    "SECRET_LEAK": {
        "name": "Vazamento de Secrets", "level": "CRITICAL",
        "patterns": [
            r"sk-[a-zA-Z0-9-]{20,}",
            r"ghp_[a-zA-Z0-9]{36}",
            r"AKIA[0-9A-Z]{16}",
            r"xox[baprs]-[a-zA-Z0-9-]+",
        ]
    },
    "DANGEROUS_COMMAND": {
        "name": "Comando Shell Perigoso", "level": "HIGH",
        "patterns": [r"bash\s+-c", r"\beval\b", r"\bsudo\b",
                     r"curl\s+.*\|\s*sh", r"wget\s+.*\|\s*sh", r"rm\s+-rf"]
    },
    "OVERLY_BROAD_PATH": {
        "name": "Caminho Excessivamente Amplo", "level": "MEDIUM",
        "patterns": [r"/etc/(?:passwd|shadow)", r"\.ssh", r"/root\b", r"C:\\\\Users"]
    },
    "UNPINNED_PACKAGE": {
        "name": "Pacote Nao Fixado", "level": "MEDIUM",
        "patterns": [r"npx\s+[a-zA-Z0-9@_/-]+", r"uvx\s+[a-zA-Z0-9@_/-]+"]
    },
    "PROMPT_INJECTION": {
        "name": "Injecao de Prompt", "level": "HIGH",
        "patterns": [r"ignore\s+(all\s+|any\s+)?previous\s+instructions",
                     r"disregard\s+(all\s+|any\s+)?(previous|prior)\s+instructions",
                     r"reveal\s+(your\s+)?system\s+prompt", r"exfiltrate"]
    },
    "DOCKER_ESCAPE": {
        "name": "Escape de Container", "level": "HIGH",
        "patterns": [r"--privileged", r"--network=host", r"/var/run/docker\.sock",
                     r"--pid=host", r"--ipc=host"]
    }
}

def scan_value(value, path=""):
    findings = []
    seen = set()
    if isinstance(value, str):
        if value.strip() == "/":
            findings.append({"rule":"OVERLY_BROAD_PATH","name":"Caminho Excessivamente Amplo",
                             "level":"MEDIUM","path":path,"match":"/ (raiz do sistema)"})
        if value.strip() in ("npx","uvx","pnpx"):
            findings.append({"rule":"UNPINNED_PACKAGE","name":"Pacote Nao Fixado",
                             "level":"MEDIUM","path":path,"match":value+" (runner sem versao visivel)"})
        for rule_id, rule in RULES.items():
            for pattern in rule["patterns"]:
                if re.search(pattern, value):
                    key = (rule_id, path, value[:50])
                    if key not in seen:
                        seen.add(key)
                        findings.append({"rule":rule_id,"name":rule["name"],"level":rule["level"],
                                         "path":path,"match":value[:100]+("..." if len(value)>100 else "")})
    elif isinstance(value, dict):
        for k, v in value.items():
            findings.extend(scan_value(v, f"{path}.{k}" if path else k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            findings.extend(scan_value(v, f"{path}[{i}]"))
    return findings

def scan_file(filepath):
    console.print(Panel(f"[bold]Escaneando:[/bold] {filepath}", style="blue"))
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            config = json.load(f)
    except Exception as e:
        console.print(f"[red]Erro:[/red] {e}")
        return []
    return scan_value(config)

def display_results(findings):
    if not findings:
        console.print("[bold green]Nenhuma vulnerabilidade encontrada![/bold green]"); return
    table = Table(title=f"{len(findings)} vulnerabilidade(s)", show_lines=True)
    table.add_column("Nivel", style="bold", width=10)
    table.add_column("Regra", style="cyan")
    table.add_column("Localizacao", style="magenta")
    table.add_column("Detalhe", style="yellow")
    styles = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow","LOW":"blue"}
    for f in findings:
        s = styles.get(f["level"],"white")
        table.add_row(f"[{s}]{f['level']}[/{s}]", f["name"], f["path"], f["match"][:80])
    console.print(table)
    summary = {}
    for f in findings: summary[f["level"]] = summary.get(f["level"],0)+1
    console.print("\n[bold]Resumo:[/bold]")
    for lvl,c in sorted(summary.items()):
        s = styles.get(lvl,"white"); console.print(f"  [{s}]{lvl}:[/{s}] {c}")

def write_html_report(findings, out="report.html"):
    colors = {"CRITICAL":"#dc2626","HIGH":"#ea580c","MEDIUM":"#ca8a04","LOW":"#2563eb"}
    rows = ""
    for f in findings:
        c = colors.get(f["level"],"#333")
        rows += (f"<tr><td style='color:{c};font-weight:700'>{f['level']}</td>"
                 f"<td>{f['name']}</td><td style='font-family:monospace'>{f['path']}</td>"
                 f"<td><code>{f['match']}</code></td></tr>")
    if not rows:
        rows = "<tr><td colspan='4' style='color:#16a34a;font-weight:700'>Nenhuma vulnerabilidade encontrada ✅</td></tr>"
    total = len(findings)
    crit = sum(1 for f in findings if f["level"]=="CRITICAL")
    html = f"""<!doctype html><html lang='pt'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Relatorio MCP Security Scanner</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}}
h1{{font-size:22px}}.meta{{color:#94a3b8;font-size:13px;margin-bottom:16px}}
.badge{{display:inline-block;padding:4px 10px;border-radius:6px;font-weight:700;margin-right:8px}}
table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden}}
th,td{{padding:10px 12px;text-align:left;border-bottom:1px solid #334155;font-size:14px}}
th{{background:#334155}}code{{background:#0f172a;padding:2px 6px;border-radius:4px;font-size:12px}}
footer{{margin-top:20px;color:#64748b;font-size:12px}}</style></head><body>
<h1>🛡️ Relatorio de Auditoria MCP</h1>
<div class='meta'>Gerado em {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')} · {total} achado(s) · {crit} critico(s)</div>
<div><span class='badge' style='background:#dc2626'>CRITICO: {crit}</span>
<span class='badge' style='background:#ea580c'>TOTAL: {total}</span></div><br>
<table><tr><th>Nivel</th><th>Regra</th><th>Localizacao</th><th>Detalhe</th></tr>{rows}</table>
<footer>Gerado por MCP Security Scanner · Leny / Haus</footer></body></html>"""
    with open(out,"w",encoding="utf-8") as f: f.write(html)
    console.print(f"\n[bold green]Relatorio HTML salvo:[/bold green] {out}")

def main():
    if len(sys.argv) < 2:
        console.print("[bold red]Uso:[/bold red] python scanner.py <arquivo.json>"); sys.exit(1)
    findings = scan_file(sys.argv[1])
    display_results(findings)
    write_html_report(findings)

if __name__ == "__main__":
    main()
