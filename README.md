# 🛡️ MCP Security Scanner

Detecta vulnerabilidades em configurações MCP (Model Context Protocol) usadas por **Cursor**, **Claude Code**, **Windsurf** e outras ferramentas de IA.

> 47% das organizações sofreram incidentes de segurança com agentes de IA no último ano. Sua config MCP pode ser uma delas.

## 🚀 Instalação em 30 segundos

```bash
git clone https://github.com/leny01-design/mcp-scanner.git
cd mcp-scanner
pip install rich
python scanner.py sua-config.json
```

## 🔍 O que detecta

| Severidade | Regra | Exemplo |
|---|---|---|
| 🔴 CRITICAL | Vazamento de Secrets | `sk-proj-...`, `ghp_...`, `AKIA...` |
| 🔴 CRITICAL | Injeção de Prompt | "ignore previous instructions" |
| 🔴 HIGH | Comando Shell Perigoso | `curl https://... \| sh` |
| 🔴 HIGH | Escape de Container | `--privileged`, `--network=host` |
| 🟡 MEDIUM | Caminho Excessivamente Amplo | `/`, `/etc/shadow`, `~/.ssh` |
| 🟡 MEDIUM | Pacote Não Fixado | `npx`, `uvx` sem versão |

## 📊 Saída

- Relatório colorido no terminal
- Arquivo `report.html` profissional (pronto pra enviar ao cliente)

## 🧪 Teste rápido

```bash
python scanner.py test_config.json
```

Detecta 11 vulnerabilidades de exemplo. Veja o relatório em `report.html`.

## 🎯 Casos de uso

- Auditoria de configs MCP antes de commitar
- CI/CD: rode em cada PR (GitHub Action em breve)
- Consultoria: gere relatórios profissionais para clientes

## 📬 Contato

Para auditorias profissionais ou contribuições: abra uma Issue ou entre em contato via GitHub.

## 📄 Licença

MIT
