# Changelog

Todas as mudanças notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.0.0/),
e este projeto adere ao [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [1.0.0] - 2026-12-06
### Adicionado
- Backend completo: scanner, regras (CG-001 a CG-022), CLI, exportadores JSON/HTML/Markdown/SARIF
- Regras híbridas (regex + AST) para Python; regex para JavaScript e configs
- Benchmark automatizado com 3 projetos gabaritados (Flask, Express, Misto) — 100% P/R
- Docker multi-stage (python:3.12-slim, non-root, sem portas HTTP)
- CI/CD: GitHub Actions (lint + test + benchmark quality gate + build/push GHCR)
- Contratos de schemas JSON para Rule/Finding/ScanResult + testes de contrato
- Documentação `agents/` para onboarding de futuros integrantes

### Corrigido
- CG-016: alerta quando falta `httponly` OU `secure` (hybrid + AST)
- CG-004: detecta f-string com aspas triplas e concatenação/ `%` / `.format()` (hybrid + AST)
- CG-006: detecta `shell=True` em múltiplas linhas (hybrid + AST + import aliases)
- CG-009: não alerta `yaml.load(..., Loader=SafeLoader)` (AST + import aliases)
- CG-019: só alerta por identificador sensível, nunca por texto literal (hybrid + AST)
- ZIP: entradas criptografadas/corrompidas não derrubam análise; arquivos grandes não interrompem; pastas excluídas não contam no limite
- Deduplicação por arquivo (não global): arquivos homônimos geram achados distintos
- CLI retorna código 2 para caminho inexistente/ilegível
- Benchmark como quality gate (`--min-precision/--min-recall`)
- UI: campo de pastas excluídas permite reincluir pastas padrão