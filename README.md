# CodeGuard — Apoio à Revisão de Código Seguro

> Um revisor de segurança leve, transparente e extensível, onde cada achado pode ser explicado por uma regra legível.

[![CI](https://github.com/NathaBarbosa/CodeGuard_CS/actions/workflows/ci.yml/badge.svg)](https://github.com/NathaBarbosa/CodeGuard_CS/actions/workflows/ci.yml)
[![Docker](https://img.shields.io/badge/Docker-ready-0db7c7)](https://github.com/NathaBarbosa/CodeGuard_CS/pkgs/container/codeguard_cs)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE.txt)

O **CodeGuard** analisa arquivos individuais, trechos colados, diretórios ou pacotes `.zip` em **Python**, **JavaScript/Node.js** e manifestos de dependências (`requirements.txt` / `package.json`), identificando padrões inseguros mapeados para o **OWASP Top 10 (2021)** e **CWE**, com descrição clara do problema, comparação entre código inseguro e seguro e exportação de relatórios.

---

## Instalação e Uso em Menos de 5 Minutos

### Pré-requisitos

- **Python 3.11 ou superior** (testado em 3.11 e 3.12)

### 1. Instalar dependências

```
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

Para desenvolvimento (lint, testes de contrato e benchmark):

```
pip install -e ".[dev]"
```

Para o módulo opcional de IA (desligado por padrão):

```
pip install -e ".[ai]"
```

A CLI e a suíte de testes também contam com fallbacks nativos em Python puro para quem quiser testar sem pacotes externos instalados.

### 2. Iniciar a interface web (Streamlit)

```
python -m streamlit run codeguard/ui/app.py
```

Usar `python -m streamlit` garante a execução no Windows mesmo quando a pasta `Scripts` do usuário não está no `PATH`. O atalho `python -m codeguard.cli ui` faz o mesmo.

Na interface é possível:

1. Fazer upload de arquivos (`.py`, `.js`, `.ts`, `requirements.txt`, `package.json`) ou de um projeto `.zip`;
2. Colar diretamente um trecho de código, com detecção automática de linguagem;
3. Carregar exemplos prontos de demonstração (vulnerável vs. corrigido) com 1 clique;
4. Filtrar por severidade, categoria OWASP, arquivo ou regra e exportar em **HTML**, **JSON**, **Markdown** ou **SARIF**.

### 3. Usar via linha de comando (CLI)

```
# Analisar um arquivo, diretório ou pacote .zip
python -m codeguard.cli scan tests/samples/flask_app/vulnerable

# Exportar relatório HTML autocontido
python -m codeguard.cli scan tests/samples/flask_app/vulnerable --format html -o relatorio.html

# Exportar resultado estruturado em JSON
python -m codeguard.cli scan tests/samples/express_app/vulnerable --format json -o resultado.json

# Filtrar severidade mínima e desabilitar regra específica
python -m codeguard.cli scan meu_projeto/ --min-severity high --disable-rule CG-008

# Listar todas as regras carregadas no catálogo
python -m codeguard.cli rules

# Rodar o benchmark (VP, FP, FN, precisão e recall) sobre os projetos com gabarito
python -m codeguard.cli benchmark
```

No relatório de texto, se nenhum arquivo for analisado, o CodeGuard informa
isso e omite o score de risco. Se ocorrerem erros após analisar parte dos
arquivos, o relatório sinaliza que o resultado é parcial.

### 4. Docker (backend)

A imagem Docker empacota apenas o backend/CLI. Ela não expõe portas nem inicia servidor HTTP: o frontend é uma aplicação Python separada e cuida da rede.

```
# Construir a imagem
docker build -t codeguard-backend .

# Listar as 22 regras dentro do container
docker run --rm codeguard-backend python -m codeguard rules

# Analisar um diretório montado como somente leitura
docker run --rm -v "$PWD/tests/samples:/scan:ro" codeguard-backend \
  python -m codeguard scan /scan/flask_app/vulnerable
```

Com Docker Compose:

```
SCAN_DIR=./tests/samples docker compose run --rm codeguard \
  python -m codeguard scan /scan
```

O container roda como usuário não-root (`appuser`). As regras YAML e o template Jinja2 são incluídos no pacote instalado via `pyproject.toml` (`package-data`).

---

## Arquitetura do Projeto

```
codeguard/
  core/
    models.py           # Contrato de dados: Finding, Rule, Severity, ScanConfig, ScanResult
    rule_loader.py      # Carregamento recursivo e validação estrita das regras YAML
    regex_engine.py     # Motor por expressões regulares + supressão codeguard:ignore
    ast_engine.py       # Motor estrutural por AST para Python (rotas, IDOR, input, exceções, upload)
    scanner.py          # Orquestração, detecção de linguagem, limites e defesas anti-ZipSlip
    ai_assistant.py     # Módulo opcional (desligado por padrão) para explicação didática pós-detecção
  rules/
    common/*.yaml       # Regras compartilhadas Python + JavaScript
    python/*.yaml       # Regras específicas Python (AST e desserialização)
    javascript/         # Regras exclusivas JS/Node
    config/*.yaml       # Regras para manifestos de dependências (CG-022)
  report/
    exporter.py         # Exportadores JSON, HTML, Markdown e SARIF
    metrics.py          # Cálculo de precisão, recall e F1 contra ground_truth.json
    templates/          # Template Jinja2 do relatório HTML
  ui/
    app.py              # Aplicação web em Streamlit
  cli.py                # Interface de linha de comando
tests/
  samples/              # 3 projetos (Flask, Express, Misto) com versão vulnerável, segura e gabarito
  blind_benchmark/      # 12 projetos do benchmark cego, fora do CI (ver docs/benchmark_cego.md)
  test_rules.py         # Testes positivo + negativo para cada regra (CG-001 a CG-022)
  test_scanner_and_sec.py  # Testes de integração, segurança da ferramenta, CLI e relatórios
  test_contract_schemas.py # Contrato dos models contra agents/schemas/*.json
auditoria/              # Corpus de regressão e auditoria de exemplo
docs/
  architecture_and_decisions.md
  benchmark_report.md
  benchmark_cego.md
  demo_script.md
agents/                 # Contrato para agentes (models, schemas, padrões, checklist)
AGENTS.md               # Ponto de entrada para agentes
Dockerfile              # Imagem multi-stage do backend (sem portas HTTP)
.github/workflows/      # ci.yml (lint, testes, benchmark, build Docker) e docker.yml (manual e tags v*)
```

---

## Catálogo de Regras (CG-001 a CG-022)

| ID       | Padrão inseguro                                                                | Linguagens | Motor   | OWASP 2021 | CWE      | Severidade |
| -------- | ------------------------------------------------------------------------------ | ---------- | ------- | ---------- | -------- | ---------- |
| `CG-001` | Segredo ou API key hardcoded                                                   | Py, JS     | Híbrido | A02        | CWE-798  | Alta       |
| `CG-002` | Senha em texto puro / comparação direta                                        | Py, JS     | Híbrido | A02        | CWE-256  | Alta       |
| `CG-003` | Hash fraco para senha (MD5 / SHA-1)                                            | Py, JS     | Híbrido | A02        | CWE-328  | Alta       |
| `CG-004` | SQL montado por concatenação / interpolação                                    | Py, JS     | Híbrido | A03        | CWE-89   | Crítica    |
| `CG-005` | `eval` / `exec` / `new Function` dinâmico                                      | Py, JS     | Híbrido | A03        | CWE-95   | Crítica    |
| `CG-006` | Comando de sistema via shell (`os.system`, `shell=True`, `exec`)               | Py, JS     | Híbrido | A03        | CWE-78   | Crítica    |
| `CG-007` | Renderização vulnerável a XSS (`innerHTML`, `\|safe`, `render_template_string`) | Py, JS     | Regex   | A03        | CWE-79   | Alta       |
| `CG-008` | Modo debug ativo diretamente no código                                         | Py, JS     | Híbrido | A05        | CWE-489  | Média      |
| `CG-009` | Desserialização insegura (`pickle.loads`, `yaml.load`)                         | Py         | AST     | A08        | CWE-502  | Alta       |
| `CG-010` | Verificação TLS/SSL desabilitada (`verify=False`, `rejectUnauthorized: false`) | Py, JS     | Híbrido | A02        | CWE-295  | Média      |
| `CG-011` | Aleatoriedade insegura para tokens (`random`, `Math.random`)                   | Py, JS     | Híbrido | A02        | CWE-338  | Média      |
| `CG-012` | CORS aberto (`*`)                                                              | Py, JS     | Híbrido | A05        | CWE-942  | Média      |
| `CG-013` | Rota web sem proteção de autenticação                                          | Py         | AST     | A01        | CWE-306  | Alta       |
| `CG-014` | Acesso a objeto por ID sem checar dono (IDOR provável)                         | Py         | AST     | A01        | CWE-639  | Média      |
| `CG-015` | Uso direto de entrada HTTP sem validação prévia                                | Py, JS     | Híbrido | A03        | CWE-20   | Média      |
| `CG-016` | Cookie sem `Secure` ou `HttpOnly`                                              | Py, JS     | Híbrido | A05        | CWE-614  | Média      |
| `CG-017` | JWT sem verificação de assinatura ou algoritmo `none`                          | Py, JS     | Híbrido | A07        | CWE-347  | Alta       |
| `CG-018` | Exceção interna ou stack trace exposto ao cliente                              | Py, JS     | Híbrido | A05        | CWE-209  | Baixa      |
| `CG-019` | Log de dado sensível (senha, chave, token)                                     | Py, JS     | Híbrido | A09        | CWE-532  | Média      |
| `CG-020` | Upload de arquivo sem validação de extensão/nome seguro                        | Py         | AST     | A04        | CWE-434  | Média      |
| `CG-021` | Proteção CSRF desativada                                                       | Py, JS     | Híbrido | A01        | CWE-352  | Média      |
| `CG-022` | Dependência sem versão fixada ou vulnerável conhecida                          | Config     | Regex   | A06        | CWE-1104 | Baixa      |

---

## Como Adicionar uma Nova Regra em Menos de 1 Minuto

Basta criar um arquivo `.yaml` dentro de `codeguard/rules/`, sem alterar nenhuma linha de código Python:

```yaml
id: CG-023
name: Uso inseguro de protocolo Telnet
languages: [python]
severity: high
category: A02:2021 - Cryptographic Failures
cwe: CWE-319
engine: regex
pattern: '\bimport\s+telnetlib\b'
description: Telnet transmite credenciais e comandos em texto claro na rede.
recommendation: 'Utilize conexões criptografadas via SSH (ex.: biblioteca Paramiko).'
bad_example: 'import telnetlib'
good_example: 'import paramiko'
references:
  - https://cwe.mitre.org/data/definitions/319.html
```

---

## Supressão Auditável de Falsos Positivos (`codeguard:ignore`)

Para suprimir um falso positivo revisado mantendo rastreabilidade no relatório (`ignored_findings`, RF-33):

```python
# 1. Na mesma linha do achado:
API_KEY = "chave_ficticia_ambiente_teste"  # codeguard:ignore CG-001

# 2. Na linha imediatamente acima (quando for somente comentário):
# codeguard:ignore
os.system("echo teste_local")

# 3. Em funções ou rotas com decoradores (Python):
# Pode ir na linha do decorador, na linha imediatamente acima do primeiro decorador ou na linha do def:
@app.route("/health")  # codeguard:ignore CG-013
def health():
    return "ok"
```

---

## Regra de Cálculo do Score de Risco (0 a 100)

Cada achado soma pontos conforme sua severidade:

- **Crítica:** 25 pontos
- **Alta:** 15 pontos
- **Média:** 7 pontos
- **Baixa:** 3 pontos

O somatório é limitado ao teto de 100 e classificado em: **Baixo** (0–24), **Moderado** (25–49), **Alto** (50–74) ou **Crítico** (75–100, ou >= 50 com achado crítico).

---

## Executando os Testes Automatizados

```
# Com unittest (biblioteca padrão):
python -m unittest discover -s tests -v

# Ou com pytest:
pytest -v
```

---

## Limitações Declaradas e Segurança da Própria Ferramenta

1. **Nunca executa o código analisado:** toda inspeção usa apenas leitura textual e `ast.parse`, com proteções contra Zip Slip (Path Traversal em `.zip`), limite de tamanho por arquivo (1 MB) e escape HTML completo nos relatórios exportados.
2. **Escopo da análise:** o CodeGuard não faz análise interprocedural de fluxo de dados (taint analysis) nem substitui ferramentas SAST industriais ou revisão humana de arquitetura e regras de negócio.
3. **IA generativa opcional e isolada:** desligada por padrão; quando acionada pelo usuário, atua exclusivamente explicando achados já confirmados pelas regras, nunca decidindo se há vulnerabilidade.

---

## Integração Contínua e Entrega

O projeto usa GitHub Actions para lint, testes, benchmark e build da imagem Docker.

### Fluxo CI

O workflow `.github/workflows/ci.yml` roda em todo push e pull request para a `main`, em matriz Python **3.11 / 3.12**:

1. **Lint:** `ruff check .` (erros de sintaxe, imports e nomes indefinidos).
2. **Testes:** `pytest -q` (testes unitários, de integração e de contrato).
3. **Benchmark:** `python -m codeguard.cli benchmark --min-precision 1.0 --min-recall 1.0` (quality gate: falha se precisão ou recall caírem, ou se houver alerta nas versões seguras).
4. **Build Docker:** roda em todo push e pull request, depois de lint e testes.
   - Em pull request, a imagem é construída e validada com smoke tests (as regras carregam e os templates estão empacotados), sem login nem push.
   - Em push para a `main`, a imagem é publicada no GitHub Container Registry (GHCR) nas tags `latest` e `<sha do commit>`.

O workflow `.github/workflows/docker.yml` faz build e push manual (`workflow_dispatch`) ou em tags `v*`.

### Proteção da branch `main`

O merge na `main` exige pull request com os checks `lint-test (3.11)`, `lint-test (3.12)` e `build-docker` verdes e a branch atualizada. Assim, uma alteração que quebre os testes ou o build da imagem não entra na `main`.

### Execução local

Para rodar os mesmos comandos do CI antes de abrir um PR:

```
# Lint
ruff check .

# Testes
pytest -q

# Benchmark
python -m codeguard.cli benchmark --min-precision 1.0 --min-recall 1.0

# Build e smoke test da imagem
docker build -t codeguard-backend .
docker run --rm codeguard-backend python -m codeguard rules
```

### Links

- Actions: https://github.com/NathaBarbosa/CodeGuard_CS/actions/workflows/ci.yml
- Imagem: https://github.com/NathaBarbosa/CodeGuard_CS/pkgs/container/codeguard_cs

---

## Critérios de Aceite Globais

- [ ] Todas as funcionalidades Must implementadas e demonstráveis
- [ ] Cada regra ativa tem descrição, recomendação, severidade e categoria
- [ ] Cada regra tem teste com caso que dispara e caso que não dispara
- [ ] Projeto vulnerável de demonstração gera os achados esperados
- [ ] Versão corrigida do mesmo projeto não gera alertas indevidos
- [ ] A ferramenta nunca executa o código analisado
- [ ] Limitações da ferramenta estão declaradas na interface e na documentação

---

## Rastreabilidade com o Enunciado

| Exigência do enunciado                                   | Funcionalidades que atendem                                      |
| -------------------------------------------------------- | ---------------------------------------------------------------- |
| Leitura ou upload de código                              | RF-01, RF-02, RF-03                                              |
| Identificação de padrões inseguros por regras simples    | RF-07, RF-12                                                     |
| Exibição dos achados                                     | RF-18, RF-19, RF-20                                              |
| Descrição do problema                                    | RF-24                                                            |
| Recomendação de correção                                 | RF-25, RF-26                                                     |
| Associar achado a categorias de risco                    | RF-14                                                            |
| Registrar e exibir achados                               | RF-10, RF-18, RF-28                                              |
| Ferramenta simples, explicável, baseada em regras claras | RF-13, RNF-01, RNF-02                                            |
| Mobilizar ao menos duas disciplinas do módulo            | RF-12 e RF-14 (Código Seguro e Web/Móveis), RNF-04 (Secure SDLC) |

---

## Registro de Decisões

| Ponto                          | Decisão                                                                                | Motivo                                                                                                                                    | Data | Quem decidiu |
| ------------------------------ | -------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ---- | ------------ |
| 8.1 Linguagens                 | Python + JavaScript                                                                    | Cobre backend e web, mostra extensibilidade sem duplicar esforço                                                                          |      |              |
| 8.2 Tamanho do catálogo        | 22 regras (CG-001 a CG-022)                                                            | Cobertura integral do OWASP Top 10 mantendo testes positivos/negativos para 100% das regras                                               |      |              |
| 8.3 Regras por texto/estrutura | Híbrido: Regex para padrões gerais + AST para Python estruturais                       | Detecta falhas impossíveis por busca textual simples (rotas sem proteção, IDOR, upload sem sanitização)                                   |      |              |
| 8.4 Interface                  | Interface web como principal + CLI completa                                            | A web facilita uso didático e demonstração visual; a CLI viabiliza automação local, testes e benchmark reprodutível                       |      |              |
| 8.5 Histórico de análises      | Sem persistência de código analisado em banco de dados                                 | Preserva privacidade por padrão e mantém a ferramenta leve e sem necessidade de cadastro                                                  |      |              |
| 8.6 IA generativa              | Módulo opcional, desligado por padrão, restrito à explicação e sugestão revisível      | Respeita o princípio de ferramenta explicável baseada em regras; inclui modo tutor local offline sem envio externo de dados               |      |              |
| 8.7 Severidade                 | Fixa por regra (critical, high, medium, low) com pesos transparentes                   | Previsível, auditável e fácil de justificar tecnicamente durante revisões                                                                 |      |              |
| 8.8 Medição de qualidade       | Benchmark automatizado com 3 projetos vulneráveis + gabarito JSON + versões corrigidas | Permite reportar precisão, recall e F1-Score e comprovar zero alertas nas versões corrigidas                                              |      |              |

---

## Autores

Hellen, Yasmim, Thiago, Yago e Nathã.

---

## Licença

Este projeto está licenciado sob a licença MIT. Veja o arquivo `LICENSE` para mais detalhes.