<<<<<<< HEAD
# 🛡️ CodeGuard — Apoio à Revisão de Código Seguro

> *Um revisor de segurança leve, transparente e extensível, onde cada achado pode ser explicado por uma regra legível.*

O **CodeGuard** analisa arquivos individuais, trechos colados, diretórios ou pacotes `.zip` em **Python**, **JavaScript/Node.js** e manifestos de dependências (`requirements.txt` / `package.json`), identificando padrões inseguros mapeados para o **OWASP Top 10 (2021)** e **CWE**, com descrição clara do problema, comparação entre código inseguro e seguro, e exportação de relatórios.

---

## ⚡ Instalação e Uso em Menos de 5 Minutos

### Pré-requisitos
- **Python 3.11+**

### 1. Instalar dependências

```bash
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

*(Dica: a CLI e a suíte de testes também contam com fallbacks nativos em Python puro caso você queira testar imediatamente sem pacotes externos instalados.)*

### 2. Iniciar a Interface Web (Streamlit)

```powershell
python -m streamlit run codeguard/ui/app.py
```

*(Usar `python -m streamlit` garante a execução no Windows mesmo quando a pasta `Scripts` do usuário não está no `PATH`. Você também pode usar o atalho `python -m codeguard.cli ui`.)*

Na interface você pode:
1. Fazer upload de arquivos (`.py`, `.js`, `.ts`, `requirements.txt`, `package.json`) ou de um projeto `.zip`;
2. Colar diretamente um trecho de código com detecção automática de linguagem;
3. Carregar **exemplos prontos de demonstração** (vulnerável vs. corrigido) com **1 clique**;
4. Filtrar por severidade, categoria OWASP, arquivo ou regra e exportar em **HTML**, **JSON**, **Markdown** ou **SARIF**.

### 3. Usar via Linha de Comando (CLI)

```bash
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

# Executar rodada de benchmark (VP, FP, FN, Precisão e Recall) sobre os projetos com gabarito
python -m codeguard.cli benchmark
```

---

## 🧱 Arquitetura do Projeto

```text
codeguard/
  core/
    models.py         # Contrato de dados: Finding, Rule, Severity, ScanConfig, ScanResult
    rule_loader.py    # Carregamento recursivo e validação estrita das regras YAML
    regex_engine.py   # Motor por expressões regulares + supressão codeguard:ignore
    ast_engine.py     # Motor estrutural por AST para Python (rotas, IDOR, input, exceções, upload)
    scanner.py        # Orquestração, detecção de linguagem, limites e defesas anti-ZipSlip
    ai_assistant.py   # Módulo opcional (desligado por padrão) para explicação didática pós-detecção
  rules/
    common/*.yaml     # Regras compartilhadas Python + JavaScript
    python/*.yaml     # Regras específicas Python (AST e desserialização)
    javascript/       # Diretório para regras exclusivas JS/Node
    config/*.yaml     # Regras para arquivos de manifesto/dependências (CG-022)
  report/
    exporter.py       # Exportadores JSON, HTML, Markdown e SARIF
    metrics.py        # Cálculo de precisão, recall e F1 contra ground_truth.json
    templates/        # Template Jinja2 do relatório HTML
  ui/
    app.py            # Aplicação Web em Streamlit
  cli.py              # Interface de linha de comando
tests/
  samples/            # 3 projetos (Flask, Express, Misto) com versão vulnerável, segura e gabarito
  test_rules.py       # Testes positivo + negativo para cada regra (CG-001 a CG-022)
  test_scanner_and_sec.py # Testes de integração, segurança da ferramenta, CLI e relatórios
docs/
  architecture_and_decisions.md
  benchmark_report.md
  demo_script.md
```

---

## 📚 Catálogo de Regras (`CG-001` a `CG-022`)

| ID | Padrão Inseguro | Linguagens | Motor | OWASP 2021 | CWE | Severidade |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CG-001` | Segredo ou API key hardcoded | Py, JS | Regex | A02 | CWE-798 | Alta |
| `CG-002` | Senha em texto puro / comparação direta | Py, JS | Regex | A02 | CWE-256 | Alta |
| `CG-003` | Hash fraco para senha (MD5 / SHA-1) | Py, JS | Regex | A02 | CWE-328 | Alta |
| `CG-004` | SQL montado por concatenação / interpolação | Py, JS | Regex | A03 | CWE-89 | Crítica |
| `CG-005` | `eval` / `exec` / `new Function` dinâmico | Py, JS | Regex | A03 | CWE-95 | Crítica |
| `CG-006` | Comando de sistema via shell (`os.system`, `shell=True`, `exec`) | Py, JS | Regex | A03 | CWE-78 | Crítica |
| `CG-007` | Renderização vulnerável a XSS (`innerHTML`, `\|safe`, `render_template_string`) | Py, JS | Regex | A03 | CWE-79 | Alta |
| `CG-008` | Modo debug ativo diretamente no código | Py, JS | Regex | A05 | CWE-489 | Média |
| `CG-009` | Desserialização insegura (`pickle.loads`, `yaml.load`) | Py | Regex | A08 | CWE-502 | Alta |
| `CG-010` | Verificação TLS/SSL desabilitada (`verify=False`, `rejectUnauthorized: false`) | Py, JS | Regex | A02 | CWE-295 | Média |
| `CG-011` | Aleatoriedade insegura para tokens (`random`, `Math.random`) | Py, JS | Regex | A02 | CWE-338 | Média |
| `CG-012` | CORS aberto (`*`) | Py, JS | Regex | A05 | CWE-942 | Média |
| `CG-013` | Rota web sem proteção de autenticação | Py | AST | A01 | CWE-306 | Alta |
| `CG-014` | Acesso a objeto por ID sem checar dono (IDOR provável) | Py | AST | A01 | CWE-639 | Média |
| `CG-015` | Uso direto de entrada HTTP sem validação prévia | Py, JS | Híbrido | A03 | CWE-20 | Média |
| `CG-016` | Cookie sem `Secure` ou `HttpOnly` | Py, JS | Regex | A05 | CWE-614 | Média |
| `CG-017` | JWT sem verificação de assinatura ou algoritmo `none` | Py, JS | Regex | A07 | CWE-347 | Alta |
| `CG-018` | Exceção interna ou stack trace exposto ao cliente | Py, JS | Híbrido | A05 | CWE-209 | Baixa |
| `CG-019` | Log de dado sensível (senha, chave, token) | Py, JS | Regex | A09 | CWE-532 | Média |
| `CG-020` | Upload de arquivo sem validação de extensão/nome seguro | Py | AST | A04 | CWE-434 | Média |
| `CG-021` | Proteção CSRF desativada | Py, JS | Regex | A01 | CWE-352 | Média |
| `CG-022` | Dependência sem versão fixada ou vulnerável conhecida | Config | Regex | A06 | CWE-1104 | Baixa |

---

## ➕ Como Adicionar uma Nova Regra em Menos de 1 Minuto

Basta criar um arquivo `.yaml` dentro de `codeguard/rules/` (sem alterar nenhuma linha de código Python):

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
recommendation: Utilize conexões criptografadas via SSH (ex.: biblioteca Paramiko).
bad_example: 'import telnetlib'
good_example: 'import paramiko'
```

---

## 🙈 Supressão Auditável de Falsos Positivos (`codeguard:ignore`)

Para suprimir um falso positivo revisado mantendo rastreabilidade no relatório (contagem de ignorados):

```python
# Ignora apenas a regra CG-001 nesta linha:
API_KEY = "chave_ficticia_ambiente_teste"  # codeguard:ignore CG-001

# Ignora todas as regras nesta linha:
os.system("echo teste_local")  # codeguard:ignore
```

Em JavaScript, use `// codeguard:ignore CG-001`.

---

## 🧮 Regra de Cálculo do Score de Risco (0 a 100)

Cada achado soma pontos conforme sua severidade:
- **Crítica:** 25 pontos
- **Alta:** 15 pontos
- **Média:** 7 pontos
- **Baixa:** 3 pontos

O somatório é limitado ao teto `100` e classificado em: **Baixo** (`0–24`), **Moderado** (`25–49`), **Alto** (`50–74`) ou **Crítico** (`75–100` ou `>= 50` com achado crítico).

---

## 🧪 Executando os Testes Automatizados

```bash
# Com unittest (biblioteca padrão):
python -m unittest discover -s tests -v

# Ou com pytest:
pytest -v
```

---

## ⚠️ Limitações Declaradas e Segurança da Própria Ferramenta

1. **Nunca executa o código analisado:** toda inspeção utiliza apenas leitura textual e `ast.parse`, com proteções contra *Zip Slip* (Path Traversal em `.zip`), limite de tamanho por arquivo (1 MB) e escape HTML completo nos relatórios exportados.
2. **Escopo da análise:** o CodeGuard não realiza análise interprocedural de fluxo de dados (*taint analysis*) nem substitui ferramentas SAST industriais ou revisão humana de arquitetura e regras de negócio.
3. **IA generativa opcional e isolada:** desligada por padrão; quando acionada pelo usuário, atua exclusivamente explicando achados já confirmados pelas regras, nunca decidindo se há vulnerabilidade.
=======
# CodeGuard
 um revisor de segurança leve, transparente e extensível, onde cada achado pode ser explicado por uma regra legível.
>>>>>>> c938a1b98a6147d0102ea15b0c3d7050fa00c510
