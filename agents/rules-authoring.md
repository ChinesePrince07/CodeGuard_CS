# Como Escrever Regras YAML

## Localizacao

- Compartilhadas Python/JS: `codeguard/rules/common/`
- Exclusivas de Python: `codeguard/rules/python/`
- Exclusivas de JavaScript: `codeguard/rules/javascript/`
- Dependencias/manifestos: `codeguard/rules/config/`

O nome do arquivo segue `cg_XXX_nome_curto.yaml`.

## Estrutura minima

```yaml
id: CG-023
name: Nome objetivo do problema
languages: [python]
severity: high          # critical | high | medium | low
category: "A03:2021 - Injection"
cwe: CWE-89
engine: regex           # regex | ast | hybrid
description: >
  O que esta errado e por que e perigoso.
recommendation: >
  Como corrigir, preferencialmente com API segura.
bad_example: |
  codigo inseguro
good_example: |
  codigo seguro
pattern: 'regex principal'
patterns:
  - 'regex alternativa'
references:
  - https://owasp.org/...
enabled: true
phase: MVP
```

Para regras AST, troque `pattern` por `ast_check` com o identificador suportado
pelo `ast_engine.py` (`AST_CHECK_REGISTRY`): `hardcoded_secret`,
`plaintext_password`, `insecure_random`, `weak_hash`, `insecure_jwt`, `debug_mode`, `insecure_tls`, 
`open_cors`, `missing_csrf`, `sql_injection`, `dynamic_exec`,
`command_injection`, `unsafe_deserialization`, `unprotected_route`, `idor_route`,
`unvalidated_input`, `insecure_cookie`, `exposed_exception`, `sensitive_log` ou
`unvalidated_upload`.

### Regras `hybrid`: atenção

- Em **Python**, uma regra `hybrid` roda **somente o checker AST**; os `patterns` valem apenas para
  JavaScript. Ao converter uma regra `regex` para `hybrid`, o checker AST precisa cobrir tudo que o
  regex cobria em Python (teste de paridade com todos os casos positivos antigos).
- Checkers AST nunca devem tratar texto em `ast.Constant` (docstrings, literais) como evidência.
- Checagens AST disponíveis: `hardcoded_secret` (CG-001), `plaintext_password` (CG-002),
  `weak_hash` (CG-003), `unprotected_route`, `idor_route`, `unvalidated_input`,
  `exposed_exception`, `unvalidated_upload`, `insecure_cookie` (CG-016), `debug_mode` (CG-008),
  `sql_injection` (CG-004), `dynamic_exec` (CG-005), `command_injection` (CG-006),
  `unsafe_deserialization` (CG-009), `insecure_tls` (CG-010), `insecure_random` (CG-011), `open_cors` (CG-012), `insecure_jwt` (CG-017), `sensitive_log` (CG-019) e `missing_csrf` (CG-021).

### Comentários e supressão

Os motores regex e AST usam `codeguard/core/source_utils.mask_comments`: padrões casam contra o
código com comentários mascarados (colunas preservadas) e `codeguard:ignore` só vale dentro de
comentário real, nunca dentro de string.

## Checklist da regra

1. `id` unico e sequencial (`CG-XXX`).
2. `severity` valida e coerente com o impacto.
3. `category` referencia o OWASP Top 10 (2021).
4. `cwe` no formato `CWE-<numero>`.
5. `description` e `recommendation` nao vazios.
6. `bad_example` dispara a regra; `good_example` nao dispara.
7. `references` com pelo menos uma URL.
8. Caso positivo e negativo em `tests/test_rules.py`.
9. Se a regra participar do gabarito, atualize o `ground_truth.json` do projeto
   de benchmark correspondente.

## Cuidados com regex

- Os padroes sao testados linha a linha. Para casar codigo dividido em varias linhas, comece o
  padrao com `(?s)`: ele passa a ser testado no arquivo inteiro, e o achado aponta para a linha
  em que a ocorrencia comeca.
- Prefira padroes especificos para reduzir falsos positivos.
- Escape aspas e barras corretamente no YAML.
- Evite `.*` guloso sem necessidade.
- Teste o padrao em Python e JavaScript quando `languages` incluir ambos.
