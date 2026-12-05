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
pelo `ast_engine.py`.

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

- Prefira padroes especificos para reduzir falsos positivos.
- Escape aspas e barras corretamente no YAML.
- Evite `.*` guloso sem necessidade.
- Teste o padrao em Python e JavaScript quando `languages` incluir ambos.
