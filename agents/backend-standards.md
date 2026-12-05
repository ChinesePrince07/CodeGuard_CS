# Padroes de Backend

## Linguagem e estrutura

- Python `>= 3.11`, sempre com `from __future__ import annotations`.
- Type hints em funcoes publicas, metodos e campos de dataclass.
- Imports na ordem: stdlib, terceiros, `codeguard.*`.
- Sem estado global mutavel; o scanner recebe `ScanConfig` explicito.
- Nomes de campos serializados usam `snake_case`.

## Dataclasses

- Models publicos sao `@dataclass` em `codeguard/core/models.py`.
- Campos com colecao usam `field(default_factory=...)` para evitar default
  compartilhado.
- `to_dict()` e a unica forma suportada de serializar models para JSON/HTML.
- `to_dict()` deve ser **estavel**: nao renomeie, remova ou mova chaves sem
  atualizar `agents/schemas/*.json`, `agents/models.md` e o teste de contrato.

## Enums

- `Severity` e `str, Enum`; o valor serializado e sempre `.value`.
- Novos membros exigem atualizar `label_pt`, `rank`, `weight`, `from_str()`,
  schema e testes.
- Aliases de entrada ficam em `from_str()`, nunca no valor do enum.

## Deteccao

- Toda deteccao e deterministica (regex/AST). A IA opcional apenas explica
  achados ja confirmados.
- Regex e AST ficam em `codeguard/core/regex_engine.py` e
  `codeguard/core/ast_engine.py`; nao coloque regra de negocio na UI/CLI.
- Regras sao carregadas de YAML via `codeguard/core/rule_loader.py`.
- Toda regra deve ter caso positivo e negativo em `tests/test_rules.py`.

## Erros e limites

- Falhas por arquivo viram `ScanError` e nao interrompem a analise global.
- Nunca execute o codigo analisado (`exec`, `eval`, subprocess, import).
- Respeite `max_file_size_bytes`, `max_files_count` e
  `max_zip_uncompressed_bytes`.
- Valide caminhos de `.zip` contra Zip Slip antes de extrair.

## Serializacao e relatorios

- JSON, Markdown, HTML e SARIF saem de `codeguard/report/exporter.py`.
- HTML deve escapar todo conteudo vindo do codigo analisado.
- `limitations_notice` deve permanecer presente em `ScanResult.to_dict()`.

## Qualidade

Antes de abrir PR:

```bash
ruff check .
pytest -q
python -m codeguard.cli benchmark
```

O benchmark deve manter 100% de precisao e recall no gabarito.
