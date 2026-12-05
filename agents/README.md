# agents/ — Padroes para Agentes

Ponto de entrada: [`../AGENTS.md`](../AGENTS.md).

## Indice

- [`models.md`](models.md) — contrato de `Severity`, `Rule`, `Finding`,
  `IgnoredFinding`, `ScanError`, `ScanConfig` e `ScanResult`; estrutura de
  `to_dict()` e score de risco.
- [`backend-standards.md`](backend-standards.md) — dataclasses, enums,
  serializacao, erros e limites.
- [`rules-authoring.md`](rules-authoring.md) — como criar/alterar regras YAML.
- [`testing.md`](testing.md) — testes positivos/negativos, contrato de schemas e
  benchmark.
- [`security-invariants.md`](security-invariants.md) — nunca executar codigo,
  Zip Slip, limites e IA opcional.
- [`change-checklist.md`](change-checklist.md) — checklist de PR/commit.
- [`schemas/`](schemas/) — JSON Schemas de `Rule`, `Finding` e `ScanResult`.

## Regra de ouro

A deteccao e 100% deterministica. A IA opcional nunca decide se existe
vulnerabilidade; apenas explica achados ja confirmados pelas regras.

## Mudanca de model

1. Altere `codeguard/core/models.py`.
2. Atualize `agents/models.md`.
3. Atualize `agents/schemas/*.json`.
4. Rode `pytest tests/test_contract_schemas.py -q`.
5. Rode a suite completa e o benchmark.
