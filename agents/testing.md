# Testes e Benchmark

## Comandos

```bash
# Suite completa
pytest -q

# Arquivo especifico
pytest tests/test_rules.py -q

# Contrato dos models
pytest tests/test_contract_schemas.py -q

# Benchmark de precisao/recall
python -m codeguard.cli benchmark
```

## Estrutura

| Arquivo | Cobre |
|---|---|
| `tests/test_rules.py` | metadados das 22 regras + caso positivo/negativo de cada uma |
| `tests/test_scanner_and_sec.py` | scanner, limites, Zip Slip, escapes e relatorios |
| `tests/test_contract_schemas.py` | `Rule`, `Finding`, `ScanResult` contra `agents/schemas/*.json` |

## Regra de ouro dos testes

- Toda regra nova precisa de **um caso positivo** (deve disparar) e **um caso
  negativo** (nao deve disparar).
- Nao altere gabaritos para fazer o benchmark passar; corrija a regra.
- Nao relaxe schemas para esconder mudanca de model; atualize o schema e o
  documento `agents/models.md` de forma consciente.

## Benchmark

O comando avalia os projetos em `tests/samples/` contra `ground_truth.json`:

- `flask_app`
- `express_app`
- `mixed_app`

Metricas esperadas:

| Metrica | Valor minimo |
|---|---|
| Verdadeiros positivos (VP) | 39 |
| Falsos positivos (FP) | 0 |
| Falsos negativos (FN) | 0 |
| Precisao | 100% |
| Recall | 100% |
| F1 | 100% |

Qualquer regressao falha o job `lint-test` no CI.

## Contrato de schemas

`tests/test_contract_schemas.py` valida:

- todas as regras reais via `load_rules()` contra `rule.schema.json`;
- um `Finding` e um `ScanResult` completos contra seus schemas;
- a saida de um scan real do scanner contra `scan-result.schema.json`.

Se um teste de contrato falhar, a causa provavel e uma mudanca em
`codeguard/core/models.py` sem atualizar `agents/schemas/`.
