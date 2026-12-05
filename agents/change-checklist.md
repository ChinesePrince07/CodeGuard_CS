# Checklist de Mudanca

Use antes de abrir PR ou commitar.

## Modelos e contrato

- [ ] Alterou `codeguard/core/models.py`? Atualize `agents/models.md`.
- [ ] Atualizou `agents/schemas/rule.schema.json` / `finding.schema.json` /
      `scan-result.schema.json` conforme a mudanca.
- [ ] `pytest tests/test_contract_schemas.py -q` passa.

## Regras

- [ ] Nova regra tem `id`, `name`, `languages`, `severity`, `category`, `cwe`,
      `engine`, `description`, `recommendation`, `bad_example`, `good_example`
      e `references`.
- [ ] Caso positivo e negativo adicionados em `tests/test_rules.py`.
- [ ] Benchmark continua 100% (39 VP, 0 FP, 0 FN).

## Backend

- [ ] Type hints e `from __future__ import annotations`.
- [ ] Nenhum `exec`/`eval`/subprocess sobre o codigo analisado.
- [ ] `to_dict()` continua estavel.
- [ ] Erros por arquivo viram `ScanError`, sem abortar a analise.
- [ ] Limites de tamanho/quantidade/ZIP preservados.

## Qualidade

```bash
ruff check .
pytest -q
python -m codeguard.cli benchmark
```

- [ ] Os tres comandos passam.
- [ ] Nenhum `.env`, chave ou segredo foi commitado.
- [ ] README/AGENTS atualizados se o comportamento publico mudou.

## Commit

- [ ] Mensagem no imperativo (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- [ ] Referencia RF-xx quando aplicavel.
- [ ] Sem arquivos temporarios, `reports_out/`, caches ou `.venv`.
