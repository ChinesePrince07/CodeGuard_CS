# CodeGuard - Padrões para Agentes

1. Ordem de leitura

   - AGENTS.md (este arquivo)
   - agents/README.md - índice e regras gerais
   - agents/models.md - contrato dos models (obrigatório ler antes de alterar models)
   - agents/backend-standards.md - padrões de backend (dataclasses, enums, invariantes)
   - agents/rules-authoring.md - como criar/alterar regras YAML
   - agents/testing.md - padrões de teste positivo/negativo
   - agents/security-invariants.md - invariantes de segurança (nunca executar código, ZipSlip, limites)
   - agents/change-checklist.md - checklist de PR/commit

2. Comando obrigatório
   - pytest deve passar em todos os branches (78 testes atuais)
   - ruff check . deve passar (lint)

3. Regra de ouro
   - IA nunca decide se há vulnerabilidade. Toda detecção é 100% determinística por regras.
   - Toda mudança no model (models.py) deve atualizar agents/models.md + agents/schemas/*.json e rodar tests/test_contract_schemas.py
   - Nova regra YAML deve ter teste positivo + negativo em tests/test_rules.py

4. Fluxo de CI
   - pytest no GitHub Actions (matriz 3.11/3.12/3.13)
   - ruff check no GitHub Actions
   - Benchmark no GitHub Actions (deve manter 100% VP/FP/FN)

5. Convenções
   - Type hints obrigatórios (from __future__ import annotations)
   - Enums para severidade (Severity dataclass)
   - to_dict() em models deve ser estável
   - Tags Git seguem RF-xx nos commits quando possível

---

*Dúvidas? Abra uma issue ou consulte a seção 10 do documento de escopo.*
