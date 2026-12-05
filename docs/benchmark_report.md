# Relatório Experimental de Qualidade — CodeGuard (Benchmark)

## Consolidado Global

- **Total Verdadeiros Positivos (VP):** 39
- **Total Falsos Positivos (FP):** 0
- **Total Falsos Negativos (FN):** 0
- **Precisão Global:** 100.0%
- **Recall Global:** 100.0%
- **F1-Score Global:** 100.0%
- **Alertas indevidos nas versões seguras:** 0

### Projeto: Mini-Aplicação Express/Node.js Vulnerável

- **Verdadeiros Positivos (VP):** 15
- **Falsos Positivos (FP):** 0
- **Falsos Negativos (FN):** 0
- **Precisão:** 100.0%
- **Recall (Sensibilidade):** 100.0%
- **F1-Score:** 100.0%
- **Alertas na versão corrigida (meta = 0):** 0

| Regra | VP | FP | FN | Precisão | Recall |
| :---- | :-: | :-: | :-: | :------: | :----: |
| CG-001 | 1 | 0 | 0 | 100% | 100% |
| CG-002 | 1 | 0 | 0 | 100% | 100% |
| CG-003 | 1 | 0 | 0 | 100% | 100% |
| CG-004 | 1 | 0 | 0 | 100% | 100% |
| CG-005 | 1 | 0 | 0 | 100% | 100% |
| CG-006 | 1 | 0 | 0 | 100% | 100% |
| CG-007 | 1 | 0 | 0 | 100% | 100% |
| CG-010 | 1 | 0 | 0 | 100% | 100% |
| CG-011 | 1 | 0 | 0 | 100% | 100% |
| CG-012 | 1 | 0 | 0 | 100% | 100% |
| CG-015 | 1 | 0 | 0 | 100% | 100% |
| CG-016 | 1 | 0 | 0 | 100% | 100% |
| CG-017 | 1 | 0 | 0 | 100% | 100% |
| CG-018 | 1 | 0 | 0 | 100% | 100% |
| CG-019 | 1 | 0 | 0 | 100% | 100% |

### Projeto: Mini-Aplicação Flask Vulnerável

- **Verdadeiros Positivos (VP):** 17
- **Falsos Positivos (FP):** 0
- **Falsos Negativos (FN):** 0
- **Precisão:** 100.0%
- **Recall (Sensibilidade):** 100.0%
- **F1-Score:** 100.0%
- **Alertas na versão corrigida (meta = 0):** 0

| Regra | VP | FP | FN | Precisão | Recall |
| :---- | :-: | :-: | :-: | :------: | :----: |
| CG-001 | 1 | 0 | 0 | 100% | 100% |
| CG-003 | 1 | 0 | 0 | 100% | 100% |
| CG-004 | 1 | 0 | 0 | 100% | 100% |
| CG-006 | 1 | 0 | 0 | 100% | 100% |
| CG-007 | 1 | 0 | 0 | 100% | 100% |
| CG-008 | 1 | 0 | 0 | 100% | 100% |
| CG-009 | 1 | 0 | 0 | 100% | 100% |
| CG-011 | 1 | 0 | 0 | 100% | 100% |
| CG-012 | 1 | 0 | 0 | 100% | 100% |
| CG-013 | 1 | 0 | 0 | 100% | 100% |
| CG-014 | 1 | 0 | 0 | 100% | 100% |
| CG-015 | 1 | 0 | 0 | 100% | 100% |
| CG-016 | 1 | 0 | 0 | 100% | 100% |
| CG-018 | 1 | 0 | 0 | 100% | 100% |
| CG-019 | 1 | 0 | 0 | 100% | 100% |
| CG-020 | 1 | 0 | 0 | 100% | 100% |
| CG-021 | 1 | 0 | 0 | 100% | 100% |

### Projeto: Projeto Misto (Python + JS + Dependencias)

- **Verdadeiros Positivos (VP):** 7
- **Falsos Positivos (FP):** 0
- **Falsos Negativos (FN):** 0
- **Precisão:** 100.0%
- **Recall (Sensibilidade):** 100.0%
- **F1-Score:** 100.0%
- **Alertas na versão corrigida (meta = 0):** 0

| Regra | VP | FP | FN | Precisão | Recall |
| :---- | :-: | :-: | :-: | :------: | :----: |
| CG-005 | 1 | 0 | 0 | 100% | 100% |
| CG-007 | 1 | 0 | 0 | 100% | 100% |
| CG-009 | 1 | 0 | 0 | 100% | 100% |
| CG-010 | 1 | 0 | 0 | 100% | 100% |
| CG-017 | 1 | 0 | 0 | 100% | 100% |
| CG-022 | 2 | 0 | 0 | 100% | 100% |

---

## Discussão Técnica e Limitações Reconhecidas (Seções 4 e 7)

1. **Quando podem ocorrer Falsos Positivos (FP):**
   - Chaves fictícias longas em testes automatizados podem acionar `CG-001` ou `CG-002` se tiverem aparência de segredo real. **Mitigação:** diretiva `# codeguard:ignore CG-001`, que suprime o alerta mantendo registro auditável no resumo (`RF-32`, `RF-33`).
   - Rotas públicas com nomes fora das convenções usuais (`login`, `health`, `register`, `public_*`) podem ser sinalizadas por `CG-013`.
2. **Quando podem ocorrer Falsos Negativos (FN):**
   - Fluxos *tainted* distribuídos entre múltiplos arquivos/funções (ex.: SQL montado dinamicamente em um módulo auxiliar e executado em outro) fogem do escopo intencional da ferramenta, pois o CodeGuard não implementa *taint analysis* interprocedural completa.
   - Decoradores customizados de autenticação com nomenclatura própria não listada no `ast_engine.py`.
