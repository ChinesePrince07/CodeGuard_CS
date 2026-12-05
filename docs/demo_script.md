# Roteiro da Demonstração ao Vivo (5 a 7 minutos) — CodeGuard

Este roteiro acompanha exatamente a **Seção 10** do plano de implementação para apresentação à banca/professores.

---

## Passo 1 — Contextualização do Problema (45s)
- **Fala-chave:** *"Pequenas equipes e projetos acadêmicos raramente contam com pipelines SAST complexos. Com isso, falhas clássicas — segredos no código, SQL concatenado, rotas esquecidas sem autenticação e XSS — chegam à produção. O CodeGuard resolve essa triagem inicial com uma ferramenta leve, explicável e 100% baseada em regras legíveis."*

## Passo 2 — Analisar Projeto Vulnerável de Exemplo (1 min)
1. Com a interface aberta (`python -m streamlit run codeguard/ui/app.py`), selecione **"Upload de Arquivo(s) ou Projeto (.zip)"** (ou **"Carregar Exemplo de Demonstração"**).
2. Envie `tests/samples/flask_app/vulnerable/app.py` e clique em **Analisar**.
3. Destaque o **Painel de Resumo**: Score de Risco **100/100 (Crítico)** e distribuição por severidade e categorias OWASP Top 10.

## Passo 3 — Explorar os Achados Principais (1 min 15s)
Mostre na tabela como ambos os motores trabalham juntos:
- **Regex (`CG-001`, `CG-004`, `CG-007`):** `API_KEY` hardcoded, `SELECT` com f-string e `render_template_string` vulnerável a XSS.
- **AST Estrutural (`CG-013`, `CG-014`, `CG-020`):** rota `/usuarios/busca` sem `@login_required`, rota `/faturas/<invoice_id>` com IDOR provável e upload de arquivo sem `secure_filename` / validação de extensão.

## Passo 4 — Abrir um Achado e Mostrar o Caráter Didático (1 min)
1. Expanda o achado `CG-004` ou `CG-013`.
2. Mostre o **trecho com a linha exata destacada (`>>`)**, a explicação clara do risco, a recomendação objetiva, a comparação lado a lado **Exemplo Inseguro vs. Exemplo Seguro** e os links oficiais da **CWE** e **OWASP**.

## Passo 5 — Analisar a Versão Corrigida Gerando Zero Alertas (45s)
1. Envie `tests/samples/flask_app/safe/app.py` (ou selecione *"Python (Flask) — Versão Corrigida (Zero Alertas)"*).
2. Clique em **Analisar**: mostre o **Score 0/100** e a nota de transparência do estado vazio (que informa claramente que a ausência de alertas se refere ao catálogo ativo e não substitui revisão humana).

## Passo 6 — Exportar Relatório Autocontido (30s)
1. Clique em **📄 Exportar Relatório HTML** e abra o arquivo gerado no navegador para demonstrar como um analista ou professor pode anexar o resultado sem precisar do CodeGuard instalado.

## Passo 7 — Extensibilidade: Criar Nova Regra em Menos de 1 Minuto (45s)
1. Crie um arquivo `codeguard/rules/python/cg_023_telnet.yaml` com 10 linhas YAML detectando `import telnetlib`.
2. Recarregue a aba **Catálogo de Regras** na interface: a regra `CG-023` aparece automaticamente sem tocar em nenhuma linha do motor Python.

## Passo 8 — Honestidade Técnica, Métricas e Fechamento (30s)
- Apresente os resultados de `docs/benchmark_report.md` (`python -m codeguard.cli benchmark`).
- Destaque as limitações assumidas conscientemente: ausência de *taint analysis* interprocedural, mitigação de falsos positivos via `# codeguard:ignore` auditável e segurança da própria ferramenta (execução zero e proteção contra *Zip Slip*).
