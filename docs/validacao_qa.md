# Validação de QA — CodeGuard

Registro do que foi validado em cada funcionalidade, requisito e regra, com a evidência e o que ainda falta.

**Versão validada:** `main` no commit `955fd2d`, em Linux com Python 3.12 (2026-12-10).

| Situação | Significado |
|---|---|
| ✅ Passou | Atende ao critério de aceite |
| 🟡 Com ressalva | Funciona, mas há um bug aberto em parte dos casos |
| ❌ Não passou | O critério de aceite não é atendido |
| ⏳ Falta validar | Depende de teste manual ou leitura |

## Resumo

| | ✅ | 🟡 | ❌ | ⏳ |
|---|---|---|---|---|
| Funcionalidades (37) | 32 | 3 | 1 | 1 |
| Requisitos não funcionais (9) | 6 | 1 | 1 | 1 |

## Funcionalidades

| ID | Funcionalidade | Situação | Evidência |
|---|---|---|---|
| RF-01 | Upload de arquivo | 🟡 | `test_ui_flow.py`. Arquivo Python com BOM não é analisado (#19) |
| RF-02 | Colar trecho | 🟡 | `test_ui_flow.py`. Trecho Python com recuo não gera achados (#20, correção no PR #37) |
| RF-03 | Upload de `.zip` | ✅ | `test_ui_flow.py`, `test_scanner_and_sec.py` |
| RF-04 | Detecção de linguagem | ✅ | `test_ui_flow.py`, `test_scanner_and_sec.py` |
| RF-05 | Limites de entrada | ✅ | `test_ui_flow.py`, `test_scanner_and_sec.py` |
| RF-06 | Exemplos prontos | ✅ | `test_ui_flow.py`: todos os exemplos, vulneráveis e corrigidos |
| RF-07 | Regras por padrão de texto | ✅ | `test_corpus_regression.py`, benchmark do CI |
| RF-08 | Regras por estrutura | ✅ | Casos da CG-013 no corpus, benchmark do CI |
| RF-09 | Vários arquivos | ✅ | `test_ui_flow.py`, `test_scanner_and_sec.py` |
| RF-10 | Localização precisa | ✅ | O benchmark do CI exige a linha exata do gabarito |
| RF-11 | Tratamento de erros | ❌ | `.zip` sem o começo do arquivo derruba a análise inteira (#29, correção no PR #37) |
| RF-12 | Cobertura mínima | ✅ | Cada padrão do enunciado tem ao menos uma regra |
| RF-13 | Metadados das regras | ✅ | `test_rules.py`: nenhum campo vazio nas 22 regras |
| RF-14 | Categoria de risco | ✅ | `test_rules.py`, `test_ui_flow.py` |
| RF-15 | Catálogo navegável | ✅ | `test_ui_flow.py`: lista completa e busca |
| RF-16 | Regra nova sem mexer no núcleo | ✅ | `test_loader_new_rule.py`: o exemplo do README funciona |
| RF-17 | Ativar e desativar regras | ✅ | `test_ui_flow.py`, `test_scanner_and_sec.py` |
| RF-18 | Lista de achados | ✅ | `test_ui_flow.py`: a lista é igual ao resultado do motor |
| RF-19 | Detalhe do achado | ✅ | `test_ui_flow.py`: linha destacada, descrição e recomendação |
| RF-20 | Severidade | ✅ | `test_ui_flow.py` |
| RF-21 | Filtros e ordenação | ✅ | `test_ui_flow.py`: os quatro filtros combinados e a ordem por gravidade |
| RF-22 | Resumo da análise | ✅ | `test_ui_flow.py`: os números batem com a lista |
| RF-23 | Estado vazio | ✅ | `test_ui_flow.py`: avisa as limitações e não diz que está tudo certo quando a análise falha |
| RF-24 | Descrição do problema | ⏳ | Presente nas 22 regras. Falta ler e confirmar que um estudante entende |
| RF-25 | Recomendação de correção | ✅ | `test_rules.py`, `test_ui_flow.py` |
| RF-26 | Exemplo inseguro e seguro | ✅ | Nas 22 regras, o inseguro dispara e o seguro não |
| RF-27 | Referências | ✅ | `test_ui_flow.py` |
| RF-28 | Exportar resultado estruturado | ✅ | JSON com todos os achados e metadados; `test_contract_schemas.py` |
| RF-29 | Relatório legível | ✅ | HTML com todos os achados, sem depender de arquivos externos |
| RF-30 | Pontuação de risco | ✅ | Igual ao cálculo documentado no README |
| RF-31 | Linha de comando | ✅ | `test_ui_flow.py`: mesmo resultado da interface |
| RF-32 | Ignorar achado no código | 🟡 | `test_scanner_and_sec.py`. Comentário no formato do React, `{/* codeguard:ignore */}`, não funciona (ainda sem issue) |
| RF-33 | Registro de ignorados | ✅ | `test_ui_flow.py` |
| RF-34 | Severidade mínima | ✅ | `test_ui_flow.py`, `test_scanner_and_sec.py` |
| RF-35 | Excluir pastas e arquivos | ✅ | `test_ui_flow.py`, `test_config_and_ia.py` |
| RF-36 | Explicação assistida | ✅ | `test_ui_flow.py`: desligada por padrão e só explica achados. Testada no modo local, não com a API externa |
| RF-37 | Sugestão de correção assistida | ✅ | `test_ui_flow.py`: mostra o aviso de revisão. Testada no modo local, não com a API externa |

## Requisitos não funcionais

| ID | Requisito | Situação | Evidência |
|---|---|---|---|
| RNF-01 | Simplicidade de uso | ✅ | Escolher o modo, enviar e analisar: 3 passos, sem cadastro |
| RNF-02 | Explicabilidade | ✅ | Todo achado mostra a regra, a descrição e a recomendação |
| RNF-03 | Desempenho | 🟡 | 42 arquivos em 0,5 s. Uma linha JS de 20 KB pode levar 30 s (#17) |
| RNF-04 | Segurança da ferramenta | ❌ | Não executa o código analisado e bloqueia Zip Slip. Os relatórios mostram segredos em texto claro (#22, correção no PR #36) |
| RNF-05 | Privacidade | ✅ | Não grava o código analisado; avisa antes de usar IA externa |
| RNF-06 | Extensibilidade | ✅ | Mesma evidência da RF-16 |
| RNF-07 | Testabilidade | ✅ | As 22 regras têm caso que dispara e caso seguro em cada linguagem |
| RNF-08 | Instalação simples | ⏳ | Funcionou no Linux. Falta testar no Windows |
| RNF-09 | Transparência de limitações | ✅ | Aviso na interface, na linha de comando, no README e nos relatórios HTML, Markdown e JSON |

## Regras

Os casos são os do corpus de testes, e todos passam. As colunas do benchmark cego são da rodada 1, detalhada em [benchmark_cego.md](benchmark_cego.md).

| Regra | Casos que disparam | Casos seguros | Cego: detectadas | Cego: alertas indevidos |
|---|---|---|---|---|
| CG-001 | 41 | 35 | 5 de 6 | 0 |
| CG-002 | 30 | 25 | 5 de 6 | 0 |
| CG-003 | 22 | 12 | 3 de 4 | 0 |
| CG-004 | 47 | 32 | 3 de 6 | 0 |
| CG-005 | 6 | 5 | 4 de 4 | 0 |
| CG-006 | 10 | 8 | 5 de 5 | 0 |
| CG-007 | 12 | 10 | 5 de 8 | 0 |
| CG-008 | 25 | 13 | 3 de 3 | 0 |
| CG-009 | 5 | 4 | 3 de 3 | 0 |
| CG-010 | 24 | 10 | 4 de 4 | 0 |
| CG-011 | 33 | 21 | 3 de 4 | 0 |
| CG-012 | 24 | 11 | 4 de 4 | 0 |
| CG-013 | 4 | 8 | 2 de 3 | 2 |
| CG-014 | 6 | 6 | 3 de 3 | 1 |
| CG-015 | 8 | 11 | 2 de 6 | 3 |
| CG-016 | 21 | 13 | 4 de 4 | 0 |
| CG-017 | 27 | 14 | 4 de 4 | 0 |
| CG-018 | 16 | 9 | 3 de 4 | 0 |
| CG-019 | 15 | 12 | 1 de 4 | 0 |
| CG-020 | 6 | 5 | 2 de 2 | 0 |
| CG-021 | 20 | 9 | 3 de 3 | 0 |
| CG-022 | 13 | 7 | 6 de 7 | 0 |

As regras que mais deixaram passar são a CG-015 (2 de 6), a CG-019 (1 de 4), a CG-004 (3 de 6) e a CG-007 (5 de 8). A CG-004 foi melhorada depois da rodada 1, e o total detectado foi de 77 para 79 de 97.

## Critérios de aceite globais

| Critério | Situação |
|---|---|
| Todas as funcionalidades Must implementadas e demonstráveis | 🟡 RF-01 e RF-02 com ressalva, RF-24 a validar |
| Cada regra ativa tem descrição, recomendação, severidade e categoria | ✅ |
| Cada regra tem teste com caso que dispara e caso que não dispara | ✅ |
| Projeto vulnerável de demonstração gera os achados esperados | ✅ 42 de 42 |
| Versão corrigida do mesmo projeto não gera alertas indevidos | ✅ |
| A ferramenta nunca executa o código analisado | ✅ |
| Limitações declaradas na interface e na documentação | ✅ |

## O que falta para a validação final

- [ ] Corrigir as issues #17, #19, #20, #22 e #29 e o `codeguard:ignore` em React, e validar de novo
- [ ] Testar a instalação no Windows seguindo só o README
- [ ] Ler as descrições das 22 regras (RF-24)
- [ ] Rodar a rodada 2 do benchmark com projetos novos
- [ ] Ensaiar a demonstração
