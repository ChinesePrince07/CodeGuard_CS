# Benchmark Cego — CodeGuard

O benchmark do CI (`tests/samples/`) mede se a ferramenta continua acertando casos que ela já conhece, e por isso dá 100%. Este aqui mede o contrário: como ela se sai em código que não foi usado para ajustar as regras.

São 12 mini-projetos em `tests/blind_benchmark/`, cada um com versão vulnerável, versão corrigida e gabarito. Juntos têm 97 vulnerabilidades e cobrem as 22 regras.

## Como rodar

```bash
python -m codeguard.cli benchmark --samples-dir tests/blind_benchmark --min-precision 0 --min-recall 0
```

O comando termina com código 1 enquanto houver alerta nas versões corrigidas. Isso é esperado, e este benchmark não faz parte do CI.

## Regras do jogo

1. O gabarito é escrito antes de rodar a ferramenta.
2. Se a ferramenta errar, corrige-se a regra, nunca o gabarito. Só se mexe no gabarito se ele estiver comprovadamente errado, com registro neste documento.
3. Ao corrigir uma regra, o objetivo é cobrir o padrão geral, não só a linha que falhou aqui.
4. Depois que as regras forem ajustadas com base nestes projetos, eles deixam de ser cegos. Para medir de novo com honestidade, é preciso criar projetos novos.

## Rodada 1 (2026-12-09, commit `c146772`)

| Métrica | Benchmark do CI | Benchmark cego |
|---|---|---|
| Vulnerabilidades no gabarito | 42 | 97 |
| Verdadeiros positivos (VP) | 42 | 77 |
| Falsos positivos (FP) | 0 | 6 |
| Falsos negativos (FN) | 0 | 20 |
| Precisão | 100% | 92,8% |
| Recall | 100% | 79,4% |
| F1 | 100% | 85,6% |
| Alertas nas versões corrigidas | 0 | 6 |

### Por projeto

| Projeto | VP | FP | FN | Alertas na versão corrigida |
|---|---|---|---|---|
| 01_loja_flask | 4 | 1 | 2 | 1 |
| 02_tarefas_fastapi | 7 | 0 | 1 | 0 |
| 03_blog_django | 7 | 0 | 2 | 0 |
| 04_bot_suporte | 6 | 0 | 1 | 0 |
| 05_portal_escolar | 4 | 5 | 3 | 5 |
| 06_etl_vendas | 8 | 0 | 1 | 0 |
| 07_clinica_express | 5 | 0 | 4 | 0 |
| 08_painel_react | 6 | 0 | 0 | 0 |
| 09_chat_node | 6 | 0 | 2 | 0 |
| 10_backup_node | 8 | 0 | 0 | 0 |
| 11_financeiro_ts | 6 | 0 | 3 | 0 |
| 12_delivery_misto | 10 | 0 | 1 | 0 |

### O que passou sem ser detectado (20)

| Regra | Onde | O que escapou |
|---|---|---|
| CG-001 | 07 `server.js:37` | Chave fixa passada direto para `jwt.sign` |
| CG-002 | 05 `portal.py:22` | Senha gravada no banco sem hash |
| CG-003 | 03 `settings.py:22` | `MD5PasswordHasher` como único hasher do Django |
| CG-004 | 01 `app.py:33` | Filtro SQL acrescentado com `+=` |
| CG-004 | 07 `server.js:22` | SQL concatenado com aspas simples dentro da string (issue #18) |
| CG-004 | 11 `lancamentos.ts:6` | Template literal com SQL em várias linhas (limitação documentada na regra) |
| CG-007 | 03 `views.py:34` | `mark_safe` do Django |
| CG-007 | 09 `server.js:27` | `res.send` com template literal e dado do usuário |
| CG-007 | 12 `app.py:27` | `render_template_string` com concatenação |
| CG-011 | 05 `portal.py:44` | `codigo_recuperacao` gerado com `random` |
| CG-013 | 02 `api.py:55` | `Depends(get_sessao)` contou como autenticação, mas é só a conexão com o banco |
| CG-015 | 01 `app.py:30` | Entrada só testada com `if categoria:` contou como validada |
| CG-015 | 07 `server.js:21` e `:43`, 11 `lancamentos.ts:5` | Entrada guardada em variável ou usada dentro de `path.join` |
| CG-018 | 11 `app.ts:19` | `erro.stack` enviado ao cliente |
| CG-019 | 04 `bot.py:18` | `BOT_TOKEN` gravado no log |
| CG-019 | 05 `portal.py:46` | `codigo_recuperacao` gravado no log |
| CG-019 | 09 `server.js:21` | `token` no log dentro de template literal |
| CG-022 | 06 `requirements.txt:2` | `psycopg2-binary` sem versão |

### Alertas indevidos (6)

Os mesmos 6 aparecem na versão vulnerável e na corrigida.

| Regra | Onde | Por que é indevido |
|---|---|---|
| CG-013 (2x) | 05, `/cadastro` e `/recuperar-senha` | São rotas públicas por natureza |
| CG-014 | 01, alteração de preço | Produto da loja não tem dono |
| CG-015 (3x) | 05, `Schema().load(request.get_json())` | A entrada está sendo validada por um esquema, como a própria regra recomenda |

## Limitações desta medição

- Os projetos foram escritos a partir do catálogo do documento de escopo, com apoio de IA que já tinha lido parte das regras. O gabarito foi fechado antes da execução, mas o teste não é 100% cego.
- São projetos pequenos e didáticos. Os números não representam o desempenho em sistemas reais.
- O cálculo aceita diferença de até 2 linhas entre o achado e o gabarito.
