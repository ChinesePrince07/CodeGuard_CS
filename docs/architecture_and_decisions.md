# Arquitetura, Rastreabilidade e Registro de Decisões — CodeGuard

## 1. Visão Arquitetural

O CodeGuard segue uma arquitetura modular em camadas com separação estrita entre **detecção determinística**, **catálogo declarativo de regras** e **interfaces de apresentação/exportação**:

```mermaid
flowchart LR
    A["Entrada de Código (Arquivo / Trecho / .zip / Pasta)"] --> B["CodeGuardScanner (Validação, Limites, Idioma)"]
    B --> C["RuleLoader (Catálogo YAML CG-001..CG-022)"]
    B --> D["RegexEngine (Padrões + codeguard:ignore)"]
    B --> E["ASTEngine (Estrutura Python: Rotas, IDOR, Upload)"]
    D --> F["ScanResult (Deduplicação, Ordenação, Risk Score)"]
    E --> F
    F --> G["Interface Web (Streamlit)"]
    F --> H["CLI (Terminal)"]
    F --> I["Exportadores (HTML / JSON / Markdown / SARIF)"]
    F -. "Opcional / Sob demanda" .-> J["Assistente Pedagógico IA (Nunca detecta)"]
```

## 2. Conexão com as Disciplinas do Módulo

| Disciplina | Aplicação direta no CodeGuard |
| :--- | :--- |
| **Código Seguro** *(principal)* | Mapeamento OWASP Top 10 / CWE, proteção de segredos e senhas (`CG-001` a `CG-003`), prevenção de injeção (`CG-004` a `CG-006`), desserialização segura (`CG-009`), validação de entrada (`CG-015`, `CG-020`) e Secure SDLC na própria ferramenta (`RNF-04`: ZipSlip defense, limites de upload, não execução de código e escape anti-XSS nos relatórios). |
| **Aplicações Web e Móveis** | Prevenção de XSS (`CG-007`), autenticação e controle de acesso em rotas web (`CG-013`, `CG-014`), segurança de cookies (`CG-016`), verificação de assinatura JWT (`CG-017`) e proteção contra CSRF (`CG-021`). |
| **Redes** *(complementar)* | Validação de certificados TLS/SSL contra ataques Man-in-the-Middle (`CG-010`), restrição de origens em políticas CORS (`CG-012`) e exposição indevida de serviços em modo debug (`CG-008`). |

## 3. Registro Consolidado de Decisões Técnicas (Seções 8, 10 e 13)

| Ponto | Decisão Adotada | Justificativa Técnica |
| :--- | :--- | :--- |
| **8.1 Linguagens suportadas** | Python + JavaScript/Node.js (+ arquivos de manifesto `config`) | Cobre backend e frontend web modernos e demonstra extensibilidade real do catálogo sem comprometer a qualidade das regras. |
| **8.2 Tamanho do catálogo** | 22 regras (`CG-001` a `CG-022`), sendo 12 no núcleo MVP, 9 na versão completa e 1 extra de dependências | Garante cobertura integral do OWASP Top 10 (A01 a A09) mantendo testes unitários positivos e negativos para 100% das regras. |
| **8.3 Texto vs. Estrutura** | Motor híbrido: Regex (Py/JS/Config) + AST nativo (`ast.parse`) para Python | Permite detectar falhas estruturais impossíveis por busca textual simples, como rotas sem decorador de autenticação (`CG-013`), IDOR (`CG-014`) e upload sem sanitização (`CG-020`). Regras `hybrid` rodam apenas AST em Python (regex só em JS); checkers AST também cobrem `CG-004`, `CG-006`, `CG-009`, `CG-016` e `CG-019`. Comentários são mascarados por `source_utils.mask_comments`, e `codeguard:ignore` só vale em comentário real. |
| **8.4 Interface** | Interface Web (Streamlit) como principal + CLI completa | Web facilita uso didático e demonstração visual em sala; CLI viabiliza automação local, testes e benchmark reprodutível. |
| **8.5 Histórico de análises** | Sem persistência de código analisado em banco de dados | Preserva privacidade por padrão (`RNF-05`) e mantém a ferramenta leve e sem necessidade de cadastro (`RNF-01`). |
| **8.6 IA generativa** | Camada opcional, desligada por padrão, restrita à explicação e sugestão revisável | Respeita rigorosamente o princípio de ferramenta explicável baseada em regras; inclui modo tutor local offline sem envio externo de dados. |
| **8.7 Severidade** | Fixa por regra (`critical`, `high`, `medium`, `low`) com pesos transparentes | Previsível, auditável e fácil de justificar tecnicamente durante revisões. |
| **8.8 Medição de qualidade** | Benchmark automatizado com 3 projetos vulneráveis + gabarito JSON + versões corrigidas | Permite reportar Precisão, Recall e F1-Score de forma científica e comprovar zero alertas nas versões corrigidas. |

## 4. Rastreabilidade Completa de Requisitos (RF-01 a RF-37)

- **Módulo A (Entrada):** `RF-01` Upload de arquivos, `RF-02` Colagem de trecho, `RF-03` Upload `.zip`, `RF-04` Detecção de linguagem, `RF-05` Limites de tamanho/quantidade/ZipSlip, `RF-06` Exemplos prontos em 1 clique (`codeguard/core/scanner.py`, `codeguard/ui/app.py`).
- **Módulo B (Análise):** `RF-07` Motor Regex, `RF-08` Motor AST Python, `RF-09` Múltiplos arquivos, `RF-10` Linha/coluna/trecho e contexto, `RF-11` Tolerância a falhas parciais (`SyntaxError`, binários, limites).
- **Módulo C (Catálogo):** `RF-12` Cobertura completa dos padrões, `RF-13` Validação de metadados, `RF-14` Mapeamento OWASP/CWE, `RF-15` Catálogo navegável na UI e CLI, `RF-16` Extensibilidade por YAML puro, `RF-17` Ativar/desativar regras.
- **Módulo D (Exibição):** `RF-18` Tabela de achados, `RF-19` Detalhe com linha destacada (`>>`), `RF-20` Severidade padronizada, `RF-21` Filtros combináveis, `RF-22` Painel de resumo, `RF-23` Estado vazio honesto.
- **Módulo E (Aprendizado):** `RF-24` Descrição clara, `RF-25` Recomendação prática, `RF-26` Exemplo inseguro vs. seguro em todas as 22 regras, `RF-27` Links de referência OWASP/CWE.
- **Módulo F (Relatórios):** `RF-28` Exportação JSON e SARIF, `RF-29` Relatório HTML e Markdown, `RF-30` Score de risco documentado, `RF-31` CLI completa.
- **Módulo G (Falsos Positivos):** `RF-32` Supressão inline `codeguard:ignore`, `RF-33` Contagem e tabela de achados ignorados.
- **Módulo H (Configuração):** `RF-34` Severidade mínima configurável, `RF-35` Exclusão de pastas (`node_modules`, `.venv`, etc.).
- **Módulo I (IA Opcional):** `RF-36` Explicação assistida e `RF-37` Sugestão de correção revisável (`codeguard/core/ai_assistant.py`).
