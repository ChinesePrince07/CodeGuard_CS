# Invariantes de Seguranca da Ferramenta

O CodeGuard analisa codigo potencialmente hostil. A ferramenta nunca deve se
tornar o vetor de ataque.

## Nunca executar o codigo analisado

- Proibido `exec`, `eval`, `compile`, `importlib` dinamico, subprocessos ou
  qualquer forma de rodar o codigo alvo.
- Analise Python usa `ast.parse` (somente parse, sem execucao).
- Analise textual usa regex sobre o conteudo lido.

## Entrada de arquivos

- Tamanho maximo por arquivo: `ScanConfig.max_file_size_bytes` (1 MB).
- Maximo de arquivos por analise: `ScanConfig.max_files_count` (200).
- Arquivos binarios sao ignorados e registrados em `skipped_files`.

## Arquivos ZIP

- Bloquear Zip Slip: o caminho extraido deve permanecer dentro do diretorio de
  destino apos `resolve()`.
- Respeitar `max_zip_uncompressed_bytes` (10 MB) contra Zip Bomb.
- Nao seguir links simbolicos para fora da area de extracao.
- Limpar diretorios temporarios ao final.

## Saida e relatorios

- Escapar HTML de snippets, nomes de arquivo e mensagens de erro.
- Nao incluir segredos reais em relatorios; snippets devem ser tratados como
  dados nao confiaveis.
- `limitations_notice` deve sempre informar que a ausencia de achados nao
  garante ausencia de vulnerabilidades.

## IA opcional

- Desligada por padrao; nunca decide se existe vulnerabilidade.
- Recebe apenas achados ja confirmados para gerar explicacao/sugestao.
- Falha da IA nao pode interromper a analise deterministica.
- Chaves ficam em variaveis de ambiente / `.env` (nunca commitadas).

## Dependencias

- Nao adicionar dependencia que execute codigo do projeto analisado.
- Preferir bibliotecas mantidas e com wheel para Python 3.11+.
