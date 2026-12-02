# Regras específicas para JavaScript / Node.js

As regras compartilhadas entre Python e JavaScript (`languages: [python, javascript]`) residem em `../common/`.
Para adicionar uma nova regra exclusiva para JavaScript sem alterar o núcleo do CodeGuard (RF-16), basta criar um arquivo `.yaml` neste diretório seguindo o contrato:

```yaml
id: CG-023
name: Exemplo de regra exclusiva JS
languages: [javascript]
severity: medium
category: A03:2021 - Injection
cwe: CWE-1321
engine: regex
pattern: '__proto__'
description: Manipulação direta de __proto__ pode causar Prototype Pollution.
recommendation: Utilize Object.create(null) ou Map e valide chaves recebidas em JSON.
bad_example: 'target[key] = source[key] // key == "__proto__"'
good_example: 'if (key !== "__proto__" && key !== "constructor") { target[key] = source[key]; }'
```
