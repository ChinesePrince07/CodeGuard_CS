"""
Módulo I - Camada opcional de apoio pedagógico por IA generativa (RF-36, RF-37, RNF-05).

REGRA DE OURO:
A IA generativa está DESLIGADA por padrão e NUNCA decide se há ou não vulnerabilidade.
Toda detecção ocorre 100% pelas regras determinísticas do CodeGuard (regex + AST).
Este módulo atua apenas após a detecção, sob solicitação explícita e consentimento do usuário,
para expandir a explicação didática e sugerir um rascunho de refatoração revisável.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from codeguard.core.models import Finding

PRIVACY_NOTICE = (
    "AVISO DE PRIVACIDADE (RNF-05): Ao solicitar explicação via provedor externo de IA, "
    "apenas o trecho do achado selecionado e os metadados da regra serão enviados à API configurada. "
    "Nunca envie segredos reais de produção."
)


@dataclass
class AIAssistanceResponse:
    explanation: str
    suggested_fix: str
    provider_used: str
    disclaimer: str = (
        "Sugestão gerada automaticamente para apoio didático. "
        "Revise e teste qualquer alteração antes de aplicá-la ao seu código (RF-37)."
    )


DEFAULT_MODEL = "gpt-4o-mini"


def resolve_model_name(model: Optional[str] = None) -> str:
    """Modelo efetivo: parâmetro explícito > variável OPENAI_MODEL > padrão ``gpt-4o-mini``."""
    return model or os.environ.get("OPENAI_MODEL") or DEFAULT_MODEL


def generate_ai_assistance(
    finding: Finding,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    allow_external_api: bool = False,
) -> AIAssistanceResponse:
    """
    Gera explicação didática expandida (RF-36) e sugestão de correção (RF-37) para um Finding existente.
    Se allow_external_api=True e houver chave de API, consulta o modelo configurado;
    caso contrário, opera em modo pedagógico local (zero envio externo de dados).
    """
    effective_key = api_key or os.environ.get("OPENAI_API_KEY")
    model = resolve_model_name(model)

    if allow_external_api and effective_key:
        try:
            from openai import OpenAI  # type: ignore[import-not-found]

            client = OpenAI(api_key=effective_key)
            prompt = (
                "Você é um tutor de Código Seguro (AppSec). Um motor determinístico de regras "
                f"detectou o seguinte achado:\n"
                f"- Regra: {finding.rule_id} ({finding.rule_name})\n"
                f"- Categoria: {finding.category} ({finding.cwe})\n"
                f"- Arquivo/Linha: {finding.file_path}:{finding.line}\n"
                f"- Trecho: {finding.snippet}\n"
                f"- Descrição base: {finding.description}\n\n"
                "Responda em Português de forma concisa em duas partes separadas por '---CORRECAO---':\n"
                "Parte 1: Explicação didática do vetor de ataque e impacto.\n"
                "Parte 2: Código corrigido sugerido para substituir o trecho vulnerável."
            )
            completion = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
                max_tokens=500,
            )
            content = completion.choices[0].message.content or ""
            if "---CORRECAO---" in content:
                exp_part, fix_part = content.split("---CORRECAO---", 1)
            else:
                exp_part, fix_part = content, finding.good_example
            return AIAssistanceResponse(
                explanation=exp_part.strip(),
                suggested_fix=fix_part.strip(),
                provider_used=f"LLM Externo ({model})",
            )
        except Exception as exc:
            # Degrada graciosamente para o tutor estruturado local sem quebrar a experiência
            fallback = _build_local_pedagogical_guide(finding)
            fallback.provider_used = f"Modo Local (falha na API externa: {type(exc).__name__})"
            return fallback

    return _build_local_pedagogical_guide(finding)


def _build_local_pedagogical_guide(finding: Finding) -> AIAssistanceResponse:
    """Síntese pedagógica local contextualizada ao achado (funciona offline e sem vazar código)."""
    explanation = (
        f"### Por que a linha {finding.line} foi sinalizada pela regra {finding.rule_id}?\n"
        f"O trecho `{finding.snippet}` apresenta o padrão **{finding.rule_name}**, "
        f"classificado em **{finding.category}** ({finding.cwe}) com severidade **{finding.severity.label_pt}**.\n\n"
        f"**Risco técnico:** {finding.description}\n\n"
        f"**Como atacar/explorar na prática:** Em aplicações reais, esse padrão permite que um agente malicioso "
        f"comprometa a confidencialidade, integridade ou controle de acesso caso entradas externas ou artefatos do "
        f"repositório alcancem esse ponto do código.\n\n"
        f"**Passo a passo de mitigação:** {finding.recommendation}"
    )

    suggested_fix = (
        f"# Antes (padrão detectado em {finding.file_path}:{finding.line}):\n"
        f"{finding.snippet}\n\n"
        f"# Referência segura recomendada ({finding.rule_id}):\n"
        f"{finding.good_example or finding.recommendation}"
    )

    return AIAssistanceResponse(
        explanation=explanation,
        suggested_fix=suggested_fix,
        provider_used="Tutor Estruturado Local (Offline / Privacidade Total)",
    )
