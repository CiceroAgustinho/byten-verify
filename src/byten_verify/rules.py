"""Regras publicadas embutidas no pacote.

A regra BYTEN:TP-001 v4.1.0 é reproduzida aqui sem alteração, a partir de
https://byten.com.br/ontology/tp001.rules.json. O pacote não consulta a rede:
a regra aplicada é sempre a desta cópia, e o resumo SHA-256 da forma canônica
(chaves ordenadas, sem espaços, UTF-8) é informado em cada veredito para que
o perito possa conferir qual texto de regra produziu o resultado.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

TP001_SOURCE_URL = "https://byten.com.br/ontology/tp001.rules.json"

# Texto da regra conforme publicado. Não editar à mão: qualquer alteração
# muda o resumo canônico e deve corresponder a uma nova versão publicada.
TP001_RULE_JSON = r"""
{
  "@context": "https://byten.com.br/ontology/",
  "rule_id": "BYTEN:TP-001",
  "type": ["TemporalConsistencyRule", "ExecutableForensicRule"],
  "name": "Paradoxo Temporal Causality Engine v4.1",
  "version": "4.1.0",
  "execution": {
    "engine": "CEL",
    "mode": "deterministic"
  },
  "inputs": {
    "file_creation_timestamp": { "type": "datetime", "normalization": "UTC", "required": true },
    "external_log_timestamp": { "type": "datetime", "normalization": "UTC", "required": true },
    "cumulative_system_adjustment_ms": { "type": "int", "default": 0, "description": "NTP or Leap Second offsets" }
  },
  "causalityGraph": {
    "step_1": {
      "operation": "calculate_drift",
      "expression": "((file_creation_timestamp - external_log_timestamp) + cumulative_system_adjustment_ms)"
    }
  },
  "logic": [
    {
      "id": "tp001-r1",
      "expression": "drift_ms < -15000",
      "risk": "BYTEN:RL-003",
      "severity": "CRITICAL",
      "classification": "impossible_causality",
      "confidence_interval": [0.96, 0.99]
    },
    {
      "id": "tp001-r2",
      "expression": "drift_ms >= -15000 && drift_ms < -5000",
      "risk": "BYTEN:RL-003",
      "severity": "HIGH",
      "classification": "hard_paradox",
      "confidence_interval": [0.92, 0.97]
    },
    {
      "id": "tp001-r3",
      "expression": "drift_ms >= -5000 && drift_ms < -300",
      "risk": "BYTEN:RL-002",
      "severity": "MEDIUM",
      "classification": "contextual_anomaly",
      "confidence_interval": [0.55, 0.75]
    },
    {
      "id": "tp001-r3b",
      "expression": "drift_ms >= -300 && drift_ms < 0",
      "risk": "BYTEN:RL-001",
      "severity": "LOW",
      "classification": "within_sync_tolerance",
      "confidence_interval": [0.96, 0.99]
    },
    {
      "id": "tp001-r4",
      "expression": "drift_ms >= 0",
      "risk": "BYTEN:RL-001",
      "severity": "LOW",
      "classification": "normal_chronology",
      "confidence_interval": [0.96, 0.99]
    }
  ],
  "false_positive_protection": {
    "requires_utc_normalization": true,
    "detectCloudSyncArtifacts": true,
    "sync_tolerance_gate_ms": 300
  }
}
"""

TP001_RULE: dict[str, Any] = json.loads(TP001_RULE_JSON)

# Metadados da regra PC-001 (verificação de mesmidade). A lógica está em core.py.
PC001_RULE: dict[str, str] = {"id": "BYTEN:PC-001", "version": "1.1.0", "surface": "cli"}

# Perfil de exportação CASE/UCO documentado em https://byten.com.br/case-uco
CASE_PROFILE: dict[str, str] = {
    "id": "byten-case-pc001",
    "version": "1.0.0",
    "case_version": "1.5.0",
    "uco_version": "1.5.0",
}


def canonical_digest(obj: Any) -> str:
    """SHA-256 da serialização canônica (chaves ordenadas, separadores mínimos)."""
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


TP001_DIGEST = canonical_digest(TP001_RULE)

# Gramática aceita nas expressões da regra: cláusulas "drift_ms OP inteiro"
# unidas por "&&". Qualquer outra construção é recusada, para que a regra nunca
# seja executada como código arbitrário.
_CLAUSE = re.compile(r"^\s*drift_ms\s*(<=|>=|<|>)\s*(-?\d+)\s*$")


def parse_interval(expression: str) -> tuple[int | None, bool, int | None, bool]:
    """Converte a expressão em intervalo (mínimo, inclusivo, máximo, inclusivo) em ms."""
    low: int | None = None
    low_inc = False
    high: int | None = None
    high_inc = False
    for part in expression.split("&&"):
        m = _CLAUSE.match(part)
        if not m:
            raise ValueError(f"expressão fora da gramática suportada: {expression!r}")
        op, value = m.group(1), int(m.group(2))
        if op in (">", ">="):
            if low is not None:
                raise ValueError(f"limite inferior duplicado: {expression!r}")
            low, low_inc = value, op == ">="
        else:
            if high is not None:
                raise ValueError(f"limite superior duplicado: {expression!r}")
            high, high_inc = value, op == "<="
    return low, low_inc, high, high_inc


def tp001_bands() -> list[dict[str, Any]]:
    """Faixas da TP-001 já interpretadas, na ordem publicada."""
    bands = []
    for item in TP001_RULE["logic"]:
        low, low_inc, high, high_inc = parse_interval(item["expression"])
        bands.append({**item, "_low": low, "_low_inc": low_inc, "_high": high, "_high_inc": high_inc})
    return bands
