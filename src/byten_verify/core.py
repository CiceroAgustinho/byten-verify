"""Regras BYTEN:PC-001 (mesmidade) e BYTEN:TP-001 (conformidade cronológica).

PC-001 espelha hashCompare.js v1.1.0 (superfície "local" do Verificador de
Admissibilidade) campo a campo: para a mesma entrada, termCode e
rule_classification são idênticos aos do navegador e do servidor. A
conformidade é verificada pelos 420 vetores oficiais em tests/data.

TP-001 aplica as faixas da regra embutida em rules.py, lidas da própria regra
(não reescritas à mão), com aritmética inteira em nanossegundos.
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import hmac
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .rules import PC001_RULE, TP001_DIGEST, TP001_RULE, tp001_bands

CITATION = ["Art. 158-A a 158-F CPP", "ISO/IEC 27037"]
EPISTEMIC = "indiciária (triagem)"

# ---------------------------------------------------------------------------
# Resumos criptográficos
# ---------------------------------------------------------------------------

# Nome exibido (como no hashCompare.js) por comprimento hexadecimal.
ALGORITHM_BY_LENGTH = {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}
WEAK_ALGORITHMS = frozenset({"MD5", "SHA-1"})

# Nome hashlib e nome do vocabulário UCO HashNameVocab para cada algoritmo.
HASHLIB_NAME = {"MD5": "md5", "SHA-1": "sha1", "SHA-224": "sha224", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}
UCO_HASH_NAME = {"MD5": "MD5", "SHA-1": "SHA1", "SHA-224": "SHA224", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512"}
CLI_ALGORITHMS = {v: k for k, v in HASHLIB_NAME.items()}  # "sha256" -> "SHA-256"

CHUNK_SIZE = 1024 * 1024


def hash_stream(stream: BinaryIO, algorithm: str = "SHA-256") -> tuple[str, int]:
    """Resumo em blocos de 1 MiB. Devolve (hex minúsculo, bytes lidos)."""
    h = hashlib.new(HASHLIB_NAME[algorithm])
    size = 0
    while True:
        block = stream.read(CHUNK_SIZE)
        if not block:
            break
        h.update(block)
        size += len(block)
    return h.hexdigest(), size


def hash_file(path: str | Path, algorithm: str = "SHA-256") -> tuple[str, int]:
    with open(path, "rb") as fh:
        return hash_stream(fh, algorithm)


# ---------------------------------------------------------------------------
# PC-001
# ---------------------------------------------------------------------------

# Conjunto de espaços removidos por String.prototype.trim() (ECMA-262:
# WhiteSpace e LineTerminator). str.strip() do Python difere nas pontas
# (remove U+001C a U+001F e U+0085, preserva U+FEFF); usar o conjunto do
# JavaScript mantém o mesmo desfecho do navegador para qualquer entrada.
_JS_TRIM = (
    "\u0009\u000a\u000b\u000c\u000d   "
    "           "
    "    　﻿"
)
_HEX = re.compile(r"[0-9a-f]+")

ERROR_TEXT = {
    "empty": "Informe os dois hashes (por arquivo ou colados).",
    "type": "Os hashes devem ser informados como texto hexadecimal.",
    "hex": "Os hashes devem conter apenas caracteres hexadecimais (0-9, a-f).",
    "length": (
        "O comprimento não corresponde a um resumo criptográfico conhecido "
        "(MD5, SHA-1, SHA-224, SHA-256, SHA-384 ou SHA-512)."
    ),
}


def js_trim(value: str) -> str:
    return value.strip(_JS_TRIM)


def normalize_hash(value: Any) -> tuple[str | None, str | None]:
    """Normalização idêntica à do hashCompare.js. Devolve (valor, código de erro)."""
    if not isinstance(value, str):
        return None, "type"
    v = js_trim(value).lower()
    if v.startswith("0x"):
        v = v[2:]
    if not v:
        return None, "empty"
    # fullmatch, e não match com "$": em Python "$" aceita "\n" final.
    if not _HEX.fullmatch(v):
        return None, "hex"
    if len(v) not in ALGORITHM_BY_LENGTH:
        return None, "length"
    return v, None


def _is_blank(v: Any) -> bool:
    return v is None or (isinstance(v, str) and not js_trim(v))


def evaluate_sameness(acquisition_hash: Any, presentation_hash: Any) -> dict[str, Any]:
    """Veredito PC-001. Em caso de entrada inválida devolve {"error": texto, "error_code": código}."""
    if _is_blank(acquisition_hash) or _is_blank(presentation_hash):
        return {"error": ERROR_TEXT["empty"], "error_code": "empty"}

    na, ea = normalize_hash(acquisition_hash)
    np_, ep = normalize_hash(presentation_hash)
    first = ea or ep
    if first:
        return {"error": ERROR_TEXT[first], "error_code": first}
    assert na is not None and np_ is not None

    a = js_trim(acquisition_hash)
    p = js_trim(presentation_hash)
    alg_a = ALGORITHM_BY_LENGTH[len(na)]
    alg_p = ALGORITHM_BY_LENGTH[len(np_)]

    if alg_a != alg_p:
        return {
            "rule": dict(PC001_RULE),
            "termCode": "BYTEN:RL-002",
            "matched_rule": "pc001-algorithm-mismatch",
            "rule_classification": "algorithm_mismatch",
            "name": "Comparação impossível: algoritmos distintos",
            "classification": "algorithm_mismatch",
            "severity": "média",
            "epistemic_confidence": EPISTEMIC,
            "action": "RECALCULAR OS DOIS HASHES COM O MESMO ALGORITMO (SHA-256)",
            "computed": {
                "match": None,
                "acquisition_hash": a,
                "presentation_hash": p,
                "acquisition_algorithm": alg_a,
                "presentation_algorithm": alg_p,
            },
            "citation": list(CITATION),
        }

    # Comparação em tempo constante sobre os valores normalizados (ASCII).
    match = hmac.compare_digest(na, np_)
    weak = alg_a in WEAK_ALGORITHMS
    if match and weak:
        meta = {
            "name": f"Mesmidade confirmada com ressalva ({alg_a})",
            "severity": "baixa",
            "classification": "chain_intact",
            "action": f"MESMIDADE CONFIRMADA COM RESSALVA: {alg_a} TEM COLISÃO PRÁTICA DEMONSTRADA; RECALCULAR EM SHA-256",
        }
    elif match:
        meta = {
            "name": "Mesmidade confirmada",
            "severity": "baixa",
            "classification": "chain_intact",
            "action": "MESMIDADE CONFIRMADA (indiciário)",
        }
    else:
        meta = {
            "name": "Quebra de cadeia de custódia",
            "severity": "crítica",
            "classification": "chain_break",
            "action": "QUEBRA DE CUSTÓDIA",
        }

    return {
        "rule": dict(PC001_RULE),
        "termCode": "BYTEN:RL-001" if match else "BYTEN:RL-003",
        "matched_rule": "pc001-match" if match else "pc001-mismatch",
        "rule_classification": "sameness_confirmed" if match else "chain_of_custody_break",
        "name": meta["name"],
        "classification": meta["classification"],
        "severity": meta["severity"],
        "epistemic_confidence": EPISTEMIC,
        "action": meta["action"],
        "computed": {
            "match": match,
            "acquisition_hash": a,
            "presentation_hash": p,
            "algorithm": alg_a,
            "weak_algorithm": weak,
        },
        "citation": list(CITATION),
    }


# ---------------------------------------------------------------------------
# TP-001
# ---------------------------------------------------------------------------

class TimestampError(ValueError):
    """Carimbo de tempo recusado (sem fuso, malformado ou fora de faixa)."""


# ISO 8601 / RFC 3339 com fuso obrigatório. Fração de até 9 dígitos (logs em
# nanossegundos são comuns); o fuso pode ser Z, +HH:MM ou +HHMM.
_ISO = re.compile(
    r"(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[Tt ]"
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:[.,](?P<f>\d{1,9}))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:?\d{2})"
)

NS_PER_MS = 1_000_000
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


@dataclass(frozen=True)
class UtcInstant:
    original: str
    epoch_ns: int

    @property
    def iso_utc(self) -> str:
        secs, ns = divmod(self.epoch_ns, 1_000_000_000)
        # Soma a partir da época, e não fromtimestamp(): no Windows este recusa
        # instantes anteriores a 1970.
        dt = _EPOCH + datetime.timedelta(seconds=secs)
        base = f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
        frac = f"{ns:09d}".rstrip("0")
        return f"{base}.{frac}Z" if frac else f"{base}Z"


def parse_utc(value: str) -> UtcInstant:
    """Interpreta um carimbo ISO 8601 com fuso e o normaliza para UTC em nanossegundos."""
    if not isinstance(value, str):
        raise TimestampError("o carimbo de tempo deve ser texto ISO 8601")
    text = value.strip()
    m = _ISO.fullmatch(text)
    if not m:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?", text):
            raise TimestampError(
                f"carimbo sem fuso horário: {value!r}. A TP-001 exige normalização UTC; "
                "informe o sufixo Z ou o deslocamento (por exemplo, -03:00)"
            )
        raise TimestampError(f"carimbo fora do formato ISO 8601 (AAAA-MM-DDTHH:MM:SS[.fração]Z): {value!r}")
    y, mo, d = int(m["y"]), int(m["mo"]), int(m["d"])
    h, mi, s = int(m["h"]), int(m["mi"]), int(m["s"])
    if s == 60:
        raise TimestampError(
            f"segundo intercalar (:60) em {value!r}: representação não suportada; "
            "use o instante :59 e documente o ajuste em --ajuste-ms"
        )
    if not (1 <= mo <= 12) or not (1 <= d <= calendar.monthrange(y, mo)[1]) or h > 23 or mi > 59 or s > 59:
        raise TimestampError(f"data ou hora inexistente: {value!r}")
    tz = m["tz"]
    if tz in ("Z", "z"):
        offset_s = 0
    else:
        sign = -1 if tz[0] == "-" else 1
        digits = tz[1:].replace(":", "")
        oh, om = int(digits[:2]), int(digits[2:])
        if oh > 23 or om > 59:
            raise TimestampError(f"deslocamento de fuso inválido: {tz!r}")
        offset_s = sign * (oh * 3600 + om * 60)
    frac = (m["f"] or "").ljust(9, "0")
    local_s = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    epoch_ns = (local_s - offset_s) * 1_000_000_000 + int(frac or "0")
    return UtcInstant(original=value, epoch_ns=epoch_ns)


def _in_band(drift_ns: int, band: dict[str, Any]) -> bool:
    low, high = band["_low"], band["_high"]
    if low is not None:
        lim = low * NS_PER_MS
        if drift_ns < lim or (drift_ns == lim and not band["_low_inc"]):
            return False
    if high is not None:
        lim = high * NS_PER_MS
        if drift_ns > lim or (drift_ns == lim and not band["_high_inc"]):
            return False
    return True


def _ms(ns: int) -> int | float:
    q, r = divmod(ns, NS_PER_MS)
    return q if r == 0 else ns / NS_PER_MS


def evaluate_temporal(file_timestamp: str, event_timestamp: str, adjustment_ms: int = 0) -> dict[str, Any]:
    """Veredito TP-001: deriva = (arquivo - evento) + ajuste, em milissegundos."""
    if isinstance(adjustment_ms, bool) or not isinstance(adjustment_ms, int):
        raise TimestampError("o ajuste cumulativo deve ser inteiro, em milissegundos")
    f = parse_utc(file_timestamp)
    e = parse_utc(event_timestamp)
    drift_ns = (f.epoch_ns - e.epoch_ns) + adjustment_ms * NS_PER_MS

    matches = [b for b in tp001_bands() if _in_band(drift_ns, b)]
    if len(matches) != 1:  # a partição é verificada nos testes; isto protege contra regra corrompida
        raise RuntimeError(f"regra TP-001 não particiona o eixo: {len(matches)} faixas para {drift_ns} ns")
    band = matches[0]
    fpp = TP001_RULE.get("false_positive_protection", {})
    return {
        "rule": {
            "id": TP001_RULE["rule_id"],
            "version": TP001_RULE["version"],
            "surface": "cli",
            "canonical_sha256": TP001_DIGEST,
        },
        "termCode": band["risk"],
        "matched_rule": band["id"],
        "classification": band["classification"],
        "severity": band["severity"],
        "confidence_interval": list(band["confidence_interval"]),
        "epistemic_confidence": EPISTEMIC,
        "computed": {
            "file_creation_timestamp": f.original,
            "file_creation_utc": f.iso_utc,
            "external_log_timestamp": e.original,
            "external_log_utc": e.iso_utc,
            "cumulative_system_adjustment_ms": adjustment_ms,
            "drift_ms": _ms(drift_ns),
            "expression": TP001_RULE["causalityGraph"]["step_1"]["expression"],
            "band_expression": band["expression"],
        },
        "false_positive_protection": {
            "requires_utc_normalization": "aplicada (carimbos sem fuso são recusados)",
            "sync_tolerance_gate_ms": fpp.get("sync_tolerance_gate_ms"),
            "detectCloudSyncArtifacts": (
                "não avaliado: exige metadados de sincronização em nuvem, que não são insumo "
                "desta regra; o perito deve examiná-los à parte"
            ),
        },
        "citation": ["Art. 158-B CPP", "ISO/IEC 27037:2012"],
    }
