"""Conferência de dígitos verificadores de documentos de pagamento e fiscais.

Escopo: integridade sintática da numeração (módulos 10 e 11). Um DV válido
mostra apenas que a sequência não sofreu erro de digitação ou alteração
isolada de um caractere; não atesta que o boleto foi emitido pelo banco
indicado nem que a NF-e existe ou está autorizada. A existência e a situação
da NF-e são conferidas na consulta pública da SEFAZ; a autenticidade de um
boleto, junto à instituição emissora.

Tipos suportados:
  * linha digitável de boleto de cobrança bancária (47 dígitos);
  * linha digitável de arrecadação/convênio (48 dígitos, inicia com 8);
  * código de barras de boleto (44 dígitos);
  * chave de acesso de DF-e no leiaute da NF-e (44 caracteres; desde a
    NT Conjunta 2025.001 as posições 7 a 18 podem conter letras, quando o
    emitente tem CNPJ alfanumérico).
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

UF_CODES = {
    "11": "RO", "12": "AC", "13": "AM", "14": "RR", "15": "PA", "16": "AP", "17": "TO",
    "21": "MA", "22": "PI", "23": "CE", "24": "RN", "25": "PB", "26": "PE", "27": "AL", "28": "SE", "29": "BA",
    "31": "MG", "32": "ES", "33": "RJ", "35": "SP",
    "41": "PR", "42": "SC", "43": "RS",
    "50": "MS", "51": "MT", "52": "GO", "53": "DF",
}
MODELOS = {"55": "NF-e", "65": "NFC-e", "57": "CT-e", "67": "CT-e OS", "58": "MDF-e", "62": "NFCom", "66": "NF3e"}

ARRECADACAO_SEGMENTOS = {
    "1": "Prefeituras", "2": "Saneamento", "3": "Energia elétrica e gás", "4": "Telecomunicações",
    "5": "Órgãos governamentais", "6": "Carnês e assemelhados", "7": "Multas de trânsito", "9": "Uso exclusivo do banco",
}

# Fator de vencimento: base 07/10/1997; ao atingir 9999 (21/02/2025) o
# fator volta a 1000 em 22/02/2025 (regra FEBRABAN).
_BASE_CICLO_1 = dt.date(1997, 10, 7)
_BASE_CICLO_2 = dt.date(2025, 2, 22)


# ---------------------------------------------------------------------------
# Módulos
# ---------------------------------------------------------------------------

def _value(ch: str) -> int:
    """Valor do caractere no cálculo: código ASCII menos 48 (0-9 -> 0-9, A -> 17)."""
    return ord(ch) - 48


def mod10(digits: str) -> int:
    """Módulo 10 FEBRABAN: pesos 2,1 da direita para a esquerda, soma dos algarismos dos produtos."""
    total = 0
    weight = 2
    for ch in reversed(digits):
        p = int(ch) * weight
        total += p // 10 + p % 10
        weight = 1 if weight == 2 else 2
    return (10 - total % 10) % 10


def _weighted_sum_2_9(chars: str) -> int:
    total = 0
    weight = 2
    for ch in reversed(chars):
        total += _value(ch) * weight
        weight = 2 if weight == 9 else weight + 1
    return total


def mod11_chave(chars: str) -> int:
    """Módulo 11 da chave de acesso e da arrecadação: resto 0 ou 1 resulta em DV 0."""
    r = _weighted_sum_2_9(chars) % 11
    return 0 if r < 2 else 11 - r


def mod11_boleto(digits: str) -> int:
    """DV geral do código de barras bancário: resultados 0, 10 e 11 viram 1."""
    dv = 11 - _weighted_sum_2_9(digits) % 11
    return 1 if dv in (0, 10, 11) else dv


def cnpj_dvs(base12: str) -> str:
    d1 = mod11_chave(base12)
    d2 = mod11_chave(base12 + str(d1))
    return f"{d1}{d2}"


def cpf_dvs(base9: str) -> str:
    def dv(s: str) -> int:
        total = sum(int(c) * w for c, w in zip(s, range(len(s) + 1, 1, -1)))
        r = total % 11
        return 0 if r < 2 else 11 - r

    d1 = dv(base9)
    return f"{d1}{dv(base9 + str(d1))}"


# ---------------------------------------------------------------------------
# Boleto
# ---------------------------------------------------------------------------

def _fator_vencimento(fator: str) -> dict[str, Any]:
    f = int(fator)
    if f == 0:
        return {"fator": fator, "situacao": "sem vencimento informado"}
    out: dict[str, Any] = {"fator": fator}
    if f >= 1000:
        out["data_ciclo_1997"] = (_BASE_CICLO_1 + dt.timedelta(days=f)).isoformat()
        out["data_ciclo_2025"] = (_BASE_CICLO_2 + dt.timedelta(days=f - 1000)).isoformat()
        out["observacao"] = (
            "O fator se repete a cada ciclo; a data correta é a do ciclo vigente na emissão. "
            "Desde 22/02/2025 vale o ciclo iniciado nessa data."
        )
    else:
        out["observacao"] = "Fator inferior a 1000 não ocorre em boletos regulares."
    return out


def _check(campo: str, informado: str, calculado: int | str) -> dict[str, Any]:
    calc = str(calculado)
    return {"campo": campo, "informado": informado, "calculado": calc, "confere": informado == calc}


def check_boleto_barcode(code: str) -> dict[str, Any]:
    """Código de barras de 44 dígitos (bancário ou arrecadação)."""
    if code[0] == "8":
        return _check_arrecadacao_barcode(code)
    dv = mod11_boleto(code[:4] + code[5:])
    checks = [_check("DV geral (posição 5)", code[4], dv)]
    return {
        "tipo": "codigo_barras_bancario",
        "valido": all(c["confere"] for c in checks),
        "verificacoes": checks,
        "campos": {
            "banco": code[:3],
            "moeda": code[3],
            "vencimento": _fator_vencimento(code[5:9]),
            "valor": f"{int(code[9:19]) / 100:.2f}",
            "campo_livre": code[19:],
        },
    }


def _arrecadacao_mod(id_valor: str) -> tuple[str, Any]:
    if id_valor in ("6", "7"):
        return "módulo 10", mod10
    if id_valor in ("8", "9"):
        return "módulo 11", mod11_chave
    raise ValueError(f"identificador de valor inválido na posição 3: {id_valor!r} (esperado 6, 7, 8 ou 9)")


def _check_arrecadacao_barcode(code: str) -> dict[str, Any]:
    nome_mod, fn = _arrecadacao_mod(code[2])
    checks = [_check(f"DV geral (posição 4, {nome_mod})", code[3], fn(code[:3] + code[4:]))]
    return {
        "tipo": "codigo_barras_arrecadacao",
        "valido": all(c["confere"] for c in checks),
        "verificacoes": checks,
        "campos": _campos_arrecadacao(code),
    }


def _campos_arrecadacao(code: str) -> dict[str, Any]:
    efetivo = code[2] in ("6", "8")
    return {
        "segmento": f"{code[1]} ({ARRECADACAO_SEGMENTOS.get(code[1], 'não catalogado')})",
        "identificador_valor": code[2],
        "valor": f"{int(code[4:15]) / 100:.2f}" if efetivo else code[4:15],
        "natureza_valor": "valor efetivo em reais" if efetivo else "valor de referência (quantidade de moeda)",
    }


def check_linha_digitavel(ld: str) -> dict[str, Any]:
    if len(ld) == 47:
        checks = [
            _check("campo 1 (posição 10)", ld[9], mod10(ld[0:9])),
            _check("campo 2 (posição 21)", ld[20], mod10(ld[10:20])),
            _check("campo 3 (posição 32)", ld[31], mod10(ld[21:31])),
        ]
        barcode = ld[0:4] + ld[32] + ld[33:47] + ld[4:9] + ld[10:20] + ld[21:31]
        checks.append(_check("DV geral (posição 33)", ld[32], mod11_boleto(barcode[:4] + barcode[5:])))
        return {
            "tipo": "linha_digitavel_bancaria",
            "valido": all(c["confere"] for c in checks),
            "verificacoes": checks,
            "codigo_barras": barcode,
            "campos": {
                "banco": ld[0:3],
                "moeda": ld[3],
                "vencimento": _fator_vencimento(ld[33:37]),
                "valor": f"{int(ld[37:47]) / 100:.2f}",
            },
        }
    # 48 dígitos: arrecadação
    if ld[0] != "8":
        raise ValueError("linha de 48 dígitos deve iniciar com 8 (arrecadação/convênio)")
    nome_mod, fn = _arrecadacao_mod(ld[2])
    checks = []
    blocos = []
    for i in range(4):
        bloco = ld[i * 12: i * 12 + 11]
        blocos.append(bloco)
        checks.append(_check(f"bloco {i + 1} (posição {i * 12 + 12}, {nome_mod})", ld[i * 12 + 11], fn(bloco)))
    barcode = "".join(blocos)
    checks.append(_check(f"DV geral (posição 4, {nome_mod})", barcode[3], fn(barcode[:3] + barcode[4:])))
    return {
        "tipo": "linha_digitavel_arrecadacao",
        "valido": all(c["confere"] for c in checks),
        "verificacoes": checks,
        "codigo_barras": barcode,
        "campos": _campos_arrecadacao(barcode),
    }


# ---------------------------------------------------------------------------
# Chave de acesso (NF-e e demais DF-e no mesmo leiaute)
# ---------------------------------------------------------------------------

_CHAVE = re.compile(r"\d{6}[0-9A-Z]{12}\d{26}")


def check_chave_acesso(chave: str) -> dict[str, Any]:
    if not _CHAVE.fullmatch(chave):
        raise ValueError(
            "chave de acesso com caractere não permitido: apenas as posições 7 a 18 "
            "(raiz e ordem do CNPJ alfanumérico) aceitam letras A-Z"
        )
    checks = [_check("DV da chave (posição 44)", chave[43], mod11_chave(chave[:43]))]
    alertas = []

    uf = chave[0:2]
    if uf not in UF_CODES:
        alertas.append(f"código de UF {uf} não corresponde a unidade federativa")
    aamm = chave[2:6]
    if not (1 <= int(aamm[2:]) <= 12):
        alertas.append(f"mês de emissão {aamm[2:]} inexistente")
    modelo = chave[20:22]
    if modelo not in MODELOS:
        alertas.append(f"modelo {modelo} não catalogado")

    doc = chave[6:20]
    emitente: dict[str, Any] = {"numero": doc}
    if cnpj_dvs(doc[:12]) == doc[12:]:
        emitente["tipo"] = "CNPJ alfanumérico" if re.search(r"[A-Z]", doc) else "CNPJ"
        emitente["dv_confere"] = True
    elif doc.startswith("000") and doc[3:].isdigit() and cpf_dvs(doc[3:12]) == doc[12:]:
        emitente["tipo"] = "CPF"
        emitente["dv_confere"] = True
    else:
        emitente["tipo"] = "indeterminado"
        emitente["dv_confere"] = False
        alertas.append("os DVs do CNPJ/CPF do emitente embutido na chave não conferem")

    return {
        "tipo": "chave_acesso",
        "valido": all(c["confere"] for c in checks),
        "verificacoes": checks,
        "alertas": alertas,
        "campos": {
            "uf": f"{uf} ({UF_CODES.get(uf, '?')})",
            "ano_mes_emissao": f"20{aamm[:2]}-{aamm[2:]}",
            "emitente": emitente,
            "modelo": f"{modelo} ({MODELOS.get(modelo, 'não catalogado')})",
            "serie": chave[22:25],
            "numero": chave[25:34],
            "tipo_emissao": chave[34],
            "codigo_numerico": chave[35:43],
        },
    }


# ---------------------------------------------------------------------------
# Entrada
# ---------------------------------------------------------------------------

def clean(value: str) -> str:
    """Remove separadores usuais (espaços, pontos, hífens, barras) e uniformiza a caixa."""
    return re.sub(r"[\s.\-/]", "", value).upper()


def check_document(value: str, tipo: str = "auto") -> dict[str, Any]:
    """Confere a numeração. tipo: auto, boleto, codigo-barras ou chave."""
    v = clean(value)
    if tipo == "boleto":
        if len(v) not in (47, 48) or not v.isdigit():
            raise ValueError("linha digitável deve ter 47 ou 48 dígitos numéricos")
        return check_linha_digitavel(v)
    if tipo == "codigo-barras":
        if len(v) != 44 or not v.isdigit():
            raise ValueError("código de barras deve ter 44 dígitos numéricos")
        return check_boleto_barcode(v)
    if tipo == "chave":
        if len(v) != 44:
            raise ValueError("chave de acesso deve ter 44 caracteres")
        return check_chave_acesso(v)
    if tipo != "auto":
        raise ValueError(f"tipo desconhecido: {tipo}")

    if len(v) in (47, 48) and v.isdigit():
        return check_linha_digitavel(v)
    if len(v) == 44:
        if not v.isdigit():
            return check_chave_acesso(v)
        # 44 dígitos numéricos: pode ser chave de acesso ou código de barras.
        candidatos = []
        try:
            candidatos.append(check_chave_acesso(v))
        except ValueError:
            pass
        try:
            candidatos.append(check_boleto_barcode(v))
        except ValueError:
            pass
        validos = [c for c in candidatos if c["valido"]]
        if len(validos) == 1:
            return validos[0]
        escolhido = dict(validos[0] if validos else candidatos[0])
        escolhido["ambiguidade"] = (
            "44 dígitos numéricos admitem leitura como chave de acesso e como código de barras; "
            + ("ambas as leituras têm DV válido. " if len(validos) > 1 else "nenhuma leitura tem DV válido. ")
            + "Use --tipo chave ou --tipo codigo-barras para fixar a interpretação."
        )
        escolhido["leituras"] = [{"tipo": c["tipo"], "valido": c["valido"]} for c in candidatos]
        return escolhido
    raise ValueError(
        f"comprimento {len(v)} não corresponde a linha digitável (47 ou 48), "
        "código de barras (44) ou chave de acesso (44)"
    )
