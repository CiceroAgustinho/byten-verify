"""Exportação JSON-LD do veredito PC-001 no perfil byten-case-pc001 1.0.0.

Classes e propriedades seguem o mapeamento publicado em
https://byten.com.br/case-uco (CASE 1.5.0 / UCO 1.5.0). O grafo é montado por
lista branca: não entram conteúdo do arquivo, caminho local, chaves, tokens
nem identificadores internos de correspondência.

Diferença deliberada em relação à exportação do navegador: o instrumento
(uco-tool:Tool) é o utilitário de linha de comando, com IRI próprio e estável,
pois uma ferramenta distinta não deve se apresentar com o IRI de outra. A
organização mantém o mesmo IRI do perfil publicado, o que permite unir
exportações do navegador e da linha de comando no mesmo grafo.
"""

from __future__ import annotations

import datetime as dt
import json
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any

from . import __version__
from .core import UCO_HASH_NAME
from .rules import CASE_PROFILE, PC001_RULE

CONTEXT = {
    "kb": "https://byten.com.br/kb/",
    "case-investigation": "https://ontology.caseontology.org/case/investigation/",
    "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
    "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
    "uco-identity": "https://ontology.unifiedcyberontology.org/uco/identity/",
    "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
    "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
    "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
}

ORGANIZATION_IRI = "kb:organization-329e62b0-f0f0-4f44-96d8-d0f314587de4"

# Perfis de instrumento. BROWSER reproduz a exportação publicada do Verificador
# de Admissibilidade (usado no teste de conformidade); CLI é o padrão deste
# pacote. O UUID do CLI é uuid5(NAMESPACE_URL, repositório + "#tool").
TOOL_PROFILES: dict[str, dict[str, Any]] = {
    "browser": {
        "iri": "kb:tool-dda6943b-8b31-40a8-8475-dd35953f1e0f",
        "name": "BYTEN Verificador de Admissibilidade",
        "description": "Módulo PC-001: verificação de mesmidade por resumo criptográfico, com processamento local no navegador.",
        "version": PC001_RULE["version"],
        "references": [
            "https://byten.com.br/verificador-admissibilidade?tab=mesmidade",
            "https://byten.com.br/case-uco",
        ],
        "where": "no navegador",
        "computed_where": "no navegador",
    },
    "cli": {
        "iri": "kb:tool-9e417cb4-410b-5da3-bc54-03188ffcf021",
        "name": "byten-verify",
        "description": (
            "Utilitário de linha de comando do módulo PC-001: verificação de mesmidade por "
            "resumo criptográfico, com processamento local."
        ),
        "version": __version__,
        "references": [
            "https://github.com/CiceroAgustinho/byten-verify",
            "https://byten.com.br/case-uco",
        ],
        "where": "pelo utilitário de linha de comando byten-verify",
        "computed_where": "pelo utilitário byten-verify",
    },
}

DISCLAIMER = (
    "Resultado de triagem indiciária, não assinado e não vinculado a versão de regra com hash "
    "publicado. Não constitui Pacote Probatório Criptográfico (PPC)."
)
LEGAL = "(arts. 158-A a 158-F do CPP; ISO/IEC 27037)"


@dataclass
class EvidenceItem:
    """Um estado do item examinado (aquisição ou apresentação)."""

    hash_hex: str  # normalizado: minúsculo, sem 0x
    algorithm: str  # nome exibido: "SHA-256", "MD5"...
    origin: str  # "file" ou "informed"
    file_name: str | None = None  # apenas o nome, nunca o caminho
    size: int | None = None


# ---------------------------------------------------------------------------
# Tratamento do nome de arquivo
# ---------------------------------------------------------------------------

def _is_xml_char(cp: int) -> bool:
    return cp in (0x9, 0xA, 0xD) or 0x20 <= cp <= 0xD7FF or 0xE000 <= cp <= 0xFFFD or 0x10000 <= cp <= 0x10FFFF


def sanitize_name(name: str) -> tuple[str, int, int]:
    """Substitui caracteres inválidos em xsd:string por U+FFFD.

    Devolve (nome, substituições, caracteres invisíveis ou bidirecionais).
    Sequências inválidas vindas do sistema de arquivos (surrogateescape)
    também são substituídas.
    """
    out = []
    replaced = 0
    invisible = 0
    for ch in name:
        if not _is_xml_char(ord(ch)):
            out.append("�")
            replaced += 1
            continue
        if unicodedata.category(ch) == "Cf":
            invisible += 1
        out.append(ch)
    return "".join(out), replaced, invisible


def _needs_escape(ch: str) -> bool:
    return ch in "<>&" or unicodedata.category(ch) == "Cf"


def _escape(ch: str) -> str:
    cp = ord(ch)
    if cp <= 0xFFFF:
        return f"\\u{cp:04x}"
    cp -= 0x10000
    return f"\\u{0xD800 + (cp >> 10):04x}\\u{0xDC00 + (cp & 0x3FF):04x}"


def dumps(graph: dict[str, Any]) -> str:
    """JSON em UTF-8 legível, com < > & e caracteres invisíveis como \\uXXXX."""
    text = json.dumps(graph, ensure_ascii=False, indent=2)
    return "".join(_escape(c) if _needs_escape(c) else c for c in text) + "\n"


# ---------------------------------------------------------------------------
# Grafo
# ---------------------------------------------------------------------------

def _iso_ms(t: dt.datetime) -> str:
    t = t.astimezone(dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _statement(verdict: dict[str, Any], acq: EvidenceItem, pres: EvidenceItem) -> str:
    term = verdict["termCode"]
    if term == "BYTEN:RL-002":
        return (
            f"{term}. Comparação impossível: os resumos foram calculados com algoritmos distintos "
            f"({UCO_HASH_NAME[acq.algorithm]} na aquisição e {UCO_HASH_NAME[pres.algorithm]} na apresentação). "
            f"Recalcular os dois resumos com o mesmo algoritmo (SHA256). {DISCLAIMER}"
        )
    method = UCO_HASH_NAME[acq.algorithm]
    if term == "BYTEN:RL-001":
        text = (
            f"{term}. Mesmidade confirmada: os resumos {method} de aquisição e de apresentação são idênticos. "
        )
        if verdict["computed"].get("weak_algorithm"):
            text += (
                f"Ressalva: {method} tem colisão prática demonstrada; recomenda-se recalcular em SHA256. "
            )
        return (
            text
            + f"Igualdade de hash é condição necessária, não suficiente, da integridade da cadeia de custódia {LEGAL}. "
            + DISCLAIMER
        )
    return (
        f"{term}. Divergência: os resumos {method} de aquisição e de apresentação são distintos, o que indica "
        f"que o conteúdo apresentado não é o mesmo adquirido e rompe a mesmidade exigida para a cadeia de custódia "
        f"{LEGAL}. A repercussão processual depende do exame do caso concreto. {DISCLAIMER}"
    )


def _file_node(item: EvidenceItem, state: str, ids: dict[str, str], key: str, tool: dict[str, Any]) -> dict[str, Any]:
    label = "aquisição" if state == "aquisicao" else "apresentação"
    hash_node = {
        "@id": f"kb:hash-{ids[key + '_hash']}",
        "@type": "uco-types:Hash",
        "uco-types:hashMethod": UCO_HASH_NAME[item.algorithm],
        "uco-types:hashValue": {"@type": "xsd:hexBinary", "@value": item.hash_hex},
    }
    facets: list[dict[str, Any]] = []
    if item.origin == "file":
        name, replaced, invisible = sanitize_name(item.file_name or "")
        description = (
            f"Item examinado no PC-001, estado de {label}: resumo calculado localmente, "
            f"{tool['computed_where']}, a partir do arquivo."
        )
        if invisible:
            description += (
                f" O nome do arquivo contém {invisible} caractere(s) invisível(is) ou de controle "
                "bidirecional, serializado(s) como sequência de escape."
            )
        if replaced:
            description += (
                f" {replaced} caractere(s) do nome inválido(s) em xsd:string substituído(s) por U+FFFD."
            )
        facets.append({
            "@id": f"kb:file-facet-{ids[key + '_file_facet']}",
            "@type": "uco-observable:FileFacet",
            "uco-observable:fileName": name,
            "uco-observable:sizeInBytes": item.size,
        })
    else:
        description = (
            f"Item examinado no PC-001, estado de {label}: resumo informado manualmente; "
            "nome e tamanho do arquivo não constam."
        )
    facets.append({
        "@id": f"kb:content-data-facet-{ids[key + '_content_facet']}",
        "@type": "uco-observable:ContentDataFacet",
        "uco-observable:hash": [hash_node],
    })
    return {
        "@id": f"kb:file-{ids[key + '_file']}",
        "@type": "uco-observable:File",
        "uco-core:name": f"Estado da prova na {label}",
        "uco-core:description": description,
        "uco-core:tag": [f"pc001:{state}"],
        "uco-core:hasFacet": facets,
    }


ID_KEYS = (
    "action", "annotation",
    "acq_file", "acq_file_facet", "acq_content_facet", "acq_hash",
    "pres_file", "pres_file_facet", "pres_content_facet", "pres_hash",
)


def build_graph(
    verdict: dict[str, Any],
    acquisition: EvidenceItem,
    presentation: EvidenceItem,
    start: dt.datetime,
    end: dt.datetime,
    tool_profile: str = "cli",
    ids: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Monta o grafo CASE/UCO para um veredito PC-001 (RL-001, RL-002 ou RL-003)."""
    if "error" in verdict:
        raise ValueError("veredito com erro de entrada não é exportável")
    tool = TOOL_PROFILES[tool_profile]
    ids = dict(ids or {})
    for k in ID_KEYS:
        ids.setdefault(k, str(uuid.uuid4()))

    acq_node = _file_node(acquisition, "aquisicao", ids, "acq", tool)
    pres_node = _file_node(presentation, "apresentacao", ids, "pres", tool)
    objects = [{"@id": acq_node["@id"]}, {"@id": pres_node["@id"]}]
    annotation_iri = f"kb:annotation-{ids['annotation']}"
    rule_tag = f"{PC001_RULE['id']}@{PC001_RULE['version']}"

    graph = [
        {"@id": ORGANIZATION_IRI, "@type": "uco-identity:Organization", "uco-core:name": "BYTEN Forensic Intelligence"},
        {
            "@id": tool["iri"],
            "@type": "uco-tool:Tool",
            "uco-core:name": tool["name"],
            "uco-core:description": tool["description"],
            "uco-tool:toolType": "Verificação de mesmidade por resumo criptográfico",
            "uco-tool:version": tool["version"],
            "uco-tool:creator": {"@id": ORGANIZATION_IRI},
            "uco-tool:references": [{"@type": "xsd:anyURI", "@value": u} for u in tool["references"]],
        },
        {
            "@id": f"kb:investigative-action-{ids['action']}",
            "@type": "case-investigation:InvestigativeAction",
            "uco-core:name": f"Verificação de mesmidade por resumo criptográfico ({PC001_RULE['id']})",
            "uco-core:description": (
                "Comparação determinística, em tempo constante, entre o resumo criptográfico do estado de "
                f"aquisição e o do estado de apresentação, executada localmente {tool['where']}. "
                f"Nenhum arquivo foi transmitido. Regra {rule_tag}; perfil de exportação "
                f"{CASE_PROFILE['id']} {CASE_PROFILE['version']} (CASE {CASE_PROFILE['case_version']})."
            ),
            "uco-action:startTime": {"@type": "xsd:dateTime", "@value": _iso_ms(start)},
            "uco-action:endTime": {"@type": "xsd:dateTime", "@value": _iso_ms(end)},
            "uco-action:instrument": [{"@id": tool["iri"]}],
            "uco-action:object": objects,
            "uco-action:result": [{"@id": annotation_iri}],
        },
        {
            "@id": annotation_iri,
            "@type": "uco-core:Annotation",
            "uco-core:name": f"Desfecho {verdict['termCode']}",
            "uco-core:statement": _statement(verdict, acquisition, presentation),
            "uco-core:tag": [verdict["termCode"], rule_tag, verdict["rule_classification"]],
            "uco-core:object": [dict(o) for o in objects],
        },
        acq_node,
        pres_node,
    ]
    return {"@context": dict(CONTEXT), "@graph": graph}
