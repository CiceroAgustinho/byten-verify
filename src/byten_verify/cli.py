"""Interface de linha de comando do byten-verify.

Códigos de saída:
  0  BYTEN:RL-001 (ou documento com DV válido)
  2  erro de uso ou de entrada
  3  BYTEN:RL-002
  4  BYTEN:RL-003 (ou documento com DV inválido)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .case_export import EvidenceItem, build_graph, dumps
from .core import (
    ALGORITHM_BY_LENGTH,
    CLI_ALGORITHMS,
    TimestampError,
    evaluate_sameness,
    evaluate_temporal,
    hash_file,
    normalize_hash,
)
from .documents import check_document

EXIT_OK = 0
EXIT_INPUT = 2
EXIT_RL002 = 3
EXIT_RL003 = 4
EXIT_BY_TERM = {"BYTEN:RL-001": EXIT_OK, "BYTEN:RL-002": EXIT_RL002, "BYTEN:RL-003": EXIT_RL003}

DOC_URL = "https://byten.com.br/verificador-admissibilidade"


class InputError(Exception):
    pass


def _print_json(obj: Any) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def _fail(message: str) -> int:
    sys.stderr.write(f"byten-verify: erro: {message}\n")
    return EXIT_INPUT


# ---------------------------------------------------------------------------
# sameness
# ---------------------------------------------------------------------------

def _looks_like_path(arg: str) -> bool:
    return any(s in arg for s in ("/", "\\", ":")) or ("." in arg and not arg.lower().startswith("0x"))


def _resolve_algorithm(choice: str, args: list[str]) -> str:
    if choice != "auto":
        return CLI_ALGORITHMS[choice]
    informed = [a for a in args if not Path(a).is_file()]
    for a in informed:
        value, err = normalize_hash(a)
        if value is not None:
            return ALGORITHM_BY_LENGTH[len(value)]
    return "SHA-256"


def _load_item(arg: str, algorithm: str) -> tuple[str, EvidenceItem | None]:
    """Devolve (texto para a regra PC-001, descrição do item)."""
    p = Path(arg)
    if p.is_file():
        digest, size = hash_file(p, algorithm)
        return digest, EvidenceItem(hash_hex=digest, algorithm=algorithm, origin="file", file_name=p.name, size=size)
    if p.exists():
        raise InputError(f"{arg!r} existe, mas não é arquivo regular")
    value, err = normalize_hash(arg)
    if value is None:
        if _looks_like_path(arg):
            raise InputError(f"arquivo não encontrado e valor não é resumo hexadecimal: {arg!r}")
        return arg, None  # a regra devolve a mensagem de erro padronizada
    return arg, EvidenceItem(hash_hex=value, algorithm=ALGORITHM_BY_LENGTH[len(value)], origin="informed")


def _describe(item: EvidenceItem) -> str:
    if item.origin == "file":
        return f"{item.file_name} ({item.size} bytes), {item.algorithm} calculado"
    return f"resumo {item.algorithm} informado"


def cmd_sameness(ns: argparse.Namespace) -> int:
    if ns.case_json and os.path.exists(ns.case_json) and not ns.force:
        return _fail(f"{ns.case_json!r} já existe; use --force para sobrescrever")
    start = dt.datetime.now(dt.timezone.utc)
    try:
        algorithm = _resolve_algorithm(ns.algo, [ns.aquisicao, ns.apresentacao])
        text_a, item_a = _load_item(ns.aquisicao, algorithm)
        text_p, item_p = _load_item(ns.apresentacao, algorithm)
    except InputError as exc:
        return _fail(str(exc))
    except OSError as exc:
        return _fail(f"falha de leitura: {exc}")
    verdict = evaluate_sameness(text_a, text_p)
    end = dt.datetime.now(dt.timezone.utc)

    if "error" in verdict:
        if ns.json:
            _print_json(verdict)
        return _fail(verdict["error"])
    assert item_a is not None and item_p is not None

    case_path = None
    if ns.case_json:
        graph = build_graph(verdict, item_a, item_p, start, end, tool_profile="cli")
        case_path = Path(ns.case_json)
        case_path.write_text(dumps(graph), encoding="utf-8", newline="\n")

    if ns.json:
        out = dict(verdict)
        out["items"] = {
            "acquisition": {k: v for k, v in vars(item_a).items() if v is not None},
            "presentation": {k: v for k, v in vars(item_p).items() if v is not None},
        }
        if case_path:
            out["case_json"] = str(case_path)
        _print_json(out)
    else:
        c = verdict["computed"]
        print(f"{verdict['rule']['id']} v{verdict['rule']['version']} (verificação de mesmidade)")
        print(f"Aquisição:    {_describe(item_a)}")
        print(f"              {c['acquisition_hash']}")
        print(f"Apresentação: {_describe(item_p)}")
        print(f"              {c['presentation_hash']}")
        print(f"Desfecho:     {verdict['termCode']} ({verdict['rule_classification']})")
        print(f"Resultado:    {verdict['name']}")
        print(f"Severidade:   {verdict['severity']}")
        print(f"Ação:         {verdict['action']}")
        print(f"Natureza:     {verdict['epistemic_confidence']}; {'; '.join(verdict['citation'])}")
        if case_path:
            print(f"CASE/UCO:     {case_path}")
    return EXIT_BY_TERM[verdict["termCode"]]


# ---------------------------------------------------------------------------
# temporal
# ---------------------------------------------------------------------------

def cmd_temporal(ns: argparse.Namespace) -> int:
    try:
        verdict = evaluate_temporal(ns.arquivo, ns.evento, ns.ajuste_ms)
    except TimestampError as exc:
        return _fail(str(exc))
    if ns.json:
        _print_json(verdict)
    else:
        c = verdict["computed"]
        lo, hi = verdict["confidence_interval"]
        print(f"{verdict['rule']['id']} v{verdict['rule']['version']} (conformidade cronológica)")
        print(f"Arquivo (UTC):  {c['file_creation_utc']}")
        print(f"Evento (UTC):   {c['external_log_utc']}")
        print(f"Ajuste:         {c['cumulative_system_adjustment_ms']} ms")
        print(f"Deriva:         {c['drift_ms']} ms  [{c['expression']}]")
        print(f"Faixa:          {verdict['matched_rule']}: {c['band_expression']}")
        print(f"Desfecho:       {verdict['termCode']} ({verdict['classification']})")
        print(f"Severidade:     {verdict['severity']}")
        print(f"Intervalo:      [{lo}, {hi}]")
        print(f"Natureza:       {verdict['epistemic_confidence']}; {'; '.join(verdict['citation'])}")
        print(f"Regra (SHA-256 canônico): {verdict['rule']['canonical_sha256']}")
    return EXIT_BY_TERM[verdict["termCode"]]


# ---------------------------------------------------------------------------
# check-doc
# ---------------------------------------------------------------------------

def cmd_check_doc(ns: argparse.Namespace) -> int:
    try:
        result = check_document(ns.numero, ns.tipo)
    except ValueError as exc:
        return _fail(str(exc))
    if ns.json:
        _print_json(result)
    else:
        print(f"Tipo:      {result['tipo']}")
        print(f"DV:        {'válido' if result['valido'] else 'INVÁLIDO'}")
        for chk in result["verificacoes"]:
            situacao = "confere" if chk["confere"] else "NÃO CONFERE"
            print(f"  {chk['campo']}: informado {chk['informado']}, calculado {chk['calculado']} ({situacao})")
        for nome, valor in result.get("campos", {}).items():
            if isinstance(valor, dict):
                valor = ", ".join(f"{k}={v}" for k, v in valor.items())
            print(f"  {nome}: {valor}")
        if result.get("codigo_barras"):
            print(f"  codigo_barras: {result['codigo_barras']}")
        for alerta in result.get("alertas", []):
            print(f"Alerta:    {alerta}")
        if result.get("ambiguidade"):
            print(f"Atenção:   {result['ambiguidade']}")
        print("Escopo:    DV válido indica integridade da numeração, não autenticidade nem existência do documento.")
    return EXIT_OK if result["valido"] else EXIT_RL003


# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="byten-verify",
        description=(
            "Verificação local de mesmidade (BYTEN:PC-001), conformidade cronológica (BYTEN:TP-001) "
            "e dígitos verificadores de boleto e chave de acesso. Nenhum dado é transmitido."
        ),
        epilog=f"Documentação: {DOC_URL}",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMANDO")

    p = sub.add_parser("sameness", help="mesmidade por resumo criptográfico (PC-001)")
    p.add_argument("aquisicao", help="arquivo do estado de aquisição ou seu resumo hexadecimal")
    p.add_argument("apresentacao", help="arquivo do estado de apresentação ou seu resumo hexadecimal")
    p.add_argument(
        "--algo",
        choices=["auto", *sorted(CLI_ALGORITHMS)],
        default="sha256",
        help="algoritmo para arquivos (padrão sha256; auto adota o do resumo informado)",
    )
    p.add_argument("--case-json", metavar="ARQUIVO", help="grava o grafo JSON-LD CASE/UCO 1.5.0")
    p.add_argument("--force", action="store_true", help="sobrescreve o arquivo de --case-json")
    p.add_argument("--json", action="store_true", help="saída em JSON")
    p.set_defaults(func=cmd_sameness)

    t = sub.add_parser("temporal", help="deriva cronológica (TP-001)")
    t.add_argument("arquivo", help="criação do arquivo, ISO 8601 com fuso (ex.: 2026-10-15T10:13:33Z)")
    t.add_argument("evento", help="registro externo de referência, ISO 8601 com fuso")
    t.add_argument(
        "--ajuste-ms", "--adjustment-ms", dest="ajuste_ms", type=int, default=0,
        help="ajuste cumulativo documentado do relógio (NTP ou segundo intercalar), em ms",
    )
    t.add_argument("--json", action="store_true", help="saída em JSON")
    t.set_defaults(func=cmd_temporal)

    d = sub.add_parser("check-doc", help="dígitos verificadores de boleto ou chave de acesso")
    d.add_argument("numero", help="linha digitável (47/48), código de barras (44) ou chave de acesso (44)")
    d.add_argument("--tipo", choices=["auto", "boleto", "codigo-barras", "chave"], default="auto")
    d.add_argument("--json", action="store_true", help="saída em JSON")
    d.set_defaults(func=cmd_check_doc)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # consoles Windows com página de código legada
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    ns = parser.parse_args(argv)
    if not getattr(ns, "func", None):
        parser.print_help()
        return EXIT_INPUT
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
