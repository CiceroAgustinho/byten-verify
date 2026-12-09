"""Checagem de consistência de release do byten-verify.

Uso:
    python .github/scripts/checar_release.py v1.1.1
    python .github/scripts/checar_release.py v1.1.1 --data-do-commit

Confere, antes de qualquer publicação:
  1. tag no formato vX.Y.Z;
  2. versão igual em pyproject.toml, CITATION.cff e codemeta.json;
  3. __version__ (se existir em src/) igual à versão da tag;
  4. date-released (CITATION.cff) igual a datePublished (codemeta.json);
  5. com --data-do-commit: essa data igual à data do commit marcado pela tag.

Termina com código 1 e lista os erros se qualquer item falhar.
Usa apenas a biblioteca padrão e roda em Python 3.10 ou superior
(tomllib quando disponível, leitura direta da seção [project] no 3.10).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

RAIZ = Path(__file__).resolve().parents[2]


def ler(caminho: str) -> str:
    return (RAIZ / caminho).read_text(encoding="utf-8")


def campo_cff(texto: str, chave: str) -> str | None:
    achado = re.search(rf'^{re.escape(chave)}:\s*"?([^"\n]+?)"?\s*$', texto, re.M)
    return achado.group(1).strip() if achado else None


def versao_pyproject() -> str | None:
    """Lê [project].version do pyproject.toml."""
    if tomllib is not None:
        with open(RAIZ / "pyproject.toml", "rb") as fh:
            return tomllib.load(fh)["project"].get("version")
    secao = None
    for linha in ler("pyproject.toml").splitlines():
        cabecalho = re.match(r"\s*\[([^\]]+)\]\s*$", linha)
        if cabecalho:
            secao = cabecalho.group(1).strip()
            continue
        if secao == "project":
            achado = re.match(r'\s*version\s*=\s*["\']([^"\']+)["\']', linha)
            if achado:
                return achado.group(1)
    return None


def main() -> int:
    argumentos = [a for a in sys.argv[1:] if not a.startswith("--")]
    checar_data_commit = "--data-do-commit" in sys.argv
    if len(argumentos) != 1:
        print(__doc__)
        return 2

    tag = argumentos[0]
    erros: list[str] = []

    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        print(f"ERRO: tag '{tag}' fora do formato vX.Y.Z.")
        return 1
    versao = tag[1:]

    v_pyproject = versao_pyproject()

    cff = ler("CITATION.cff")
    v_cff = campo_cff(cff, "version")
    data_cff = campo_cff(cff, "date-released")

    codemeta = json.loads(ler("codemeta.json"))
    v_codemeta = codemeta.get("version")
    data_codemeta = codemeta.get("datePublished")

    for nome, valor in (
        ("pyproject.toml [project].version", v_pyproject),
        ("CITATION.cff version", v_cff),
        ("codemeta.json version", v_codemeta),
    ):
        if valor != versao:
            erros.append(f"{nome} = {valor!r}, esperado {versao!r}")

    for arquivo in sorted((RAIZ / "src").rglob("*.py")):
        for linha in arquivo.read_text(encoding="utf-8").splitlines():
            achado = re.match(r'\s*__version__\s*=\s*["\']([^"\']+)["\']', linha)
            if achado and achado.group(1) != versao:
                relativo = arquivo.relative_to(RAIZ)
                erros.append(f"{relativo} __version__ = {achado.group(1)!r}, esperado {versao!r}")

    if not data_cff or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", data_cff):
        erros.append(f"CITATION.cff date-released inválido: {data_cff!r}")
    if data_cff != data_codemeta:
        erros.append(
            f"datas divergentes: CITATION.cff date-released = {data_cff!r}, "
            f"codemeta.json datePublished = {data_codemeta!r}"
        )

    if checar_data_commit:
        data_commit = subprocess.run(
            ["git", "log", "-1", "--format=%cs"],
            cwd=RAIZ, check=True, capture_output=True, text=True,
        ).stdout.strip()
        if data_cff != data_commit:
            erros.append(
                f"date-released {data_cff!r} difere da data do commit da tag {data_commit!r}"
            )

    if erros:
        print("Checagem de release FALHOU:")
        for erro in erros:
            print(f"  - {erro}")
        return 1

    print(f"OK: {tag} consistente em pyproject.toml, CITATION.cff e codemeta.json (data {data_cff}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
