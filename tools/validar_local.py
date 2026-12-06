"""Validação local completa do byten-verify (Windows, Linux ou macOS).

Uso, na raiz do projeto:
    python tools/validar_local.py

Etapas:
  1. versão do Python (3.10 ou superior);
  2. suíte unittest completa (420 vetores PC-001, TP-001, módulos 10/11, CASE);
  3. execução real dos três comandos com arquivo sintético em pasta temporária,
     conferindo os códigos de saída;
  4. se existir dist/byten_verify-1.1.0.tar.gz, confere o SHA-256 com o
     declarado no PKGBUILD e no .SRCINFO;
  5. se case_validate estiver instalado, valida o JSON-LD exportado.

Somente biblioteca padrão. Não acessa a rede.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
results: list[tuple[str, bool, str]] = []


def step(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'OK' if ok else 'FALHA'}] {name}" + (f": {detail}" if detail else ""))


def run(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")


def main() -> int:
    step("Python >= 3.10", sys.version_info >= (3, 10), sys.version.split()[0])

    proc = run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT)
    summary = (proc.stderr.strip().splitlines() or [""])[-1]
    step("Suíte unittest", proc.returncode == 0, summary)
    if proc.returncode != 0:
        print(proc.stderr[-4000:])

    cli = [sys.executable, "-m", "byten_verify"]
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        (tmp / "exemplo-sintetico.txt").write_bytes(b"BYTEN PC-001 exemplo sintetico CASE/UCO\n")
        (tmp / "copia.txt").write_bytes(b"BYTEN PC-001 exemplo sintetico CASE/UCO\n")
        (tmp / "alterado.txt").write_bytes(b"BYTEN PC-001 Exemplo sintetico CASE/UCO\n")
        h = "33176221d87ba01e60bc650f7fb98d048ba925672328c5fdfebb2ec24df9d6eb"
        cases = [
            ("sameness RL-001 (arquivo x arquivo)", ["sameness", "exemplo-sintetico.txt", "copia.txt", "--case-json", "saida.case.json"], 0),
            ("sameness RL-001 (arquivo x hash)", ["sameness", "exemplo-sintetico.txt", "0x" + h.upper()], 0),
            ("sameness RL-002 (SHA-256 x SHA-1)", ["sameness", "exemplo-sintetico.txt", "0" * 40], 3),
            ("sameness RL-003 (conteúdo alterado)", ["sameness", "exemplo-sintetico.txt", "alterado.txt"], 4),
            ("sameness entrada inválida", ["sameness", "exemplo-sintetico.txt", "lixo"], 2),
            ("temporal hard_paradox (-10000 ms)", ["temporal", "2026-10-15T10:13:23Z", "2026-10-15T10:13:33Z"], 4),
            ("temporal fuso -03:00 (0 ms)", ["temporal", "2026-10-15T07:13:33-03:00", "2026-10-15T10:13:33Z"], 0),
            ("temporal sem fuso (recusa)", ["temporal", "2026-10-15T10:13:33", "2026-10-15T10:13:33Z"], 2),
            ("check-doc linha bancária", ["check-doc", "23793.38128 60083.013528 56000.063307 7 89840000150000"], 0),
            ("check-doc arrecadação", ["check-doc", "836200000005667800481000180975657313001589636081"], 0),
            ("check-doc chave NF-e", ["check-doc", "35261011222333000181550010000123451123456784", "--tipo", "chave"], 0),
            ("check-doc chave com DV errado", ["check-doc", "35261011222333000181550010000123451123456785", "--tipo", "chave"], 4),
        ]
        for name, args, expected in cases:
            p = run(cli + args, cwd=tmp)
            step(f"CLI {name}", p.returncode == expected, f"saída {p.returncode}, esperado {expected}")

        case_file = tmp / "saida.case.json"
        validator = shutil.which("case_validate")
        if validator and case_file.exists():
            p = subprocess.run([validator, str(case_file)], capture_output=True, text=True)
            step("case_validate (CASE 1.5.0)", p.returncode == 0 and "Conforms: True" in p.stdout,
                 (p.stdout.strip().splitlines() or ["sem saída"])[-1])
        else:
            print("[--] case_validate não instalado: etapa ignorada (pip install case-utils==0.18.0)")

    sdist = ROOT / "dist" / "byten_verify-1.1.0.tar.gz"
    if sdist.exists():
        digest = hashlib.sha256(sdist.read_bytes()).hexdigest()
        pkgbuild = (ROOT / "packaging" / "aur" / "PKGBUILD").read_text(encoding="utf-8")
        srcinfo = (ROOT / "packaging" / "aur" / ".SRCINFO").read_text(encoding="utf-8")
        m1 = re.search(r"sha256sums=\('([0-9a-f]{64})'\)", pkgbuild)
        m2 = re.search(r"sha256sums = ([0-9a-f]{64})", srcinfo)
        step("SHA-256 do sdist = PKGBUILD", bool(m1) and m1.group(1) == digest, digest)
        step("SHA-256 do sdist = .SRCINFO", bool(m2) and m2.group(1) == digest, digest)
    else:
        print("[--] dist/byten_verify-1.1.0.tar.gz ausente: conferência de checksum ignorada")

    failed = [r for r in results if not r[1]]
    print()
    print(f"{len(results) - len(failed)} de {len(results)} verificações aprovadas.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
