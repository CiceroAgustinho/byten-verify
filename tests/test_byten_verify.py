"""Suíte de conformidade do byten-verify.

Execução (na raiz do projeto):
    python -m unittest discover -s tests -v

Se o pacote não estiver instalado, o diretório src é acrescentado ao caminho
de importação automaticamente.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
SRC = HERE.parent / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from byten_verify import __version__, cli, core, documents, rules  # noqa: E402
from byten_verify.case_export import EvidenceItem, build_graph, dumps, sanitize_name  # noqa: E402


def load(name: str):
    with open(DATA / name, encoding="utf-8") as fh:
        return json.load(fh)


SYNTHETIC = b"BYTEN PC-001 exemplo sintetico CASE/UCO\n"
SYNTHETIC_SHA256 = "33176221d87ba01e60bc650f7fb98d048ba925672328c5fdfebb2ec24df9d6eb"


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# PC-001
# ---------------------------------------------------------------------------

class TestPC001Vectors(unittest.TestCase):
    """Os 420 vetores gerados pela regra canônica (gen_pc001_vectors.py)."""

    @classmethod
    def setUpClass(cls):
        cls.doc = load("pc001.vectors.json")

    def test_metadata(self):
        self.assertEqual(self.doc["rule_id"], rules.PC001_RULE["id"])
        self.assertEqual(self.doc["rule_version"], rules.PC001_RULE["version"])
        self.assertEqual(self.doc["count"], len(self.doc["vectors"]))

    def test_all_vectors(self):
        for i, v in enumerate(self.doc["vectors"]):
            with self.subTest(i=i, a=v["acquisition_hash"][:24], p=v["presentation_hash"][:24]):
                r = core.evaluate_sameness(v["acquisition_hash"], v["presentation_hash"])
                if v.get("expect_error"):
                    self.assertIn("error", r)
                    self.assertIn(r["error"], core.ERROR_TEXT.values())
                else:
                    self.assertNotIn("error", r, r.get("error"))
                    self.assertEqual(r["termCode"], v["expect"]["risk"])
                    self.assertEqual(r["rule_classification"], v["expect"]["classification"])


class TestPC001Behaviour(unittest.TestCase):
    H = SYNTHETIC_SHA256

    def test_non_text_input_is_error_not_exception(self):
        for bad in (123, 1.5, {"a": 1}, ["x"], b"ab"):
            self.assertEqual(core.evaluate_sameness(bad, self.H)["error_code"], "type")

    def test_none_and_blank_are_empty(self):
        self.assertEqual(core.evaluate_sameness(None, self.H)["error_code"], "empty")
        self.assertEqual(core.evaluate_sameness(self.H, " \t\n")["error_code"], "empty")

    def test_js_trim_semantics(self):
        # U+FEFF é removido por String.prototype.trim(); U+001C não é.
        self.assertEqual(core.evaluate_sameness("﻿" + self.H, self.H)["termCode"], "BYTEN:RL-001")
        self.assertEqual(core.evaluate_sameness(self.H + "\x1c", self.H)["error_code"], "hex")

    def test_trailing_newline_inside_prefix_is_rejected(self):
        # Proteção contra o "$" do Python, que aceitaria "\n" no fim de um valor interno.
        self.assertEqual(core.evaluate_sameness("0x\n" + self.H, self.H)["error_code"], "hex")

    def test_weak_algorithm_caveat(self):
        md5 = hashlib.md5(SYNTHETIC).hexdigest()
        r = core.evaluate_sameness(md5, md5.upper())
        self.assertEqual(r["termCode"], "BYTEN:RL-001")
        self.assertTrue(r["computed"]["weak_algorithm"])
        self.assertIn("RESSALVA", r["action"])
        self.assertIn("MD5", r["name"])

    def test_mismatch_fields(self):
        r = core.evaluate_sameness(self.H, "0" * 64)
        self.assertEqual((r["termCode"], r["classification"], r["severity"]), ("BYTEN:RL-003", "chain_break", "crítica"))

    def test_algorithm_mismatch_fields(self):
        r = core.evaluate_sameness(self.H, "0" * 40)
        self.assertIsNone(r["computed"]["match"])
        self.assertEqual(r["computed"]["presentation_algorithm"], "SHA-1")

    def test_uses_constant_time_comparison(self):
        with mock.patch.object(core.hmac, "compare_digest", wraps=core.hmac.compare_digest) as spy:
            core.evaluate_sameness(self.H, self.H)
        spy.assert_called_once()


class TestHashing(unittest.TestCase):
    def test_synthetic_file_matches_published_digest(self):
        digest, size = core.hash_stream(io.BytesIO(SYNTHETIC))
        self.assertEqual((digest, size), (SYNTHETIC_SHA256, 40))

    def test_streaming_equals_one_shot_for_multi_chunk_file(self):
        payload = os.urandom(3 * core.CHUNK_SIZE + 7)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "grande.bin"
            p.write_bytes(payload)
            for alg, name in core.HASHLIB_NAME.items():
                with self.subTest(alg=alg):
                    self.assertEqual(core.hash_file(p, alg), (hashlib.new(name, payload).hexdigest(), len(payload)))


# ---------------------------------------------------------------------------
# CASE/UCO
# ---------------------------------------------------------------------------

PUBLISHED_IDS = {
    "action": "7c2f8a90-3e51-4b6d-a0c4-58e1d2f9b6a3",
    "annotation": "1b0e6c1e-5a43-4d8e-9f3c-2c7a4e0b9d11",
    "acq_file": "4cc898f4-e45b-4e4b-a3d4-31695d1e298e",
    "acq_file_facet": "f712b7a3-ee5f-4994-8322-0509b6a60428",
    "acq_content_facet": "adca8d88-62d2-47ee-ba09-50e5470579f0",
    "acq_hash": "f075d56f-503f-4612-85ff-a5d8c27f8166",
    "pres_file": "9f4da178-fac7-4ca7-b8e2-2792b1462a26",
    "pres_file_facet": "628d0308-a30b-431f-b2e1-a72e09bd2be0",
    "pres_content_facet": "9aa34772-6bd7-411f-96d4-c9e6f1c2a847",
    "pres_hash": "60b88eb6-0ee5-490e-a9f2-7868fdbc2a8c",
}
T0 = dt.datetime(2026, 12, 5, 13, 0, 0, tzinfo=dt.timezone.utc)
T1 = T0 + dt.timedelta(milliseconds=4)


def _file_item(name="exemplo-sintetico.txt", h=SYNTHETIC_SHA256, alg="SHA-256"):
    return EvidenceItem(hash_hex=h, algorithm=alg, origin="file", file_name=name, size=40)


def _nodes_by_type(graph):
    out = {}
    for n in graph["@graph"]:
        out.setdefault(n["@type"], []).append(n)
    return out


class TestCaseExport(unittest.TestCase):
    def test_reproduces_published_example_exactly(self):
        verdict = core.evaluate_sameness(SYNTHETIC_SHA256, SYNTHETIC_SHA256)
        graph = build_graph(verdict, _file_item(), _file_item(), T0, T1, tool_profile="browser", ids=PUBLISHED_IDS)
        self.assertEqual(graph, load("byten-pc001-mesmidade.case.json"))

    def test_cli_profile_uses_own_tool_iri(self):
        verdict = core.evaluate_sameness(SYNTHETIC_SHA256, SYNTHETIC_SHA256)
        graph = build_graph(verdict, _file_item(), _file_item(), T0, T1)
        tool = _nodes_by_type(graph)["uco-tool:Tool"][0]
        self.assertEqual(tool["@id"], "kb:tool-9e417cb4-410b-5da3-bc54-03188ffcf021")
        self.assertEqual(tool["uco-tool:version"], __version__)

    def test_every_node_has_uuid_iri(self):
        verdict = core.evaluate_sameness(SYNTHETIC_SHA256, "0" * 64)
        graph = build_graph(verdict, _file_item(), EvidenceItem("0" * 64, "SHA-256", "informed"), T0, T1)
        import re
        pat = re.compile(r"kb:[a-z-]+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

        def walk(o):
            if isinstance(o, dict):
                if "@id" in o:
                    self.assertRegex(o["@id"], pat)
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)

        walk(graph["@graph"])

    def test_informed_hash_has_no_file_facet(self):
        verdict = core.evaluate_sameness(SYNTHETIC_SHA256, SYNTHETIC_SHA256)
        graph = build_graph(verdict, _file_item(), EvidenceItem(SYNTHETIC_SHA256, "SHA-256", "informed"), T0, T1)
        pres = [n for n in graph["@graph"] if n.get("uco-core:tag") == ["pc001:apresentacao"]][0]
        types = [f["@type"] for f in pres["uco-core:hasFacet"]]
        self.assertEqual(types, ["uco-observable:ContentDataFacet"])
        self.assertIn("informado manualmente", pres["uco-core:description"])

    def test_outcome_statements(self):
        cases = [
            (SYNTHETIC_SHA256, "0" * 64, "BYTEN:RL-003", "chain_of_custody_break"),
            (SYNTHETIC_SHA256, "0" * 40, "BYTEN:RL-002", "algorithm_mismatch"),
        ]
        for a, p, term, cls in cases:
            with self.subTest(term=term):
                verdict = core.evaluate_sameness(a, p)
                alg_p = core.ALGORITHM_BY_LENGTH[len(p)]
                graph = build_graph(verdict, _file_item(), EvidenceItem(p, alg_p, "informed"), T0, T1)
                ann = _nodes_by_type(graph)["uco-core:Annotation"][0]
                self.assertTrue(ann["uco-core:statement"].startswith(term))
                self.assertIn("Não constitui Pacote Probatório Criptográfico", ann["uco-core:statement"])
                self.assertEqual(ann["uco-core:tag"], [term, "BYTEN:PC-001@1.1.0", cls])

    def test_weak_algorithm_statement(self):
        md5 = hashlib.md5(SYNTHETIC).hexdigest()
        verdict = core.evaluate_sameness(md5, md5)
        graph = build_graph(verdict, _file_item(h=md5, alg="MD5"), _file_item(h=md5, alg="MD5"), T0, T1)
        ann = _nodes_by_type(graph)["uco-core:Annotation"][0]
        self.assertIn("Ressalva: MD5", ann["uco-core:statement"])
        hashes = [f["uco-observable:hash"][0]["uco-types:hashMethod"] for n in graph["@graph"]
                  for f in n.get("uco-core:hasFacet", []) if "uco-observable:hash" in f]
        self.assertEqual(hashes, ["MD5", "MD5"])

    def test_error_verdict_is_not_exportable(self):
        with self.assertRaises(ValueError):
            build_graph(core.evaluate_sameness("x", "y"), _file_item(), _file_item(), T0, T1)

    def test_filename_escaping_and_sanitization(self):
        name, replaced, invisible = sanitize_name("fatura‮fdp.exe")
        self.assertEqual((replaced, invisible), (0, 1))
        name2, replaced2, _ = sanitize_name("a\x01b\udcffc")
        self.assertEqual((name2, replaced2), ("a�b�c", 2))

        verdict = core.evaluate_sameness(SYNTHETIC_SHA256, SYNTHETIC_SHA256)
        item = _file_item(name="<laudo>&‮txt.exe")
        text = dumps(build_graph(verdict, item, _file_item(), T0, T1))
        self.assertNotIn("‮", text)
        self.assertNotIn("<laudo>", text)
        self.assertIn("\\u003claudo\\u003e\\u0026\\u202etxt.exe", text)
        back = json.loads(text)
        acq = [n for n in back["@graph"] if n.get("uco-core:tag") == ["pc001:aquisicao"]][0]
        self.assertEqual(acq["uco-core:hasFacet"][0]["uco-observable:fileName"], "<laudo>&‮txt.exe")
        self.assertIn("1 caractere(s) invisível(is)", acq["uco-core:description"])


@unittest.skipUnless(shutil.which("case_validate"), "case_validate (case-utils 0.18.0) não instalado")
class TestCaseValidator(unittest.TestCase):
    """Validação com o validador oficial do projeto CASE, quando disponível."""

    def test_official_validator(self):
        md5 = hashlib.md5(SYNTHETIC).hexdigest()
        variants = {
            "rl001": (core.evaluate_sameness(SYNTHETIC_SHA256, SYNTHETIC_SHA256), _file_item(), _file_item()),
            "rl001_md5": (core.evaluate_sameness(md5, md5), _file_item(h=md5, alg="MD5"),
                          EvidenceItem(md5, "MD5", "informed")),
            "rl002": (core.evaluate_sameness(SYNTHETIC_SHA256, "0" * 40), _file_item(),
                      EvidenceItem("0" * 40, "SHA-1", "informed")),
            "rl003": (core.evaluate_sameness(SYNTHETIC_SHA256, "0" * 64), _file_item(name="x‮y.txt"),
                      EvidenceItem("0" * 64, "SHA-256", "informed")),
        }
        with tempfile.TemporaryDirectory() as d:
            for key, (verdict, a, p) in variants.items():
                with self.subTest(variant=key):
                    path = Path(d) / f"{key}.json"
                    path.write_text(dumps(build_graph(verdict, a, p, T0, T1)), encoding="utf-8")
                    proc = subprocess.run(["case_validate", str(path)], capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn("Conforms: True", proc.stdout)


# ---------------------------------------------------------------------------
# TP-001
# ---------------------------------------------------------------------------

BASE = "2026-10-15T10:13:33Z"


def _shift(ms: float) -> str:
    """Carimbo do arquivo deslocado de BASE em ms (resolução de nanossegundo)."""
    ns = round(ms * 1_000_000)
    base = dt.datetime(2026, 10, 15, 10, 13, 33, tzinfo=dt.timezone.utc)
    secs, rem = divmod(ns, 1_000_000_000)
    t = base + dt.timedelta(seconds=secs)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{rem:09d}Z"


class TestTP001(unittest.TestCase):
    def test_embedded_rule_matches_published_file(self):
        self.assertEqual(rules.TP001_RULE, load("tp001.rules.json"))
        self.assertEqual(rules.TP001_DIGEST, rules.canonical_digest(load("tp001.rules.json")))

    def test_bands_partition_the_axis(self):
        bands = rules.tp001_bands()
        for ms in (-10**9, -15000.000001, -15000, -14999.999999, -5000.000001, -5000, -300.000001, -300,
                   -0.000001, 0, 0.000001, 10**9):
            ns = round(ms * 1_000_000)
            with self.subTest(ms=ms):
                self.assertEqual(sum(core._in_band(ns, b) for b in bands), 1)

    def test_band_boundaries(self):
        expected = [
            (-15000.000001, "tp001-r1", "BYTEN:RL-003", "CRITICAL", "impossible_causality"),
            (-15000, "tp001-r2", "BYTEN:RL-003", "HIGH", "hard_paradox"),
            (-5000.000001, "tp001-r2", "BYTEN:RL-003", "HIGH", "hard_paradox"),
            (-5000, "tp001-r3", "BYTEN:RL-002", "MEDIUM", "contextual_anomaly"),
            (-300.000001, "tp001-r3", "BYTEN:RL-002", "MEDIUM", "contextual_anomaly"),
            (-300, "tp001-r3b", "BYTEN:RL-001", "LOW", "within_sync_tolerance"),
            (-0.000001, "tp001-r3b", "BYTEN:RL-001", "LOW", "within_sync_tolerance"),
            (0, "tp001-r4", "BYTEN:RL-001", "LOW", "normal_chronology"),
            (86_400_000, "tp001-r4", "BYTEN:RL-001", "LOW", "normal_chronology"),
        ]
        for ms, rid, risk, sev, cls in expected:
            with self.subTest(ms=ms):
                r = core.evaluate_temporal(_shift(ms), BASE)
                self.assertEqual((r["matched_rule"], r["termCode"], r["severity"], r["classification"]),
                                 (rid, risk, sev, cls))

    def test_reference_mcp_response(self):
        # Resposta registrada do servidor: drift_ms -10000, hard_paradox, confiança 0,945
        # (ponto médio do intervalo [0,92; 0,97] da faixa tp001-r2).
        r = core.evaluate_temporal("2026-10-15T10:13:23Z", BASE)
        self.assertEqual(r["computed"]["drift_ms"], -10000)
        self.assertEqual(r["classification"], "hard_paradox")
        lo, hi = r["confidence_interval"]
        self.assertAlmostEqual((lo + hi) / 2, 0.945)

    def test_timezone_normalization(self):
        r = core.evaluate_temporal("2026-10-15T07:13:33-03:00", BASE)
        self.assertEqual(r["computed"]["drift_ms"], 0)
        self.assertEqual(r["computed"]["file_creation_utc"], "2026-10-15T10:13:33Z")
        r = core.evaluate_temporal("2026-10-15t13:43:33+0330", "2026-10-15T10:13:33z")
        self.assertEqual(r["computed"]["drift_ms"], 0)

    def test_nanosecond_precision_and_fraction(self):
        r = core.evaluate_temporal("2026-10-15T10:13:32.999999999Z", BASE)
        self.assertEqual(r["computed"]["drift_ms"], -0.000001)
        self.assertEqual(r["matched_rule"], "tp001-r3b")
        r = core.evaluate_temporal("2026-10-15T10:13:33,250Z", BASE)
        self.assertEqual(r["computed"]["drift_ms"], 250)

    def test_adjustment(self):
        r = core.evaluate_temporal("2026-10-15T10:13:23Z", BASE, adjustment_ms=9_800)
        self.assertEqual(r["computed"]["drift_ms"], -200)
        self.assertEqual(r["matched_rule"], "tp001-r3b")
        with self.assertRaises(core.TimestampError):
            core.evaluate_temporal(BASE, BASE, adjustment_ms=1.5)

    def test_rejections(self):
        for bad in ("2026-10-15T10:13:33", "2026-10-15 10:13:33.5", "2026-02-30T00:00:00Z",
                    "2026-12-31T23:59:60Z", "15/10/2026 10:13", "2026-10-15T10:13:33+25:00", ""):
            with self.subTest(bad=bad), self.assertRaises(core.TimestampError):
                core.evaluate_temporal(bad, BASE)

    def test_pre_1970_and_crossing_midnight(self):
        r = core.evaluate_temporal("1969-12-31T23:59:59Z", "1970-01-01T00:00:00Z")
        self.assertEqual(r["computed"]["drift_ms"], -1000)
        self.assertEqual(r["computed"]["file_creation_utc"], "1969-12-31T23:59:59Z")
        r = core.evaluate_temporal("2026-10-16T00:00:00-03:00", "2026-10-16T02:59:59Z")
        self.assertEqual(r["computed"]["drift_ms"], 1000)

    def test_rule_grammar_refuses_code(self):
        for expr in ("drift_ms < __import__('os')", "x < 1", "drift_ms < 1 || drift_ms > 2", "drift_ms < 1 && drift_ms < 2"):
            with self.subTest(expr=expr), self.assertRaises(ValueError):
                rules.parse_interval(expr)


# ---------------------------------------------------------------------------
# Documentos
# ---------------------------------------------------------------------------

def ref_mod11_chave(s: str) -> int:
    """Implementação de referência independente (pesos explícitos)."""
    pesos = [2, 3, 4, 5, 6, 7, 8, 9] * 6
    soma = sum((ord(c) - 48) * p for c, p in zip(reversed(s), pesos))
    resto = soma % 11
    return 0 if resto in (0, 1) else 11 - resto


def ref_mod10(s: str) -> int:
    soma = 0
    for i, c in enumerate(reversed(s)):
        prod = int(c) * (2 if i % 2 == 0 else 1)
        soma += sum(int(x) for x in str(prod))
    return (10 - soma % 10) % 10


def make_chave(prefix43: str) -> str:
    return prefix43 + str(ref_mod11_chave(prefix43))


class TestDocuments(unittest.TestCase):
    # Linhas digitáveis reais de exemplos públicos (os quatro DVs conferem).
    BANCARIAS = ["23793381286008301352856000063307789840000150000", "00190500954014481606906809350314337370000000100"]
    ARRECADACAO = ["836200000005667800481000180975657313001589636081", "846700000017435900240209024050002435842210108119"]

    def test_known_linhas(self):
        for ld in self.BANCARIAS + self.ARRECADACAO:
            with self.subTest(ld=ld):
                r = documents.check_document(ld)
                self.assertTrue(r["valido"], r["verificacoes"])
                # o código de barras reconstruído também precisa validar
                self.assertTrue(documents.check_document(r["codigo_barras"], "codigo-barras")["valido"])

    def test_formatted_input(self):
        r = documents.check_document("23793.38128 60083.013528 56000.063307 7 89840000150000")
        self.assertTrue(r["valido"])
        self.assertEqual(r["campos"]["banco"], "237")
        self.assertEqual(r["campos"]["valor"], "1500.00")

    def test_single_digit_errors_in_fields_1_to_3_are_detected(self):
        ld = self.BANCARIAS[0]
        for pos in [i for i in range(32) if i not in (9, 20, 31)]:
            d = ld[pos]
            for alt in "0123456789":
                if alt == d:
                    continue
                with self.subTest(pos=pos, alt=alt):
                    self.assertFalse(documents.check_document(ld[:pos] + alt + ld[pos + 1:])["valido"])

    def test_mod10_against_reference(self):
        import random
        rnd = random.Random(20261206)
        for _ in range(2000):
            s = "".join(rnd.choice("0123456789") for _ in range(rnd.randint(1, 20)))
            self.assertEqual(documents.mod10(s), ref_mod10(s), s)

    def test_arrecadacao_mod11(self):
        # Monta uma linha de arrecadação com identificador de valor 8 (módulo 11).
        corpo = "8180000000" + "1" * 33  # 43 dígitos sem o DV geral
        dvg = ref_mod11_chave(corpo)
        barcode = corpo[:3] + str(dvg) + corpo[3:]
        blocos = [barcode[i:i + 11] for i in range(0, 44, 11)]
        linha = "".join(b + str(ref_mod11_chave(b)) for b in blocos)
        r = documents.check_document(linha)
        self.assertEqual(r["tipo"], "linha_digitavel_arrecadacao")
        self.assertTrue(r["valido"], r["verificacoes"])
        self.assertIn("módulo 11", r["verificacoes"][0]["campo"])

    def test_cnpj_and_cpf_dvs(self):
        self.assertEqual(documents.cnpj_dvs("12ABC34501DE"), "35")  # exemplo oficial da Receita Federal/Serpro
        self.assertEqual(documents.cnpj_dvs("112223330001"), "81")
        self.assertEqual(documents.cpf_dvs("529982247"), "25")

    def test_chave_numerica(self):
        chave = make_chave("3526101122233300018155001000012345" + "1" + "12345678")
        r = documents.check_document(chave)
        self.assertEqual(r["tipo"], "chave_acesso")
        self.assertTrue(r["valido"])
        self.assertEqual(r["alertas"], [])
        self.assertEqual(r["campos"]["emitente"]["tipo"], "CNPJ")
        self.assertTrue(r["campos"]["modelo"].startswith("55"))

    def test_chave_cnpj_alfanumerico(self):
        chave = make_chave("352610" + "12ABC34501DE35" + "55001000012345" + "1" + "12345678")
        r = documents.check_document(chave.lower())  # a caixa é uniformizada
        self.assertTrue(r["valido"])
        self.assertEqual(r["campos"]["emitente"]["tipo"], "CNPJ alfanumérico")

    def test_chave_emitida_por_cpf(self):
        chave = make_chave("352610" + "00052998224725" + "55001000012345" + "1" + "12345678")
        self.assertEqual(documents.check_document(chave)["campos"]["emitente"]["tipo"], "CPF")

    def test_chave_invalida_e_alertas(self):
        # Chave ilustrativa encontrada em material de suporte: DV correto seria 0.
        r = documents.check_document("43260812345678000199550010000123451123456789", "chave")
        self.assertFalse(r["valido"])
        self.assertEqual(r["verificacoes"][0]["calculado"], "0")
        self.assertTrue(r["alertas"])  # CNPJ fictício
        r = documents.check_document(make_chave("9926131122233300018155001000012345" + "1" + "12345678"), "chave")
        self.assertTrue(any("UF" in a for a in r["alertas"]))
        self.assertTrue(any("mês" in a for a in r["alertas"]))

    def test_letters_outside_cnpj_positions_rejected(self):
        with self.assertRaises(ValueError):
            documents.check_document("35A610" + "1" * 38, "chave")

    def test_ambiguity_reported_for_44_digits(self):
        r = documents.check_document("1" * 44)
        self.assertIn("ambiguidade", r)

    def test_bad_lengths(self):
        for bad in ("123", "1" * 46, "7" * 48):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                documents.check_document(bad)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.a = self.dir / "exemplo-sintetico.txt"
        self.a.write_bytes(SYNTHETIC)
        self.b = self.dir / "copia.txt"
        self.b.write_bytes(SYNTHETIC)
        self.c = self.dir / "alterado.txt"
        self.c.write_bytes(SYNTHETIC.replace(b"exemplo", b"Exemplo"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_exit_codes(self):
        self.assertEqual(run_cli("sameness", str(self.a), str(self.b))[0], 0)
        self.assertEqual(run_cli("sameness", str(self.a), str(self.c))[0], 4)
        self.assertEqual(run_cli("sameness", str(self.a), "0" * 40)[0], 3)
        self.assertEqual(run_cli("sameness", str(self.a), "lixo")[0], 2)
        self.assertEqual(run_cli("sameness", str(self.dir / "nao-existe.txt"), str(self.b))[0], 2)
        self.assertEqual(run_cli("temporal", "2026-10-15T10:13:23Z", BASE)[0], 4)
        self.assertEqual(run_cli("temporal", "2026-10-15T10:13:33Z", BASE)[0], 0)
        self.assertEqual(run_cli("temporal", "2026-10-15T10:13:30Z", BASE)[0], 3)
        self.assertEqual(run_cli("check-doc", TestDocuments.BANCARIAS[0])[0], 0)
        self.assertEqual(run_cli("check-doc", "43260812345678000199550010000123451123456789")[0], 4)
        self.assertEqual(run_cli()[0], 2)

    def test_hash_against_file_and_auto_algorithm(self):
        code, out, _ = run_cli("sameness", str(self.a), "0x" + SYNTHETIC_SHA256.upper(), "--json")
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["items"]["presentation"]["origin"], "informed")
        sha1 = hashlib.sha1(SYNTHETIC).hexdigest()
        self.assertEqual(run_cli("sameness", str(self.a), sha1)[0], 3)
        self.assertEqual(run_cli("sameness", str(self.a), sha1, "--algo", "auto")[0], 0)
        self.assertEqual(run_cli("sameness", str(self.a), sha1, "--algo", "sha1")[0], 0)

    def test_case_json_written_and_not_overwritten(self):
        out = self.dir / "saida.json"
        code, _, _ = run_cli("sameness", str(self.a), str(self.b), "--case-json", str(out))
        self.assertEqual(code, 0)
        graph = json.loads(out.read_text(encoding="utf-8"))
        names = [f.get("uco-observable:fileName") for n in graph["@graph"] for f in n.get("uco-core:hasFacet", [])]
        self.assertIn("exemplo-sintetico.txt", names)
        self.assertNotIn(str(self.dir), out.read_text(encoding="utf-8"))  # caminho local não é serializado
        self.assertEqual(run_cli("sameness", str(self.a), str(self.b), "--case-json", str(out))[0], 2)
        self.assertEqual(run_cli("sameness", str(self.a), str(self.b), "--case-json", str(out), "--force")[0], 0)

    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["--version"])
        self.assertIn(__version__, out.getvalue())


if __name__ == "__main__":
    unittest.main()
