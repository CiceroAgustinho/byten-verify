"""Auditoria do HTML servido nas páginas dos pacotes (AUR, Repology, OBS).

Uso:
    python tools/auditar_links.py
    python tools/auditar_links.py https://outra.url/pagina ...

Para cada URL informa: status HTTP, cabeçalho X-Robots-Tag, meta robots,
link canônico e cada <a> cujo href aponta para byten.com.br, com o atributo
rel (vazio significa link sem nofollow, ugc ou sponsored).

Limitação importante: o AUR usa o Anubis, que entrega a clientes automatizados
uma página de desafio com <meta name="robots" content="noindex,nofollow">.
Essa página não é a página do pacote. O script identifica o caso e avisa; a
conferência definitiva deve ser feita no navegador (Ctrl+U) e na Inspeção de
URL do Google Search Console, que busca a página como o Googlebot.
"""

from __future__ import annotations

import sys
import urllib.error
import urllib.request
from html.parser import HTMLParser

DEFAULT_URLS = [
    "https://aur.archlinux.org/packages/python-byten-verify",
    "https://repology.org/project/python:byten-verify/information",
    "https://build.opensuse.org/package/show/home:byten/python-byten-verify",
]
TARGET = "byten.com.br"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) byten-verify-auditoria/1.1.0"


class Inspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta_robots: list[str] = []
        self.canonical: str | None = None
        self.links: list[tuple[str, str]] = []
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta" and a.get("name", "").lower() in ("robots", "googlebot"):
            self.meta_robots.append(f"{a.get('name')}={a.get('content', '')}")
        elif tag == "link" and "canonical" in a.get("rel", "").lower():
            self.canonical = a.get("href")
        elif tag == "a" and TARGET in a.get("href", ""):
            self.links.append((a["href"], a.get("rel", "")))
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def audit(url: str) -> bool:
    print("=" * 78)
    print(url)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status = resp.status
            headers = resp.headers
            body = resp.read().decode(resp.headers.get_content_charset() or "utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status, headers, body = exc.code, exc.headers, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        print(f"  falha de conexão: {exc}")
        return False

    ins = Inspector()
    ins.feed(body)
    print(f"  status HTTP:    {status}")
    print(f"  título:         {ins.title.strip()[:70]}")
    print(f"  X-Robots-Tag:   {headers.get('X-Robots-Tag', '(ausente)')}")
    print(f"  meta robots:    {', '.join(ins.meta_robots) or '(ausente)'}")
    print(f"  canonical:      {ins.canonical or '(ausente)'}")

    if "anubis" in body.lower() and not ins.links:
        print("  ATENÇÃO: página de desafio do Anubis, não a página do pacote.")
        print("           Confira no navegador (Ctrl+U) e na Inspeção de URL do Search Console.")
        return False

    noindex = any("noindex" in m.lower() for m in ins.meta_robots) or "noindex" in str(headers.get("X-Robots-Tag", "")).lower()
    ok = status == 200 and not noindex and bool(ins.links)
    if not ins.links:
        print(f"  nenhum <a> apontando para {TARGET}")
    for href, rel in ins.links:
        flags = {t.strip().lower() for t in rel.split()}
        bad = flags & {"nofollow", "ugc", "sponsored"}
        print(f"  <a href=\"{href}\"> rel=\"{rel}\" -> {'NÃO segue (' + ', '.join(sorted(bad)) + ')' if bad else 'segue'}")
        ok = ok and not bad
    print(f"  resultado:      {'CONFORME' if ok else 'NÃO CONFORME'}")
    return ok


def main(argv: list[str]) -> int:
    urls = argv or DEFAULT_URLS
    results = [audit(u) for u in urls]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
