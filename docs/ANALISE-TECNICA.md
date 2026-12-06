# Análise técnica da especificação e decisões de implementação

Revisão de 06/12/2026 sobre a especificação do `byten-verify` 1.1.0 e sobre o material de apoio (`tp001.rules.json`, `hashCompare.js`, `pc001.vectors.json`, `byten-pc001-mesmidade.case.json`, página CASE/UCO, resposta do servidor MCP e documento DID). Cada item indica o que foi constatado, a fonte e o que foi feito.

## 1. Premissa de publicação (links nos três canais)

### 1.1 O que foi verificado na fonte

| Canal | Onde o link é gerado | Atributo `rel` | Observação |
|---|---|---|---|
| AUR | aurweb, `templates/partials/packages/details.html`, linha "Upstream URL" | nenhum | O mesmo aurweb aplica `rel="nofollow"` à página inicial do perfil de usuário, mas não à URL do pacote. |
| Repology | repology-rs, `repology-webapp/templates/project/information.html`, seção "Homepage links" | nenhum | O link de verificação de estado (`/link/...`) é `nofollow`; o link da página inicial, não. |
| OBS | open-build-service, `webui/package/_basic_info.html.haml` (`link_to(package.url, package.url)`) | nenhum | O `robots.txt` do OBS bloqueia `/source/`, `/package/view_file` e outros, mas não `/package/show`. |

Conclusão: nos modelos de página vigentes, a URL do projeto é renderizada como link comum, sem `nofollow`. A premissa técnica está correta.

### 1.2 Pontos que a especificação não considerava

1. **Auditoria por curl no AUR gera falso negativo.** O AUR está protegido pelo Anubis. Clientes automatizados recebem uma página de desafio com `<meta name="robots" content="noindex,nofollow">`. O roteiro original (auditar com curl e PowerShell e exigir ausência de `noindex`) reprovaria um pacote correto. Os scripts entregues detectam essa situação, e o manual indica a conferência válida: navegador (Ctrl+U) e Inspeção de URL do Search Console.
2. **O Repology não indexa o OBS pessoal.** Projetos `home:...` não são repositórios rastreados; o projeto no Repology terá apenas o AUR como origem.
3. **No OBS, a URL exibida vem do metadado do pacote**, e não do campo `URL:` do `.spec`. É preciso preenchê-la na interface (Edit) ou com `osc meta pkg`.
4. **`home:byten` depende do nome de usuário.** O projeto pessoal é sempre `home:<usuario>`.
5. **Expectativa de efeito.** Link sem `nofollow` em página de pacote recém-criada, com poucos links internos apontando para ela, transfere pouca relevância. O ganho consistente é outro: uma ferramenta citável, instalável por gerenciador de pacotes e auditável, ligada ao domínio. Convém não atribuir ao canal resultado de posicionamento que ele não garante.
6. **Regras do AUR.** O AUR aceita pacotes úteis a terceiros e mantidos. Pacote percebido como veículo de divulgação é removido por pedido de exclusão. Por isso o pacote entregue tem função real, testes, documentação neutra e descrição técnica; o compromisso de manutenção (responder comentários, publicar correções) passa a ser do mantenedor.
7. **`url` do PKGBUILD.** O campo deve indicar a página do projeto. `https://byten.com.br` é aceitável como página do desenvolvedor; uma página própria do utilitário no domínio (por exemplo, uma seção em `/verificador-admissibilidade`) seria ainda mais defensável perante os revisores e mais útil ao visitante.

## 2. Checksum do PKGBUILD

A especificação previa "publicar a tag com o tarball anexado para o sha256sums bater". Dois cuidados:

* O arquivo automático do GitHub (`archive/refs/tags/v1.1.0.tar.gz`) não é o sdist; tem conteúdo e resumo diferentes. O `source` aponta para o anexo da release (`releases/download/v1.1.0/byten_verify-1.1.0.tar.gz`).
* O sdist não é reprodutível entre máquinas (datas de modificação no tar, cabeçalho gzip). O SHA-256 declarado (`7e0f8764...51a6a`) é o do arquivo entregue em `dist/`. Esse arquivo deve ser anexado sem ser gerado de novo. Se for preciso gerar outro, atualize com `updpkgsums` e `makepkg --printsrcinfo > .SRCINFO`.

O teste do ciclo `build()`, `check()` e `package()` do PKGBUILD foi executado sobre esse sdist: conferência do resumo, construção do wheel sem isolamento, 48 testes aprovados e instalação com `python -m installer`, incluindo a licença em `/usr/share/licenses`.

## 3. PC-001 (mesmidade)

| Constatação | Tratamento |
|---|---|
| `hmac.compare_digest` com `str` exige texto ASCII; entrada arbitrária levantaria `TypeError`. | A comparação ocorre somente após a normalização, que garante hexadecimal ASCII. Um teste confirma o uso da função. |
| Em Python, `re.match(r"^[0-9a-f]+$")` aceita `\n` final, porque `$` casa antes da quebra. | Uso de `fullmatch`. |
| `str.strip()` do Python e `String.prototype.trim()` do JavaScript não removem o mesmo conjunto: o JS remove U+FEFF e preserva U+001C a U+001F; o Python faz o inverso. Os 420 vetores não cobrem esses casos. | Adotado o conjunto do JavaScript, para desfecho idêntico ao do navegador. Recomenda-se acrescentar ao gerador de vetores casos com U+FEFF e U+001C, fixando o comportamento também no servidor. |
| A regra só compara resumos; a especificação pedia arquivo contra arquivo ou hash. | Cada argumento pode ser arquivo ou resumo; havendo arquivo com o nome, ele tem precedência. |
| `--algo sha256` contra resumo SHA-1 informado resulta em RL-002, o que é correto mas pouco prático com registros legados. | Mantido o padrão `sha256`; acrescentado `--algo auto`, que adota o algoritmo do resumo informado e mantém a ressalva para MD5 e SHA-1. |

Os 420 vetores oficiais passam (171 RL-001, 138 RL-003, 101 RL-002, 10 erros).

## 4. Exportação CASE/UCO

* O exemplo publicado foi validado com `case-utils` 0.18.0: `Conforms: True`.
* A suíte reconstrói esse exemplo de forma idêntica (comparação estrutural do JSON), usando o perfil de instrumento do navegador com os UUIDs e horários fixos do exemplo.
* **Instrumento próprio.** Reutilizar no CLI o IRI `kb:tool-dda6943b-...` declararia como instrumento uma ferramenta que não executou a ação. O CLI usa `kb:tool-9e417cb4-410b-5da3-bc54-03188ffcf021` (UUID versão 5 derivado do endereço do repositório, estável entre versões) e mantém o IRI da organização, o que preserva a junção de grafos.
* RL-002 e RL-003 têm enunciados próprios; RL-001 com MD5 ou SHA-1 registra a ressalva. Os quatro casos (RL-001 SHA-256, RL-001 MD5, RL-002, RL-003 com U+202E no nome) passam no `case_validate`.
* Caminho local nunca é serializado; o nome passa pelo tratamento descrito na página CASE/UCO (escape de U+202E e congêneres e de `< > &`, substituição de caracteres inválidos em `xsd:string` por U+FFFD com registro da quantidade).

## 5. TP-001 (cronologia)

| Constatação | Tratamento |
|---|---|
| `datetime.fromisoformat` no Python 3.10 não aceita o sufixo `Z` nem frações diferentes de 3 ou 6 dígitos. | Interpretador próprio, estrito, com fuso obrigatório e fração de até 9 dígitos; aritmética inteira em nanossegundos. |
| Segundo intercalar (`:60`) não é representável em `datetime`. | Recusado com orientação para usar o ajuste documentado (`--ajuste-ms`). |
| `datetime.fromtimestamp` recusa instantes anteriores a 1970 no Windows. | Conversão por soma a partir da época. |
| As faixas não deveriam ser reescritas à mão no código. | As expressões são lidas da regra embutida por uma gramática restrita (`drift_ms OP inteiro`, unidas por `&&`), sem `eval`. Os testes provam que as cinco faixas particionam o eixo, nas fronteiras com resolução de 1 ns. |
| `detectCloudSyncArtifacts: true` está declarado, mas a regra não recebe metadados de sincronização. | O veredito informa que a proteção não foi avaliada. |

A resposta registrada do servidor (`drift_ms: -10000`, `hard_paradox`, `epistemic_confidence: 0.945`) é reproduzida: 0,945 é o ponto médio do intervalo [0,92; 0,97] da faixa `tp001-r2`.

## 6. check-doc

* **A chave de acesso deixou de ser só numérica.** Pela NT Conjunta 2025.001 (CNPJ alfanumérico), as posições 7 a 18 podem conter letras, e o DV passa a usar o código ASCII menos 48. A especificação ("44 dígitos") ficou desatualizada; a implementação aceita os dois formatos. O exemplo oficial de CNPJ alfanumérico `12.ABC.345/01DE-35` está nos testes.
* **44 dígitos são ambíguos**: também é o comprimento do código de barras do boleto. O modo automático testa as duas leituras e informa a ambiguidade; `--tipo` fixa a interpretação.
* **48 dígitos** é a linha de arrecadação (inicia com 8), cujo módulo depende do terceiro dígito (6 ou 7, módulo 10; 8 ou 9, módulo 11).
* **Fator de vencimento** reiniciou em 1000 no dia 22/02/2025; o resultado mostra a data nos dois ciclos.
* Limite de escopo explicitado na saída: DV válido não atesta existência nem autenticidade do documento.

## 7. Observações sobre o material de apoio

1. **CORS do endpoint MCP.** A resposta de `https://byten.com.br/mcp/stream` traz `Access-Control-Allow-Origin: *` junto com `Access-Control-Allow-Credentials: true`. Pela especificação Fetch, o navegador rejeita a resposta a uma requisição com credenciais quando a origem permitida é `*`; a combinação, portanto, não produz o efeito pretendido e costuma ser apontada em auditorias de segurança como configuração incorreta. Recomenda-se listar as origens permitidas ou retirar `Allow-Credentials`.
2. **Conclusão jurídica em regra de triagem.** O servidor devolve `"admissibility": "INADMISSIBLE"`. A própria documentação qualifica o resultado como indiciário; a admissibilidade é juízo do magistrado. Sugere-se substituir por um indicador técnico (por exemplo, `triage_flag`). O CLI não emite juízo de admissibilidade.
3. **Nome inconsistente com a severidade.** O servidor nomeia o desfecho da faixa `tp001-r2` (severidade HIGH) como "Paradoxo Temporal Crítico", enquanto CRITICAL é a severidade da faixa `tp001-r1`.
4. **Endereço do MCP.** A lista de URLs traz `wss://byten.com.br/mcps`; o documento DID declara `wss://byten.com.br/mcp`.
5. **Contagens da lista de URLs.** Seções 2, 3, 4 e 8 anunciam 10, 14, 15 e 20 URLs, mas listam 11, 20, 16 e 21.
6. **Vetores PC-001.** O campo `count` (420) confere com o número de vetores.
7. **Nome da conta no GitHub.** A conta atual é `CiceroAgustinho`. O endereço antigo `github.com/Agustinhoce/BYTEN-Forensic-Ontology` ainda funciona porque o GitHub redireciona nomes renomeados, mas o redirecionamento deixa de existir se outra pessoa registrar o nome antigo. O pacote usa apenas `CiceroAgustinho`. Recomenda-se atualizar as referências antigas no documento DID (`#code`), nos registros do Zenodo e do Wikidata e na lista de URLs.
