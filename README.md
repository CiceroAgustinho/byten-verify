# byten-verify

Utilitário de linha de comando, em Python puro (somente biblioteca padrão, Python 3.10 ou superior), que executa localmente três conferências usadas na triagem de prova digital:

| Comando | Regra | O que faz |
|---|---|---|
| `sameness` | BYTEN:PC-001 v1.1.0 | Calcula o resumo criptográfico de arquivos em blocos, compara em tempo constante e emite o desfecho RL-001, RL-002 ou RL-003. Exporta, se solicitado, o grafo JSON-LD CASE/UCO 1.5.0. |
| `temporal` | BYTEN:TP-001 v4.1.0 | Normaliza dois carimbos ISO 8601 para UTC, calcula a deriva em milissegundos e aplica as faixas da regra publicada. |
| `check-doc` | Módulos 10 e 11 | Confere os dígitos verificadores de linha digitável de boleto (47 ou 48 dígitos), código de barras (44) e chave de acesso de NF-e e demais DF-e (44 caracteres, inclusive com CNPJ alfanumérico). |

Nenhum dado é transmitido pela rede. As regras aplicadas estão embutidas no pacote e cada veredito informa a versão e, no caso da TP-001, o SHA-256 da forma canônica da regra.

Documentação de referência:

* Verificador de Admissibilidade: <https://byten.com.br/verificador-admissibilidade>
* Perfil de interoperabilidade CASE/UCO: <https://byten.com.br/case-uco>
* Protocolo de Integridade Probatória na Cessão: <https://byten.com.br/protocolo-integridade-cessao>

## Fundamentação

A cadeia de custódia está disciplinada nos arts. 158-A a 158-F do Código de Processo Penal. A mesmidade do vestígio digital, isto é, a demonstração de que o objeto apresentado é o mesmo que foi adquirido, é usualmente verificada pela comparação de resumos criptográficos calculados na aquisição e na apresentação, conforme as diretrizes da ISO/IEC 27037 para identificação, coleta, aquisição e preservação de evidência digital.

Igualdade de resumo é condição necessária, não suficiente, da integridade da cadeia de custódia. Os resultados deste utilitário têm natureza de triagem indiciária: não são assinados, não substituem o exame pericial e não constituem Pacote Probatório Criptográfico (PPC).

## Instalação

PyPI (Python 3.10 ou superior):

```
pip install byten-verify
```

Plugin para agentes compatíveis com Agent Skills (Claude Code e claude.ai), executando localmente a cópia verificada do `byten-verify 1.1.1` sem acesso à rede:

```
/plugin marketplace add CiceroAgustinho/byten-forensic-rules
/plugin install byten-forensic-rules@byten
```

Arch Linux (AUR):

```
yay -S python-byten-verify
```

openSUSE (OBS, projeto `home:byten`): consulte a página do pacote em <https://build.opensuse.org/package/show/home:byten/python-byten-verify>.

A partir do código-fonte, em qualquer sistema com Python 3.10 ou superior:

```
python -m pip install .
```

Sem instalar, a partir da raiz do projeto:

```
python -m byten_verify --help        (com PYTHONPATH=src)
```

## Uso

### Mesmidade (PC-001)

```
byten-verify sameness aquisicao.E01 apresentacao.E01
byten-verify sameness laudo.pdf 33176221d87ba01e60bc650f7fb98d048ba925672328c5fdfebb2ec24df9d6eb
byten-verify sameness laudo.pdf <hash-sha1> --algo auto
byten-verify sameness aquisicao.E01 apresentacao.E01 --case-json resultado.case.json
```

Cada argumento pode ser um arquivo (o resumo é calculado localmente) ou um resumo hexadecimal informado. Havendo arquivo com o nome informado, ele tem precedência. O resumo informado aceita maiúsculas, prefixo `0x` e espaços nas pontas.

`--algo` define o algoritmo aplicado aos arquivos: `sha256` (padrão), `sha384`, `sha512`, `sha224`, `sha1`, `md5` ou `auto`, que adota o algoritmo do resumo informado. MD5 e SHA-1 são aceitos para conferência de registros legados, sempre com ressalva expressa de colisão prática demonstrada.

Desfechos:

| Código | Classificação | Significado |
|---|---|---|
| BYTEN:RL-001 | `sameness_confirmed` | Resumos idênticos |
| BYTEN:RL-002 | `algorithm_mismatch` | Resumos de algoritmos distintos: comparação impossível |
| BYTEN:RL-003 | `chain_of_custody_break` | Resumos distintos |

### Exportação CASE/UCO

`--case-json ARQUIVO` grava o grafo no perfil `byten-case-pc001 1.0.0` (CASE 1.5.0 / UCO 1.5.0). O arquivo não é sobrescrito sem `--force`. O grafo traz apenas o nome do arquivo (nunca o caminho local), o tamanho e o resumo; nomes com caracteres invisíveis ou de controle bidirecional (por exemplo, U+202E) são serializados como sequência de escape e o fato é registrado na descrição do item.

O instrumento é declarado como `uco-tool:Tool` próprio (`kb:tool-9e417cb4-410b-5da3-bc54-03188ffcf021`), distinto do módulo do navegador; a organização mantém o IRI do perfil publicado, o que permite unir exportações das duas origens.

Validação com o validador oficial do projeto CASE:

```
pip install case-utils==0.18.0
case_validate resultado.case.json
```

### Conformidade cronológica (TP-001)

```
byten-verify temporal 2026-10-15T10:13:23Z 2026-10-15T10:13:33Z
byten-verify temporal 2026-10-15T07:13:23-03:00 2026-10-15T10:13:33Z --ajuste-ms 250
```

O primeiro carimbo é a criação do arquivo; o segundo, o registro externo de referência. A deriva é `(arquivo - evento) + ajuste`, em milissegundos, com precisão de nanossegundo. Carimbos sem fuso horário são recusados, porque a regra exige normalização UTC. Segundo intercalar (`:60`) não é representável e deve ser tratado pelo ajuste documentado.

| Faixa (ms) | Regra | Desfecho | Severidade | Classificação |
|---|---|---|---|---|
| deriva < -15000 | tp001-r1 | RL-003 | CRITICAL | `impossible_causality` |
| -15000 a -5000 | tp001-r2 | RL-003 | HIGH | `hard_paradox` |
| -5000 a -300 | tp001-r3 | RL-002 | MEDIUM | `contextual_anomaly` |
| -300 a 0 | tp001-r3b | RL-001 | LOW | `within_sync_tolerance` |
| deriva >= 0 | tp001-r4 | RL-001 | LOW | `normal_chronology` |

Limite inferior inclusivo, limite superior exclusivo. As faixas são lidas da regra embutida, e não reescritas no código; a suíte de testes confirma que elas particionam o eixo sem lacuna nem sobreposição.

A proteção `detectCloudSyncArtifacts` declarada na regra depende de metadados de sincronização que não são insumo da TP-001; o utilitário informa que ela não foi avaliada.

### Dígitos verificadores (check-doc)

```
byten-verify check-doc "23793.38128 60083.013528 56000.063307 7 89840000150000"
byten-verify check-doc 836200000005667800481000180975657313001589636081
byten-verify check-doc 35261011222333000181550010000123451123456784 --tipo chave
```

Um número com 44 dígitos pode ser chave de acesso ou código de barras de boleto; havendo dúvida, o resultado indica a ambiguidade e `--tipo chave` ou `--tipo codigo-barras` fixa a leitura. Desde a NT Conjunta 2025.001, as posições 7 a 18 da chave podem conter letras (CNPJ alfanumérico), e o cálculo usa o código ASCII do caractere menos 48.

DV válido demonstra apenas a integridade da numeração. A existência e a situação de uma NF-e se confirmam na consulta pública da SEFAZ; a autenticidade de um boleto, junto à instituição emissora.

### Saída JSON e códigos de retorno

Todos os comandos aceitam `--json`. Códigos de saída: `0` para RL-001 ou DV válido, `3` para RL-002, `4` para RL-003 ou DV inválido, `2` para erro de uso ou de entrada.

## Testes

```
python -m unittest discover -s tests -v
```

A suíte reproduz os 420 vetores oficiais da PC-001, reconstrói byte a byte o exemplo CASE publicado em <https://byten.com.br/case-uco>, verifica as fronteiras de todas as faixas da TP-001 e os algoritmos de módulo 10 e 11 com exemplos públicos. Se `case_validate` estiver instalado, os grafos de RL-001, RL-002 e RL-003 também passam pelo validador oficial.

## Licença

MIT. Consulte o arquivo LICENSE.
