# Manual de teste local e de publicação do byten-verify 1.1.0

Este manual cobre, na ordem: teste local no CMD do Windows, publicação da release no GitHub, envio ao AUR, verificação no Repology, publicação no openSUSE Build Service e auditoria do HTML servido. Cada etapa só deve começar quando a anterior estiver concluída e conferida.

Convenções: linhas iniciadas por `C:\...>` são comandos do CMD; linhas iniciadas por `$` são comandos do terminal Linux (WSL).

## Parte 1. Teste local no CMD do Windows

### 1.1 Pré-requisitos

1. Instale o Python 3.12 ou 3.13 a partir de <https://www.python.org/downloads/windows/>, marcando a opção que instala o inicializador `py`.
2. Confira:

```
C:\>py -3 --version
Python 3.13.x
```

Qualquer versão a partir da 3.10 serve.

### 1.2 Extração

Extraia `byten-verify-1.1.0-repositorio.zip` em `C:\byten`. A estrutura esperada é `C:\byten\byten-verify\src\byten_verify\...`.

```
C:\>cd /d C:\byten\byten-verify
C:\byten\byten-verify>dir /b
```

Devem aparecer `src`, `tests`, `packaging`, `tools`, `dist`, `pyproject.toml`, `README.md`, entre outros.

### 1.3 Validação completa em um comando

```
C:\byten\byten-verify>py -3 tools\validar_local.py
```

O script roda a suíte de testes, executa os três comandos com arquivos sintéticos, confere os códigos de saída e compara o SHA-256 de `dist\byten_verify-1.1.0.tar.gz` com o declarado no `PKGBUILD` e no `.SRCINFO`. Resultado esperado na última linha: `17 de 17 verificações aprovadas.` (ou 16 de 16, se o `case_validate` não estiver instalado; essa etapa é opcional).

### 1.4 Suíte de testes isolada

```
C:\byten\byten-verify>py -3 -m unittest discover -s tests -v
```

Resultado esperado: `Ran 48 tests ... OK` (com `skipped=1` se o `case_validate` não estiver instalado).

### 1.5 Uso sem instalar

```
C:\byten\byten-verify>set PYTHONPATH=src
C:\byten\byten-verify>py -3 -m byten_verify --version
byten-verify 1.1.0
```

Crie o arquivo sintético da página CASE/UCO. Atenção: não use `echo` do CMD, que grava CRLF e altera o resumo; use o Python para gravar os 40 bytes exatos:

```
C:\byten\byten-verify>py -3 -c "open('exemplo-sintetico.txt','wb').write(b'BYTEN PC-001 exemplo sintetico CASE/UCO\n')"
C:\byten\byten-verify>certutil -hashfile exemplo-sintetico.txt SHA256
```

O `certutil` deve mostrar `33176221d87ba01e60bc650f7fb98d048ba925672328c5fdfebb2ec24df9d6eb`, o mesmo valor publicado em <https://byten.com.br/case-uco>. Essa conferência por ferramenta independente do sistema operacional é recomendável em qualquer exame.

Mesmidade (arquivo contra resumo informado, com exportação CASE):

```
C:\byten\byten-verify>py -3 -m byten_verify sameness exemplo-sintetico.txt 33176221d87ba01e60bc650f7fb98d048ba925672328c5fdfebb2ec24df9d6eb --case-json saida.case.json
C:\byten\byten-verify>echo %ERRORLEVEL%
0
```

Algoritmos distintos (RL-002, código 3) e adoção automática do algoritmo:

```
C:\byten\byten-verify>py -3 -m byten_verify sameness exemplo-sintetico.txt 2451bf94c67ea570512b5d5cb1e4a3c0f6d056f7
C:\byten\byten-verify>py -3 -m byten_verify sameness exemplo-sintetico.txt 2451bf94c67ea570512b5d5cb1e4a3c0f6d056f7 --algo auto
```

O primeiro termina em RL-002; o segundo calcula SHA-1 do arquivo e termina em RL-001 com ressalva de algoritmo fraco.

Cronologia (deriva de -10000 ms, faixa `tp001-r2`, `hard_paradox`):

```
C:\byten\byten-verify>py -3 -m byten_verify temporal 2026-10-15T10:13:23Z 2026-10-15T10:13:33Z
```

Carimbo sem fuso é recusado (código 2):

```
C:\byten\byten-verify>py -3 -m byten_verify temporal 2026-10-15T10:13:23 2026-10-15T10:13:33Z
```

Dígitos verificadores (use aspas quando houver espaços):

```
C:\byten\byten-verify>py -3 -m byten_verify check-doc "23793.38128 60083.013528 56000.063307 7 89840000150000"
C:\byten\byten-verify>py -3 -m byten_verify check-doc 35261011222333000181550010000123451123456784 --tipo chave
```

Saída em JSON, para integração com outros sistemas: acrescente `--json` a qualquer comando.

Códigos de saída: `0` RL-001 ou DV válido; `3` RL-002; `4` RL-003 ou DV inválido; `2` erro de uso ou de entrada.

### 1.6 Instalação em ambiente virtual

```
C:\byten\byten-verify>py -3 -m venv .venv
C:\byten\byten-verify>.venv\Scripts\activate
(.venv) C:\byten\byten-verify>pip install dist\byten_verify-1.1.0-py3-none-any.whl
(.venv) C:\byten\byten-verify>byten-verify --version
```

### 1.7 Validação CASE/UCO com o validador oficial (opcional)

```
(.venv) C:\byten\byten-verify>pip install case-utils==0.18.0
(.venv) C:\byten\byten-verify>case_validate saida.case.json
Validation Report
Conforms: True
```

## Parte 2. Release no GitHub

O `PKGBUILD` e o `.spec` apontam para o arquivo anexado à release, e não para o arquivo gerado automaticamente pelo GitHub (`archive/refs/tags/...`). São arquivos diferentes, com resumos diferentes. O SHA-256 declarado (`7e0f8764d098be89778a5233c937807439795bd2f8b80186135ad335fe051a6a`) corresponde ao arquivo `dist\byten_verify-1.1.0.tar.gz` entregue neste pacote, byte a byte. Anexe exatamente esse arquivo; não o gere novamente, porque o sdist leva datas de modificação e muda de resumo a cada geração.

### 2.1 Criar o repositório vazio (interface web)

Em <https://github.com/new>, com o proprietário `CiceroAgustinho`:

* Repository name: `byten-verify`
* Description: `Verificação local de mesmidade (PC-001), cronologia (TP-001) e DV de boleto e NF-e`
* Visibility: Public
* Add README: Off. Add .gitignore: No .gitignore. Add license: No license. O projeto já traz esses arquivos; criá-los no GitHub gera um commit inicial que impede o primeiro envio.
* Choose hash algorithm: mantenha **SHA-1**. O `git init` local cria repositório SHA-1, e um repositório remoto SHA-256 recusa esse envio. A opção não pode ser alterada depois.

Clique em Create repository. Depois, na página do repositório, use a engrenagem de About para preencher Website com `https://byten.com.br`.

### 2.2 Enviar o código e a tag

```
C:\byten\byten-verify>git config --global user.name "Cicero Agustinho"
C:\byten\byten-verify>git config --global user.email "agustinhoce@gmail.com"
C:\byten\byten-verify>git init -b main
C:\byten\byten-verify>git add .
C:\byten\byten-verify>git commit -m "byten-verify 1.1.0"
C:\byten\byten-verify>git remote add origin https://github.com/CiceroAgustinho/byten-verify.git
C:\byten\byten-verify>git push -u origin main
C:\byten\byten-verify>git tag -a v1.1.0 -m "byten-verify 1.1.0"
C:\byten\byten-verify>git push origin v1.1.0
```

No primeiro `git push`, o Git para Windows abre a janela de autenticação do GitHub no navegador. A pasta `dist` está no `.gitignore` e não vai para o repositório; ela segue como anexo da release.

### 2.3 Criar a release com o anexo (interface web)

1. Abra <https://github.com/CiceroAgustinho/byten-verify/releases/new>.
2. Choose a tag: `v1.1.0` (a que acabou de ser enviada).
3. Release title: `byten-verify 1.1.0`. Na descrição, cole o conteúdo de `CHANGELOG.md`.
4. Arraste para a área de anexos os arquivos `dist\byten_verify-1.1.0.tar.gz` e `dist\byten_verify-1.1.0-py3-none-any.whl`, sem renomear.
5. Publish release.

Alternativa por linha de comando: instale o GitHub CLI com `winget install --id GitHub.cli`, abra um novo CMD, rode `gh auth login` e depois:

```
C:\byten\byten-verify>gh release create v1.1.0 dist\byten_verify-1.1.0.tar.gz dist\byten_verify-1.1.0-py3-none-any.whl --title "byten-verify 1.1.0" --notes-file CHANGELOG.md
```

### 2.4 Conferir o anexo publicado

```
C:\byten>curl.exe -sSL -o conferencia.tar.gz https://github.com/CiceroAgustinho/byten-verify/releases/download/v1.1.0/byten_verify-1.1.0.tar.gz
C:\byten>certutil -hashfile conferencia.tar.gz SHA256
```

O valor tem de ser `7e0f8764d098be89778a5233c937807439795bd2f8b80186135ad335fe051a6a`. Se divergir, não prossiga: o arquivo anexado não é o entregue.

## Parte 3. AUR (Arch User Repository)

O envio ao AUR é feito por Git sobre SSH. No Windows, use o WSL. A distribuição Arch Linux oficial para WSL permite, além do envio, construir e testar o pacote com o próprio `makepkg` antes de publicar, o que é fortemente recomendado.

### 3.1 Preparar o WSL com Arch Linux

```
C:\>wsl --install archlinux
```

Dentro do Arch (o primeiro acesso entra como root):

```
$ pacman -Syu --noconfirm base-devel git openssh python python-build python-installer python-setuptools namcap
$ useradd -m perito && passwd perito && echo 'perito ALL=(ALL) ALL' > /etc/sudoers.d/perito
$ su - perito
```

### 3.2 Conta e chave SSH

1. Crie a conta em <https://aur.archlinux.org/register>.
2. Gere a chave e copie a parte pública:

```
$ ssh-keygen -t ed25519 -f ~/.ssh/aur -C "aur python-byten-verify"
$ cat ~/.ssh/aur.pub
```

3. Cole a chave pública em My Account, campo SSH Public Key, e salve com a senha da conta.
4. Configure o SSH:

```
$ cat >> ~/.ssh/config <<'EOF'
Host aur.archlinux.org
  IdentityFile ~/.ssh/aur
  User aur
EOF
$ chmod 600 ~/.ssh/config
```

### 3.3 Construir e testar antes de enviar

```
$ mkdir -p ~/aur && cd ~/aur
$ cp /mnt/c/byten/byten-verify/packaging/aur/PKGBUILD .
$ makepkg -f
$ namcap PKGBUILD
$ namcap python-byten-verify-1.1.0-1-any.pkg.tar.zst
$ makepkg --printsrcinfo > .SRCINFO
$ sudo pacman -U python-byten-verify-1.1.0-1-any.pkg.tar.zst
$ byten-verify --version
```

O `makepkg` baixa o anexo da release, confere o SHA-256, executa `build()`, `check()` (a suíte completa) e `package()`. O `.SRCINFO` gerado deve coincidir com `packaging/aur/.SRCINFO`; se houver diferença, vale o gerado.

### 3.4 Envio

```
$ cd ~ && git -c init.defaultBranch=master clone ssh://aur@aur.archlinux.org/python-byten-verify.git
$ cd python-byten-verify
$ cp ~/aur/PKGBUILD ~/aur/.SRCINFO .
$ git add PKGBUILD .SRCINFO
$ git commit -m "Versão inicial 1.1.0"
$ git push origin master
```

O clone de um nome ainda inexistente vem vazio, com aviso; isso é o esperado. O AUR aceita apenas o ramo `master` e recusa o envio se o `.SRCINFO` estiver ausente. A página fica disponível em <https://aur.archlinux.org/packages/python-byten-verify>.

Manutenção: o pacote passa a ser de sua responsabilidade. Responda aos comentários, publique atualizações e incremente `pkgrel` quando mudar apenas o empacotamento. Pacotes sem utilidade para terceiros ou abandonados são removidos mediante pedido dos Package Maintainers.

## Parte 4. Repology

Não há envio. O Repology lê o AUR periodicamente e cria o projeto `python:byten-verify`, normalizando o prefixo `python-`. Aguarde algumas horas e consulte <https://repology.org/project/python:byten-verify/information>. Os links de página inicial vêm do campo `url` dos pacotes indexados.

O Repology não indexa projetos pessoais do OBS (`home:...`); somente os repositórios oficiais do openSUSE. Portanto, nesta fase, a única origem do projeto no Repology será o AUR.

## Parte 5. openSUSE Build Service

### 5.1 Conta e projeto

1. Crie a conta em <https://build.opensuse.org> (botão Sign Up). O projeto pessoal se chama `home:<usuario>`; o endereço `home:byten` pressupõe o usuário `byten`. Se esse nome não estiver disponível, ajuste o nome do projeto em todos os comandos e na URL de auditoria.
2. Em `home:byten`, aba Repositories, adicione openSUSE Tumbleweed (Add from a Distribution). O `.spec` exige setuptools 77 ou superior, disponível no Tumbleweed; o Leap 15.6 tem versão anterior e não é alvo.

### 5.2 Envio pela interface web

1. Em `home:byten`, clique em Create Package, nome `python-byten-verify`, título `byten-verify`, descrição conforme `packaging/obs/package-meta.xml`.
2. Na página do pacote, use Add File para enviar `python-byten-verify.spec`, `python-byten-verify.changes` e `byten_verify-1.1.0.tar.gz` (o mesmo arquivo da release).
3. Clique em Edit e preencha o campo URL com `https://byten.com.br`. A URL exibida na página vem do metadado do pacote, e não do `.spec`.
4. Acompanhe a construção na coluna Build Results até o estado `succeeded`.

### 5.3 Envio pela linha de comando (`osc`, no WSL)

O `osc` é distribuído pelo próprio openSUSE. O caminho mais direto no Windows é uma instância openSUSE Tumbleweed no WSL:

```
C:\>wsl --install openSUSE-Tumbleweed
```

Dentro dela: `sudo zypper install osc obs-service-download_files`. Na primeira execução, o `osc` pede usuário e senha do OBS.

```
$ osc checkout home:byten
$ cd home:byten
$ osc mkpac python-byten-verify
$ cd python-byten-verify
$ cp /mnt/c/byten/byten-verify/packaging/obs/python-byten-verify.spec /mnt/c/byten/byten-verify/packaging/obs/python-byten-verify.changes /mnt/c/byten/byten-verify/packaging/obs/_service .
$ osc service manualrun
$ osc add python-byten-verify.spec python-byten-verify.changes _service byten_verify-1.1.0.tar.gz
$ osc commit -m "Versão inicial 1.1.0"
$ osc meta pkg home:byten python-byten-verify -F /mnt/c/byten/byten-verify/packaging/obs/package-meta.xml
$ osc results
```

`osc service manualrun` baixa o `Source0` declarado no `.spec`. Para testar localmente antes do envio: `osc build openSUSE_Tumbleweed x86_64`.

## Parte 6. Auditoria do HTML servido

### 6.1 Script Python (Windows, Linux ou macOS)

```
C:\byten\byten-verify>py -3 tools\auditar_links.py
```

### 6.2 PowerShell

```
C:\byten\byten-verify>powershell -ExecutionPolicy Bypass -File tools\auditar_links.ps1
```

### 6.3 curl no CMD

```
C:\byten>curl.exe -sS -A "Mozilla/5.0" -o aur.html -w "%{http_code}\n" https://aur.archlinux.org/packages/python-byten-verify
C:\byten>findstr /i /c:"byten.com.br" aur.html
C:\byten>findstr /i /c:"noindex" /c:"nofollow" /c:"anubis" aur.html
```

Repita para `https://repology.org/project/python:byten-verify/information` e `https://build.opensuse.org/package/show/home:byten/python-byten-verify`.

### 6.4 Como interpretar

* Critério de conformidade: status 200, ausência de `noindex` na meta robots e no cabeçalho X-Robots-Tag, e `<a href="https://byten.com.br">` sem `nofollow`, `ugc` ou `sponsored` no atributo `rel`.
* AUR: o site é protegido pelo Anubis. Clientes automatizados (curl, PowerShell, o script Python) costumam receber uma página de desafio com `noindex,nofollow`, que não é a página do pacote. Esse resultado não indica problema no pacote. A conferência válida é feita no navegador (Ctrl+U, procurar "Upstream URL") e na Inspeção de URL do Google Search Console, na opção de teste ao vivo, que busca a página como o Googlebot.
* Fonte dos modelos de página: no código do aurweb (`templates/partials/packages/details.html`), no do Repology (`repology-webapp/templates/project/information.html`) e no do OBS (`webui/package/_basic_info.html.haml`), o link da URL do projeto é renderizado sem atributo `rel`. A auditoria confirma se a instância em produção mantém esse comportamento.
