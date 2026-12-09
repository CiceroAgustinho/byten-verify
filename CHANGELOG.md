## [1.1.1] - 2026-12-09
# Histórico de versões

## 1.1.0 (2026-12-06)

Primeira versão publicada do utilitário de linha de comando. A numeração
acompanha a versão da regra BYTEN:PC-001 que ele implementa.

* `sameness`: regra PC-001 v1.1.0, conformidade com os 420 vetores oficiais;
  resumo em blocos de 1 MiB; comparação com `hmac.compare_digest`; exportação
  CASE/UCO 1.5.0 no perfil byten-case-pc001 1.0.0.
* `temporal`: regra TP-001 v4.1.0 embutida sem alteração; aritmética inteira
  em nanossegundos; recusa de carimbos sem fuso.
* `check-doc`: linha digitável bancária e de arrecadação, código de barras e
  chave de acesso de DF-e, inclusive com CNPJ alfanumérico (NT Conjunta 2025.001).
