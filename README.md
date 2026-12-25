# Lastro

Ferramenta em Python para conciliar planilhas ou exportações de ERP (CSV ou Excel `.xlsx`) com extratos bancários (OFX, CSV ou `.xlsx`) rodando 100% local, mesmo quando os dois arquivos não têm um ID em comum.

Na prática, conciliação quebra fácil por causa das regras do dia a dia: um lançamento cai dias depois por causa de fim de semana ou feriado, a maquininha desconta taxa ou várias vendas caem juntas em um único depósito. O Lastro faz todas as contas em centavos inteiros (sem `float`), casa pares 1:1 e lotes `N:1`/`1:N` dentro da janela e das taxas configuradas, e separa qualquer empate ou dúvida para revisão manual em vez de chutar.

Roda 100% offline usando apenas a biblioteca padrão do Python 3.11+ (zero dependências externas) e tem licença MIT.

## Usar no navegador (`lastro ui`)

Se você não quiser montar comandos no terminal, dá para usar a interface local direto no navegador:

```bash
uv run lastro ui
# ou, com o pacote instalado:
lastro ui
```

O comando sobe um servidor local só em `127.0.0.1` e abre o navegador. Ali você arrasta a planilha e o extrato, vê o resumo dos valores em R$, resolve as ambiguidades clicando na tela e baixa o relatório HTML offline, o CSV, o `decisions.json` com suas escolhas e um `lastro.toml` pronto para reaproveitar depois.

## Usar no terminal (CLI)

Se preferir automatizar ou rodar em lote pelo terminal:

```bash
# 1. Inspecionar um arquivo para ver formato, encoding, delimitador, abas e colunas sugeridas
uv run lastro inspect extrato.csv

# 2. Gerar um lastro.toml a partir de um preset (default, bradesco, inter, stone, stripe)
uv run lastro init --preset bradesco --out lastro.toml

# 3. Rodar a conciliação usando o arquivo de configuração e gerar HTML e CSV
uv run lastro run --left erp.xlsx --right extrato.ofx --config lastro.toml --html-out relatorio.html --csv-out resultado.csv

# 4. Reexecutar aplicando revisões manuais salvas no decisions.json
uv run lastro run --left erp.xlsx --right extrato.ofx --config lastro.toml --decisions decisions.json --html-out relatorio_final.html

# 5. Rodar o benchmark sintético com gabarito (sem usar dados reais)
uv run lastro bench --seed 0
```
