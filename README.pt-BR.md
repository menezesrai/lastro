# Lastro

[English](README.md) | Português

Ferramenta em Python para conciliar planilhas ou exportações de ERP (CSV ou Excel `.xlsx`) com extratos bancários (OFX, CSV ou `.xlsx`) rodando 100% local, mesmo quando os dois arquivos não têm um ID em comum.

O app consegue ler arquivos de extrato (OFX, CSV ou Excel) e planilha/ERP, faz as contas em centavos precisamente e lida com atraso de feriado/fim de semana, taxa de maquininha e vendas agrupadas em lote. Ele também separa casos ambíguos ou duplicados para revisão manual, e consegue isolar linhas com dados inválidos em quarentena.

Feito em Python 3.11+ usando só a biblioteca padrão no core (com um extra opcional pra abrir em janela própria no Windows).

![Interface local do Lastro](docs/assets/lastro-ui.png)

## Testar rápido com os exemplos

A pasta `examples/` já traz um conjunto fictício pronto (`erp.csv`, `extrato.ofx` e `lastro.toml`) com recebimentos 1:1, venda no cartão com MDR atravessando feriado nacional, lote 2:1, um caso ambíguo para revisão e lançamentos órfãos.

Pela interface web:

```bash
uv run lastro ui
```

Arraste `examples/erp.csv` e `examples/extrato.ofx`, importe `examples/lastro.toml` em `Configurações` e clique em `Conciliar`.

Ou direto pelo terminal:

```bash
uv run lastro run --config examples/lastro.toml --left examples/erp.csv --right examples/extrato.ofx --html-out relatorio.html
```

## Usar a interface local (`lastro ui`)

Se você não quiser montar comandos no terminal, dá para usar a interface local. No Windows, você pode baixar direto o `Lastro.exe` na página de Releases ou rodar localmente em janela própria:

```bash
uv sync --extra desktop
uv run lastro ui
# ou, para abrir no navegador padrão:
uv run lastro ui --browser
```

Sem o extra `desktop` instalado, `uv run lastro ui` sobe o servidor local só em `127.0.0.1` e abre automaticamente no navegador. Na interface você arrasta a planilha e o extrato, vê o resumo dos valores em R$, resolve as ambiguidades clicando na tela e baixa o relatório HTML offline, o CSV, o `decisions.json` com suas escolhas e um `lastro.toml` pronto para reaproveitar depois.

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
