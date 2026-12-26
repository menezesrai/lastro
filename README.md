# Lastro

English | [Português](README.pt-BR.md)

Python tool for reconciling spreadsheets or ERP exports (CSV or Excel `.xlsx`) against bank statements (OFX, CSV, or `.xlsx`) completely locally, even when the two files don't share a common ID.

It reads bank statements (OFX, CSV, or Excel) and spreadsheet/ERP files, does all the math in integer cents, and handles weekend/holiday settlement delays, card processor fees, and batched sales. It also sets aside ambiguous or duplicate cases for manual review, and isolates malformed rows in quarantine.

Built with Python 3.11+ using the standard library only in the core (with an optional extra to open in its own Windows window).

![Lastro local interface](docs/assets/lastro-ui.png)

## Quick test with the examples

The `examples/` folder comes with a small sample dataset (`erp.csv`, `extrato.ofx`, and `lastro.toml`) covering 1:1 payouts, a card sale with MDR crossing a national holiday, a 2:1 batch, one ambiguous case for review, and unmatched entries.

Using the local UI:

```bash
uv run lastro ui
```

Drop `examples/erp.csv` and `examples/extrato.ofx`, import `examples/lastro.toml` under Settings (`Configurações`), and click Reconcile (`Conciliar`).

Or directly from the terminal:

```bash
uv run lastro run --config examples/lastro.toml --left examples/erp.csv --right examples/extrato.ofx --html-out report.html
```

## Using the local interface (`lastro ui`)

If you'd rather not build CLI commands, you can use the local UI. On Windows, you can download `Lastro.exe` directly from the Releases page or run it locally in its own window:

```bash
uv sync --extra desktop
uv run lastro ui
# or open it in your default browser instead:
uv run lastro ui --browser
```

Without the `desktop` extra installed, `uv run lastro ui` starts a local server bound only to `127.0.0.1` and opens automatically in your browser. In the interface you drag and drop the spreadsheet and statement, see the totals summary, resolve ambiguous cases by clicking right on screen, and download the offline HTML report, CSV export, `decisions.json` with your choices, and a `lastro.toml` ready to reuse later.

## Using the terminal (CLI)

If you prefer automating or running batch jobs from the terminal:

```bash
# 1. Inspect a file to see format, encoding, delimiter, sheets, and suggested columns
uv run lastro inspect statement.csv

# 2. Generate a lastro.toml from a preset (default, bradesco, inter, stone, stripe)
uv run lastro init --preset bradesco --out lastro.toml

# 3. Run reconciliation with the config file and export HTML and CSV
uv run lastro run --left erp.xlsx --right statement.ofx --config lastro.toml --html-out report.html --csv-out result.csv

# 4. Re-run applying manual reviews saved in decisions.json
uv run lastro run --left erp.xlsx --right statement.ofx --config lastro.toml --decisions decisions.json --html-out final_report.html

# 5. Run the synthetic benchmark with ground truth (no real data)
uv run lastro bench --seed 0
```
