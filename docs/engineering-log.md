# Diário de engenharia do Lastro

Registro enxuto das principais decisões técnicas, correções estruturais e medições reais feitas ao longo do desenvolvimento do Lastro.

## 1. Dinheiro em inteiros e invariantes executáveis no pipeline

Toda quantia monetária no núcleo usa inteiros em minor units (`amount_minor: int`) associados a uma moeda ISO 4217 explícita (`CurrencyCode`). `float` e `bool` são rejeitados em runtime; `decimal.Decimal` entra apenas na borda de entrada (`parse_money`) e no cálculo de taxas (`compute_fee_minor`), sempre convertendo de volta para inteiro sob um `RoundingMode` explícito.

Logo cedo ficou evidente que validar apenas conservação de registros e fechamento aritmético não basta para autorizar uma confirmação automática: um resolvedor poderia, em tese, confirmar uma hipótese sem candidato elegível, misturar moedas diferentes dos registros originais, aplicar uma taxa arbitrária fora das regras configuradas ou ignorar um estouro de orçamento.

A resposta foi mover essas garantias para invariantes executáveis em runtime (`verify_reconciliation_invariants`) no `ReconciliationPipeline`:

- toda decisão confirmada e toda hipótese ambígua precisa corresponder a um candidato efetivamente gerado e ordenado dentro do mesmo componente;
- estouro de `max_component_size`, `max_search_nodes` ou `component_timeout_ms` descarta qualquer confirmação parcial e isola o componente inteiro como `SEARCH_BUDGET_EXCEEDED`;
- `AmountExplanation` é conferido contra os registros originais, moeda única, `RoundingMode`, `FeeRule` configuradas e `max_residual_minor`;
- `verify_quarantine_invariants` rejeita duplicatas e qualquer sobreposição entre quarentena e registros ativos;
- exceções (`LastroError`) e contextos de erro aceitam apenas primitivos seguros (`str`, `int`, `bool`) e passam por redação de PII (CPF, CNPJ, e-mails e sequências longas de dígitos).

Além disso, `SourceProvenance` fica isolado para auditoria e não participa de decisões de matching. `build_record_id` deriva identificadores determinísticos a partir do conteúdo canônico e da contagem de ocorrência por lateral, tornando o resultado independente da ordem física das linhas dos arquivos.

## 2. Motor exato 1:1, motor global (pares + lotes) e oráculo exaustivo

Para evitar regressões silenciosas ao introduzir heurísticas de custo e lotes, o motor exato 1:1 (`exact_pipeline()`) foi preservado como linha de base determinística ao lado do motor global (`global_pipeline()`).

No motor global:

- **Custo inteiro unificado (`PairwiseCostPolicy`):** pares 1:1, lotes `N:1` / `1:N` e registros órfãos compartilham uma única função de custo inteira (sem `float`), cuja impressão digital entra em `AuditMetadata.engine_version`.
- **Modelagem de taxas (`BEFORE_SUM` vs `AFTER_SUM`):** a ordem de aplicação da `FeeRule` é explícita porque altera o fechamento por centavos em lotes de adquirentes. Por exemplo, dois lançamentos de `33,33` com taxa de `125 bps` fecham em `65,82` sob `BEFORE_SUM` e em `65,83` sob `AFTER_SUM`.
- **Trava conservadora de cobertura (`coverage_rivals`):** na arbitragem por empacotamento disjunto (`global_resolution.py`), um lote não pode suprimir automaticamente um par 1:1 ou um lote menor de custo compatível apenas por cobrir mais linhas. Quando há conflito desse tipo ou empate dentro de `tie_epsilon`, o grupo vai para revisão (`COMPETING_HYPOTHESES` / `TIE_WITHIN_EPSILON`).
- **Diagnóstico de órfãos (`global_diagnostics.py`):** registros não pareados recebem classificação diagnóstica real (moeda divergente, fora da janela de datas, bloqueio por par confirmado ou tolerância/taxa), reservando `UNSPECIFIED` para casos inconclusivos.
- **Conferência diferencial por oráculo (`bench/oracle.py`):** um oráculo exaustivo independente (`exhaustive_oracle`, limitado a 16 candidatos e 32 IDs por lado) confere custo ótimo, hipóteses obrigatórias e órfãos certos em instâncias aleatórias nas duas ordens de entrada.

No benchmark sintético padrão (`generate_dataset`, 26 registros por semente nas 4 seeds `0, 42, 2026, -1`), com zero falsos positivos em todos os modos:

| Motor | Unidade | Precisão | Recall | Falsos positivos | Revisão | Órfãos |
| --- | --- | --- | --- | --- | --- | --- |
| Exato (`exact_pipeline`) | Grupos | 2/2 | 2/5 | 0/2 | 5/11 | 4/11 |
| Global sem taxa | Grupos | 4/4 | 4/5 | 0/4 | 3/11 | 4/11 |
| Global com `FeeRule("mdr", rate_bps=279)` | Grupos | 5/5 | 5/5 | 0/5 | 3/10 | 2/10 |

## 3. Poda branch-and-bound no solver de lotes e medições de escala

Na primeira versão de `engine/batches.py`, a busca de subconjuntos de lotes explorava combinações inviáveis até esgotar o teto padrão de `50.000` nós em componentes relativamente pequenos. A introdução de poda exata por limites inferiores/superiores de soma e faixa de taxa antes de descer na recursão mudou radicalmente o comportamento sem alterar a exatidão:

- cenário com 9 pares com MDR: caiu de `50.000` nós esgotados (`0` confirmados) para `1.296 + 108` nós e `9/9` confirmados;
- cenário com 17 concorrentes sem taxa: caiu de `50.000` nós esgotados para `1.863 + 1.089` nós, produzindo `4` confirmações e `37` hipóteses em revisão (`24` lotes).

Para calibrar os defaults de `ResourceBudgets`, foi criado um benchmark de escala reproduzível (`src/lastro/bench/scale.py`, exposto em `lastro bench --scale`). Medições observadas com `global_pipeline`, `seed=0` e defaults (`max_component_size=128`, `max_search_nodes=50_000`, `component_timeout_ms=2_000`):

| Perfil | Grupos | Taxa MDR 279 bps | Registros (E/D) | Confirmados | Estouro | FP | Tempo com `tracemalloc` (ms) | Pico RAM (KiB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sparse` | 1.000 | sim | 1.150 / 1.000 | 950/950 | 0 | 0 | 891,92 | 3.894,2 |
| `sparse` | 10.000 | sim | 11.500 / 10.000 | 9.500/9.500 | 0 | 0 | 9.280,90 | 27.074,1 |
| `sparse` | 50.000 | sim | 57.500 / 50.000 | 47.500/47.500 | 0 | 0 | 47.345,03 | 133.424,4 |
| `dense` | 40 | sim | 40 / 40 | 40/40 | 0 | 0 | 193,58 | 110,4 |
| `dense` | 64 | sim | 64 / 64 | 64/64 | 0 | 0 | 437,99 | 173,6 |
| `dense` | 65 | sim | 65 / 65 | 0/65 | 1 | 0 | 4,99 | n/a |

Sem o overhead de `tracemalloc`, o perfil `sparse` de `10.000` grupos (`21.500` registros com MDR e lotes 2:1) rodou em `914,84 ms` (~23.500 registros/s), e o limite exato de componente (`64` pares = `128` registros no mesmo dia com MDR) fechou em `27,59 ms` com `64/64` confirmados e `0` FP. Ao cruzar para `65` pares (`130` registros), a guarda degrada em `4,99 ms` para `SEARCH_BUDGET_EXCEEDED`. Por isso os defaults conservadores foram mantidos, ficando ajustáveis via `--max-component-size`, `--max-search-nodes` e `--component-timeout-ms`.

## 4. Ingestão defensiva 100% stdlib: CSV, OFX e XLSX

Toda a camada de leitura foi escrita sem dependências externas, tratando arquivos financeiros como entrada potencialmente hostil e cobrindo peculiaridades reais de extratos bancários e ERPs:

- **CSV (`csv_loader.py` e `normalizer.py`):** leitura em streaming com cálculo contínuo de `source_sha256`, modo `strict=True` por padrão e quarentena opcional (`--permissive`) sem guardar texto bruto. `parse_money` impõe `MAX_MONEY_INPUT_CHARS = 128` e `MAX_MONEY_DIGITS = 30` antes do `Decimal` (evitando erro de `int_max_str_digits`), aceita sinais à direita inclusive após moeda (`100,00 BRL-`) e recusa formatos ambíguos em modo `AUTO`. O loader trata ainda `skip_rows` (preservando o `row_number` físico real), encoding distinto por lateral, colunas separadas de crédito/débito, coluna opcional de identificador externo (`id_col`), datas calendário puras sem exigir `tzdata` no Windows e filtragem de linhas de saldo (`ignore_description_patterns`, contabilizadas em `LoadOutput.ignored_rows` sem contaminar quarentena).
- **OFX 1.x SGML e 2.x XML (`ofx_loader.py`):** parser incremental em streaming (gerador com lookahead limitado para SGML e `xml.parsers.expat` para XML) com parada imediata ao atingir `max_xml_depth` ou `max_rows_per_side`. Antes do parse, bloqueia `<!DOCTYPE>`, `<!ENTITY>`, entidades fora do conjunto básico XML e referências numéricas proibidas; rejeita blocos `<STMTTRN>` aninhados ou não fechados, elementos filhos em campos escalares e campos duplicados; resolve `<CURDEF>` no escopo completo do bloco. A identidade de conta (`account_scope`) é derivada via hash de `<FI>` e `<BANKACCTFROM>`/`<CCACCTFROM>`. A promoção de `<FITID>` para `strong_key` só ocorre quando `<ACCTID>` está presente e o `<FITID>` é único no extrato e não placeholder (evitando falsos `STRONG_KEY_CONFLICT` em bancos que emitem `"000000"` ou `"0"` repetidos).
- **XLSX sem dependências (`xlsx_loader.py`):** leitura direta do contêiner OOXML via `zipfile` + `xml.parsers.expat`, sem `extractall`. Bloqueia Zip Slip, limita quantidade de entradas (`MAX_XLSX_ENTRIES = 2_000`), verifica razão e volume de expansão tanto pelo cabeçalho ZIP quanto durante o streaming (bloqueando ZIP bombs mesmo com cabeçalho forjado), impede DTD/XXE e profundidade excessiva, converte datas seriais Excel 1900/1904 e lê números via `Decimal` sem passar por `float`.
- **Configuração e auto-inspeção (`config_loader.py`, `inspector.py`):** `lastro.toml` é lido exclusivamente com `tomllib` (zero YAML inseguro), com teto de `1 MiB` e whitelist estrita de seções e chaves (`defaults < lastro.toml < CLI`). `inspect_source` (`lastro inspect`) lê apenas uma amostra limitada (`256 KiB` / `64` linhas) reutilizando as mesmas barreiras anti-XXE/ZIP-bomb/Zip-Slip para sugerir formato, encoding, delimitador, `skip_rows`, abas, colunas e padrões de saldo sem vazar caminhos ou PII.

## 5. Feriados bancários BR, desempate textual e revisões manuais

Para aproximar a conciliação de rotinas reais sem sacrificar a segurança aritmética:

- **Feriados bancários brasileiros (`domain/holidays.py`):** o preset `br_national` calcula feriados nacionais fixos e móveis do calendário FEBRABAN (Carnaval, Sexta-feira Santa e Corpus Christi) somados a feriados customizados em ISO, integrados diretamente à janela em dias úteis (`CalendarMode.BUSINESS_DAYS`).
- **Desempate opcional por texto (`description_mismatch_weight`):** desligado por padrão (`0`), pode ser ativado (`--description-weight`) para desempatar candidatos equivalentes por similaridade de descrição/contraparte sem jamais relaxar moeda, janela de datas ou fechamento aritmético.
- **Revisões manuais auditáveis (`domain/overrides.py`, `io/decisions_loader.py`, `engine/manual_overrides.py`):** decisões de aprovação manual (`manual_override`) e reconhecimento de órfãos (`MANUAL_ACKNOWLEDGED`) entram via `decisions.json` (schema `1.0`, anti-`NaN`/`Infinity`, teto de `5 MiB`) antes da conciliação automática do restante. Todo override passa pelas mesmas invariantes do motor (existência, exclusividade, ausência de quarentena, moeda única, `FeeRule` configurada, `max_residual_minor` e `max_group_size`), e metadados humanos (`reviewer`, `reason`) nunca são emitidos em relatórios ou logs.

## 6. Privacidade por padrão, exportadores seguros e app local

Os artefatos de saída e a interface local foram desenhados sob a mesma política de defesa em profundidade:

- **CSV seguro (`csv_exporter.py`):** 17 colunas fixas com inteiros `*_minor` e valores formatados sem `float`, privacidade ativa por padrão (`redact_pii=True`) e aplicação incondicional de `neutralize_spreadsheet_formula` em todas as células textuais, inclusive quando `--no-redact-csv` é solicitado.
- **JSON canônico e contrato de privacidade (`json_exporter.py` e `_redaction.py`):** `result.json` preserva os `record_id` exatos por padrão para viabilizar o round-trip com `decisions.json` (mantendo redação em quarentena e `source_name`), enquanto `--redact-json` (ou `[output].redact_json = true`) ativa a redação de IDs externos e campos livres para compartilhamento. Metadados técnicos (hashes SHA-256, `schema_version`, `engine_version` e IDs hex internos validados) são separados de texto livre para evitar over-redaction sem abrir brechas para PII.
- **Relatório HTML offline (`html_exporter.py`):** arquivo único autocontido sem requisições externas, com CSP estrita (`default-src 'none'`), payload isolado em `<script id="lastro-report-data" type="application/json">` via `safe_json_for_html_script`, fallback estático escapado com `escape_html_text` e JavaScript em DOM puro (`createElement`/`textContent`, zero `innerHTML`/`eval`). Inclui resumo financeiro por moeda em inteiros e seleção interativa para gerar `decisions.json`; sob `redact_pii=True`, nenhum ID PII cru é embutido no HTML e itens com `has_redacted_ids: true` têm o download bloqueado com instrução para geração local via `--no-redact-html`.
- **Aplicativo web local (`src/lastro/ui/`, `lastro ui`):** construído sobre `http.server.ThreadingHTTPServer` e `importlib.resources`, restrito a endereços loopback (`127.0.0.1`, `localhost`, `::1`, recusando `0.0.0.0`). Protege todas as ações contra CSRF e DNS rebinding via token aleatório por sessão (`X-Lastro-Token` verificado com `hmac.compare_digest`), validação estrita de `Host`, `Origin` e `Sec-Fetch-Site`, e CSP sem `'unsafe-inline'`. Uploads exigem `Content-Length` limitado em streaming e são gravados com nomes aleatórios em diretório temporário privado removido ao encerrar. A camada visual da UI local e do relatório HTML compartilha um layout dark tabular enxuto com `table-layout: fixed` e zero `innerHTML`.
- **Pré-validação na CLI (`cli/main.py`):** antes de gravar qualquer artefato, `lastro run` valida em conjunto todos os destinos (`--json-out`, `--html-out`, `--csv-out`) contra colisões entrada/config/decisions com saída, colisões entre saídas, diretórios existentes, symlinks e sobrescrita sem `--overwrite`, evitando gravações parciais em caso de erro.
