"use strict";

(function () {
  const tokenMeta = document.querySelector('meta[name="lastro-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
  const windowControlsMeta = document.querySelector('meta[name="lastro-window-controls"]');
  const HAS_SERVER_WINDOW_CONTROLS = Boolean(
    windowControlsMeta && windowControlsMeta.getAttribute("content") === "1"
  );
  const allowShutdownMeta = document.querySelector('meta[name="lastro-allow-shutdown"]');
  const HAS_ALLOW_SHUTDOWN = Boolean(
    allowShutdownMeta && allowShutdownMeta.getAttribute("content") === "1"
  );
  const HAS_PREVIEW_WINDOW_CONTROLS =
    new URLSearchParams(window.location.search).get("desktop") === "1";
  const SHOW_WINDOW_CONTROLS = HAS_SERVER_WINDOW_CONTROLS || HAS_PREVIEW_WINDOW_CONTROLS;

  const INTERNAL_HASH_ID_RE = /^(?:left|right)-[0-9a-f]{12,}#\d+$/i;
  const DEFAULT_DESC_WEIGHT = 500;

  const state = {
    presets: {},
    importedConfig: null,
    redactPiiTouched: false,
    slots: {
      left: null,
      right: null,
    },
    feeRules: [],
    activeDecisions: {
      confirm: [],
      acknowledge_unmatched: [],
    },
    expandedGroups: {},
    lastResult: null,
    stateVersion: null,
    resultVersion: null,
    activeTab: "all",
    searchQuery: "",
    busy: false,
    settingsCustomized: false,
    dirtyConfig: false,
    decisionsDirty: false,
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function showAlert(title, message, isInfo) {
    const banner = byId("global-alert");
    byId("global-alert-title").textContent = title;
    byId("global-alert-message").textContent = message;
    banner.classList.toggle("is-info", Boolean(isInfo));
    banner.hidden = false;
  }

  function hideAlert() {
    byId("global-alert").hidden = true;
  }

  function markSettingsModified() {
    state.settingsCustomized = true;
    byId("settings-dot").hidden = false;
    if (state.lastResult) {
      state.dirtyConfig = true;
      updateFooter();
    }
  }

  function parseDecimalToScaledInt(rawText, decimals) {
    const cleaned = String(rawText || "").trim().replace(/\s+/g, "").replace(",", ".");
    if (!cleaned) {
      return 0;
    }
    if (!/^\d+(?:\.\d+)?$/.test(cleaned)) {
      return null;
    }
    const parts = cleaned.split(".");
    const whole = parseInt(parts[0], 10);
    const fracRaw = parts.length > 1 ? parts[1] : "";
    if (fracRaw.length > decimals) {
      return null;
    }
    const padded = fracRaw.padEnd(decimals, "0");
    const frac = padded ? parseInt(padded, 10) : 0;
    const scale = Math.pow(10, decimals);
    return whole * scale + frac;
  }

  function formatScaledInt(intVal, decimals) {
    const safe = typeof intVal === "number" && Number.isInteger(intVal) && intVal >= 0 ? intVal : 0;
    const scale = Math.pow(10, decimals);
    const whole = Math.floor(safe / scale);
    const frac = String(safe % scale).padStart(decimals, "0");
    return String(whole) + "," + frac;
  }

  function isNegativeFormatted(formatted) {
    return String(formatted || "").indexOf("-") !== -1;
  }

  async function apiFetch(url, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {}, {
      "X-Lastro-Token": SESSION_TOKEN,
    });
    const response = await fetch(url, Object.assign({}, opts, { headers: headers }));
    if (!response.ok) {
      let errMsg = "HTTP " + response.status;
      try {
        const errData = await response.json();
        if (errData && errData.error && errData.error.message) {
          errMsg = errData.error.message;
        }
      } catch (_ignored) {
        // Keep HTTP status fallback
      }
      throw new Error(errMsg);
    }
    return response;
  }

  function setSettingsOpen(open) {
    const drawer = byId("settings-drawer");
    const btn = byId("btn-toggle-settings");
    drawer.hidden = !open;
    btn.classList.toggle("is-active", open);
    btn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function setFilesOpen(open) {
    const uploadSection = byId("upload-section");
    const btn = byId("btn-toggle-files");
    uploadSection.hidden = !open;
    btn.classList.toggle("is-active", open);
    btn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function totalPendingDecisions() {
    return (
      state.activeDecisions.confirm.length + state.activeDecisions.acknowledge_unmatched.length
    );
  }

  function countResultEntries(data) {
    return (
      data.confirmed.length +
      data.ambiguous.length +
      data.unmatched.length +
      data.quarantined.length
    );
  }

  function updateFooter() {
    const ready = Boolean(state.slots.left && state.slots.right) && !state.busy;
    const pending = totalPendingDecisions();
    const btn = byId("btn-reconcile");
    const status = byId("footer-status");
    const reviewInline = byId("review-inline");
    const exportMenu = byId("export-menu");
    const hasResult = Boolean(state.lastResult);

    if (state.busy) {
      btn.disabled = true;
      btn.textContent = "Conciliando...";
    } else if (hasResult && state.decisionsDirty && pending > 0) {
      btn.disabled = !ready;
      btn.textContent = "Aplicar revisões";
    } else if (hasResult && state.dirtyConfig) {
      btn.disabled = !ready;
      btn.textContent = "Reconferir";
    } else if (hasResult) {
      btn.disabled = false;
      btn.textContent = "Exportar HTML";
    } else {
      btn.disabled = !ready;
      btn.textContent = "Conciliar";
    }

    reviewInline.hidden = pending === 0;
    if (pending === 0) {
      byId("review-fields").hidden = true;
      byId("btn-review-note").setAttribute("aria-expanded", "false");
      byId("btn-review-note").classList.remove("is-active");
    }
    exportMenu.hidden = !hasResult;

    if (state.busy) {
      status.textContent = "Processando...";
    } else if (pending > 0 && state.decisionsDirty) {
      status.textContent = pending === 1 ? "1 revisão" : String(pending) + " revisões";
    } else if (hasResult) {
      const total = countResultEntries(state.lastResult);
      const baseText = total === 1 ? "1 lançamento" : String(total) + " lançamentos";
      status.textContent =
        pending > 0
          ? baseText + " · " + (pending === 1 ? "1 manual" : String(pending) + " manuais")
          : baseText;
    } else if (state.slots.left && state.slots.right) {
      status.textContent = "2 arquivos prontos";
    } else if (state.slots.left || state.slots.right) {
      status.textContent = "1 arquivo";
    } else {
      status.textContent = "Aguardando arquivos";
    }
  }

  function toggleAmountModeFields(slot) {
    const mode = byId(slot + "-amount-mode").value;
    const isSplit = mode === "credit_debit";
    byId(slot + "-single-amount-wrap").hidden = isSplit;
    byId(slot + "-credit-wrap").hidden = !isSplit;
    byId(slot + "-debit-wrap").hidden = !isSplit;
  }

  function populateSideFromInspection(slot, uploadData) {
    const insp = uploadData.inspection;
    byId("empty-" + slot).hidden = true;
    byId("status-" + slot).hidden = false;
    byId("filename-" + slot).textContent = uploadData.display_name;

    const fmtLabels = { csv: "CSV", xlsx: "XLSX", ofx: "OFX" };
    const parts = [fmtLabels[insp.detected_format] || String(insp.detected_format || "").toUpperCase()];
    if (insp.selected_sheet) {
      parts.push(insp.selected_sheet);
    } else if (insp.detected_currency) {
      parts.push(insp.detected_currency);
    } else if (insp.detected_format === "csv" && insp.delimiter) {
      parts.push(insp.delimiter === "\t" ? "TAB" : insp.delimiter);
    }
    byId("badge-" + slot).textContent = parts.join(" · ");

    const sheetRow = byId("sheet-row-" + slot);
    const sheetSelect = byId("sheet-" + slot);
    sheetSelect.replaceChildren();
    if (
      insp.detected_format === "xlsx" &&
      Array.isArray(insp.sheet_names) &&
      insp.sheet_names.length > 1
    ) {
      insp.sheet_names.forEach(function (name) {
        const opt = el("option", "", name);
        opt.value = name;
        if (name === insp.selected_sheet) {
          opt.selected = true;
        }
        sheetSelect.appendChild(opt);
      });
      sheetRow.hidden = false;
    } else {
      sheetRow.hidden = true;
    }

    const warnBox = byId("warnings-" + slot);
    warnBox.replaceChildren();
    if (Array.isArray(insp.warnings) && insp.warnings.length > 0) {
      insp.warnings.forEach(function (w) {
        warnBox.appendChild(el("div", "", w));
      });
      warnBox.hidden = false;
    } else {
      warnBox.hidden = true;
    }

    const datalist = byId("headers-" + slot);
    datalist.replaceChildren();
    if (Array.isArray(insp.headers)) {
      insp.headers.forEach(function (h) {
        const opt = document.createElement("option");
        opt.value = h;
        datalist.appendChild(opt);
      });
    }

    const cols = insp.suggested_columns || {};
    byId(slot + "-encoding").value = insp.encoding || "utf-8-sig";
    byId(slot + "-delimiter").value = insp.delimiter === "\t" ? "\\t" : insp.delimiter || "";
    byId(slot + "-skip-rows").value = String(insp.skip_rows || 0);
    byId(slot + "-date-col").value = cols.date_col || "";
    byId(slot + "-desc-col").value = cols.description_col || "";
    byId(slot + "-id-col").value = cols.record_id_col || "";

    if (cols.credit_col && cols.debit_col && !cols.amount_col) {
      byId(slot + "-amount-mode").value = "credit_debit";
      byId(slot + "-credit-col").value = cols.credit_col;
      byId(slot + "-debit-col").value = cols.debit_col;
      byId(slot + "-amount-col").value = "";
    } else {
      byId(slot + "-amount-mode").value = "single";
      byId(slot + "-amount-col").value = cols.amount_col || "";
      byId(slot + "-credit-col").value = "";
      byId(slot + "-debit-col").value = "";
    }
    toggleAmountModeFields(slot);

    const patterns = Array.isArray(insp.suggested_ignore_patterns)
      ? insp.suggested_ignore_patterns.join(", ")
      : "";
    byId(slot + "-ignore-patterns").value = patterns;
  }

  function invalidateSessionResult(clearDecisions) {
    state.lastResult = null;
    state.resultVersion = null;
    state.dirtyConfig = false;
    state.expandedGroups = {};
    if (clearDecisions) {
      state.activeDecisions = { confirm: [], acknowledge_unmatched: [] };
      state.decisionsDirty = false;
    }
    const resultsSection = byId("results-section");
    if (resultsSection) {
      resultsSection.hidden = true;
    }
    const resultsList = byId("results-list");
    if (resultsList) {
      resultsList.replaceChildren();
    }
    const finSummary = byId("financial-summary");
    if (finSummary) {
      finSummary.replaceChildren();
    }
    const auditGrid = byId("audit-grid");
    if (auditGrid) {
      auditGrid.replaceChildren();
    }
    setFilesOpen(true);
  }

  function syncDescWeightVisibility() {
    const toggle = byId("rule-desc-tiebreak");
    const weightInput = byId("rule-desc-weight");
    if (!toggle || !weightInput) {
      return;
    }
    if (toggle.checked) {
      const current = parseInt(weightInput.value || "0", 10);
      if (!Number.isInteger(current) || current < 1) {
        weightInput.value = String(DEFAULT_DESC_WEIGHT);
      }
      weightInput.hidden = false;
    } else {
      weightInput.hidden = true;
    }
  }

  async function uploadFile(slot, file) {
    hideAlert();
    try {
      const response = await apiFetch("/api/upload?slot=" + encodeURIComponent(slot), {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Lastro-Filename": encodeURIComponent(file.name),
        },
        body: file,
      });
      const data = await response.json();
      if (typeof data.state_version === "number") {
        state.stateVersion = data.state_version;
      }

      if (slot === "left" || slot === "right") {
        state.slots[slot] = data;
        populateSideFromInspection(slot, data);
        if (state.importedConfig && state.importedConfig[slot]) {
          applySideConfigToForm(slot, state.importedConfig[slot]);
        }
        invalidateSessionResult(true);
        updateFooter();
      } else if (slot === "config") {
        state.importedConfig = data.config || null;
        state.redactPiiTouched = false;
        applyConfigToForm(data.config);
        invalidateSessionResult(false);
        markSettingsModified();
        updateFooter();
        showAlert("Importado", data.display_name, true);
      } else if (slot === "decisions") {
        const dec = data.decisions || {};
        state.activeDecisions = {
          confirm: Array.isArray(dec.confirm) ? dec.confirm : [],
          acknowledge_unmatched: Array.isArray(dec.acknowledge_unmatched)
            ? dec.acknowledge_unmatched
            : [],
        };
        state.decisionsDirty = totalPendingDecisions() > 0;
        markSettingsModified();
        updateFooter();
        if (state.lastResult) {
          renderResultsList();
        }
      }
    } catch (err) {
      showAlert("Erro ao carregar", err.message, false);
    }
  }

  async function reinspectSheet(slot, sheetName) {
    hideAlert();
    try {
      const response = await apiFetch("/api/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: slot, sheet_name: sheetName }),
      });
      const data = await response.json();
      if (typeof data.state_version === "number") {
        state.stateVersion = data.state_version;
      }
      state.slots[slot] = data;
      populateSideFromInspection(slot, data);
      if (state.lastResult) {
        invalidateSessionResult(false);
      }
      updateFooter();
    } catch (err) {
      showAlert("Erro ao ler aba", err.message, false);
    }
  }

  function applySideConfigToForm(slot, sideCfg) {
    if (!sideCfg || typeof sideCfg !== "object") {
      return;
    }
    if (sideCfg.encoding) {
      byId(slot + "-encoding").value = sideCfg.encoding;
    }
    if (sideCfg.delimiter !== undefined && sideCfg.delimiter !== null) {
      byId(slot + "-delimiter").value = sideCfg.delimiter === "\t" ? "\\t" : sideCfg.delimiter;
    }
    if (sideCfg.skip_rows !== undefined && sideCfg.skip_rows !== null) {
      byId(slot + "-skip-rows").value = String(sideCfg.skip_rows);
    }
    if (sideCfg.date_format) {
      byId(slot + "-date-format").value = sideCfg.date_format;
    }
    if (sideCfg.decimal_convention) {
      byId(slot + "-decimal").value = sideCfg.decimal_convention;
    }
    if (sideCfg.date_col) {
      byId(slot + "-date-col").value = sideCfg.date_col;
    }
    if (sideCfg.amount_mode === "credit_debit" || (sideCfg.credit_col && sideCfg.debit_col)) {
      byId(slot + "-amount-mode").value = "credit_debit";
      byId(slot + "-credit-col").value = sideCfg.credit_col || "";
      byId(slot + "-debit-col").value = sideCfg.debit_col || "";
      byId(slot + "-amount-col").value = "";
    } else if (sideCfg.amount_col) {
      byId(slot + "-amount-mode").value = "single";
      byId(slot + "-amount-col").value = sideCfg.amount_col;
    }
    toggleAmountModeFields(slot);

    if (sideCfg.sheet) {
      const sheetSelect = byId("sheet-" + slot);
      if (sheetSelect) {
        const hasOpt = Array.from(sheetSelect.options).some(function (o) {
          return o.value === sideCfg.sheet;
        });
        if (!hasOpt) {
          const opt = el("option", "", sideCfg.sheet);
          opt.value = sideCfg.sheet;
          sheetSelect.appendChild(opt);
        }
        sheetSelect.value = sideCfg.sheet;
      }
    }
    if (sideCfg.desc_col !== undefined && sideCfg.desc_col !== null) {
      byId(slot + "-desc-col").value = sideCfg.desc_col;
    }
    if (sideCfg.id_col) {
      byId(slot + "-id-col").value = sideCfg.id_col;
    }
    if (Array.isArray(sideCfg.ignore_description_patterns)) {
      byId(slot + "-ignore-patterns").value = sideCfg.ignore_description_patterns.join(", ");
    }
  }

  function applyConfigToForm(cfg) {
    if (!cfg || typeof cfg !== "object") {
      return;
    }
    if (cfg.currency) {
      byId("adv-currency").value = cfg.currency;
    }
    if (cfg.timezone) {
      byId("adv-timezone").value = cfg.timezone;
    }
    if (cfg.days_before !== undefined && cfg.days_before !== null) {
      byId("rule-days-before").value = String(cfg.days_before);
    }
    if (cfg.days_after !== undefined && cfg.days_after !== null) {
      byId("rule-days-after").value = String(cfg.days_after);
    }
    if (cfg.calendar_mode) {
      byId("rule-calendar-mode").value = cfg.calendar_mode;
    }
    byId("rule-br-holidays").checked = cfg.holidays_preset === "br_national";
    if (Array.isArray(cfg.holidays)) {
      byId("adv-holidays").value = cfg.holidays.join(", ");
    }
    if (cfg.max_residual_minor !== undefined && cfg.max_residual_minor !== null) {
      byId("adv-max-residual").value = String(cfg.max_residual_minor);
    }
    const descWeight =
      typeof cfg.description_weight === "number" && cfg.description_weight > 0
        ? cfg.description_weight
        : 0;
    byId("rule-desc-tiebreak").checked = descWeight > 0;
    byId("rule-desc-weight").value = String(descWeight > 0 ? descWeight : DEFAULT_DESC_WEIGHT);
    syncDescWeightVisibility();
    if (cfg.fee_order) {
      byId("rule-fee-order").value = cfg.fee_order;
    }
    byId("adv-permissive").checked = Boolean(cfg.permissive);
    byId("adv-no-fitid").checked = Boolean(cfg.no_ofx_fitid_key);
    byId("adv-naive-ts").checked = Boolean(cfg.allow_naive_timestamps);
    if (typeof cfg.redact_html === "boolean") {
      byId("export-redact-pii").checked = cfg.redact_html;
    }

    state.feeRules = Array.isArray(cfg.fee_rules)
      ? cfg.fee_rules.map(function (r, idx) {
          return {
            name: r.name || "taxa_" + (idx + 1),
            rateText: formatScaledInt(r.rate_bps || 0, 2),
            fixedText: formatScaledInt(r.fixed_minor || 0, 2),
            min_fee_minor:
              typeof r.min_fee_minor === "number" ? r.min_fee_minor : null,
            max_fee_minor:
              typeof r.max_fee_minor === "number" ? r.max_fee_minor : null,
          };
        })
      : [];
    renderFeeRules();

    applySideConfigToForm("left", cfg.left);
    applySideConfigToForm("right", cfg.right);
  }

  function renderFeeRules() {
    const panel = byId("fee-panel");
    const container = byId("fee-rules-list");
    container.replaceChildren();
    panel.hidden = state.feeRules.length === 0;

    state.feeRules.forEach(function (rule, idx) {
      const row = el("div", "fee-row");

      const nameField = el("div", "field");
      nameField.appendChild(el("label", "", "Nome"));
      const nameInput = el("input");
      nameInput.type = "text";
      nameInput.value = rule.name;
      nameInput.placeholder = "mdr_credito";
      nameInput.addEventListener("input", function () {
        state.feeRules[idx].name = nameInput.value;
        markSettingsModified();
      });
      nameField.appendChild(nameInput);

      const rateField = el("div", "field");
      rateField.appendChild(el("label", "", "Taxa %"));
      const rateInput = el("input");
      rateInput.type = "text";
      rateInput.value = rule.rateText;
      rateInput.placeholder = "2,49";
      rateInput.addEventListener("input", function () {
        state.feeRules[idx].rateText = rateInput.value;
        markSettingsModified();
      });
      rateField.appendChild(rateInput);

      const fixedField = el("div", "field");
      fixedField.appendChild(el("label", "", "Fixo R$"));
      const fixedInput = el("input");
      fixedInput.type = "text";
      fixedInput.value = rule.fixedText;
      fixedInput.placeholder = "0,50";
      fixedInput.addEventListener("input", function () {
        state.feeRules[idx].fixedText = fixedInput.value;
        markSettingsModified();
      });
      fixedField.appendChild(fixedInput);

      const removeBtn = el("button", "btn-seg", "×");
      removeBtn.type = "button";
      removeBtn.setAttribute("aria-label", "Remover taxa");
      removeBtn.addEventListener("click", function () {
        state.feeRules.splice(idx, 1);
        renderFeeRules();
        markSettingsModified();
      });

      row.appendChild(nameField);
      row.appendChild(rateField);
      row.appendChild(fixedField);
      row.appendChild(removeBtn);
      container.appendChild(row);
    });
  }

  function collectSidePayload(slot) {
    const slotInfo = state.slots[slot];
    const insp = slotInfo ? slotInfo.inspection : null;
    const baseSide =
      state.importedConfig && state.importedConfig[slot]
        ? state.importedConfig[slot]
        : null;
    const amountMode = byId(slot + "-amount-mode").value;
    const rawPatterns = byId(slot + "-ignore-patterns")
      .value.split(",")
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean);

    const sideObj = {
      format:
        (baseSide && baseSide.format) ||
        (insp ? insp.detected_format : "auto"),
      encoding: byId(slot + "-encoding").value.trim() || "utf-8-sig",
      delimiter: byId(slot + "-delimiter").value || null,
      skip_rows: Math.max(0, parseInt(byId(slot + "-skip-rows").value || "0", 10) || 0),
      date_format: byId(slot + "-date-format").value,
      decimal_convention: byId(slot + "-decimal").value,
      amount_mode: amountMode,
      date_col: byId(slot + "-date-col").value.trim() || null,
      desc_col: byId(slot + "-desc-col").value.trim(),
      id_col: byId(slot + "-id-col").value.trim() || null,
      ignore_description_patterns: rawPatterns,
    };

    if (baseSide) {
      if (baseSide.currency_col) {
        sideObj.currency_col = baseSide.currency_col;
      }
      if (baseSide.strong_key_col) {
        sideObj.strong_key_col = baseSide.strong_key_col;
      }
      if (baseSide.counterparty_col) {
        sideObj.counterparty_col = baseSide.counterparty_col;
      }
      if (baseSide.value_date_col) {
        sideObj.value_date_col = baseSide.value_date_col;
      }
    }

    if (amountMode === "credit_debit") {
      sideObj.credit_col = byId(slot + "-credit-col").value.trim() || null;
      sideObj.debit_col = byId(slot + "-debit-col").value.trim() || null;
    } else {
      sideObj.amount_col = byId(slot + "-amount-col").value.trim() || null;
    }

    const sheetSelect = byId("sheet-" + slot);
    if (insp && insp.detected_format === "xlsx") {
      sideObj.sheet =
        sheetSelect.value ||
        (baseSide && baseSide.sheet) ||
        insp.selected_sheet ||
        null;
    } else if (baseSide && baseSide.sheet) {
      sideObj.sheet = baseSide.sheet;
    }
    return sideObj;
  }

  function collectConfigPayload(includeDecisions) {
    const baseCfg = state.importedConfig;
    const parsedFees = [];
    for (let i = 0; i < state.feeRules.length; i += 1) {
      const rule = state.feeRules[i];
      const rateBps = parseDecimalToScaledInt(rule.rateText, 2);
      const fixedMinor = parseDecimalToScaledInt(rule.fixedText, 2);
      if (rateBps === null || fixedMinor === null) {
        throw new Error(
          "Valor inválido na taxa '" + (rule.name || "taxa_" + (i + 1)) + "'."
        );
      }
      const feeEntry = {
        name: (rule.name || "").trim() || "taxa_" + (i + 1),
        rate_bps: rateBps,
        fixed_minor: fixedMinor,
      };
      if (typeof rule.min_fee_minor === "number") {
        feeEntry.min_fee_minor = rule.min_fee_minor;
      }
      if (typeof rule.max_fee_minor === "number") {
        feeEntry.max_fee_minor = rule.max_fee_minor;
      }
      parsedFees.push(feeEntry);
    }

    const extraHolidays = byId("adv-holidays")
      .value.split(",")
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean);

    let descriptionWeight = 0;
    if (byId("rule-desc-tiebreak").checked) {
      const rawWeight = parseInt(byId("rule-desc-weight").value || "", 10);
      descriptionWeight =
        Number.isInteger(rawWeight) && rawWeight >= 1 ? rawWeight : DEFAULT_DESC_WEIGHT;
    }

    const redactChecked = byId("export-redact-pii").checked;
    const redactJsonValue =
      !state.redactPiiTouched && baseCfg && typeof baseCfg.redact_json === "boolean"
        ? baseCfg.redact_json
        : redactChecked;

    const payload = {
      ignore_uploaded_config: !baseCfg,
      engine: (baseCfg && baseCfg.engine) || "global",
      currency: (byId("adv-currency").value || "BRL").trim().toUpperCase(),
      timezone: (byId("adv-timezone").value || "America/Sao_Paulo").trim(),
      days_before: Math.max(0, parseInt(byId("rule-days-before").value || "0", 10) || 0),
      days_after: Math.max(0, parseInt(byId("rule-days-after").value || "0", 10) || 0),
      calendar_mode: byId("rule-calendar-mode").value,
      holidays_preset: byId("rule-br-holidays").checked ? "br_national" : null,
      holidays: extraHolidays,
      max_residual_minor: Math.max(0, parseInt(byId("adv-max-residual").value || "0", 10) || 0),
      tie_epsilon: baseCfg && typeof baseCfg.tie_epsilon === "number" ? baseCfg.tie_epsilon : 0,
      description_weight: descriptionWeight,
      max_group_size:
        baseCfg && typeof baseCfg.max_group_size === "number" ? baseCfg.max_group_size : 6,
      max_component_size:
        baseCfg && typeof baseCfg.max_component_size === "number"
          ? baseCfg.max_component_size
          : 128,
      max_search_nodes:
        baseCfg && typeof baseCfg.max_search_nodes === "number"
          ? baseCfg.max_search_nodes
          : 50000,
      component_timeout_ms:
        baseCfg && typeof baseCfg.component_timeout_ms === "number"
          ? baseCfg.component_timeout_ms
          : 2000,
      seed: baseCfg && typeof baseCfg.seed === "number" ? baseCfg.seed : 0,
      rounding: (baseCfg && baseCfg.rounding) || "half_up",
      fee_order: byId("rule-fee-order").value,
      fee_rules: parsedFees,
      permissive: byId("adv-permissive").checked,
      no_ofx_fitid_key: byId("adv-no-fitid").checked,
      allow_naive_timestamps: byId("adv-naive-ts").checked,
      csv_delimiter: (baseCfg && baseCfg.csv_delimiter) || ";",
      redact_html: redactChecked,
      redact_csv: redactChecked,
      redact_json: redactJsonValue,
      left: collectSidePayload("left"),
      right: collectSidePayload("right"),
    };

    if (includeDecisions) {
      const reason = byId("review-reason").value.trim();
      const reviewer = byId("review-reviewer").value.trim();
      payload.decisions = {
        confirm: state.activeDecisions.confirm.map(function (c) {
          const item = {
            left_ids: c.left_ids.slice(),
            right_ids: c.right_ids.slice(),
          };
          if (c.fee_rule_name) {
            item.fee_rule_name = c.fee_rule_name;
          }
          if (typeof c.fee_amount_minor === "number") {
            item.fee_amount_minor = c.fee_amount_minor;
          }
          if (c.reason || reason) {
            item.reason = c.reason || reason;
          }
          if (c.reviewer || reviewer) {
            item.reviewer = c.reviewer || reviewer;
          }
          return item;
        }),
        acknowledge_unmatched: state.activeDecisions.acknowledge_unmatched.map(function (a) {
          const item = {
            side: a.side,
            record_id: a.record_id,
          };
          if (a.reason || reason) {
            item.reason = a.reason || reason;
          }
          if (a.reviewer || reviewer) {
            item.reviewer = a.reviewer || reviewer;
          }
          return item;
        }),
      };
    }
    return payload;
  }

  async function runReconcile() {
    hideAlert();
    let payload;
    try {
      payload = collectConfigPayload(true);
    } catch (err) {
      showAlert("Regra inválida", err.message, false);
      return;
    }

    state.busy = true;
    updateFooter();
    try {
      const response = await apiFetch("/api/reconcile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await response.json();
      state.lastResult = data;
      state.resultVersion =
        typeof data.result_version === "number" ? data.result_version : state.stateVersion;
      state.dirtyConfig = false;
      state.decisionsDirty = false;
      state.expandedGroups = {};

      // Transition to ultra-minimal results layout: hide upload & settings drawers
      byId("workspace").classList.remove("is-initial");
      byId("upload-section").classList.add("is-compact");
      setFilesOpen(false);
      setSettingsOpen(false);
      byId("btn-toggle-files").hidden = false;
      byId("results-section").hidden = false;

      renderAllResults();
    } catch (err) {
      showAlert("Falha na conciliação", err.message, false);
    } finally {
      state.busy = false;
      updateFooter();
    }
  }

  function sameIdList(a, b) {
    if (a.length !== b.length) {
      return false;
    }
    const sa = a.slice().sort();
    const sb = b.slice().sort();
    for (let i = 0; i < sa.length; i += 1) {
      if (sa[i] !== sb[i]) {
        return false;
      }
    }
    return true;
  }

  function sameHypothesisConfirm(c, hyp) {
    if (!sameIdList(c.left_ids, hyp.left_ids) || !sameIdList(c.right_ids, hyp.right_ids)) {
      return false;
    }
    const exp = hyp.explanation || {};
    const hypFeeRule = exp.fee_rule_name || null;
    const cFeeRule = c.fee_rule_name || null;
    if (cFeeRule !== hypFeeRule) {
      return false;
    }
    const hasFee = Boolean(hypFeeRule || (typeof exp.fee_minor === "number" && exp.fee_minor !== 0));
    const hypFeeAmt = hasFee && typeof exp.fee_minor === "number" ? exp.fee_minor : null;
    const cFeeAmt = typeof c.fee_amount_minor === "number" ? c.fee_amount_minor : null;
    return cFeeAmt === hypFeeAmt;
  }

  function isHypothesisSelected(hyp) {
    return state.activeDecisions.confirm.some(function (c) {
      return sameHypothesisConfirm(c, hyp);
    });
  }

  function toggleHypothesisSelection(hyp) {
    const existingIdx = state.activeDecisions.confirm.findIndex(function (c) {
      return sameHypothesisConfirm(c, hyp);
    });
    if (existingIdx >= 0) {
      state.activeDecisions.confirm.splice(existingIdx, 1);
    } else {
      const leftSet = new Set(hyp.left_ids);
      const rightSet = new Set(hyp.right_ids);
      state.activeDecisions.confirm = state.activeDecisions.confirm.filter(function (c) {
        const sharesLeft = c.left_ids.some(function (id) {
          return leftSet.has(id);
        });
        const sharesRight = c.right_ids.some(function (id) {
          return rightSet.has(id);
        });
        return !sharesLeft && !sharesRight;
      });
      state.activeDecisions.acknowledge_unmatched =
        state.activeDecisions.acknowledge_unmatched.filter(function (a) {
          if (a.side === "LEFT" && leftSet.has(a.record_id)) {
            return false;
          }
          if (a.side === "RIGHT" && rightSet.has(a.record_id)) {
            return false;
          }
          return true;
        });
      const entry = {
        left_ids: hyp.left_ids.slice(),
        right_ids: hyp.right_ids.slice(),
      };
      const exp = hyp.explanation || {};
      if (exp.fee_rule_name) {
        entry.fee_rule_name = exp.fee_rule_name;
      }
      if (
        (exp.fee_rule_name || (typeof exp.fee_minor === "number" && exp.fee_minor !== 0)) &&
        typeof exp.fee_minor === "number"
      ) {
        entry.fee_amount_minor = exp.fee_minor;
      }
      state.activeDecisions.confirm.push(entry);
    }
    state.decisionsDirty = true;
    updateFooter();
    renderResultsList();
  }

  function isUnmatchedAckSelected(side, recordId) {
    return state.activeDecisions.acknowledge_unmatched.some(function (a) {
      return a.side === side && a.record_id === recordId;
    });
  }

  function toggleUnmatchedAck(side, recordId) {
    const idx = state.activeDecisions.acknowledge_unmatched.findIndex(function (a) {
      return a.side === side && a.record_id === recordId;
    });
    if (idx >= 0) {
      state.activeDecisions.acknowledge_unmatched.splice(idx, 1);
    } else {
      state.activeDecisions.confirm = state.activeDecisions.confirm.filter(function (c) {
        return side === "LEFT"
          ? c.left_ids.indexOf(recordId) === -1
          : c.right_ids.indexOf(recordId) === -1;
      });
      state.activeDecisions.acknowledge_unmatched.push({
        side: side,
        record_id: recordId,
      });
    }
    state.decisionsDirty = true;
    updateFooter();
    renderResultsList();
  }

  function renderFinancialSummary(data) {
    const wrap = byId("financial-summary");
    wrap.replaceChildren();
    const finRows = (data.summary && data.summary.financial_by_currency) || [];

    if (finRows.length === 0) {
      wrap.hidden = true;
      return;
    }

    wrap.hidden = false;
    finRows.forEach(function (fin) {
      const totalStr = fin.confirmed_right_formatted || fin.currency + " 0,00";
      const totalNode = el(
        "span",
        "summary-total" + (isNegativeFormatted(totalStr) ? " is-neg" : ""),
        totalStr
      );
      const tipParts = ["Bruto " + fin.confirmed_left_formatted];
      if (fin.confirmed_fee_minor && fin.confirmed_fee_minor !== 0) {
        tipParts.push("Taxas " + fin.confirmed_fee_formatted);
      }
      if (fin.confirmed_residual_minor && fin.confirmed_residual_minor !== 0) {
        tipParts.push("Residual " + fin.confirmed_residual_formatted);
      }
      totalNode.title = tipParts.join(" · ");
      wrap.appendChild(totalNode);
    });
  }

  function updateTabCounts(data) {
    const counts = {
      confirmed: data.confirmed.length,
      ambiguous: data.ambiguous.length,
      unmatched: data.unmatched.length,
      quarantined: data.quarantined.length,
    };
    counts.all = counts.confirmed + counts.ambiguous + counts.unmatched + counts.quarantined;

    const labels = {
      all: "Todos",
      confirmed: "Confirmados",
      ambiguous: "Revisão",
      unmatched: "Sem vínculo",
      quarantined: "Quarentena",
    };

    if (counts.quarantined === 0 && state.activeTab === "quarantined") {
      state.activeTab = "all";
    }

    document.querySelectorAll(".seg-btn").forEach(function (btn) {
      const tab = btn.getAttribute("data-tab");
      if (tab === "quarantined") {
        btn.hidden = counts.quarantined === 0;
      }
      const isActive = tab === state.activeTab;
      btn.classList.toggle("is-active", isActive);
      btn.setAttribute("aria-selected", isActive ? "true" : "false");

      btn.replaceChildren();
      btn.appendChild(document.createTextNode(labels[tab]));
      if (counts[tab] > 0) {
        btn.appendChild(el("span", "seg-count", String(counts[tab])));
      }
    });
  }

  const AMBIGUITY_INFO_PT = {
    TIE_WITHIN_EPSILON: "Empate",
    COMPETING_HYPOTHESES: "Concorrente",
    SEARCH_BUDGET_EXCEEDED: "Limite",
    STRONG_KEY_CONFLICT: "Conflito",
  };

  const UNMATCHED_REASON_PT = {
    NO_CANDIDATE_IN_WINDOW: "Sem par na janela",
    OUTSIDE_DATE_WINDOW: "Fora da janela",
    AMOUNT_OUTSIDE_TOLERANCE: "Fora da tolerância",
    CURRENCY_MISMATCH: "Moeda distinta",
    NO_COUNTERPART_IN_CURRENCY: "Moeda distinta",
    FEE_OUTSIDE_RANGE: "Taxa fora da faixa",
    BLOCKED_BY_CONFIRMED_PEER: "Par já confirmado",
    COMPONENT_BUDGET_EXCEEDED: "Lote acima do limite",
    MANUAL_ACKNOWLEDGED: "Reconhecido",
    UNSPECIFIED: "Sem vínculo",
  };

  function normalizeTextCompare(value) {
    return String(value || "")
      .trim()
      .replace(/\s+/g, " ")
      .toLowerCase();
  }

  function formatDescriptionCounterparty(description, counterparty) {
    const desc = String(description || "").trim();
    const cp = String(counterparty || "").trim();
    if (desc && cp) {
      if (normalizeTextCompare(desc) === normalizeTextCompare(cp)) {
        return desc;
      }
      return desc + " · " + cp;
    }
    return desc || cp;
  }

  function cleanVisibleFallbackId(recordId) {
    const raw = String(recordId || "").trim();
    if (!raw || INTERNAL_HASH_ID_RE.test(raw)) {
      return "Lançamento";
    }
    return raw;
  }

  function summarizeSideRecords(records) {
    if (!Array.isArray(records) || records.length === 0) {
      return { text: "—", title: "" };
    }
    if (records.length === 1) {
      const r = records[0];
      const human = formatDescriptionCounterparty(r.description, r.counterparty);
      const visible = human || cleanVisibleFallbackId(r.record_id);
      const titleParts = [];
      if (human) {
        titleParts.push(human);
      }
      if (r.record_id) {
        titleParts.push(r.record_id);
      }
      return {
        text: visible,
        title: titleParts.join(" · "),
      };
    }
    const preview = records
      .map(function (r) {
        const desc = formatDescriptionCounterparty(r.description, r.counterparty);
        return (desc || r.amount_formatted || r.record_id || "") + (r.record_id ? " [" + r.record_id + "]" : "");
      })
      .join("\n");
    return {
      text: String(records.length) + " lançamentos",
      title: preview,
    };
  }

  function primaryDateForRecords(leftRecs, rightRecs) {
    const firstRight = rightRecs && rightRecs.length > 0 ? rightRecs[0].date : "";
    const firstLeft = leftRecs && leftRecs.length > 0 ? leftRecs[0].date : "";
    return firstRight || firstLeft || "—";
  }

  function matchesSearch(textParts) {
    if (!state.searchQuery) {
      return true;
    }
    const haystack = textParts.join(" ").toLowerCase();
    return haystack.indexOf(state.searchQuery) !== -1;
  }

  function buildTextCell(text, titleText, isMuted) {
    const td = el("td", "");
    const inner = el("div", isMuted ? "cell-text cell-muted" : "cell-text", text || "—");
    if (titleText) {
      inner.title = titleText;
    }
    td.appendChild(inner);
    return td;
  }

  function appendConfirmedRows(tbody, item) {
    const exp = item.explanation || {};
    const leftRecs = item.left_records || [];
    const rightRecs = item.right_records || [];
    const isBatch = leftRecs.length > 1 || rightRecs.length > 1;
    const hasFee = Boolean(exp.fee_minor && exp.fee_minor !== 0);
    const hasResidual = Boolean(exp.residual_minor && exp.residual_minor !== 0);
    const isOpen = Boolean(state.expandedGroups[item.decision_id]);

    const tr = el("tr", "row-expandable");
    tr.addEventListener("click", function () {
      state.expandedGroups[item.decision_id] = !state.expandedGroups[item.decision_id];
      renderResultsList();
    });

    // Data
    tr.appendChild(el("td", "col-date", primaryDateForRecords(leftRecs, rightRecs)));

    // Planilha / ERP & Extrato
    const leftSum = summarizeSideRecords(leftRecs);
    const rightSum = summarizeSideRecords(rightRecs);
    tr.appendChild(buildTextCell(leftSum.text, leftSum.title, false));
    tr.appendChild(buildTextCell(rightSum.text, rightSum.title, false));

    // Status (clean text hierarchy, zero pills)
    let statusText = "Confirmado";
    if (item.rule_name === "manual_override") {
      statusText = "Confirmado · Manual";
    } else if (isBatch) {
      statusText = "Confirmado · " + item.cardinality;
    } else if (hasFee) {
      statusText = "Confirmado · Taxa";
    }
    const statusTd = el("td", "col-status status-ok", statusText);
    if (exp.equation) {
      statusTd.title = exp.equation;
    }
    tr.appendChild(statusTd);

    // Valor
    const valStr = exp.right_total_formatted || "—";
    const valTd = el(
      "td",
      "col-num" + (isNegativeFormatted(valStr) ? " val-neg" : ""),
      valStr
    );
    if (hasFee || hasResidual) {
      valTd.title = exp.equation || "";
    }
    tr.appendChild(valTd);

    // Action column: empty unless batch/fee/expanded
    const actTd = el("td", "col-action");
    if (isBatch || hasFee || hasResidual) {
      actTd.appendChild(el("span", "cell-muted", isOpen ? "▾" : "▸"));
    }
    tr.appendChild(actTd);
    tbody.appendChild(tr);

    if (isOpen) {
      const dTr = el("tr", "row-detail");
      const dTd = el("td", "");
      dTd.colSpan = 6;

      const grid = el("div", "detail-grid");
      const lCol = el("div", "");
      lCol.appendChild(el("div", "detail-col-title", "Planilha / ERP"));
      leftRecs.forEach(function (r) {
        const line = el("div", "detail-line");
        const desc =
          formatDescriptionCounterparty(r.description, r.counterparty) ||
          cleanVisibleFallbackId(r.record_id);
        const leftSpan = el("span", "cell-muted tabular", (r.date || "—") + " · " + desc);
        if (r.record_id) {
          leftSpan.title = r.record_id;
        }
        line.appendChild(leftSpan);
        line.appendChild(el("span", "tabular", r.amount_formatted || "—"));
        lCol.appendChild(line);
      });

      const rCol = el("div", "");
      rCol.appendChild(el("div", "detail-col-title", "Extrato"));
      rightRecs.forEach(function (r) {
        const line = el("div", "detail-line");
        const desc =
          formatDescriptionCounterparty(r.description, r.counterparty) ||
          cleanVisibleFallbackId(r.record_id);
        const rightSpan = el("span", "cell-muted tabular", (r.date || "—") + " · " + desc);
        if (r.record_id) {
          rightSpan.title = r.record_id;
        }
        line.appendChild(rightSpan);
        line.appendChild(el("span", "tabular", r.amount_formatted || "—"));
        rCol.appendChild(line);
      });

      grid.appendChild(lCol);
      grid.appendChild(rCol);
      dTd.appendChild(grid);

      if (exp.equation) {
        dTd.appendChild(el("div", "detail-eq mono", exp.equation));
      }
      dTr.appendChild(dTd);
      tbody.appendChild(dTr);
    }
  }

  function appendAmbiguousRows(tbody, item) {
    const ambLabel = AMBIGUITY_INFO_PT[item.kind] || "";
    const hyps = item.hypotheses || [];
    const leftRecs = item.left_records || [];
    const rightRecs = item.right_records || [];

    const headTr = el("tr", "row-case");
    headTr.appendChild(el("td", "col-date", primaryDateForRecords(leftRecs, rightRecs)));

    const lSum = summarizeSideRecords(leftRecs);
    const rSum = summarizeSideRecords(rightRecs);
    headTr.appendChild(buildTextCell(lSum.text, lSum.title, false));
    headTr.appendChild(buildTextCell(rSum.text, rSum.title, false));

    const statusTd = el(
      "td",
      "col-status status-warn",
      ambLabel ? "Revisão · " + ambLabel : "Revisão"
    );
    statusTd.title = item.kind || "";
    headTr.appendChild(statusTd);

    const primaryAmt =
      leftRecs.length === 1
        ? leftRecs[0].amount_formatted
        : rightRecs.length === 1
          ? rightRecs[0].amount_formatted
          : "—";
    headTr.appendChild(
      el("td", "col-num" + (isNegativeFormatted(primaryAmt) ? " val-neg" : ""), primaryAmt || "—")
    );
    headTr.appendChild(
      el("td", "col-action cell-muted", hyps.length > 0 ? hyps.length + " opções" : "")
    );
    tbody.appendChild(headTr);

    hyps.forEach(function (hyp, idx) {
      const selected = isHypothesisSelected(hyp);
      const exp = hyp.explanation || {};
      const hLeft = hyp.left_records || [];
      const hRight = hyp.right_records || [];
      const hTr = el("tr", "row-hyp" + (selected ? " is-selected" : ""));

      hTr.appendChild(el("td", "col-date", primaryDateForRecords(hLeft, hRight)));

      const hlSum = summarizeSideRecords(hLeft);
      const hrSum = summarizeSideRecords(hRight);
      hTr.appendChild(buildTextCell(hlSum.text, hlSum.title, false));
      hTr.appendChild(buildTextCell(hrSum.text, hrSum.title, false));

      const hasHypFee = Boolean(
        exp.fee_rule_name || (typeof exp.fee_minor === "number" && exp.fee_minor !== 0)
      );
      const feePart = hasHypFee
        ? " · taxa " + (exp.fee_signed_formatted || exp.fee_formatted || "")
        : "";
      const optLabel =
        "Opção " +
        (idx + 1) +
        (hyp.cardinality && hyp.cardinality !== "1:1" ? " · " + hyp.cardinality : "") +
        feePart;
      const optTd = el("td", "col-status cell-muted", optLabel);
      if (exp.equation) {
        optTd.title = exp.equation;
      }
      hTr.appendChild(optTd);

      const valStr = exp.right_total_formatted || "—";
      hTr.appendChild(
        el("td", "col-num" + (isNegativeFormatted(valStr) ? " val-neg" : ""), valStr)
      );

      const actTd = el("td", "col-action");
      const pickBtn = el(
        "button",
        "btn-seg btn-row" + (selected ? " is-selected" : ""),
        selected ? "Selecionada" : "Escolher"
      );
      pickBtn.type = "button";
      pickBtn.setAttribute("aria-pressed", selected ? "true" : "false");
      pickBtn.addEventListener("click", function () {
        toggleHypothesisSelection(hyp);
      });
      actTd.appendChild(pickBtn);
      hTr.appendChild(actTd);

      tbody.appendChild(hTr);
    });
  }

  function appendUnmatchedRow(tbody, item) {
    const tr = el("tr", "");
    const isAckApplied = item.reason_code === "MANUAL_ACKNOWLEDGED";
    const ptReason = UNMATCHED_REASON_PT[item.reason_code] || UNMATCHED_REASON_PT.UNSPECIFIED;
    const human = formatDescriptionCounterparty(item.description, item.counterparty);
    const visibleDesc = human || cleanVisibleFallbackId(item.record_id);
    const descTitle = [human, item.record_id].filter(Boolean).join(" · ");

    // Data
    tr.appendChild(el("td", "col-date", item.date || "—"));

    // Planilha / ERP & Extrato
    if (item.side === "LEFT") {
      tr.appendChild(buildTextCell(visibleDesc, descTitle, false));
      tr.appendChild(buildTextCell("—", ptReason, true));
    } else {
      tr.appendChild(buildTextCell("—", ptReason, true));
      tr.appendChild(buildTextCell(visibleDesc, descTitle, false));
    }

    // Status
    const statusText = isAckApplied ? "Reconhecido" : ptReason;
    const statusTd = el(
      "td",
      "col-status " + (isAckApplied ? "status-ok" : "status-neg"),
      statusText
    );
    statusTd.title = item.reason_code || "";
    tr.appendChild(statusTd);

    // Valor
    const valStr = item.amount_formatted || "—";
    tr.appendChild(
      el("td", "col-num" + (isNegativeFormatted(valStr) ? " val-neg" : ""), valStr)
    );

    // Action
    const actTd = el("td", "col-action");
    if (!isAckApplied) {
      const selected = isUnmatchedAckSelected(item.side, item.record_id);
      const ackBtn = el(
        "button",
        "btn-seg btn-row" + (selected ? " is-selected" : ""),
        selected ? "Marcado" : "Reconhecer"
      );
      ackBtn.type = "button";
      ackBtn.setAttribute("aria-pressed", selected ? "true" : "false");
      ackBtn.addEventListener("click", function () {
        toggleUnmatchedAck(item.side, item.record_id);
      });
      actTd.appendChild(ackBtn);
    }
    tr.appendChild(actTd);

    tbody.appendChild(tr);
  }

  function appendQuarantinedRow(tbody, item) {
    const tr = el("tr", "");
    tr.appendChild(el("td", "col-date", "Linha " + item.row_number));

    const detail = item.error_code + (item.field_name ? " · " + item.field_name : "");
    if (item.side === "LEFT") {
      tr.appendChild(buildTextCell(detail, detail, true));
      tr.appendChild(el("td", "cell-muted", "—"));
    } else {
      tr.appendChild(el("td", "cell-muted", "—"));
      tr.appendChild(buildTextCell(detail, detail, true));
    }

    tr.appendChild(el("td", "col-status status-neg", "Quarentena"));
    tr.appendChild(el("td", "col-num cell-muted", "—"));
    tr.appendChild(el("td", "col-action", ""));
    tbody.appendChild(tr);
  }

  function renderResultsList() {
    const container = byId("results-list");
    container.replaceChildren();
    const data = state.lastResult;
    if (!data) {
      return;
    }

    const table = el("table", "data-table");
    const thead = el("thead", "");
    const headRow = el("tr", "");
    const cols = [
      { label: "Data", cls: "" },
      { label: "Planilha / ERP", cls: "" },
      { label: "Extrato", cls: "" },
      { label: "Status", cls: "" },
      { label: "Valor", cls: "col-num" },
      { label: "", cls: "col-action" },
    ];
    cols.forEach(function (c) {
      headRow.appendChild(el("th", c.cls, c.label));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody", "");
    let shown = 0;

    if (state.activeTab === "all" || state.activeTab === "ambiguous") {
      data.ambiguous.forEach(function (item) {
        const ambLabel = AMBIGUITY_INFO_PT[item.kind] || "";
        const texts = [item.case_id, item.kind, ambLabel, item.reason || ""];
        (item.left_records || []).concat(item.right_records || []).forEach(function (r) {
          texts.push(r.date, r.amount_formatted, r.description, r.counterparty || "", r.record_id);
        });
        if (matchesSearch(texts)) {
          appendAmbiguousRows(tbody, item);
          shown += 1;
        }
      });
    }

    if (state.activeTab === "all" || state.activeTab === "confirmed") {
      data.confirmed.forEach(function (item) {
        const texts = [
          item.decision_id,
          item.rule_name,
          item.explanation ? item.explanation.equation : "",
        ];
        (item.left_records || []).concat(item.right_records || []).forEach(function (r) {
          texts.push(r.date, r.amount_formatted, r.description, r.counterparty || "", r.record_id);
        });
        if (matchesSearch(texts)) {
          appendConfirmedRows(tbody, item);
          shown += 1;
        }
      });
    }

    if (state.activeTab === "all" || state.activeTab === "unmatched") {
      data.unmatched.forEach(function (item) {
        const ptReason = UNMATCHED_REASON_PT[item.reason_code] || "";
        const texts = [
          item.record_id,
          item.side,
          item.date,
          item.amount_formatted,
          item.description,
          item.counterparty || "",
          item.reason_code,
          ptReason,
        ];
        if (matchesSearch(texts)) {
          appendUnmatchedRow(tbody, item);
          shown += 1;
        }
      });
    }

    if (state.activeTab === "all" || state.activeTab === "quarantined") {
      data.quarantined.forEach(function (item) {
        const texts = [
          item.side,
          String(item.row_number),
          item.error_code,
          item.field_name || "",
        ];
        if (matchesSearch(texts)) {
          appendQuarantinedRow(tbody, item);
          shown += 1;
        }
      });
    }

    if (shown === 0) {
      container.appendChild(el("div", "empty-state", "Nenhum lançamento encontrado."));
      return;
    }

    table.appendChild(tbody);
    container.appendChild(table);
  }

  function renderAudit(data) {
    const grid = byId("audit-grid");
    grid.replaceChildren();
    const audit = data.audit || {};
    const rows = [
      ["Motor", audit.engine_version],
      ["Schema", audit.schema_version],
      ["Seed", String(audit.seed)],
      ["Config SHA-256", audit.config_fingerprint],
      ["Planilha SHA-256", audit.left_source_sha256 || "—"],
      ["Extrato SHA-256", audit.right_source_sha256 || "—"],
    ];
    if (audit.manual_decisions_hash || (audit.manual_overrides_count && audit.manual_overrides_count > 0)) {
      rows.push(["Revisões manuais", String(audit.manual_overrides_count || 0)]);
      rows.push(["Revisões SHA-256", audit.manual_decisions_hash || "—"]);
    }
    rows.forEach(function (pair) {
      const box = el("div", "audit-item");
      box.appendChild(el("span", "audit-label", pair[0]));
      box.appendChild(el("span", "mono", pair[1] || "—"));
      grid.appendChild(box);
    });
  }

  function renderAllResults() {
    if (!state.lastResult) {
      return;
    }
    renderFinancialSummary(state.lastResult);
    updateTabCounts(state.lastResult);
    updateFooter();
    renderResultsList();
    renderAudit(state.lastResult);
  }

  async function downloadEndpoint(url, payload, fallbackFilename) {
    hideAlert();
    try {
      const response = await apiFetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const blob = await response.blob();
      const link = document.createElement("a");
      const objectUrl = URL.createObjectURL(blob);
      link.href = objectUrl;
      link.download = fallbackFilename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.setTimeout(function () {
        URL.revokeObjectURL(objectUrl);
      }, 1000);
    } catch (err) {
      showAlert("Falha ao exportar", err.message, false);
    }
  }

  function exportHtmlReport() {
    byId("export-menu").open = false;
    downloadEndpoint(
      "/api/export/html",
      {
        redact_pii: byId("export-redact-pii").checked,
        state_version: state.resultVersion,
      },
      "relatorio-lastro.html"
    );
  }

  function wireDropzone(slot) {
    const zone = byId("dropzone-" + slot);
    const input = byId("file-" + slot);

    zone.addEventListener("click", function () {
      input.click();
    });
    zone.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        input.click();
      }
    });
    zone.addEventListener("dragover", function (ev) {
      ev.preventDefault();
      zone.classList.add("is-dragover");
    });
    zone.addEventListener("dragleave", function () {
      zone.classList.remove("is-dragover");
    });
    zone.addEventListener("drop", function (ev) {
      ev.preventDefault();
      zone.classList.remove("is-dragover");
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
        uploadFile(slot, ev.dataTransfer.files[0]);
      }
    });
    input.addEventListener("change", function () {
      if (input.files && input.files.length > 0) {
        uploadFile(slot, input.files[0]);
        input.value = "";
      }
    });

    byId("sheet-" + slot).addEventListener("change", function (ev) {
      reinspectSheet(slot, ev.target.value);
    });
    byId(slot + "-amount-mode").addEventListener("change", function () {
      toggleAmountModeFields(slot);
      markSettingsModified();
    });

    const colsBtn = byId("btn-cols-" + slot);
    const colsPanel = byId("panel-cols-" + slot);
    colsBtn.addEventListener("click", function () {
      const opening = colsPanel.hidden;
      colsPanel.hidden = !opening;
      colsBtn.classList.toggle("is-active", opening);
      colsBtn.setAttribute("aria-expanded", opening ? "true" : "false");
    });
  }

  function updateMaximizeButton(isMaximized) {
    const btn = byId("btn-win-maximize");
    const maxIcon = byId("icon-win-maximize");
    const restoreIcon = byId("icon-win-restore");
    if (!btn || !maxIcon || !restoreIcon) {
      return;
    }
    const label = isMaximized ? "Restaurar" : "Maximizar";
    btn.setAttribute("aria-label", label);
    btn.title = label;
    btn.setAttribute("aria-pressed", isMaximized ? "true" : "false");
    maxIcon.hidden = isMaximized;
    restoreIcon.hidden = !isMaximized;
  }

  async function callWindowAction(action) {
    if (!HAS_SERVER_WINDOW_CONTROLS) {
      return null;
    }
    try {
      const response = await apiFetch("/api/window/" + action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      return await response.json();
    } catch (_err) {
      return null;
    }
  }

  async function toggleWindowMaximize() {
    const data = await callWindowAction("toggle-maximize");
    if (data && typeof data.maximized === "boolean") {
      updateMaximizeButton(data.maximized);
    }
  }

  function wireWindowControls() {
    const wrap = byId("window-controls");
    if (!wrap || !SHOW_WINDOW_CONTROLS) {
      return;
    }
    document.body.classList.add("is-desktop");
    wrap.hidden = false;

    const minBtn = byId("btn-win-minimize");
    const maxBtn = byId("btn-win-maximize");
    const closeBtn = byId("btn-win-close");

    if (minBtn) {
      minBtn.addEventListener("click", function () {
        callWindowAction("minimize");
      });
    }
    if (maxBtn) {
      maxBtn.addEventListener("click", function () {
        toggleWindowMaximize();
      });
    }
    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        callWindowAction("close");
      });
    }

    document.querySelectorAll(".pywebview-drag-region").forEach(function (region) {
      region.addEventListener("dblclick", function () {
        toggleWindowMaximize();
      });
    });
  }

  function wireShutdownButton() {
    const shutdownBtn = byId("btn-shutdown-server");
    if (!shutdownBtn || !HAS_ALLOW_SHUTDOWN || SHOW_WINDOW_CONTROLS) {
      return;
    }
    shutdownBtn.hidden = false;
    shutdownBtn.addEventListener("click", async function () {
      shutdownBtn.disabled = true;
      try {
        await apiFetch("/api/shutdown", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        setSettingsOpen(false);
        byId("btn-reconcile").disabled = true;
        byId("footer-status").textContent = "Encerrado";
        showAlert(
          "Encerrado",
          "O servidor local do Lastro foi encerrado. Você já pode fechar esta aba.",
          true
        );
      } catch (err) {
        shutdownBtn.disabled = false;
        showAlert("Erro ao encerrar", err.message, false);
      }
    });
  }

  async function init() {
    wireWindowControls();
    wireShutdownButton();
    wireDropzone("left");
    wireDropzone("right");

    byId("global-alert-close").addEventListener("click", hideAlert);

    // Settings drawer toggle (closed by default)
    byId("btn-toggle-settings").addEventListener("click", function () {
      const opening = byId("settings-drawer").hidden;
      setSettingsOpen(opening);
    });
    byId("btn-close-settings").addEventListener("click", function () {
      setSettingsOpen(false);
    });

    // Files toggle on results view
    byId("btn-toggle-files").addEventListener("click", function () {
      const opening = byId("upload-section").hidden;
      setFilesOpen(opening);
    });

    // Advanced rules sub-toggle inside Configurações
    const advBtn = byId("btn-advanced");
    const advPanel = byId("panel-advanced");
    advBtn.addEventListener("click", function () {
      const opening = advPanel.hidden;
      advPanel.hidden = !opening;
      advBtn.classList.toggle("is-active", opening);
      advBtn.setAttribute("aria-expanded", opening ? "true" : "false");
    });

    // Mark settings indicator dot when any setting input inside Configurações changes
    const settingsDrawer = byId("settings-drawer");
    settingsDrawer.addEventListener("change", function (ev) {
      if (ev.target && ev.target.type !== "file") {
        markSettingsModified();
      }
    });
    settingsDrawer.addEventListener("input", function (ev) {
      if (ev.target && ev.target.type !== "file") {
        markSettingsModified();
      }
    });

    // Close Exportar popover on outside click; close drawer/popover on Escape
    document.addEventListener("click", function (ev) {
      const exportMenu = byId("export-menu");
      if (exportMenu.open && !exportMenu.contains(ev.target)) {
        exportMenu.open = false;
      }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        byId("export-menu").open = false;
        if (!byId("settings-drawer").hidden) {
          setSettingsOpen(false);
        }
      }
    });

    byId("input-config").addEventListener("change", function (ev) {
      if (ev.target.files && ev.target.files.length > 0) {
        uploadFile("config", ev.target.files[0]);
        ev.target.value = "";
      }
    });

    byId("input-decisions").addEventListener("change", function (ev) {
      if (ev.target.files && ev.target.files.length > 0) {
        uploadFile("decisions", ev.target.files[0]);
        ev.target.value = "";
      }
    });

    byId("rule-desc-tiebreak").addEventListener("change", function () {
      syncDescWeightVisibility();
      markSettingsModified();
    });

    byId("export-redact-pii").addEventListener("change", function () {
      state.redactPiiTouched = true;
    });

    byId("preset-select").addEventListener("change", function (ev) {
      const presetId = ev.target.value;
      const cfg = state.presets[presetId];
      if (cfg) {
        state.importedConfig = null;
        state.redactPiiTouched = false;
        applyConfigToForm(cfg);
      }
    });

    byId("btn-add-fee").addEventListener("click", function () {
      state.feeRules.push({
        name: "taxa_" + (state.feeRules.length + 1),
        rateText: "0,00",
        fixedText: "0,00",
      });
      renderFeeRules();
      markSettingsModified();
    });

    // Primary footer button: Conciliar / Aplicar revisões / Reconferir / Exportar HTML
    byId("btn-reconcile").addEventListener("click", function () {
      const hasResult = Boolean(state.lastResult);
      const pending = totalPendingDecisions();
      if (hasResult && !(state.decisionsDirty && pending > 0) && !state.dirtyConfig) {
        exportHtmlReport();
      } else {
        runReconcile();
      }
    });

    byId("btn-review-clear").addEventListener("click", function () {
      state.activeDecisions = { confirm: [], acknowledge_unmatched: [] };
      state.decisionsDirty = false;
      if (state.lastResult) {
        state.dirtyConfig = true;
      }
      updateFooter();
      renderResultsList();
    });

    byId("btn-review-note").addEventListener("click", function () {
      const fields = byId("review-fields");
      const btn = byId("btn-review-note");
      const opening = fields.hidden;
      fields.hidden = !opening;
      btn.classList.toggle("is-active", opening);
      btn.setAttribute("aria-expanded", opening ? "true" : "false");
    });

    document.querySelectorAll(".seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeTab = btn.getAttribute("data-tab") || "all";
        document.querySelectorAll(".seg-btn").forEach(function (b) {
          const active = b === btn;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        renderResultsList();
      });
    });

    byId("result-search").addEventListener("input", function (ev) {
      state.searchQuery = (ev.target.value || "").trim().toLowerCase();
      renderResultsList();
    });

    byId("btn-export-html").addEventListener("click", exportHtmlReport);

    byId("btn-export-csv").addEventListener("click", function () {
      byId("export-menu").open = false;
      downloadEndpoint(
        "/api/export/csv",
        {
          redact_pii: byId("export-redact-pii").checked,
          state_version: state.resultVersion,
        },
        "conciliacao-lastro.csv"
      );
    });

    byId("btn-export-decisions").addEventListener("click", function () {
      byId("export-menu").open = false;
      try {
        const full = collectConfigPayload(true);
        downloadEndpoint(
          "/api/export/decisions",
          {
            decisions: full.decisions,
            state_version: state.resultVersion,
          },
          "decisions.json"
        );
      } catch (err) {
        showAlert("Falha ao exportar JSON", err.message, false);
      }
    });

    byId("btn-export-toml").addEventListener("click", function () {
      byId("export-menu").open = false;
      try {
        const full = collectConfigPayload(false);
        downloadEndpoint("/api/export/toml", full, "lastro.toml");
      } catch (err) {
        showAlert("Falha ao exportar TOML", err.message, false);
      }
    });

    try {
      const response = await fetch("/api/health");
      if (response.ok) {
        const health = await response.json();
        state.presets = health.preset_configs || {};
      }
    } catch (_err) {
      // Health check is advisory on boot
    }
    updateFooter();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
