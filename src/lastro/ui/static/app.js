"use strict";

(function () {
  const tokenMeta = document.querySelector('meta[name="lastro-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const state = {
    presets: {},
    slots: {
      left: null,
      right: null,
    },
    feeRules: [],
    activeDecisions: {
      confirm: [],
      acknowledge_unmatched: [],
    },
    lastResult: null,
    activeTab: "all",
    searchQuery: "",
    busy: false,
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

  function formatBytes(bytes) {
    if (bytes < 1024) {
      return bytes + " B";
    }
    if (bytes < 1024 * 1024) {
      return (bytes / 1024).toFixed(1).replace(".", ",") + " KB";
    }
    return (bytes / (1024 * 1024)).toFixed(2).replace(".", ",") + " MB";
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

  async function apiFetch(url, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {}, {
      "X-Lastro-Token": SESSION_TOKEN,
    });
    const response = await fetch(url, Object.assign({}, opts, { headers: headers }));
    if (!response.ok) {
      let errMsg = "Não foi possível completar a solicitação (HTTP " + response.status + ").";
      try {
        const errData = await response.json();
        if (errData && errData.error && errData.error.message) {
          errMsg = errData.error.message;
        }
      } catch (_ignored) {
        // Keep generic message
      }
      throw new Error(errMsg);
    }
    return response;
  }

  function updateReconcileAvailability() {
    const ready = Boolean(state.slots.left && state.slots.right) && !state.busy;
    byId("btn-reconcile").disabled = !ready;
    const hint = byId("reconcile-hint");
    if (state.busy) {
      hint.textContent = "Processando conciliação...";
    } else if (state.slots.left && state.slots.right) {
      hint.textContent = "Tudo pronto! Clique para conciliar os dois arquivos.";
    } else {
      hint.textContent = "Envie os dois arquivos no Passo 1 para liberar a conciliação.";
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
    byId("dropzone-" + slot).classList.add("is-loaded");
    byId("status-" + slot).hidden = false;
    byId("filename-" + slot).textContent = uploadData.display_name;
    byId("filesize-" + slot).textContent = formatBytes(uploadData.size_bytes);

    const fmtLabels = { csv: "CSV", xlsx: "Excel", ofx: "OFX" };
    const parts = [(fmtLabels[insp.detected_format] || insp.detected_format) + " detectado"];
    if (insp.selected_sheet) {
      parts.push("aba " + insp.selected_sheet);
    }
    if (insp.detected_format === "csv" && insp.delimiter) {
      parts.push("separador " + (insp.delimiter === "\t" ? "TAB" : "'" + insp.delimiter + "'"));
    }
    if (insp.detected_format !== "ofx") {
      parts.push(
        insp.skip_rows === 1 ? "1 linha pulada" : String(insp.skip_rows) + " linhas puladas"
      );
    }
    const cols = insp.suggested_columns || {};
    if (cols.credit_col && cols.debit_col && !cols.amount_col) {
      parts.push("Crédito/Débito");
    } else if (cols.amount_col) {
      parts.push("Valor único");
    }
    if (insp.detected_currency) {
      parts.push("moeda " + insp.detected_currency);
    }
    byId("badge-" + slot).textContent = parts.join(" • ");

    // Sheet dropdown for XLSX with >1 sheets
    const sheetRow = byId("sheet-row-" + slot);
    const sheetSelect = byId("sheet-" + slot);
    sheetSelect.replaceChildren();
    if (insp.detected_format === "xlsx" && Array.isArray(insp.sheet_names) && insp.sheet_names.length > 1) {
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

    // Warnings
    const warnBox = byId("warnings-" + slot);
    warnBox.replaceChildren();
    if (Array.isArray(insp.warnings) && insp.warnings.length > 0) {
      insp.warnings.forEach(function (w) {
        warnBox.appendChild(el("div", "", "Aviso: " + w));
      });
      warnBox.hidden = false;
    } else {
      warnBox.hidden = true;
    }

    // Datalist headers
    const datalist = byId("headers-" + slot);
    datalist.replaceChildren();
    if (Array.isArray(insp.headers)) {
      insp.headers.forEach(function (h) {
        const opt = document.createElement("option");
        opt.value = h;
        datalist.appendChild(opt);
      });
    }

    // Fill reading inputs
    byId(slot + "-encoding").value = insp.encoding || "utf-8-sig";
    byId(slot + "-delimiter").value = insp.delimiter === "\t" ? "\\t" : (insp.delimiter || "");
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

      if (slot === "left" || slot === "right") {
        state.slots[slot] = data;
        populateSideFromInspection(slot, data);
        updateReconcileAvailability();
      } else if (slot === "config") {
        applyConfigToForm(data.config);
        byId("shortcut-status").textContent = "Configuração carregada: " + data.display_name;
      } else if (slot === "decisions") {
        const dec = data.decisions || {};
        state.activeDecisions = {
          confirm: Array.isArray(dec.confirm) ? dec.confirm : [],
          acknowledge_unmatched: Array.isArray(dec.acknowledge_unmatched)
            ? dec.acknowledge_unmatched
            : [],
        };
        const total =
          (data.confirm_matches_count || 0) + (data.acknowledge_unmatched_count || 0);
        byId("shortcut-status").textContent =
          "Revisões carregadas (" + total + "): " + data.display_name;
        renderReviewBar();
      }
    } catch (err) {
      showAlert("Falha ao carregar arquivo", err.message, false);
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
      state.slots[slot] = data;
      populateSideFromInspection(slot, data);
    } catch (err) {
      showAlert("Falha ao trocar de aba", err.message, false);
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
    byId("rule-desc-tiebreak").checked = Boolean(cfg.description_weight && cfg.description_weight > 0);
    if (cfg.fee_order) {
      byId("rule-fee-order").value = cfg.fee_order;
    }
    byId("adv-permissive").checked = Boolean(cfg.permissive);
    byId("adv-no-fitid").checked = Boolean(cfg.no_ofx_fitid_key);
    byId("adv-naive-ts").checked = Boolean(cfg.allow_naive_timestamps);

    state.feeRules = Array.isArray(cfg.fee_rules)
      ? cfg.fee_rules.map(function (r, idx) {
          return {
            name: r.name || "taxa_" + (idx + 1),
            rateText: formatScaledInt(r.rate_bps || 0, 2),
            fixedText: formatScaledInt(r.fixed_minor || 0, 2),
          };
        })
      : [];
    renderFeeRules();

    applySideConfigToForm("left", cfg.left);
    applySideConfigToForm("right", cfg.right);
  }

  function renderFeeRules() {
    const container = byId("fee-rules-list");
    container.replaceChildren();
    state.feeRules.forEach(function (rule, idx) {
      const row = el("div", "fee-row");

      const nameField = el("div", "field");
      nameField.appendChild(el("label", "", "Nome da taxa"));
      const nameInput = el("input");
      nameInput.type = "text";
      nameInput.value = rule.name;
      nameInput.placeholder = "Ex.: mdr_credito";
      nameInput.addEventListener("input", function () {
        state.feeRules[idx].name = nameInput.value;
      });
      nameField.appendChild(nameInput);

      const rateField = el("div", "field");
      rateField.appendChild(el("label", "", "Percentual (%)"));
      const rateInput = el("input");
      rateInput.type = "text";
      rateInput.value = rule.rateText;
      rateInput.placeholder = "Ex.: 2,49";
      rateInput.addEventListener("input", function () {
        state.feeRules[idx].rateText = rateInput.value;
      });
      rateField.appendChild(rateInput);

      const fixedField = el("div", "field");
      fixedField.appendChild(el("label", "", "Taxa fixa (R$)"));
      const fixedInput = el("input");
      fixedInput.type = "text";
      fixedInput.value = rule.fixedText;
      fixedInput.placeholder = "Ex.: 0,50";
      fixedInput.addEventListener("input", function () {
        state.feeRules[idx].fixedText = fixedInput.value;
      });
      fixedField.appendChild(fixedInput);

      const removeBtn = el("button", "btn btn-danger-outline btn-sm", "Remover");
      removeBtn.type = "button";
      removeBtn.addEventListener("click", function () {
        state.feeRules.splice(idx, 1);
        renderFeeRules();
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
    const amountMode = byId(slot + "-amount-mode").value;
    const rawPatterns = byId(slot + "-ignore-patterns")
      .value.split(",")
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean);

    const sideObj = {
      format: insp ? insp.detected_format : "auto",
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

    if (amountMode === "credit_debit") {
      sideObj.credit_col = byId(slot + "-credit-col").value.trim() || null;
      sideObj.debit_col = byId(slot + "-debit-col").value.trim() || null;
    } else {
      sideObj.amount_col = byId(slot + "-amount-col").value.trim() || null;
    }

    const sheetSelect = byId("sheet-" + slot);
    if (insp && insp.detected_format === "xlsx") {
      sideObj.sheet = sheetSelect.value || insp.selected_sheet || null;
    }
    return sideObj;
  }

  function collectConfigPayload(includeDecisions) {
    const parsedFees = [];
    for (let i = 0; i < state.feeRules.length; i += 1) {
      const rule = state.feeRules[i];
      const rateBps = parseDecimalToScaledInt(rule.rateText, 2);
      const fixedMinor = parseDecimalToScaledInt(rule.fixedText, 2);
      if (rateBps === null || fixedMinor === null) {
        throw new Error(
          "Valor inválido na taxa '" +
            (rule.name || "taxa_" + (i + 1)) +
            "'. Use números com até duas casas decimais (ex.: 2,49)."
        );
      }
      parsedFees.push({
        name: (rule.name || "").trim() || "taxa_" + (i + 1),
        rate_bps: rateBps,
        fixed_minor: fixedMinor,
      });
    }

    const extraHolidays = byId("adv-holidays")
      .value.split(",")
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean);

    const payload = {
      engine: "global",
      currency: (byId("adv-currency").value || "BRL").trim().toUpperCase(),
      timezone: (byId("adv-timezone").value || "America/Sao_Paulo").trim(),
      days_before: Math.max(0, parseInt(byId("rule-days-before").value || "0", 10) || 0),
      days_after: Math.max(0, parseInt(byId("rule-days-after").value || "0", 10) || 0),
      calendar_mode: byId("rule-calendar-mode").value,
      holidays_preset: byId("rule-br-holidays").checked ? "br_national" : null,
      holidays: extraHolidays,
      max_residual_minor: Math.max(0, parseInt(byId("adv-max-residual").value || "0", 10) || 0),
      description_weight: byId("rule-desc-tiebreak").checked ? 20 : 0,
      fee_order: byId("rule-fee-order").value,
      fee_rules: parsedFees,
      permissive: byId("adv-permissive").checked,
      no_ofx_fitid_key: byId("adv-no-fitid").checked,
      allow_naive_timestamps: byId("adv-naive-ts").checked,
      redact_html: byId("export-redact-pii").checked,
      redact_csv: byId("export-redact-pii").checked,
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
      showAlert("Verifique as regras informadas", err.message, false);
      return;
    }

    state.busy = true;
    updateReconcileAvailability();
    try {
      const response = await apiFetch("/api/reconcile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await response.json();
      state.lastResult = data;
      byId("results-section").hidden = false;
      renderAllResults();
      byId("results-section").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      showAlert("Não foi possível conciliar", err.message, false);
    } finally {
      state.busy = false;
      updateReconcileAvailability();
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

  function isHypothesisSelected(hyp) {
    return state.activeDecisions.confirm.some(function (c) {
      return sameIdList(c.left_ids, hyp.left_ids) && sameIdList(c.right_ids, hyp.right_ids);
    });
  }

  function toggleHypothesisSelection(hyp) {
    const existingIdx = state.activeDecisions.confirm.findIndex(function (c) {
      return sameIdList(c.left_ids, hyp.left_ids) && sameIdList(c.right_ids, hyp.right_ids);
    });
    if (existingIdx >= 0) {
      state.activeDecisions.confirm.splice(existingIdx, 1);
    } else {
      const leftSet = new Set(hyp.left_ids);
      const rightSet = new Set(hyp.right_ids);
      // Remove any previous choice that shares the same left or right record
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
      if (hyp.explanation && hyp.explanation.fee_rule_name) {
        entry.fee_rule_name = hyp.explanation.fee_rule_name;
      }
      state.activeDecisions.confirm.push(entry);
    }
    renderReviewBar();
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
    renderReviewBar();
    renderResultsList();
  }

  function renderReviewBar() {
    const cCount = state.activeDecisions.confirm.length;
    const aCount = state.activeDecisions.acknowledge_unmatched.length;
    const total = cCount + aCount;
    const bar = byId("review-bar");
    if (total === 0) {
      bar.hidden = true;
      return;
    }
    bar.hidden = false;
    byId("review-bar-count").textContent =
      total === 1 ? "1 revisão marcada" : String(total) + " revisões marcadas";
    const parts = [];
    if (cCount > 0) {
      parts.push(cCount + " confirmação(ões)");
    }
    if (aCount > 0) {
      parts.push(aCount + " reconhecimento(s)");
    }
    byId("review-bar-detail").textContent = parts.join(" • ");
  }

  function renderFinancialSummary(data) {
    const wrap = byId("financial-summary");
    wrap.replaceChildren();
    const finRows = (data.summary && data.summary.financial_by_currency) || [];
    const metrics = data.summary.metrics;

    if (finRows.length === 0) {
      const emptyPanel = el("div", "currency-panel");
      emptyPanel.appendChild(el("p", "summary-meta", "Nenhum lançamento ativo encontrado nos arquivos."));
      wrap.appendChild(emptyPanel);
      return;
    }

    finRows.forEach(function (row) {
      const panel = el("div", "currency-panel");
      const head = el("div", "currency-panel-head");
      head.appendChild(el("h3", "currency-title", "Resumo financeiro (" + row.currency + ")"));
      const metaText =
        "Planilha: " +
        metrics.left_total +
        " • Extrato: " +
        metrics.right_total +
        (data.ignored_rows.left + data.ignored_rows.right > 0
          ? " • Linhas de saldo ignoradas: " + (data.ignored_rows.left + data.ignored_rows.right)
          : "");
      head.appendChild(el("span", "summary-meta", metaText));
      panel.appendChild(head);

      const grid = el("div", "kpi-grid");

      const kpiConf = el("div", "kpi-card is-confirmed");
      kpiConf.appendChild(el("div", "kpi-label", "Confirmados"));
      kpiConf.appendChild(el("div", "kpi-value", row.confirmed_right_formatted));
      kpiConf.appendChild(
        el(
          "div",
          "kpi-sub",
          row.confirmed_groups + " grupo(s) • Bruto " + row.confirmed_left_formatted
        )
      );
      grid.appendChild(kpiConf);

      const kpiFee = el("div", "kpi-card");
      kpiFee.appendChild(el("div", "kpi-label", "Taxas / MDR"));
      kpiFee.appendChild(el("div", "kpi-value", row.confirmed_fee_formatted));
      kpiFee.appendChild(el("div", "kpi-sub", "Residual " + row.confirmed_residual_formatted));
      grid.appendChild(kpiFee);

      const kpiAmb = el("div", "kpi-card is-ambiguous");
      kpiAmb.appendChild(el("div", "kpi-label", "Para revisar"));
      kpiAmb.appendChild(el("div", "kpi-value", row.ambiguous_left_formatted));
      kpiAmb.appendChild(
        el(
          "div",
          "kpi-sub",
          metrics.ambiguous_cases +
            " caso(s) • Extrato " +
            row.ambiguous_right_formatted
        )
      );
      grid.appendChild(kpiAmb);

      const kpiUnm = el("div", "kpi-card");
      kpiUnm.appendChild(el("div", "kpi-label", "Sem vínculo"));
      kpiUnm.appendChild(el("div", "kpi-value", row.unmatched_right_formatted));
      kpiUnm.appendChild(
        el(
          "div",
          "kpi-sub",
          "Planilha " +
            row.unmatched_left_formatted +
            " • " +
            (row.unmatched_left_count + row.unmatched_right_count) +
            " item(ns)"
        )
      );
      grid.appendChild(kpiUnm);

      panel.appendChild(grid);
      wrap.appendChild(panel);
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
      ambiguous: "Para revisar",
      unmatched: "Sem vínculo",
      quarantined: "Quarentena",
    };

    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      const tab = btn.getAttribute("data-tab");
      btn.textContent = labels[tab] + " (" + counts[tab] + ")";
    });
  }

  const AMBIGUITY_INFO_PT = {
    TIE_WITHIN_EPSILON: {
      badge: "Empate técnico",
      message:
        "Mais de uma combinação possível com o mesmo valor e janela de datas. Escolha abaixo qual vínculo corresponde à realidade.",
    },
    COMPETING_HYPOTHESES: {
      badge: "Combinações concorrentes",
      message:
        "Há combinações concorrentes disputando o mesmo lançamento. Selecione a opção correta abaixo.",
    },
    SEARCH_BUDGET_EXCEEDED: {
      badge: "Limite de busca atingido",
      message:
        "Muitos lançamentos parecidos na mesma janela atingiram o limite automático de busca. Revise manualmente as opções.",
    },
    STRONG_KEY_CONFLICT: {
      badge: "Conflito de identificador",
      message:
        "Conflito entre identificadores fortes de lançamento. Confirme manualmente o vínculo correto.",
    },
  };

  const UNMATCHED_REASON_PT = {
    NO_CANDIDATE_IN_WINDOW:
      "Nenhum lançamento compatível encontrado na janela de datas configurada.",
    OUTSIDE_DATE_WINDOW:
      "Há lançamento parecido no outro arquivo, mas fora da janela de datas configurada.",
    AMOUNT_OUTSIDE_TOLERANCE:
      "Nenhum lançamento com valor compatível dentro da tolerância e das taxas configuradas.",
    CURRENCY_MISMATCH: "Não há contrapartida na mesma moeda para este lançamento.",
    NO_COUNTERPART_IN_CURRENCY: "Não há contrapartida na mesma moeda para este lançamento.",
    FEE_OUTSIDE_RANGE:
      "A diferença de valor ficou fora da faixa das regras de taxa configuradas.",
    BLOCKED_BY_CONFIRMED_PEER:
      "Um possível par já foi confirmado em outro vínculo prioritário.",
    COMPONENT_BUDGET_EXCEEDED:
      "O grupo de lançamentos excedeu o limite automático de tamanho para conciliação.",
    MANUAL_ACKNOWLEDGED:
      "Lançamento reconhecido manualmente como sem vínculo (ex.: tarifa ou ajuste).",
    UNSPECIFIED: "Lançamento sem vínculo encontrado no outro arquivo.",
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
      return desc + " • " + cp;
    }
    return desc || cp;
  }

  function buildRecordBox(title, records) {
    const box = el("div", "side-box");
    box.appendChild(el("div", "side-box-title", title));
    records.forEach(function (rec) {
      const line = el("div", "entry-line");
      line.appendChild(el("span", "tabular", rec.date || "—"));
      line.appendChild(el("strong", "tabular", rec.amount_formatted || "—"));
      const descText = formatDescriptionCounterparty(rec.description, rec.counterparty);
      if (descText) {
        line.appendChild(el("span", "entry-desc", descText));
      }
      box.appendChild(line);
    });
    return box;
  }

  function matchesSearch(textParts) {
    if (!state.searchQuery) {
      return true;
    }
    const haystack = textParts.join(" ").toLowerCase();
    return haystack.indexOf(state.searchQuery) !== -1;
  }

  function renderConfirmedCard(item) {
    const card = el("article", "result-card is-confirmed");
    const head = el("div", "result-card-head");
    const badges = el("div", "result-badges");
    badges.appendChild(el("span", "pill pill-confirmed", "Confirmado • " + item.cardinality));
    if (item.rule_name === "manual_override") {
      badges.appendChild(el("span", "pill pill-unmatched", "Revisão manual"));
    } else if (item.explanation && item.explanation.fee_rule_name) {
      badges.appendChild(el("span", "pill pill-unmatched", "Taxa: " + item.explanation.fee_rule_name));
    }
    head.appendChild(badges);
    head.appendChild(el("span", "mono", item.decision_id));
    card.appendChild(head);

    if (item.explanation && item.explanation.equation) {
      card.appendChild(el("div", "equation-line", item.explanation.equation));
    }

    const sides = el("div", "sides-compare");
    sides.appendChild(buildRecordBox("Planilha / ERP", item.left_records || []));
    sides.appendChild(buildRecordBox("Extrato bancário", item.right_records || []));
    card.appendChild(sides);
    return card;
  }

  function renderAmbiguousCard(item) {
    const card = el("article", "result-card is-ambiguous");
    const head = el("div", "result-card-head");
    const badges = el("div", "result-badges");
    const ambInfo = AMBIGUITY_INFO_PT[item.kind] || null;
    badges.appendChild(el("span", "pill pill-ambiguous", "Para revisar"));
    const kindPill = el("span", "pill pill-unmatched", ambInfo ? ambInfo.badge : item.kind);
    if (item.kind) {
      kindPill.title = item.kind;
    }
    badges.appendChild(kindPill);
    head.appendChild(badges);
    head.appendChild(el("span", "mono", item.case_id));
    card.appendChild(head);

    const reasonText = ambInfo ? ambInfo.message : item.reason;
    if (reasonText) {
      const reasonEl = el("p", "field-help", reasonText);
      if (item.kind) {
        reasonEl.title = item.kind;
      }
      card.appendChild(reasonEl);
    }

    const hyps = item.hypotheses || [];
    if (hyps.length > 0) {
      const list = el("div", "hypotheses-list");
      hyps.forEach(function (hyp, idx) {
        const selected = isHypothesisSelected(hyp);
        const hCard = el("div", "hypothesis-card" + (selected ? " is-selected" : ""));
        const hHead = el("div", "hypothesis-head");
        const hLabel =
          "Opção " +
          (idx + 1) +
          " (" +
          hyp.cardinality +
          (hyp.explanation && hyp.explanation.fee_rule_name
            ? " • taxa " + hyp.explanation.fee_rule_name
            : "") +
          ")";
        hHead.appendChild(el("strong", "", hLabel));

        const pickBtn = el(
          "button",
          selected ? "btn btn-primary btn-sm" : "btn btn-subtle btn-sm",
          selected ? "Opção escolhida" : "Escolher esta opção"
        );
        pickBtn.type = "button";
        pickBtn.setAttribute("aria-pressed", selected ? "true" : "false");
        pickBtn.addEventListener("click", function () {
          toggleHypothesisSelection(hyp);
        });
        hHead.appendChild(pickBtn);
        hCard.appendChild(hHead);

        if (hyp.explanation && hyp.explanation.equation) {
          hCard.appendChild(el("div", "equation-line", hyp.explanation.equation));
        }

        const sides = el("div", "sides-compare");
        sides.appendChild(buildRecordBox("Planilha / ERP", hyp.left_records || []));
        sides.appendChild(buildRecordBox("Extrato bancário", hyp.right_records || []));
        hCard.appendChild(sides);
        list.appendChild(hCard);
      });
      card.appendChild(list);
    } else {
      const sides = el("div", "sides-compare");
      sides.appendChild(buildRecordBox("Planilha / ERP", item.left_records || []));
      sides.appendChild(buildRecordBox("Extrato bancário", item.right_records || []));
      card.appendChild(sides);
    }
    return card;
  }

  function renderUnmatchedCard(item) {
    const card = el("article", "result-card is-unmatched");
    const head = el("div", "result-card-head");
    const badges = el("div", "result-badges");
    const isAckApplied = item.reason_code === "MANUAL_ACKNOWLEDGED";
    badges.appendChild(
      el(
        "span",
        isAckApplied ? "pill pill-confirmed" : "pill pill-unmatched",
        isAckApplied ? "Reconhecido manualmente" : "Sem vínculo"
      )
    );
    badges.appendChild(
      el("span", "pill pill-unmatched", item.side === "LEFT" ? "Planilha / ERP" : "Extrato bancário")
    );
    head.appendChild(badges);

    const selected = isUnmatchedAckSelected(item.side, item.record_id);
    const ackBtn = el(
      "button",
      selected ? "btn btn-primary btn-sm" : "btn btn-subtle btn-sm",
      selected ? "Marcado para reconhecer" : "Reconhecer (ex.: tarifa)"
    );
    ackBtn.type = "button";
    ackBtn.setAttribute("aria-pressed", selected ? "true" : "false");
    ackBtn.addEventListener("click", function () {
      toggleUnmatchedAck(item.side, item.record_id);
    });
    head.appendChild(ackBtn);
    card.appendChild(head);

    const line = el("div", "entry-line");
    line.appendChild(el("span", "tabular", item.date || "—"));
    line.appendChild(el("strong", "tabular", item.amount_formatted || "—"));
    const descText = formatDescriptionCounterparty(item.description, item.counterparty);
    if (descText) {
      line.appendChild(el("span", "entry-desc", descText));
    }
    card.appendChild(line);

    if (item.reason_code) {
      const ptReason = UNMATCHED_REASON_PT[item.reason_code] || UNMATCHED_REASON_PT.UNSPECIFIED;
      const diagEl = el("p", "field-help", "Motivo: " + ptReason);
      diagEl.title = item.reason_code;
      card.appendChild(diagEl);
    }
    return card;
  }

  function renderQuarantinedCard(item) {
    const card = el("article", "result-card is-quarantined");
    const head = el("div", "result-card-head");
    const badges = el("div", "result-badges");
    badges.appendChild(el("span", "pill pill-quarantined", "Quarentena"));
    badges.appendChild(
      el("span", "pill pill-unmatched", item.side === "LEFT" ? "Planilha / ERP" : "Extrato bancário")
    );
    head.appendChild(badges);
    head.appendChild(el("span", "mono", "Linha " + item.row_number));
    card.appendChild(head);
    const detail =
      "Motivo: " + item.error_code + (item.field_name ? " (campo: " + item.field_name + ")" : "");
    card.appendChild(el("p", "field-help", detail));
    return card;
  }

  function renderResultsList() {
    const container = byId("results-list");
    container.replaceChildren();
    const data = state.lastResult;
    if (!data) {
      return;
    }

    const fragment = document.createDocumentFragment();
    let shown = 0;

    if (state.activeTab === "all" || state.activeTab === "ambiguous") {
      data.ambiguous.forEach(function (item) {
        const ambInfo = AMBIGUITY_INFO_PT[item.kind] || null;
        const texts = [
          item.case_id,
          item.kind,
          ambInfo ? ambInfo.badge : "",
          ambInfo ? ambInfo.message : item.reason,
        ];
        (item.left_records || []).concat(item.right_records || []).forEach(function (r) {
          texts.push(r.date, r.amount_formatted, r.description, r.counterparty || "");
        });
        if (matchesSearch(texts)) {
          fragment.appendChild(renderAmbiguousCard(item));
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
          texts.push(r.date, r.amount_formatted, r.description, r.counterparty || "");
        });
        if (matchesSearch(texts)) {
          fragment.appendChild(renderConfirmedCard(item));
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
          fragment.appendChild(renderUnmatchedCard(item));
          shown += 1;
        }
      });
    }

    if (state.activeTab === "all" || state.activeTab === "quarantined") {
      data.quarantined.forEach(function (item) {
        const texts = [item.side, String(item.row_number), item.error_code, item.field_name || ""];
        if (matchesSearch(texts)) {
          fragment.appendChild(renderQuarantinedCard(item));
          shown += 1;
        }
      });
    }

    if (shown === 0) {
      container.appendChild(el("div", "empty-state", "Nenhum item corresponde ao filtro atual."));
    } else {
      container.appendChild(fragment);
    }
  }

  function renderAudit(data) {
    const grid = byId("audit-grid");
    grid.replaceChildren();
    const audit = data.audit || {};
    const rows = [
      ["Versão do motor", audit.engine_version],
      ["Versão do schema", audit.schema_version],
      ["Seed", String(audit.seed)],
      ["Config fingerprint (SHA-256)", audit.config_fingerprint],
      ["Planilha / ERP (SHA-256)", audit.left_source_sha256 || "—"],
      ["Extrato bancário (SHA-256)", audit.right_source_sha256 || "—"],
    ];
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
    renderReviewBar();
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
      showAlert("Falha ao baixar arquivo", err.message, false);
    }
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
    });
  }

  async function init() {
    wireDropzone("left");
    wireDropzone("right");

    byId("global-alert-close").addEventListener("click", hideAlert);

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

    byId("preset-select").addEventListener("change", function (ev) {
      const presetId = ev.target.value;
      const cfg = state.presets[presetId];
      if (cfg) {
        applyConfigToForm(cfg);
        byId("shortcut-status").textContent = "Preset aplicado: " + presetId;
      }
    });

    byId("btn-add-fee").addEventListener("click", function () {
      state.feeRules.push({
        name: "taxa_" + (state.feeRules.length + 1),
        rateText: "0,00",
        fixedText: "0,00",
      });
      renderFeeRules();
    });

    byId("btn-reconcile").addEventListener("click", runReconcile);

    byId("btn-review-clear").addEventListener("click", function () {
      state.activeDecisions = { confirm: [], acknowledge_unmatched: [] };
      renderReviewBar();
      renderResultsList();
    });

    byId("btn-review-apply").addEventListener("click", runReconcile);

    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeTab = btn.getAttribute("data-tab") || "all";
        document.querySelectorAll(".tab-btn").forEach(function (b) {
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

    byId("btn-export-html").addEventListener("click", function () {
      downloadEndpoint(
        "/api/export/html",
        { redact_pii: byId("export-redact-pii").checked },
        "relatorio-lastro.html"
      );
    });

    byId("btn-export-csv").addEventListener("click", function () {
      downloadEndpoint(
        "/api/export/csv",
        { redact_pii: byId("export-redact-pii").checked },
        "conciliacao-lastro.csv"
      );
    });

    byId("btn-export-decisions").addEventListener("click", function () {
      try {
        const full = collectConfigPayload(true);
        downloadEndpoint("/api/export/decisions", full.decisions, "decisions.json");
      } catch (err) {
        showAlert("Não foi possível exportar revisões", err.message, false);
      }
    });

    byId("btn-export-toml").addEventListener("click", function () {
      try {
        const full = collectConfigPayload(false);
        downloadEndpoint("/api/export/toml", full, "lastro.toml");
      } catch (err) {
        showAlert("Não foi possível exportar lastro.toml", err.message, false);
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
    updateReconcileAvailability();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
