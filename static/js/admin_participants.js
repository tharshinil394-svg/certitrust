document.addEventListener("DOMContentLoaded", () => {
  const searchForm = document.getElementById("participant-search-form");
  const searchInput = document.getElementById("search-participant-query");
  const statusFilter = document.getElementById("filter-participant-status");
  const categoryFilter = document.getElementById("filter-participant-category");
  const resetBtn = document.getElementById("participant-reset-btn");
  const tbody = document.getElementById("participants-tbody");
  const noticeEl = document.getElementById("participant-notice");
  const addForm = document.getElementById("add-participant-form");

  const selectAllCb = document.getElementById("select-all-participants");
  const bulkBar = document.getElementById("participant-bulk-bar");
  const selectedCountEl = document.getElementById("participant-selected-count");
  const openBulkEditBtn = document.getElementById("open-bulk-edit-btn");
  const generateSelectedSerialsBtn = document.getElementById("generate-selected-serials-btn");
  const bulkDeleteBtn = document.getElementById("bulk-delete-participants-btn");
  const clearSelectionBtn = document.getElementById("clear-participant-selection-btn");

  const assignModeSelect = document.getElementById("assign-mode");
  const rangeStartInput = document.getElementById("range-start");
  const rangeEndInput = document.getElementById("range-end");
  const serialExprInput = document.getElementById("serial-expr-input");
  const rangeTypeSelect = document.getElementById("range-type");
  const rangeCustomTypeInput = document.getElementById("range-custom-type");
  const addRangeRuleBtn = document.getElementById("add-range-rule-btn");
  const previewRangeBtn = document.getElementById("preview-range-btn");
  const generateRangePdfsBtn = document.getElementById("generate-range-pdfs-btn");
  const deleteBySerialBtn = document.getElementById("delete-by-serial-btn");
  const rangeOverlapWarning = document.getElementById("range-overlap-warning");
  const rangeRulesList = document.getElementById("range-rules-list");

  const serialDeleteModal = document.getElementById("serial-delete-modal");
  const serialDeleteSummary = document.getElementById("serial-delete-summary");
  const serialDeleteWarnAlert = document.getElementById("serial-delete-warn-alert");
  const serialDeleteTbody = document.getElementById("serial-delete-tbody");
  const serialDeleteReason = document.getElementById("serial-delete-reason");
  const confirmSerialDeleteBtn = document.getElementById("confirm-serial-delete-btn");
  const closeSerialDeleteBtn = document.getElementById("close-serial-delete-modal");
  const cancelSerialDeleteBtn = document.getElementById("cancel-serial-delete-modal");

  const rangePreviewModal = document.getElementById("range-preview-modal");
  const rangePreviewSummary = document.getElementById("range-preview-summary");
  const rangePreviewOverlapAlert = document.getElementById("range-preview-overlap-alert");
  const rangePreviewWarnAlert = document.getElementById("range-preview-warn-alert");
  const rangePreviewTbody = document.getElementById("range-preview-tbody");
  const rangeReissueCheckbox = document.getElementById("range-reissue-checkbox");
  const confirmRangeApplyBtn = document.getElementById("confirm-range-apply-btn");
  const closeRangePreviewBtn = document.getElementById("close-range-preview-modal");
  const cancelRangePreviewBtn = document.getElementById("cancel-range-preview-modal");

  const importUpdatesBtn = document.getElementById("import-updates-btn");
  const bulkImportFile = document.getElementById("bulk-import-file");

  const editModal = document.getElementById("participant-edit-modal");
  const editForm = document.getElementById("participant-edit-form");
  const editCertId = document.getElementById("p-edit-cert-id");
  const editName = document.getElementById("p-edit-name");
  const editEmail = document.getElementById("p-edit-email");
  const editType = document.getElementById("p-edit-type");
  const editTeam = document.getElementById("p-edit-team");
  const editProject = document.getElementById("p-edit-project");
  const editReissue = document.getElementById("p-edit-reissue");
  const closeEditModalBtn = document.getElementById("close-p-edit-modal");
  const cancelEditModalBtn = document.getElementById("cancel-p-edit-modal");

  const bulkEditModal = document.getElementById("bulk-edit-modal");
  const bulkStepForm = document.getElementById("bulk-edit-step-form");
  const bulkStepPreview = document.getElementById("bulk-edit-step-preview");
  const bulkRowsTbody = document.getElementById("bulk-edit-rows-tbody");
  const bulkPreviewTbody = document.getElementById("bulk-preview-tbody");
  const bulkPreviewSummary = document.getElementById("bulk-preview-summary");
  const bulkApplyType = document.getElementById("bulk-apply-type");
  const bulkApplyTeam = document.getElementById("bulk-apply-team");
  const applySharedBtn = document.getElementById("apply-bulk-shared-btn");
  const bulkReissueCb = document.getElementById("bulk-edit-reissue");
  const previewBulkBtn = document.getElementById("preview-bulk-edit-btn");
  const backBulkBtn = document.getElementById("back-bulk-edit-btn");
  const confirmBulkBtn = document.getElementById("confirm-bulk-edit-btn");
  const closeBulkModalBtn = document.getElementById("close-bulk-edit-modal");
  const cancelBulkModalBtn = document.getElementById("cancel-bulk-edit-modal");

  const deleteModal = document.getElementById("participant-delete-modal");
  const deleteMessage = document.getElementById("p-delete-message");
  const confirmDeleteBtn = document.getElementById("confirm-p-delete-btn");
  const closeDeleteModalBtn = document.getElementById("close-p-delete-modal");
  const cancelDeleteModalBtn = document.getElementById("cancel-p-delete-modal");

  let pendingBulkUpdates = [];
  let pendingDeleteItems = [];
  let isImportPreviewMode = false;
  let rangeRules = [];
  let pendingPreviewRows = [];
  let pendingSerialDeleteRows = [];

  function showNotice(msg) {
    if (!noticeEl) return;
    noticeEl.textContent = msg;
    noticeEl.classList.remove("hidden");
  }

  function getSelectedParticipants() {
    return Array.from(document.querySelectorAll(".participant-select-cb:checked")).map((cb) => ({
      serial_number: Number(cb.dataset.serial || 0),
      certificate_id: cb.value,
      participant_name: cb.dataset.name || "",
      participant_email: cb.dataset.email || "",
      team_name: cb.dataset.team || "",
      project_title: cb.dataset.project || "",
      certificate_type: cb.dataset.category || "Participation",
    }));
  }

  function updateBulkBar() {
    const selected = getSelectedParticipants();
    if (selectedCountEl) selectedCountEl.textContent = String(selected.length);
    if (bulkBar) bulkBar.classList.toggle("hidden", selected.length === 0);
    if (selectAllCb) {
      const all = document.querySelectorAll(".participant-select-cb");
      selectAllCb.checked = all.length > 0 && selected.length === all.length;
    }
  }

  if (addForm) {
    addForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const addBtn = document.getElementById("add-p-btn");
      addBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/participants", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({
            participant_name: document.getElementById("new-p-name").value.trim(),
            participant_email: document.getElementById("new-p-email").value.trim(),
            team_name: document.getElementById("new-p-team").value.trim(),
            project_title: document.getElementById("new-p-project").value.trim(),
            certificate_type: document.getElementById("new-p-type").value.trim(),
          }),
        });
        const data = await resp.json();
        if (resp.ok) {
          addForm.reset();
          document.getElementById("new-p-type").value = "Participation";
          await loadParticipants();
          showNotice(`Added ${data.participant_name} (${data.certificate_id}).`);
        } else {
          showNotice(data.error || "Unable to add participant.");
        }
      } finally {
        addBtn.disabled = false;
      }
    });
  }

  function renderRows(records) {
    tbody.innerHTML = "";
    if (!records || records.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No matching participant records found.</td></tr>`;
      updateBulkBar();
      return;
    }

    records.forEach((p, idx) => {
      const tr = document.createElement("tr");
      const nextAction = p.status === "valid" ? "Revoke" : "Restore";
      tr.innerHTML = `
        <td><input type="checkbox" class="participant-select-cb" /></td>
        <td class="mono"></td>
        <td></td>
        <td></td>
        <td></td>
        <td></td>
        <td class="mono"></td>
        <td><span class="status-pill status-${p.status}">${p.status.toUpperCase()}</span></td>
        <td>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-outline btn-xs edit-participant-btn">Edit</button>
            <a class="btn btn-outline btn-xs" href="/verify/${encodeURIComponent(p.certificate_id)}" target="_blank" rel="noopener">Verify</a>
            <button type="button" class="btn btn-outline btn-xs toggle-participant-status-btn">${nextAction}</button>
            <button type="button" class="btn btn-outline btn-xs btn-danger-outline delete-participant-btn">Delete</button>
          </div>
        </td>
      `;
      const cb = tr.querySelector(".participant-select-cb");
      cb.value = p.certificate_id;
      cb.dataset.serial = String(p.serial_number ?? idx + 1);
      cb.dataset.name = p.participant_name;
      cb.dataset.email = p.participant_email;
      cb.dataset.team = p.team_name || "";
      cb.dataset.project = p.project_title || "";
      cb.dataset.category = p.category || "Participation";

      const cells = tr.querySelectorAll("td");
      cells[1].textContent = `#${p.serial_number ?? idx + 1}`;
      cells[2].textContent = p.participant_name;
      cells[3].textContent = p.participant_email;
      cells[4].textContent = p.team_name || "—";
      cells[5].textContent = p.category || "Participation";
      cells[6].textContent = p.certificate_id;

      const editBtn = tr.querySelector(".edit-participant-btn");
      editBtn.dataset.certId = p.certificate_id;
      editBtn.dataset.name = p.participant_name;
      editBtn.dataset.email = p.participant_email;
      editBtn.dataset.team = p.team_name || "";
      editBtn.dataset.project = p.project_title || "";
      editBtn.dataset.category = p.category || "Participation";

      const statusBtn = tr.querySelector(".toggle-participant-status-btn");
      statusBtn.dataset.certId = p.certificate_id;
      statusBtn.dataset.currentStatus = p.status;

      const delBtn = tr.querySelector(".delete-participant-btn");
      delBtn.dataset.certId = p.certificate_id;
      delBtn.dataset.name = p.participant_name;

      tbody.appendChild(tr);
    });
    updateBulkBar();
  }

  async function loadParticipants() {
    const q = searchInput ? searchInput.value.trim() : "";
    const status = statusFilter ? statusFilter.value : "all";
    const category = categoryFilter ? categoryFilter.value : "all";
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (status && status !== "all") params.set("status", status);
    if (category && category !== "all") params.set("category", category);

    const resp = await fetch(`/admin/api/certificates?${params.toString()}`);
    if (!resp.ok) return;
    const data = await resp.json();
    renderRows(data.certificates);
  }

  function getChosenCertType() {
    if (!rangeTypeSelect) return "Participation";
    if (rangeTypeSelect.value === "__custom__") {
      return (rangeCustomTypeInput ? rangeCustomTypeInput.value : "").trim();
    }
    return rangeTypeSelect.value;
  }

  function buildRuleFromInputs() {
    const mode = assignModeSelect ? assignModeSelect.value : "range";
    const certType = getChosenCertType();
    if (!certType) {
      showNotice("Please select or enter a certificate type.");
      return null;
    }
    if (mode === "range") {
      const s = parseInt(rangeStartInput.value, 10);
      const e = parseInt(rangeEndInput.value, 10);
      if (!s || !e || s < 1 || e < s) {
        showNotice("Enter a valid serial number range (Start >= 1 and End >= Start).");
        return null;
      }
      return { start_serial: s, end_serial: e, certificate_type: certType, label: `${s}–${e}` };
    }
    const expr = (serialExprInput ? serialExprInput.value : "").trim();
    if (!expr) {
      showNotice(
        mode === "individual"
          ? "Enter comma-separated serial numbers (e.g. 5, 13, 15)."
          : "Enter ranges and serial numbers (e.g. 1-10, 13, 15, 30-40)."
      );
      return null;
    }
    return { serial_expression: expr, certificate_type: certType, label: expr };
  }

  function setAssignMode(mode) {
    if (assignModeSelect) assignModeSelect.value = mode;
    const isRange = mode === "range";
    if (rangeStartInput) rangeStartInput.classList.toggle("hidden", !isRange);
    if (rangeEndInput) rangeEndInput.classList.toggle("hidden", !isRange);
    if (serialExprInput) {
      serialExprInput.classList.toggle("hidden", isRange);
      serialExprInput.placeholder =
        mode === "individual"
          ? "e.g. 5, 13, 15, 27, 42"
          : "e.g. 1-10, 13, 15, 30-40";
    }
    document.querySelectorAll(".assign-mode-tab").forEach((btn) => {
      const active = btn.dataset.mode === mode;
      btn.classList.toggle("btn-primary", active);
      btn.classList.toggle("btn-outline", !active);
    });
  }

  document.querySelectorAll(".assign-mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => setAssignMode(btn.dataset.mode));
  });

  if (assignModeSelect) {
    assignModeSelect.addEventListener("change", () => setAssignMode(assignModeSelect.value));
  }

  if (rangeTypeSelect && rangeCustomTypeInput) {
    rangeTypeSelect.addEventListener("change", () => {
      rangeCustomTypeInput.classList.toggle("hidden", rangeTypeSelect.value !== "__custom__");
    });
  }

  function renderRangeRules() {
    if (!rangeRulesList) return;
    rangeRulesList.innerHTML = "";
    const overlaps = [];
    for (let i = 0; i < rangeRules.length; i++) {
      for (let j = i + 1; j < rangeRules.length; j++) {
        const a = rangeRules[i];
        const b = rangeRules[j];
        if (a.start_serial && b.start_serial && a.start_serial <= b.end_serial && b.start_serial <= a.end_serial) {
          overlaps.push(`Overlap detected: ${a.label} (${a.certificate_type}) and ${b.label} (${b.certificate_type})`);
        }
      }
    }
    if (rangeOverlapWarning) {
      if (overlaps.length > 0) {
        rangeOverlapWarning.textContent = overlaps.join(" | ");
        rangeOverlapWarning.classList.remove("hidden");
      } else {
        rangeOverlapWarning.classList.add("hidden");
      }
    }
    rangeRules.forEach((rule, idx) => {
      const chip = document.createElement("span");
      chip.className = "status-pill status-valid";
      chip.style.display = "inline-flex";
      chip.style.alignItems = "center";
      chip.style.gap = "6px";
      chip.innerHTML = `<span></span><button type="button" class="remove-rule-btn" style="border:none;background:none;cursor:pointer;font-weight:700;" aria-label="Remove rule">×</button>`;
      chip.querySelector("span").textContent = `${rule.label}: ${rule.certificate_type}`;
      chip.querySelector(".remove-rule-btn").addEventListener("click", () => {
        rangeRules.splice(idx, 1);
        renderRangeRules();
      });
      rangeRulesList.appendChild(chip);
    });
  }

  if (addRangeRuleBtn) {
    addRangeRuleBtn.addEventListener("click", () => {
      const rule = buildRuleFromInputs();
      if (!rule) return;
      rangeRules.push(rule);
      if (rangeStartInput) rangeStartInput.value = "";
      if (rangeEndInput) rangeEndInput.value = "";
      if (serialExprInput) serialExprInput.value = "";
      renderRangeRules();
    });
  }

  [closeRangePreviewBtn, cancelRangePreviewBtn].forEach((el) => el && el.addEventListener("click", () => rangePreviewModal.classList.add("hidden")));
  [closeSerialDeleteBtn, cancelSerialDeleteBtn].forEach((el) => el && el.addEventListener("click", () => serialDeleteModal.classList.add("hidden")));

  function renderSerialDeleteTable() {
    if (!serialDeleteTbody) return;
    serialDeleteTbody.innerHTML = "";
    if (pendingSerialDeleteRows.length === 0) {
      serialDeleteTbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No participants selected for deletion.</td></tr>`;
      if (confirmSerialDeleteBtn) confirmSerialDeleteBtn.disabled = true;
      return;
    }
    if (confirmSerialDeleteBtn) confirmSerialDeleteBtn.disabled = false;
    pendingSerialDeleteRows.forEach((p, idx) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td class="mono"></td><td></td><td class="mono"></td><td><button type="button" class="btn btn-outline btn-xs">Exclude</button></td>`;
      const tds = tr.querySelectorAll("td");
      tds[0].textContent = `#${p.serial_number}`;
      tds[1].textContent = p.participant_name;
      tds[2].textContent = p.certificate_id;
      tr.querySelector("button").addEventListener("click", () => {
        pendingSerialDeleteRows.splice(idx, 1);
        if (serialDeleteSummary) {
          serialDeleteSummary.textContent = `Permanently delete ${pendingSerialDeleteRows.length} selected participant certificate(s)? Associated PDFs will be removed and cannot be verified as VALID.`;
        }
        renderSerialDeleteTable();
      });
      serialDeleteTbody.appendChild(tr);
    });
  }

  if (deleteBySerialBtn) {
    deleteBySerialBtn.addEventListener("click", async () => {
      let rulesToPreview = [...rangeRules];
      if (rulesToPreview.length === 0) {
        const singleRule = buildRuleFromInputs();
        if (!singleRule) return;
        rulesToPreview = [singleRule];
      }
      const resp = await fetch("/admin/api/participants/range-preview", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
        },
        body: JSON.stringify({ ranges: rulesToPreview }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showNotice(data.error || "Unable to preview serials for deletion.");
        return;
      }
      pendingSerialDeleteRows = data.participants || [];
      if (serialDeleteSummary) {
        serialDeleteSummary.textContent = `Permanently delete ${pendingSerialDeleteRows.length} selected participant certificate(s)? Associated PDFs will be removed and cannot be verified as VALID.`;
      }
      const warnings = [];
      if (data.duplicate_serials && data.duplicate_serials.length > 0) {
        warnings.push(`Duplicate serial(s) deduplicated: ${data.duplicate_serials.join(", ")}`);
      }
      if (data.missing_serials && data.missing_serials.length > 0) {
        warnings.push(`Non-existing serial(s) skipped: ${data.missing_serials.join(", ")}`);
      }
      if (serialDeleteWarnAlert) {
        if (warnings.length > 0) {
          serialDeleteWarnAlert.textContent = warnings.join(" | ");
          serialDeleteWarnAlert.classList.remove("hidden");
        } else {
          serialDeleteWarnAlert.classList.add("hidden");
        }
      }
      renderSerialDeleteTable();
      if (serialDeleteModal) serialDeleteModal.classList.remove("hidden");
    });
  }

  if (confirmSerialDeleteBtn) {
    confirmSerialDeleteBtn.addEventListener("click", async () => {
      if (!pendingSerialDeleteRows.length) return;
      const sns = pendingSerialDeleteRows.map((r) => r.serial_number);
      confirmSerialDeleteBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/certificates/delete-by-serial", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({
            serial_numbers: sns,
            reason: (serialDeleteReason ? serialDeleteReason.value : "").trim() || "Deleted by serial selection",
          }),
        });
        const data = await resp.json();
        if (resp.ok) {
          if (serialDeleteModal) serialDeleteModal.classList.add("hidden");
          rangeRules = [];
          pendingSerialDeleteRows = [];
          renderRangeRules();
          await loadParticipants();
          showNotice(`Deleted ${data.deleted_count} certificate(s) by serial selection (audit records retained).`);
        } else {
          showNotice(data.error || "Failed to delete by serial selection.");
        }
      } finally {
        confirmSerialDeleteBtn.disabled = false;
      }
    });
  }

  function renderRangePreviewTable(hasOverlaps) {
    rangePreviewTbody.innerHTML = "";
    if (pendingPreviewRows.length === 0) {
      rangePreviewTbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No participants selected.</td></tr>`;
      confirmRangeApplyBtn.disabled = true;
      return;
    }
    confirmRangeApplyBtn.disabled = Boolean(hasOverlaps);
    pendingPreviewRows.forEach((p, idx) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td class="mono"></td><td></td><td></td><td></td><td><button type="button" class="btn btn-outline btn-xs remove-preview-sn-btn">Remove</button></td>`;
      const tds = tr.querySelectorAll("td");
      tds[0].textContent = `#${p.serial_number}`;
      tds[1].textContent = p.participant_name;
      tds[2].textContent = p.current_type;
      tds[3].textContent = p.new_type;
      tr.querySelector(".remove-preview-sn-btn").addEventListener("click", () => {
        pendingPreviewRows.splice(idx, 1);
        rangePreviewSummary.textContent = `Total Selected Participants: ${pendingPreviewRows.length}`;
        renderRangePreviewTable(hasOverlaps);
      });
      rangePreviewTbody.appendChild(tr);
    });
  }

  if (previewRangeBtn) {
    previewRangeBtn.addEventListener("click", async () => {
      let rulesToPreview = [...rangeRules];
      if (rulesToPreview.length === 0) {
        const singleRule = buildRuleFromInputs();
        if (!singleRule) return;
        rulesToPreview = [singleRule];
      }
      const resp = await fetch("/admin/api/participants/range-preview", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
        },
        body: JSON.stringify({ ranges: rulesToPreview }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showNotice(data.error || "Unable to preview serial selection.");
        return;
      }
      pendingPreviewRows = data.participants || [];
      const summaryParts = data.ranges_summary.map((r) => `${r.label} → ${r.certificate_type} (${r.matched_count})`);
      rangePreviewSummary.textContent = `Selections: ${summaryParts.join(", ")} | Total Selected Participants: ${pendingPreviewRows.length}`;

      if (data.has_overlaps) {
        rangePreviewOverlapAlert.textContent = `Warning: ${data.overlaps.join(" | ")}. Remove or fix overlapping ranges before applying.`;
        rangePreviewOverlapAlert.classList.remove("hidden");
      } else {
        rangePreviewOverlapAlert.classList.add("hidden");
      }

      const warnings = [];
      if (data.duplicate_serials && data.duplicate_serials.length > 0) {
        warnings.push(`Duplicate serial number(s) deduplicated: ${data.duplicate_serials.join(", ")}`);
      }
      if (data.missing_serials && data.missing_serials.length > 0) {
        warnings.push(`Non-existing serial number(s) skipped: ${data.missing_serials.join(", ")}`);
      }
      if (rangePreviewWarnAlert) {
        if (warnings.length > 0) {
          rangePreviewWarnAlert.textContent = warnings.join(" | ");
          rangePreviewWarnAlert.classList.remove("hidden");
        } else {
          rangePreviewWarnAlert.classList.add("hidden");
        }
      }

      renderRangePreviewTable(data.has_overlaps);
      rangePreviewModal.classList.remove("hidden");
    });
  }

  if (confirmRangeApplyBtn) {
    confirmRangeApplyBtn.addEventListener("click", async () => {
      if (!pendingPreviewRows.length) return;
      // Group remaining (non-removed) preview rows by new_type so removed serials are never modified
      const groupedByType = {};
      pendingPreviewRows.forEach((row) => {
        if (!groupedByType[row.new_type]) groupedByType[row.new_type] = [];
        groupedByType[row.new_type].push(row.serial_number);
      });
      const finalRules = Object.entries(groupedByType).map(([certType, serials]) => ({
        serial_numbers: serials,
        certificate_type: certType,
      }));

      confirmRangeApplyBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/participants/range-apply", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({
            ranges: finalRules,
            regenerate_pdfs: true,
            reissue_certificate: rangeReissueCheckbox ? rangeReissueCheckbox.checked : true,
          }),
        });
        const data = await resp.json();
        if (resp.ok) {
          rangePreviewModal.classList.add("hidden");
          rangeRules = [];
          pendingPreviewRows = [];
          renderRangeRules();
          await loadParticipants();
          showNotice(`Assigned certificate types to ${data.updated_count} participant(s) (${data.reissued_count || 0} reissued).`);
        } else {
          showNotice(data.error || "Failed to apply assignment.");
        }
      } finally {
        confirmRangeApplyBtn.disabled = false;
      }
    });
  }

  if (generateRangePdfsBtn) {
    generateRangePdfsBtn.addEventListener("click", async () => {
      const s = parseInt(rangeStartInput.value, 10);
      const e = parseInt(rangeEndInput.value, 10);
      if (!s || !e || s < 1 || e < s) {
        showNotice("Enter a valid Start and End serial number to generate PDFs for that range.");
        return;
      }
      generateRangePdfsBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/generate/by-serial", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({ start_serial: s, end_serial: e }),
        });
        const data = await resp.json();
        if (resp.ok) {
          showNotice(`Generated ${data.generated_count} certificate PDF(s) for serial range ${s}–${e}.`);
        } else {
          showNotice(data.error || "Unable to generate range PDFs.");
        }
      } finally {
        generateRangePdfsBtn.disabled = false;
      }
    });
  }

  if (generateSelectedSerialsBtn) {
    generateSelectedSerialsBtn.addEventListener("click", async () => {
      const sns = getSelectedParticipants().map((p) => p.serial_number).filter((n) => n > 0);
      if (!sns.length) return;
      generateSelectedSerialsBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/generate/by-serial", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({ serial_numbers: sns }),
        });
        const data = await resp.json();
        if (resp.ok) {
          showNotice(`Generated ${data.generated_count} certificate PDF(s) for selected serial numbers.`);
        } else {
          showNotice(data.error || "Unable to generate selected PDFs.");
        }
      } finally {
        generateSelectedSerialsBtn.disabled = false;
      }
    });
  }

  function openBulkEditModal(selected) {
    isImportPreviewMode = false;
    bulkApplyType.value = "";
    bulkApplyTeam.value = "";
    bulkReissueCb.checked = false;
    bulkRowsTbody.innerHTML = "";
    selected.forEach((p) => {
      const tr = document.createElement("tr");
      tr.dataset.certId = p.certificate_id;
      tr.innerHTML = `
        <td class="mono"></td>
        <td><input type="text" class="bulk-row-name" style="width:140px; padding:4px 6px;" /></td>
        <td><input type="email" class="bulk-row-email" style="width:180px; padding:4px 6px;" /></td>
        <td><input type="text" class="bulk-row-type" style="width:120px; padding:4px 6px;" /></td>
        <td><input type="text" class="bulk-row-team" style="width:110px; padding:4px 6px;" /></td>
      `;
      tr.querySelector("td").textContent = p.certificate_id;
      tr.querySelector(".bulk-row-name").value = p.participant_name;
      tr.querySelector(".bulk-row-email").value = p.participant_email;
      tr.querySelector(".bulk-row-type").value = p.certificate_type;
      tr.querySelector(".bulk-row-team").value = p.team_name;
      bulkRowsTbody.appendChild(tr);
    });
    bulkStepForm.classList.remove("hidden");
    bulkStepPreview.classList.add("hidden");
    bulkEditModal.classList.remove("hidden");
  }

  function showBulkPreview(updates, summaryText) {
    pendingBulkUpdates = updates;
    bulkPreviewSummary.textContent = summaryText;
    bulkPreviewTbody.innerHTML = "";
    updates.forEach((u) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td class="mono"></td><td></td><td></td><td></td><td></td>`;
      const tds = tr.querySelectorAll("td");
      tds[0].textContent = u.certificate_id;
      tds[1].textContent = u.participant_name;
      tds[2].textContent = u.participant_email;
      tds[3].textContent = u.certificate_type;
      tds[4].textContent = u.team_name || "—";
      bulkPreviewTbody.appendChild(tr);
    });
    bulkStepForm.classList.add("hidden");
    bulkStepPreview.classList.remove("hidden");
    bulkEditModal.classList.remove("hidden");
  }

  [closeEditModalBtn, cancelEditModalBtn].forEach((el) => el && el.addEventListener("click", () => editModal.classList.add("hidden")));
  [closeBulkModalBtn, cancelBulkModalBtn].forEach((el) => el && el.addEventListener("click", () => bulkEditModal.classList.add("hidden")));
  [closeDeleteModalBtn, cancelDeleteModalBtn].forEach((el) => el && el.addEventListener("click", () => deleteModal.classList.add("hidden")));

  if (editForm) {
    editForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const saveBtn = document.getElementById("save-p-edit-btn");
      saveBtn.disabled = true;
      try {
        const resp = await fetch(`/admin/api/participants/${encodeURIComponent(editCertId.value)}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({
            participant_name: editName.value.trim(),
            participant_email: editEmail.value.trim(),
            certificate_type: editType.value.trim(),
            team_name: editTeam.value.trim(),
            project_title: editProject.value.trim(),
            reissue_certificate: editReissue.checked,
          }),
        });
        const data = await resp.json();
        if (resp.ok) {
          editModal.classList.add("hidden");
          await loadParticipants();
          showNotice(
            data.reissued
              ? `Updated participant and reissued ${data.old_certificate_id} as ${data.certificate_id}.`
              : `Updated participant details for ${data.certificate_id}.`
          );
        } else {
          showNotice(data.error || "Failed to update participant.");
        }
      } finally {
        saveBtn.disabled = false;
      }
    });
  }

  if (applySharedBtn) {
    applySharedBtn.addEventListener("click", () => {
      const sharedType = bulkApplyType.value.trim();
      const sharedTeam = bulkApplyTeam.value.trim();
      bulkRowsTbody.querySelectorAll("tr").forEach((tr) => {
        if (sharedType) tr.querySelector(".bulk-row-type").value = sharedType;
        if (sharedTeam) tr.querySelector(".bulk-row-team").value = sharedTeam;
      });
    });
  }

  if (previewBulkBtn) {
    previewBulkBtn.addEventListener("click", () => {
      const updates = Array.from(bulkRowsTbody.querySelectorAll("tr")).map((tr) => ({
        certificate_id: tr.dataset.certId,
        participant_name: tr.querySelector(".bulk-row-name").value.trim(),
        participant_email: tr.querySelector(".bulk-row-email").value.trim(),
        certificate_type: tr.querySelector(".bulk-row-type").value.trim(),
        team_name: tr.querySelector(".bulk-row-team").value.trim(),
      }));
      showBulkPreview(updates, `Previewing ${updates.length} participant record(s) to update. Confirm to apply.`);
    });
  }

  if (backBulkBtn) {
    backBulkBtn.addEventListener("click", () => {
      if (isImportPreviewMode) {
        bulkEditModal.classList.add("hidden");
      } else {
        bulkStepPreview.classList.add("hidden");
        bulkStepForm.classList.remove("hidden");
      }
    });
  }

  if (confirmBulkBtn) {
    confirmBulkBtn.addEventListener("click", async () => {
      if (!pendingBulkUpdates.length) return;
      confirmBulkBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/participants/bulk-update", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({
            updates: pendingBulkUpdates,
            reissue_certificate: bulkReissueCb.checked,
          }),
        });
        const data = await resp.json();
        if (resp.ok) {
          bulkEditModal.classList.add("hidden");
          await loadParticipants();
          showNotice(`Bulk updated ${data.updated_count} participant record(s).`);
        } else {
          showNotice(data.error || "Bulk update failed.");
        }
      } finally {
        confirmBulkBtn.disabled = false;
      }
    });
  }

  if (importUpdatesBtn && bulkImportFile) {
    importUpdatesBtn.addEventListener("click", () => bulkImportFile.click());
    bulkImportFile.addEventListener("change", async () => {
      if (!bulkImportFile.files || !bulkImportFile.files[0]) return;
      const formData = new FormData();
      formData.append("file", bulkImportFile.files[0]);
      const resp = await fetch("/admin/api/participants/bulk-import-preview", {
        method: "POST",
        headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
        body: formData,
      });
      const data = await resp.json();
      bulkImportFile.value = "";
      if (!resp.ok) {
        showNotice(data.error || "Unable to preview uploaded updates.");
        return;
      }
      if (!data.updates || data.updates.length === 0) {
        showNotice("No matching participant records found in uploaded file.");
        return;
      }
      isImportPreviewMode = true;
      const mapped = data.updates.map((u) => ({
        certificate_id: u.certificate_id,
        participant_name: u.new_name,
        participant_email: u.new_email,
        certificate_type: u.new_type,
        team_name: u.team_name,
        project_title: u.project_title,
      }));
      showBulkPreview(
        mapped,
        `Matched ${data.matched_count} record(s) from file (${data.unmatched_count} unmatched). Confirm to apply updates.`
      );
    });
  }

  function openDeleteModal(items) {
    pendingDeleteItems = items;
    if (items.length === 1) {
      deleteMessage.textContent = `Delete participant ${items[0].name} and invalidate certificate ${items[0].id}?`;
    } else {
      deleteMessage.textContent = `Delete ${items.length} selected participant(s) and permanently invalidate their certificates?`;
    }
    deleteModal.classList.remove("hidden");
  }

  if (confirmDeleteBtn) {
    confirmDeleteBtn.addEventListener("click", async () => {
      if (!pendingDeleteItems.length) return;
      confirmDeleteBtn.disabled = true;
      try {
        const ids = pendingDeleteItems.map((i) => i.id);
        const resp = await fetch("/admin/api/certificates/bulk-delete", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({ certificate_ids: ids, reason: "Deleted from Manage Participants" }),
        });
        const data = await resp.json();
        if (resp.ok) {
          deleteModal.classList.add("hidden");
          await loadParticipants();
          showNotice(`Deleted ${data.deleted_count} participant certificate record(s).`);
        } else {
          showNotice(data.error || "Unable to delete selected participant(s).");
        }
      } finally {
        confirmDeleteBtn.disabled = false;
      }
    });
  }

  if (selectAllCb) {
    selectAllCb.addEventListener("change", () => {
      document.querySelectorAll(".participant-select-cb").forEach((cb) => {
        cb.checked = selectAllCb.checked;
      });
      updateBulkBar();
    });
  }

  if (clearSelectionBtn) {
    clearSelectionBtn.addEventListener("click", () => {
      document.querySelectorAll(".participant-select-cb").forEach((cb) => {
        cb.checked = false;
      });
      updateBulkBar();
    });
  }

  if (openBulkEditBtn) {
    openBulkEditBtn.addEventListener("click", () => {
      const selected = getSelectedParticipants();
      if (selected.length > 0) openBulkEditModal(selected);
    });
  }

  if (bulkDeleteBtn) {
    bulkDeleteBtn.addEventListener("click", () => {
      const selected = getSelectedParticipants();
      if (selected.length > 0) {
        openDeleteModal(selected.map((s) => ({ id: s.certificate_id, name: s.participant_name })));
      }
    });
  }

  if (searchForm) {
    searchForm.addEventListener("submit", (e) => {
      e.preventDefault();
      loadParticipants();
    });
  }

  if (statusFilter) {
    statusFilter.addEventListener("change", loadParticipants);
  }

  if (categoryFilter) {
    categoryFilter.addEventListener("change", loadParticipants);
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      if (searchInput) searchInput.value = "";
      if (statusFilter) statusFilter.value = "all";
      if (categoryFilter) categoryFilter.value = "all";
      loadParticipants();
    });
  }

  if (tbody) {
    tbody.addEventListener("change", (e) => {
      if (e.target.classList.contains("participant-select-cb")) {
        updateBulkBar();
      }
    });

    tbody.addEventListener("click", async (e) => {
      const editBtn = e.target.closest(".edit-participant-btn");
      if (editBtn) {
        editCertId.value = editBtn.dataset.certId;
        editName.value = editBtn.dataset.name || "";
        editEmail.value = editBtn.dataset.email || "";
        editType.value = editBtn.dataset.category || "Participation";
        editTeam.value = editBtn.dataset.team || "";
        editProject.value = editBtn.dataset.project || "";
        editReissue.checked = true;
        editModal.classList.remove("hidden");
        return;
      }

      const delBtn = e.target.closest(".delete-participant-btn");
      if (delBtn) {
        openDeleteModal([{ id: delBtn.dataset.certId, name: delBtn.dataset.name || "" }]);
        return;
      }

      const statusBtn = e.target.closest(".toggle-participant-status-btn");
      if (statusBtn) {
        const certId = statusBtn.dataset.certId;
        const currentStatus = statusBtn.dataset.currentStatus;
        const targetStatus = currentStatus === "valid" ? "revoked" : "valid";
        let reason = "";

        if (targetStatus === "revoked") {
          reason = window.prompt(`Enter revocation reason for ${certId}:`, "Revoked by administrator");
          if (reason === null) return;
        }

        statusBtn.disabled = true;
        try {
          const resp = await fetch(`/admin/api/certificates/${encodeURIComponent(certId)}/status`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
            },
            body: JSON.stringify({ status: targetStatus, reason }),
          });
          if (resp.ok) {
            await loadParticipants();
            showNotice(`Participant certificate ${certId} updated to ${targetStatus.toUpperCase()}.`);
          }
        } finally {
          statusBtn.disabled = false;
        }
      }
    });
  }
});
