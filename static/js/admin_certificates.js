document.addEventListener("DOMContentLoaded", () => {
  const searchForm = document.getElementById("cert-search-form");
  const searchInput = document.getElementById("search-cert-query");
  const statusFilter = document.getElementById("filter-status");
  const categoryFilter = document.getElementById("filter-cert-category");
  const resetBtn = document.getElementById("reset-search-btn");
  const refreshQrUrlsBtn = document.getElementById("refresh-qr-urls-btn");
  const tbody = document.getElementById("certificates-tbody");
  const noticeEl = document.getElementById("cert-notice");

  const selectAllCb = document.getElementById("select-all-certs");
  const bulkBar = document.getElementById("cert-bulk-bar");
  const selectedCountEl = document.getElementById("cert-selected-count");
  const bulkDeleteBtn = document.getElementById("bulk-delete-certs-btn");
  const clearSelectionBtn = document.getElementById("clear-cert-selection-btn");

  const detailModal = document.getElementById("cert-detail-modal");
  const detailBody = document.getElementById("cert-detail-body");
  const detailVerifyLink = document.getElementById("detail-verify-link");
  const detailDownloadLink = document.getElementById("detail-download-link");
  const closeDetailModalBtn = document.getElementById("close-detail-modal");

  const editModal = document.getElementById("cert-edit-modal");
  const editForm = document.getElementById("cert-edit-form");
  const editCertId = document.getElementById("edit-cert-id");
  const editCertName = document.getElementById("edit-cert-name");
  const editCertEmail = document.getElementById("edit-cert-email");
  const editCertType = document.getElementById("edit-cert-type");
  const editCertTeam = document.getElementById("edit-cert-team");
  const editCertProject = document.getElementById("edit-cert-project");
  const editCertReissue = document.getElementById("edit-cert-reissue");
  const closeEditModalBtn = document.getElementById("close-edit-modal");
  const cancelEditModalBtn = document.getElementById("cancel-edit-modal");

  const deleteModal = document.getElementById("cert-delete-modal");
  const deleteMessage = document.getElementById("cert-delete-message");
  const deleteReasonInput = document.getElementById("delete-cert-reason");
  const confirmDeleteBtn = document.getElementById("confirm-delete-cert-btn");
  const closeDeleteModalBtn = document.getElementById("close-delete-modal");
  const cancelDeleteModalBtn = document.getElementById("cancel-delete-modal");

  let pendingDeleteIds = [];

  function showNotice(msg) {
    if (!noticeEl) return;
    noticeEl.textContent = msg;
    noticeEl.classList.remove("hidden");
  }

  function getSelectedCerts() {
    return Array.from(document.querySelectorAll(".cert-select-cb:checked")).map((cb) => ({
      id: cb.value,
      name: cb.dataset.name || "",
    }));
  }

  function updateBulkBar() {
    const selected = getSelectedCerts();
    if (selectedCountEl) selectedCountEl.textContent = String(selected.length);
    if (bulkBar) bulkBar.classList.toggle("hidden", selected.length === 0);
    if (selectAllCb) {
      const allCbs = document.querySelectorAll(".cert-select-cb");
      selectAllCb.checked = allCbs.length > 0 && selected.length === allCbs.length;
    }
  }

  function renderRows(records) {
    tbody.innerHTML = "";
    if (!records || records.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No matching certificate records found.</td></tr>`;
      updateBulkBar();
      return;
    }

    records.forEach((cert, idx) => {
      const tr = document.createElement("tr");
      const nextAction = cert.status === "valid" ? "Revoke" : "Restore";
      tr.innerHTML = `
        <td><input type="checkbox" class="cert-select-cb" /></td>
        <td class="mono"></td>
        <td class="mono"></td>
        <td></td>
        <td></td>
        <td></td>
        <td></td>
        <td><span class="status-pill status-${cert.status}">${cert.status.toUpperCase()}</span></td>
        <td>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-outline btn-xs view-cert-btn">View</button>
            <button type="button" class="btn btn-outline btn-xs edit-cert-btn">Edit</button>
            <a class="btn btn-outline btn-xs" href="/admin/generate/download/${encodeURIComponent(cert.certificate_id)}">PDF</a>
            <button type="button" class="btn btn-outline btn-xs toggle-status-btn">${nextAction}</button>
            <button type="button" class="btn btn-outline btn-xs reissue-cert-btn">Reissue</button>
            <button type="button" class="btn btn-outline btn-xs btn-danger-outline delete-cert-btn">Delete</button>
          </div>
        </td>
      `;
      const cb = tr.querySelector(".cert-select-cb");
      cb.value = cert.certificate_id;
      cb.dataset.name = cert.participant_name;
      cb.setAttribute("aria-label", `Select ${cert.certificate_id}`);

      const cells = tr.querySelectorAll("td");
      cells[1].textContent = `#${cert.serial_number ?? idx + 1}`;
      cells[2].textContent = cert.certificate_id;
      cells[3].textContent = cert.participant_name;
      cells[4].textContent = cert.participant_email;
      cells[5].textContent = cert.category;
      cells[6].textContent = cert.issue_date;

      tr.querySelector(".view-cert-btn").dataset.certId = cert.certificate_id;

      const editBtn = tr.querySelector(".edit-cert-btn");
      editBtn.dataset.certId = cert.certificate_id;
      editBtn.dataset.name = cert.participant_name;
      editBtn.dataset.email = cert.participant_email;
      editBtn.dataset.team = cert.team_name || "";
      editBtn.dataset.project = cert.project_title || "";
      editBtn.dataset.category = cert.category || "Participation";

      const statusBtn = tr.querySelector(".toggle-status-btn");
      statusBtn.dataset.certId = cert.certificate_id;
      statusBtn.dataset.currentStatus = cert.status;

      tr.querySelector(".reissue-cert-btn").dataset.certId = cert.certificate_id;

      const delBtn = tr.querySelector(".delete-cert-btn");
      delBtn.dataset.certId = cert.certificate_id;
      delBtn.dataset.name = cert.participant_name;

      tbody.appendChild(tr);
    });
    updateBulkBar();
  }

  async function loadCertificates() {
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

  async function openDetailModal(certId) {
    const resp = await fetch(`/admin/api/certificates/${encodeURIComponent(certId)}`);
    const data = await resp.json();
    if (!resp.ok || !data.certificate) {
      showNotice(data.error || "Unable to load certificate details.");
      return;
    }
    const c = data.certificate;
    const items = [
      ["Serial Number", c.serial_number != null ? `#${c.serial_number}` : "—"],
      ["Certificate ID", c.certificate_id],
      ["Status", (c.status || "").toUpperCase()],
      ["Participant Name", c.participant_name],
      ["Email Address", c.participant_email],
      ["Certificate Type", c.category],
      ["Event", c.event_name || "JANUS 2027"],
      ["Team Name", c.team_name || "—"],
      ["Project Title", c.project_title || "—"],
      ["Issue Date", c.issue_date],
      ["Downloads", String(c.download_count ?? 0)],
      ["Reissued From", c.reissued_from || "—"],
      ["Revocation Reason", c.revocation_reason || "—"],
    ];
    detailBody.innerHTML = "";
    items.forEach(([label, val]) => {
      const div = document.createElement("div");
      div.innerHTML = `<div class="detail-item-label"></div><div class="detail-item-value"></div>`;
      div.querySelector(".detail-item-label").textContent = label;
      div.querySelector(".detail-item-value").textContent = val;
      detailBody.appendChild(div);
    });
    detailVerifyLink.href = c.verification_url || `/verify/${encodeURIComponent(c.certificate_id)}`;
    detailDownloadLink.href = `/admin/generate/download/${encodeURIComponent(c.certificate_id)}`;
    detailModal.classList.remove("hidden");
  }

  function openEditModal(btn) {
    editCertId.value = btn.dataset.certId;
    editCertName.value = btn.dataset.name || "";
    editCertEmail.value = btn.dataset.email || "";
    editCertType.value = btn.dataset.category || "Participation";
    editCertTeam.value = btn.dataset.team || "";
    editCertProject.value = btn.dataset.project || "";
    editCertReissue.checked = true;
    editModal.classList.remove("hidden");
  }

  function openDeleteModal(items) {
    pendingDeleteIds = items.map((item) => item.id);
    if (items.length === 1) {
      deleteMessage.textContent = `Are you sure you want to permanently delete certificate ${items[0].id} for ${items[0].name}? The PDF will be removed and verification will no longer return VALID.`;
    } else {
      const previewList = items.slice(0, 5).map((i) => `${i.id} (${i.name})`).join(", ");
      const extra = items.length > 5 ? ` and ${items.length - 5} more` : "";
      deleteMessage.textContent = `Are you sure you want to permanently delete ${items.length} selected certificates (${previewList}${extra})? Associated PDFs will be removed and cannot be verified as VALID.`;
    }
    deleteReasonInput.value = "Deleted by administrator";
    deleteModal.classList.remove("hidden");
  }

  [closeDetailModalBtn].forEach((el) => el && el.addEventListener("click", () => detailModal.classList.add("hidden")));
  [closeEditModalBtn, cancelEditModalBtn].forEach((el) => el && el.addEventListener("click", () => editModal.classList.add("hidden")));
  [closeDeleteModalBtn, cancelDeleteModalBtn].forEach((el) => el && el.addEventListener("click", () => deleteModal.classList.add("hidden")));

  if (editForm) {
    editForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const saveBtn = document.getElementById("save-cert-edit-btn");
      saveBtn.disabled = true;
      try {
        const resp = await fetch(`/admin/api/participants/${encodeURIComponent(editCertId.value)}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({
            participant_name: editCertName.value.trim(),
            participant_email: editCertEmail.value.trim(),
            certificate_type: editCertType.value.trim(),
            team_name: editCertTeam.value.trim(),
            project_title: editCertProject.value.trim(),
            reissue_certificate: editCertReissue.checked,
          }),
        });
        const data = await resp.json();
        if (resp.ok) {
          editModal.classList.add("hidden");
          await loadCertificates();
          showNotice(
            data.reissued
              ? `Updated and reissued ${data.old_certificate_id} as ${data.certificate_id}.`
              : `Updated certificate record ${data.certificate_id}.`
          );
        } else {
          showNotice(data.error || "Unable to update certificate.");
        }
      } finally {
        saveBtn.disabled = false;
      }
    });
  }

  if (confirmDeleteBtn) {
    confirmDeleteBtn.addEventListener("click", async () => {
      if (!pendingDeleteIds.length) return;
      confirmDeleteBtn.disabled = true;
      try {
        const reason = deleteReasonInput.value.trim() || "Deleted by administrator";
        let resp;
        if (pendingDeleteIds.length === 1) {
          resp = await fetch(`/admin/api/certificates/${encodeURIComponent(pendingDeleteIds[0])}`, {
            method: "DELETE",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
            },
            body: JSON.stringify({ reason }),
          });
        } else {
          resp = await fetch("/admin/api/certificates/bulk-delete", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
            },
            body: JSON.stringify({ certificate_ids: pendingDeleteIds, reason }),
          });
        }
        const data = await resp.json();
        if (resp.ok) {
          deleteModal.classList.add("hidden");
          await loadCertificates();
          showNotice(
            pendingDeleteIds.length === 1
              ? `Deleted certificate ${data.certificate_id} (audit record retained).`
              : `Deleted ${data.deleted_count} certificate(s) (audit records retained).`
          );
        } else {
          showNotice(data.error || "Failed to delete certificate(s).");
        }
      } finally {
        confirmDeleteBtn.disabled = false;
      }
    });
  }

  if (selectAllCb) {
    selectAllCb.addEventListener("change", () => {
      document.querySelectorAll(".cert-select-cb").forEach((cb) => {
        cb.checked = selectAllCb.checked;
      });
      updateBulkBar();
    });
  }

  if (clearSelectionBtn) {
    clearSelectionBtn.addEventListener("click", () => {
      document.querySelectorAll(".cert-select-cb").forEach((cb) => {
        cb.checked = false;
      });
      updateBulkBar();
    });
  }

  if (bulkDeleteBtn) {
    bulkDeleteBtn.addEventListener("click", () => {
      const selected = getSelectedCerts();
      if (selected.length > 0) openDeleteModal(selected);
    });
  }

  if (searchForm) {
    searchForm.addEventListener("submit", (e) => {
      e.preventDefault();
      loadCertificates();
    });
  }

  if (statusFilter) {
    statusFilter.addEventListener("change", loadCertificates);
  }

  if (categoryFilter) {
    categoryFilter.addEventListener("change", loadCertificates);
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      if (searchInput) searchInput.value = "";
      if (statusFilter) statusFilter.value = "all";
      if (categoryFilter) categoryFilter.value = "all";
      loadCertificates();
    });
  }

  if (refreshQrUrlsBtn) {
    refreshQrUrlsBtn.addEventListener("click", async () => {
      if (!window.confirm("Refresh outdated/localhost QR verification URLs and regenerate PDFs using the current public website URL? Existing IDs, hashes, and signatures will be preserved.")) {
        return;
      }
      refreshQrUrlsBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/certificates/refresh-urls", {
          method: "POST",
          headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
        });
        const data = await resp.json();
        if (resp.ok) {
          showNotice(`Updated ${data.updated_count} certificate QR URL(s) to ${data.base_url}.`);
        } else {
          showNotice(data.error || "Unable to refresh QR verification URLs.");
        }
      } finally {
        refreshQrUrlsBtn.disabled = false;
      }
    });
  }

  if (tbody) {
    tbody.addEventListener("change", (e) => {
      if (e.target.classList.contains("cert-select-cb")) {
        updateBulkBar();
      }
    });

    tbody.addEventListener("click", async (e) => {
      const viewBtn = e.target.closest(".view-cert-btn");
      if (viewBtn) {
        await openDetailModal(viewBtn.dataset.certId);
        return;
      }

      const editBtn = e.target.closest(".edit-cert-btn");
      if (editBtn) {
        openEditModal(editBtn);
        return;
      }

      const delBtn = e.target.closest(".delete-cert-btn");
      if (delBtn) {
        openDeleteModal([{ id: delBtn.dataset.certId, name: delBtn.dataset.name || "" }]);
        return;
      }

      const reissueBtn = e.target.closest(".reissue-cert-btn");
      if (reissueBtn) {
        const certId = reissueBtn.dataset.certId;
        if (!window.confirm(`Revoke ${certId} and reissue a new certificate with a new ID?`)) {
          return;
        }
        reissueBtn.disabled = true;
        try {
          const resp = await fetch(`/admin/api/certificates/${encodeURIComponent(certId)}/reissue`, {
            method: "POST",
            headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
          });
          const data = await resp.json();
          if (resp.ok) {
            await loadCertificates();
            showNotice(`Reissued ${data.old_certificate_id} as ${data.new_certificate_id}.`);
          }
        } finally {
          reissueBtn.disabled = false;
        }
        return;
      }

      const btn = e.target.closest(".toggle-status-btn");
      if (!btn) return;

      const certId = btn.dataset.certId;
      const currentStatus = btn.dataset.currentStatus;
      const targetStatus = currentStatus === "valid" ? "revoked" : "valid";
      let reason = "";

      if (targetStatus === "revoked") {
        reason = window.prompt(`Enter revocation reason for ${certId}:`, "Revoked by administrator");
        if (reason === null) return;
      }

      btn.disabled = true;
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
          await loadCertificates();
          showNotice(`Certificate ${certId} updated to ${targetStatus.toUpperCase()}.`);
        }
      } finally {
        btn.disabled = false;
      }
    });
  }
});
