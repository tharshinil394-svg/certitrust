document.addEventListener("DOMContentLoaded", () => {
  const searchForm = document.getElementById("cert-search-form");
  const searchInput = document.getElementById("search-cert-query");
  const statusFilter = document.getElementById("filter-status");
  const resetBtn = document.getElementById("reset-search-btn");
  const tbody = document.getElementById("certificates-tbody");
  const noticeEl = document.getElementById("cert-notice");

  function showNotice(msg) {
    if (!noticeEl) return;
    noticeEl.textContent = msg;
    noticeEl.classList.remove("hidden");
  }

  function renderRows(records) {
    tbody.innerHTML = "";
    if (!records || records.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching certificate records found.</td></tr>`;
      return;
    }

    records.forEach((cert) => {
      const tr = document.createElement("tr");
      const nextAction = cert.status === "valid" ? "Revoke" : "Restore";
      tr.innerHTML = `
        <td class="mono"></td>
        <td></td>
        <td></td>
        <td></td>
        <td></td>
        <td><span class="status-pill status-${cert.status}">${cert.status.toUpperCase()}</span></td>
        <td>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <a class="btn btn-outline btn-xs" href="/admin/generate/download/${encodeURIComponent(cert.certificate_id)}">PDF</a>
            <button type="button" class="btn btn-outline btn-xs toggle-status-btn">${nextAction}</button>
            <button type="button" class="btn btn-outline btn-xs reissue-cert-btn">Reissue</button>
          </div>
        </td>
      `;
      const cells = tr.querySelectorAll("td");
      cells[0].textContent = cert.certificate_id;
      cells[1].textContent = cert.participant_name;
      cells[2].textContent = cert.participant_email;
      cells[3].textContent = cert.category;
      cells[4].textContent = cert.issue_date;

      const btn = tr.querySelector(".toggle-status-btn");
      btn.dataset.certId = cert.certificate_id;
      btn.dataset.currentStatus = cert.status;

      const reissueBtn = tr.querySelector(".reissue-cert-btn");
      reissueBtn.dataset.certId = cert.certificate_id;

      tbody.appendChild(tr);
    });
  }

  async function loadCertificates() {
    const q = searchInput ? searchInput.value.trim() : "";
    const status = statusFilter ? statusFilter.value : "all";
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (status && status !== "all") params.set("status", status);

    const resp = await fetch(`/admin/api/certificates?${params.toString()}`);
    if (!resp.ok) return;
    const data = await resp.json();
    renderRows(data.certificates);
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

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      if (searchInput) searchInput.value = "";
      if (statusFilter) statusFilter.value = "all";
      loadCertificates();
    });
  }

  if (tbody) {
    tbody.addEventListener("click", async (e) => {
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
