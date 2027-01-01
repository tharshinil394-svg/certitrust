document.addEventListener("DOMContentLoaded", () => {
  const searchForm = document.getElementById("participant-search-form");
  const searchInput = document.getElementById("search-participant-query");
  const statusFilter = document.getElementById("filter-participant-status");
  const resetBtn = document.getElementById("participant-reset-btn");
  const tbody = document.getElementById("participants-tbody");
  const noticeEl = document.getElementById("participant-notice");
  const addForm = document.getElementById("add-participant-form");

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

  function showNotice(msg) {
    if (!noticeEl) return;
    noticeEl.textContent = msg;
    noticeEl.classList.remove("hidden");
  }

  function renderRows(records) {
    tbody.innerHTML = "";
    if (!records || records.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No matching participant records found.</td></tr>`;
      return;
    }

    records.forEach((p) => {
      const tr = document.createElement("tr");
      const nextAction = p.status === "valid" ? "Revoke" : "Restore";
      tr.innerHTML = `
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
          </div>
        </td>
      `;
      const cells = tr.querySelectorAll("td");
      cells[0].textContent = p.participant_name;
      cells[1].textContent = p.participant_email;
      cells[2].textContent = p.team_name || "—";
      cells[3].textContent = p.certificate_id;

      const editBtn = tr.querySelector(".edit-participant-btn");
      editBtn.dataset.certId = p.certificate_id;
      editBtn.dataset.name = p.participant_name;
      editBtn.dataset.email = p.participant_email;
      editBtn.dataset.team = p.team_name || "";

      const statusBtn = tr.querySelector(".toggle-participant-status-btn");
      statusBtn.dataset.certId = p.certificate_id;
      statusBtn.dataset.currentStatus = p.status;

      tbody.appendChild(tr);
    });
  }

  async function loadParticipants() {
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
      loadParticipants();
    });
  }

  if (statusFilter) {
    statusFilter.addEventListener("change", loadParticipants);
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      if (searchInput) searchInput.value = "";
      if (statusFilter) statusFilter.value = "all";
      loadParticipants();
    });
  }

  if (tbody) {
    tbody.addEventListener("click", async (e) => {
      const editBtn = e.target.closest(".edit-participant-btn");
      if (editBtn) {
        const certId = editBtn.dataset.certId;
        const newName = window.prompt("Participant Name:", editBtn.dataset.name);
        if (newName === null) return;
        const newEmail = window.prompt("Registered Email:", editBtn.dataset.email);
        if (newEmail === null) return;
        const newTeam = window.prompt("Team Name (optional):", editBtn.dataset.team);
        if (newTeam === null) return;

        editBtn.disabled = true;
        try {
          const resp = await fetch(`/admin/api/participants/${encodeURIComponent(certId)}`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
            },
            body: JSON.stringify({
              participant_name: newName,
              participant_email: newEmail,
              team_name: newTeam,
            }),
          });
          const data = await resp.json();
          if (resp.ok) {
            await loadParticipants();
            showNotice(`Updated participant details for ${certId}.`);
          } else {
            showNotice(data.error || "Failed to update participant.");
          }
        } finally {
          editBtn.disabled = false;
        }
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
