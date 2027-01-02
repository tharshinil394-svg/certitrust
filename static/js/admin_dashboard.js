document.addEventListener("DOMContentLoaded", () => {
  const refreshBtn = document.getElementById("refresh-activity-btn");

  async function refreshDashboard() {
    try {
      const resp = await fetch("/admin/api/stats");
      if (!resp.ok) return;
      const data = await resp.json();
      const s = data.stats;

      document.getElementById("stat-total-participants").textContent = s.total_participants;
      document.getElementById("stat-generated").textContent = s.certificates_generated;
      document.getElementById("stat-valid").textContent = s.valid_certificates;
      document.getElementById("stat-revoked").textContent = s.revoked_certificates;
      document.getElementById("stat-pending").textContent = s.pending_certificates;
      document.getElementById("stat-downloaded").textContent = s.certificates_downloaded;
      const deletedEl = document.getElementById("stat-deleted");
      if (deletedEl) deletedEl.textContent = s.deleted_certificates ?? 0;

      const recentBody = document.getElementById("recent-certs-tbody");
      if (recentBody && Array.isArray(data.recent_certificates)) {
        recentBody.innerHTML = "";
        if (data.recent_certificates.length === 0) {
          recentBody.innerHTML = `<tr><td colspan="4" class="empty-cell">No certificates generated yet.</td></tr>`;
        } else {
          data.recent_certificates.forEach((item) => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
              <td></td>
              <td class="mono"></td>
              <td></td>
              <td><span class="status-pill status-${item.status}">${item.status.toUpperCase()}</span></td>
            `;
            const cells = tr.querySelectorAll("td");
            cells[0].textContent = item.participant_name;
            cells[1].textContent = item.certificate_id;
            cells[2].textContent = item.issue_date;
            recentBody.appendChild(tr);
          });
        }
      }
    } catch {
      // Ignore transient refresh errors
    }
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", refreshDashboard);
  }
});
