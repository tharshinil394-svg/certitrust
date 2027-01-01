document.addEventListener("DOMContentLoaded", () => {
  const searchForm = document.getElementById("downloads-search-form");
  const searchInput = document.getElementById("search-downloads-query");
  const resetBtn = document.getElementById("downloads-reset-btn");
  const tbody = document.getElementById("downloads-tbody");

  function renderRows(records) {
    tbody.innerHTML = "";
    if (!records || records.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching download records found.</td></tr>`;
      return;
    }

    records.forEach((d) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td></td>
        <td></td>
        <td class="mono"></td>
        <td></td>
        <td></td>
        <td><span class="status-pill status-${d.status}">${d.status.toUpperCase()}</span></td>
        <td>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <a class="btn btn-outline btn-xs" href="/admin/generate/download/${encodeURIComponent(d.certificate_id)}">PDF</a>
            <a class="btn btn-outline btn-xs" href="/verify/${encodeURIComponent(d.certificate_id)}" target="_blank" rel="noopener">Verify</a>
          </div>
        </td>
      `;
      const cells = tr.querySelectorAll("td");
      cells[0].textContent = d.participant_name;
      cells[1].textContent = d.participant_email;
      cells[2].textContent = d.certificate_id;
      cells[3].textContent = d.download_count;
      cells[4].textContent = d.last_downloaded_at;
      tbody.appendChild(tr);
    });
  }

  async function loadDownloads() {
    const q = searchInput ? searchInput.value.trim() : "";
    const params = new URLSearchParams();
    if (q) params.set("q", q);

    const resp = await fetch(`/admin/api/downloads?${params.toString()}`);
    if (!resp.ok) return;
    const data = await resp.json();
    renderRows(data.downloaded_certificates);
  }

  if (searchForm) {
    searchForm.addEventListener("submit", (e) => {
      e.preventDefault();
      loadDownloads();
    });
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      if (searchInput) searchInput.value = "";
      loadDownloads();
    });
  }
});
