document.addEventListener("DOMContentLoaded", () => {
  const notice = document.getElementById("security-notice");
  function showNotice(msg) {
    if (!notice) return;
    notice.textContent = msg;
    notice.classList.remove("hidden");
  }

  const startMfaBtn = document.getElementById("start-mfa-setup-btn");
  const setupBox = document.getElementById("mfa-setup-box");
  const confirmMfaBtn = document.getElementById("confirm-mfa-enable-btn");
  const disableMfaBtn = document.getElementById("disable-mfa-btn");
  const rotateKeyBtn = document.getElementById("rotate-key-btn");

  if (startMfaBtn) {
    startMfaBtn.addEventListener("click", async () => {
      const resp = await fetch("/admin/api/security/mfa/setup", {
        method: "POST",
        headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
      });
      const data = await resp.json();
      if (resp.ok) {
        document.getElementById("mfa-qr-img").src = data.qr_data_uri;
        document.getElementById("mfa-secret-text").textContent = data.secret;
        setupBox.classList.remove("hidden");
      } else {
        showNotice(data.error || "Unable to start MFA setup.");
      }
    });
  }

  if (confirmMfaBtn) {
    confirmMfaBtn.addEventListener("click", async () => {
      const code = document.getElementById("mfa-enable-code").value.trim();
      const resp = await fetch("/admin/api/security/mfa/enable", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
        },
        body: JSON.stringify({ totp_code: code }),
      });
      const data = await resp.json();
      if (resp.ok) {
        window.location.reload();
      } else {
        showNotice(data.error || "Invalid MFA code.");
      }
    });
  }

  if (disableMfaBtn) {
    disableMfaBtn.addEventListener("click", async () => {
      const code = document.getElementById("mfa-disable-code").value.trim();
      const resp = await fetch("/admin/api/security/mfa/disable", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
        },
        body: JSON.stringify({ totp_code: code }),
      });
      const data = await resp.json();
      if (resp.ok) {
        window.location.reload();
      } else {
        showNotice(data.error || "Invalid MFA code.");
      }
    });
  }

  if (rotateKeyBtn) {
    rotateKeyBtn.addEventListener("click", async () => {
      if (!window.confirm("Rotate the active Ed25519 signing key? Existing certificates remain valid.")) {
        return;
      }
      const resp = await fetch("/admin/api/security/keys/rotate", {
        method: "POST",
        headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
      });
      if (resp.ok) {
        window.location.reload();
      } else {
        const data = await resp.json();
        showNotice(data.error || "Failed to rotate signing key.");
      }
    });
  }

  document.querySelectorAll(".revoke-key-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const keyId = btn.dataset.keyId;
      const reason = window.prompt(
        `Revoke signing key ${keyId}? Certificates signed by this key will show REVOKED.`,
        "Key compromised or retired"
      );
      if (reason === null) return;
      const resp = await fetch(`/admin/api/security/keys/${encodeURIComponent(keyId)}/revoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
        },
        body: JSON.stringify({ reason }),
      });
      if (resp.ok) {
        window.location.reload();
      } else {
        const data = await resp.json();
        showNotice(data.error || "Failed to revoke key.");
      }
    });
  });
});
