document.addEventListener("DOMContentLoaded", () => {
  // Mobile navigation toggle
  const navToggle = document.getElementById("nav-toggle");
  const mainNav = document.getElementById("main-nav");
  if (navToggle && mainNav) {
    navToggle.addEventListener("click", () => {
      const isOpen = mainNav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });

    mainNav.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        mainNav.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  // Lookup Form Elements
  const lookupForm = document.getElementById("lookup-form");
  const nameInput = document.getElementById("participant-name");
  const emailInput = document.getElementById("participant-email");
  const findBtn = document.getElementById("find-cert-btn");
  const lookupFeedback = document.getElementById("lookup-feedback");
  const lookupResult = document.getElementById("lookup-result");
  const downloadBtn = document.getElementById("download-pdf-btn");
  const copyLinkBtn = document.getElementById("copy-verify-link-btn");

  let currentVerifyUrl = "";

  function showLookupFeedback(message, type = "error") {
    lookupFeedback.textContent = message;
    lookupFeedback.className = `feedback-box feedback-${type}`;
    lookupFeedback.classList.remove("hidden");
  }

  function clearLookupFeedback() {
    lookupFeedback.textContent = "";
    lookupFeedback.className = "feedback-box hidden";
  }

  if (lookupForm) {
    lookupForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      clearLookupFeedback();
      lookupResult.classList.add("hidden");

      const fullName = nameInput.value.trim();
      const email = emailInput.value.trim();

      if (fullName.length < 2) {
        showLookupFeedback("Please enter your full name as registered.");
        nameInput.focus();
        return;
      }

      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(email)) {
        showLookupFeedback("Please enter a valid registered email address.");
        emailInput.focus();
        return;
      }

      findBtn.disabled = true;
      findBtn.textContent = "Searching...";

      try {
        const response = await fetch("/api/certificates/lookup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            participant_name: fullName,
            participant_email: email,
          }),
        });

        const data = await response.json();

        if (!response.ok || !data.found) {
          showLookupFeedback(
            data.error || "No matching certificate found for the provided name and email."
          );
          return;
        }

        const cert = data.certificate;
        document.getElementById("res-participant-name").textContent = cert.participant_name;
        document.getElementById("res-cert-id").textContent = cert.certificate_id;
        document.getElementById("res-event-name").textContent = cert.event_name;
        document.getElementById("res-category").textContent = cert.category;
        document.getElementById("res-issue-date").textContent = cert.issue_date;

        const teamWrap = document.getElementById("res-team-wrap");
        const projectWrap = document.getElementById("res-project-wrap");
        if (cert.team_name) {
          document.getElementById("res-team-name").textContent = cert.team_name;
          teamWrap.classList.remove("hidden");
        } else {
          teamWrap.classList.add("hidden");
        }

        if (cert.project_title) {
          document.getElementById("res-project-title").textContent = cert.project_title;
          projectWrap.classList.remove("hidden");
        } else {
          projectWrap.classList.add("hidden");
        }

        const statusBadge = document.getElementById("res-status-badge");
        statusBadge.textContent = cert.status.toUpperCase();
        statusBadge.className = `status-badge status-${cert.status.toLowerCase()}`;

        currentVerifyUrl = cert.verification_url;

        if (cert.status === "revoked") {
          downloadBtn.classList.add("hidden");
          showLookupFeedback(
            `This certificate (${cert.certificate_id}) has been revoked${
              cert.revocation_reason ? `: ${cert.revocation_reason}` : "."
            }`,
            "warning"
          );
        } else {
          downloadBtn.href = cert.download_url;
          downloadBtn.classList.remove("hidden");
        }

        lookupResult.classList.remove("hidden");
      } catch (err) {
        showLookupFeedback("Unable to connect to the verification server. Please try again.");
      } finally {
        findBtn.disabled = false;
        findBtn.textContent = "Find My Certificate";
      }
    });
  }

  if (copyLinkBtn) {
    copyLinkBtn.addEventListener("click", async () => {
      if (!currentVerifyUrl) return;
      try {
        await navigator.clipboard.writeText(currentVerifyUrl);
        const orig = copyLinkBtn.textContent;
        copyLinkBtn.textContent = "Verification URL Copied";
        setTimeout(() => {
          copyLinkBtn.textContent = orig;
        }, 2000);
      } catch {
        showLookupFeedback(`Verification URL: ${currentVerifyUrl}`, "info");
      }
    });
  }

  // Verification Form Elements
  const verifyForm = document.getElementById("verify-form");
  const verifyInput = document.getElementById("verify-cert-id");
  const verifyBtn = document.getElementById("verify-cert-btn");
  const verifyFeedback = document.getElementById("verify-feedback");
  const verifyResult = document.getElementById("verify-result");
  const verifyBanner = document.getElementById("verify-status-banner");
  const verifyStatusLabel = document.getElementById("verify-status-label");
  const verifyStatusMessage = document.getElementById("verify-status-message");
  const verifyDetails = document.getElementById("verify-details");

  function renderVerificationResult(data) {
    verifyFeedback.classList.add("hidden");
    const status = (data.status || "INVALID").toUpperCase();
    const statusLower = status.toLowerCase();

    verifyBanner.className = `verify-status-banner banner-${statusLower}`;
    verifyStatusLabel.className = `status-pill status-${statusLower}`;
    verifyStatusLabel.textContent = status;
    verifyStatusMessage.textContent = data.message || "";

    if (data.certificate && status === "VALID") {
      document.getElementById("ver-cert-id").textContent = data.certificate.certificate_id;
      document.getElementById("ver-participant-name").textContent =
        data.certificate.participant_name;
      document.getElementById("ver-event-name").textContent = data.certificate.event_name;
      document.getElementById("ver-category").textContent = data.certificate.category;
      document.getElementById("ver-issue-date").textContent = data.certificate.issue_date;
      document.getElementById("ver-status-text").textContent = status;
      verifyDetails.classList.remove("hidden");
    } else {
      verifyDetails.classList.add("hidden");
    }

    verifyResult.classList.remove("hidden");
  }

  async function runVerification(certId) {
    const cleaned = certId.trim();
    if (!cleaned) {
      verifyResult.classList.add("hidden");
      verifyFeedback.textContent = "Please enter a Certificate ID to verify.";
      verifyFeedback.className = "feedback-box feedback-error";
      verifyFeedback.classList.remove("hidden");
      verifyInput.focus();
      return;
    }

    verifyBtn.disabled = true;
    verifyBtn.textContent = "Verifying...";

    try {
      const response = await fetch(`/api/verify/${encodeURIComponent(cleaned)}`);
      const data = await response.json();
      renderVerificationResult(data);
    } catch {
      verifyFeedback.textContent = "Unable to verify certificate right now. Please try again.";
      verifyFeedback.className = "feedback-box feedback-error";
      verifyFeedback.classList.remove("hidden");
    } finally {
      verifyBtn.disabled = false;
      verifyBtn.textContent = "Verify Certificate";
    }
  }

  if (verifyForm) {
    verifyForm.addEventListener("submit", (e) => {
      e.preventDefault();
      runVerification(verifyInput.value);
    });
  }

  // If loaded via QR URL (/verify/<certificate_id>), display result and scroll to verify section
  if (window.CERTITRUST_INITIAL_VERIFY) {
    renderVerificationResult(window.CERTITRUST_INITIAL_VERIFY);
    const verifySection = document.getElementById("verify");
    if (verifySection) {
      verifySection.scrollIntoView({ behavior: "smooth" });
    }
  }
});
