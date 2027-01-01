document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("admin-login-form");
  const identifierInput = document.getElementById("identifier");
  const passwordInput = document.getElementById("password");
  const toggleBtn = document.getElementById("toggle-password-btn");
  const clientError = document.getElementById("client-error");
  const serverError = document.getElementById("server-error");

  if (toggleBtn && passwordInput) {
    toggleBtn.addEventListener("click", () => {
      const isPassword = passwordInput.type === "password";
      passwordInput.type = isPassword ? "text" : "password";
      toggleBtn.textContent = isPassword ? "Hide" : "Show";
      toggleBtn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
      toggleBtn.setAttribute("aria-pressed", String(isPassword));
    });
  }

  if (form) {
    form.addEventListener("submit", (e) => {
      if (serverError) serverError.classList.add("hidden");
      clientError.classList.add("hidden");
      clientError.textContent = "";

      const identifier = identifierInput.value.trim();
      const password = passwordInput.value;

      if (!identifier) {
        e.preventDefault();
        clientError.textContent = "Please enter your username or email address.";
        clientError.classList.remove("hidden");
        identifierInput.focus();
        return;
      }

      if (!password) {
        e.preventDefault();
        clientError.textContent = "Please enter your password.";
        clientError.classList.remove("hidden");
        passwordInput.focus();
      }
    });
  }
});
