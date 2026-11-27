// main.js — SecurePortal Client Utilities
document.addEventListener("DOMContentLoaded", () => {
  // Auto-dismiss flash alerts after 8 seconds
  document.querySelectorAll(".alert").forEach((el) => {
    setTimeout(() => {
      el.style.transition = "opacity 0.4s ease";
      el.style.opacity = "0";
      setTimeout(() => el.remove(), 400);
    }, 8000);
  });
});

function fillDemoCredentials(username, password) {
  const u = document.querySelector('input[name="username"]');
  const p = document.querySelector('input[name="password"]');
  if (u && p) {
    u.value = username;
    p.value = password;
  }
}
