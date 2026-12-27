const $ = (id) => document.getElementById(id);

function showAlert(btn, message, isError = false) {
  const board = btn.closest(".board");
  if (board) board.querySelectorAll(".alert").forEach((el) => el.remove());
  const el = document.createElement("div");
  el.className = `alert ${isError ? "alert-err" : "alert-ok"}`;
  el.textContent = message;
  (btn.closest(".btn-row") || btn).insertAdjacentElement("afterend", el);
}

function setStatus(id, ok, text) {
  const el = $(id);
  el.textContent = text;
  el.className = `status-badge ${ok ? "status-ok" : "status-warn"}`;
}

function setBadge(id, cls, text) {
  const el = $(id);
  el.textContent = text;
  el.className = `status-badge ${cls}`;
}

async function apiRequest(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

const apiGet = (url) => apiRequest(url);
const apiPost = (url, body = {}) =>
  apiRequest(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function formatSize(bytes) {
  return bytes >= 1024 ? `${(bytes / 1024).toFixed(bytes % 1024 === 0 ? 0 : 2)} KB` : `${bytes} B`;
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".board").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    $(btn.dataset.board).classList.add("active");
  });
});
