import "bootstrap/dist/css/bootstrap.min.css";
import "bootstrap/dist/js/bootstrap.bundle.min.js";
import "./styles.css";

const state = {
  mode: "login",
  token: sessionStorage.getItem("secureNotesToken") || "",
  notes: [],
  editingId: null,
  mfa: null,
};

const app = document.querySelector("#app");
let sessionTimer = null;

function render() {
  app.innerHTML = state.token ? notesView() : authView();
  bindEvents();
  if (state.token) {
    renderNotes();
    updateSessionNotice();
  }
}

function authView() {
  const isLogin = state.mode === "login";
  return `
    <main class="min-vh-100 d-flex align-items-center bg-body-tertiary">
      <section class="container">
        <div class="row justify-content-center">
          <div class="col-12 col-sm-10 col-md-7 col-lg-5">
            <div class="card border-0 shadow-sm">
              <div class="card-body p-4 p-md-5">
                <p class="text-uppercase fw-bold text-primary small mb-2">Secure Notes</p>
                <h1 class="h3 mb-4">${isLogin ? "Welcome back" : "Create your account"}</h1>
                <ul class="nav nav-pills mb-4">
                  <li class="nav-item"><button class="nav-link ${isLogin ? "active" : ""}" id="login-tab" type="button">Login</button></li>
                  <li class="nav-item"><button class="nav-link ${!isLogin ? "active" : ""}" id="register-tab" type="button">Register</button></li>
                </ul>
                <div id="status"></div>
                <form id="auth-form" class="vstack gap-3">
                  <div>
                    <label for="email" class="form-label">Email</label>
                    <input class="form-control" id="email" name="email" type="email" autocomplete="email" required>
                  </div>
                  <div>
                    <label for="password" class="form-label">Password</label>
                    <input class="form-control" id="password" name="password" type="password" autocomplete="${isLogin ? "current-password" : "new-password"}" required>
                  </div>
                  <button class="btn btn-primary w-100" type="submit">${isLogin ? "Login" : "Create account"}</button>
                </form>
              </div>
            </div>
          </div>
        </div>
      </section>
    </main>
  `;
}

function notesView() {
  return `
    <main class="bg-body-tertiary min-vh-100">
      <nav class="navbar navbar-expand bg-white border-bottom">
        <div class="container py-2">
          <span class="navbar-brand fw-bold">Secure Notes</span>
          <div class="d-flex gap-2">
            <button class="btn btn-outline-secondary btn-sm" id="export-button" type="button">Export</button>
            <button class="btn btn-outline-danger btn-sm" id="logout-button" type="button">Logout</button>
          </div>
        </div>
      </nav>

      <section class="container py-4">
        <div id="session-notice" class="alert alert-info py-2"></div>
        <div class="row g-4">
          <div class="col-12 col-lg-4">
            ${noteEditor()}
            ${securityPanel()}
          </div>
          <div class="col-12 col-lg-8">
            <div id="status"></div>
            <div id="notes-list" class="vstack gap-3"></div>
          </div>
        </div>
      </section>
    </main>
  `;
}

function noteEditor() {
  return `
    <div class="card border-0 shadow-sm mb-4">
      <div class="card-body">
        <h1 class="h4 mb-3">${state.editingId ? "Edit note" : "New note"}</h1>
        <form id="note-form" class="vstack gap-3">
          <div>
            <label for="note-title" class="form-label">Title</label>
            <input class="form-control" id="note-title" maxlength="100" required>
          </div>
          <div>
            <label for="note-content" class="form-label">Content</label>
            <textarea class="form-control" id="note-content" rows="7" maxlength="2000" required></textarea>
          </div>
          <div class="d-flex gap-2">
            <button class="btn btn-primary" type="submit">Save note</button>
            <button class="btn btn-outline-secondary" id="cancel-edit" type="button">Cancel</button>
          </div>
        </form>
      </div>
    </div>
  `;
}

function securityPanel() {
  return `
    <div class="card border-0 shadow-sm">
      <div class="card-body">
        <h2 class="h5 mb-3">Account security</h2>
        <form id="password-form" class="vstack gap-2 mb-4">
          <input class="form-control" id="current-password" type="password" placeholder="Current password" autocomplete="current-password" required>
          <input class="form-control" id="new-password" type="password" placeholder="New password" autocomplete="new-password" required>
          <button class="btn btn-outline-primary" type="submit">Change password</button>
        </form>

        <div class="vstack gap-2">
          <button class="btn btn-outline-primary" id="mfa-enroll" type="button">Enroll MFA</button>
          <div id="mfa-details">${mfaDetails()}</div>
          <form id="mfa-form" class="input-group">
            <input class="form-control" id="mfa-code" placeholder="MFA code">
            <button class="btn btn-outline-secondary" type="submit">Verify</button>
          </form>
        </div>
      </div>
    </div>
  `;
}

function mfaDetails() {
  if (!state.mfa) {
    return '<p class="text-secondary small mb-0">Enroll to generate a demo MFA code.</p>';
  }

  return `
    <div class="alert alert-warning py-2 small mb-0">
      Demo secret: <code>${escapeHtml(state.mfa.secret)}</code><br>
      Current code: <strong>${escapeHtml(state.mfa.current_code)}</strong>
    </div>
  `;
}

function bindEvents() {
  document.querySelector("#login-tab")?.addEventListener("click", () => {
    state.mode = "login";
    render();
  });
  document.querySelector("#register-tab")?.addEventListener("click", () => {
    state.mode = "register";
    render();
  });
  document.querySelector("#auth-form")?.addEventListener("submit", handleAuth);
  document.querySelector("#note-form")?.addEventListener("submit", saveNote);
  document.querySelector("#password-form")?.addEventListener("submit", changePassword);
  document.querySelector("#mfa-enroll")?.addEventListener("click", enrollMfa);
  document.querySelector("#mfa-form")?.addEventListener("submit", verifyMfa);
  document.querySelector("#cancel-edit")?.addEventListener("click", cancelEdit);
  document.querySelector("#logout-button")?.addEventListener("click", logout);
  document.querySelector("#export-button")?.addEventListener("click", exportNotes);

  if (state.editingId) {
    const note = state.notes.find((item) => item.id === state.editingId);
    if (note) {
      document.querySelector("#note-title").value = note.title;
      document.querySelector("#note-content").value = note.content;
    }
  }
}

async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };

  if (state.token) {
    headers.Authorization = `Bearer ${state.token}`;
  }

  const response = await fetch(path, { ...options, headers });
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(data.error || data.message || data.error_message || "Request failed");
    error.data = data;
    error.status = response.status;
    throw error;
  }

  return data;
}

async function handleAuth(event) {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const payload = {
    email: form.get("email"),
    password: form.get("password"),
  };

  try {
    if (state.mode === "register") {
      await api("/register", { method: "POST", body: JSON.stringify(payload) });
      state.mode = "login";
      render();
      showStatus("Account created. You can log in now.", "success");
      return;
    }

    const data = await api("/login", { method: "POST", body: JSON.stringify(payload) });
    state.token = data.token;
    sessionStorage.setItem("secureNotesToken", state.token);
    startSessionTimer();
    render();
    await loadNotes();
  } catch (error) {
    showStatus(lockoutMessage(error), "danger");
  }
}

async function loadNotes() {
  try {
    state.notes = await api("/notes");
    renderNotes();
  } catch (error) {
    showStatus(error.message, "danger");
  }
}

async function saveNote(event) {
  event.preventDefault();
  const payload = {
    title: document.querySelector("#note-title").value,
    content: document.querySelector("#note-content").value,
  };

  try {
    await api(state.editingId ? `/notes/${state.editingId}` : "/notes", {
      method: state.editingId ? "PUT" : "POST",
      body: JSON.stringify(payload),
    });
    state.editingId = null;
    await loadNotes();
    render();
    showStatus("Note saved.", "success");
  } catch (error) {
    showStatus(error.message, "danger");
  }
}

async function changePassword(event) {
  event.preventDefault();
  try {
    await api("/password", {
      method: "PUT",
      body: JSON.stringify({
        current_password: document.querySelector("#current-password").value,
        new_password: document.querySelector("#new-password").value,
      }),
    });
    event.currentTarget.reset();
    showStatus("Password changed.", "success");
  } catch (error) {
    showStatus(error.message, "danger");
  }
}

async function enrollMfa() {
  try {
    state.mfa = await api("/mfa/enroll", {
      method: "POST",
      body: JSON.stringify({ method: "authenticator_app" }),
    });
    render();
    showStatus("MFA enrolled. Use the displayed demo code to verify.", "success");
  } catch (error) {
    showStatus(error.message, "danger");
  }
}

async function verifyMfa(event) {
  event.preventDefault();
  try {
    await api("/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code: document.querySelector("#mfa-code").value }),
    });
    showStatus("MFA verified.", "success");
  } catch (error) {
    showStatus(error.message, "danger");
  }
}

async function deleteNote(id) {
  try {
    await api(`/notes/${id}`, { method: "DELETE" });
    await loadNotes();
    showStatus("Note deleted.", "success");
  } catch (error) {
    showStatus(error.message, "danger");
  }
}

function renderNotes() {
  const list = document.querySelector("#notes-list");
  if (!list) return;

  if (!state.notes.length) {
    list.innerHTML = '<div class="card border-0 shadow-sm"><div class="card-body text-secondary">No notes yet.</div></div>';
    return;
  }

  list.innerHTML = state.notes.map((note) => `
    <article class="card border-0 shadow-sm">
      <div class="card-body">
        <div class="d-flex justify-content-between gap-3 align-items-start">
          <div>
            <h2 class="h5 mb-2">${escapeHtml(note.title)}</h2>
            <p class="mb-0 note-content">${escapeHtml(note.content)}</p>
          </div>
          <div class="btn-group btn-group-sm">
            <button class="btn btn-outline-primary" data-edit="${note.id}" type="button">Edit</button>
            <button class="btn btn-outline-danger" data-delete="${note.id}" type="button">Delete</button>
          </div>
        </div>
      </div>
    </article>
  `).join("");

  list.querySelectorAll("[data-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      state.editingId = Number(button.dataset.edit);
      render();
    });
  });

  list.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", () => deleteNote(Number(button.dataset.delete)));
  });
}

async function exportNotes() {
  try {
    const data = await api("/export/notes");
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "secure-notes-export.json";
    link.click();
    URL.revokeObjectURL(url);
    showStatus("Export downloaded.", "success");
  } catch (error) {
    showStatus("Export is blocked by the current sensitive-data protection policy.", "warning");
  }
}

function cancelEdit() {
  state.editingId = null;
  render();
}

function logout() {
  state.token = "";
  state.notes = [];
  state.editingId = null;
  state.mfa = null;
  sessionStorage.removeItem("secureNotesToken");
  clearInterval(sessionTimer);
  render();
}

function startSessionTimer() {
  clearInterval(sessionTimer);
  sessionTimer = setInterval(updateSessionNotice, 30000);
}

function updateSessionNotice() {
  const notice = document.querySelector("#session-notice");
  if (!notice || !state.token) return;

  const expiresAt = tokenExpiry(state.token);
  if (!expiresAt) {
    notice.textContent = "Session active.";
    return;
  }

  const secondsLeft = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
  if (secondsLeft <= 0) {
    logout();
    return;
  }

  const minutes = Math.floor(secondsLeft / 60);
  const seconds = secondsLeft % 60;
  notice.textContent = `Session expires in ${minutes}m ${String(seconds).padStart(2, "0")}s.`;
}

function tokenExpiry(token) {
  try {
    const payload = JSON.parse(atob(token.split(".")[1].replaceAll("-", "+").replaceAll("_", "/")));
    return payload.exp ? payload.exp * 1000 : null;
  } catch {
    return null;
  }
}

function lockoutMessage(error) {
  if (!error.data?.locked_until) {
    return error.message;
  }

  const lockedUntil = new Date(error.data.locked_until);
  if (Number.isNaN(lockedUntil.getTime())) {
    return error.message;
  }

  const minutes = Math.max(1, Math.ceil((lockedUntil.getTime() - Date.now()) / 60000));
  return `${error.message} Try again in about ${minutes} minute(s).`;
}

function showStatus(message, type) {
  const status = document.querySelector("#status");
  if (!status) return;
  status.innerHTML = `<div class="alert alert-${type} py-2">${escapeHtml(message)}</div>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

render();
if (state.token) {
  startSessionTimer();
  loadNotes();
}
