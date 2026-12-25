// Chronicle Phase-1 UI script (vanilla ES module; React/TS migration deferred
// per plan §9 / D-2 — no node toolchain on this host).
// All writes go through the JSON API; in read-only mode the server returns 405
// and the forms are not rendered at all.
"use strict";

function msg(text, ok) {
  const el = document.getElementById("msg");
  if (el) {
    el.textContent = text;
    el.classList.toggle("msg-error", !ok);
  }
}

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const data = await res.json();
      if (data && data.error) detail = data.error;
    } catch (_) { /* non-JSON error body */ }
    throw new Error(`${res.status}: ${detail}`);
  }
  return res.status === 204 ? null : res.json();
}

const newCase = document.getElementById("new-case");
if (newCase) {
  newCase.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const title = newCase.elements.title.value.trim();
    const summary = newCase.elements.summary.value.trim();
    if (!title) { msg("Title is required", false); return; }
    try {
      const data = await api("POST", "/api/cases", { title, summary });
      msg(`Created case ${data.case.id}`, true);
      setTimeout(() => location.reload(), 400);
    } catch (err) { msg(String(err), false); }
  });
}

const newNote = document.getElementById("new-note");
if (newNote) {
  newNote.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const caseID = newNote.dataset.case;
    const author = newNote.elements.author.value.trim();
    const body = newNote.elements.body.value.trim();
    if (!body) { msg("Note body is required", false); return; }
    try {
      const data = await api("POST", `/api/cases/${caseID}/notes`, { author, body });
      msg(`Added note ${data.note.id}`, true);
      setTimeout(() => location.reload(), 400);
    } catch (err) { msg(String(err), false); }
  });
}

for (const btn of document.querySelectorAll("[data-del-note]")) {
  btn.addEventListener("click", async () => {
    const caseID = btn.dataset.case;
    const noteID = btn.dataset.delNote;
    if (!confirm(`Delete note ${noteID}? (soft delete — history is preserved)`)) return;
    try {
      await api("DELETE", `/api/cases/${caseID}/notes/${noteID}`);
      msg(`Note ${noteID} deleted`, true);
      setTimeout(() => location.reload(), 400);
    } catch (err) { msg(String(err), false); }
  });
}

const recomputeCorr = document.getElementById("recompute-corr");
if (recomputeCorr) {
  recomputeCorr.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const caseID = recomputeCorr.dataset.case;
    try {
      const data = await api("POST", `/api/cases/${caseID}/correlations`);
      msg(`Recomputed: ${data.count} correlations`, true);
      setTimeout(() => location.reload(), 400);
    } catch (err) { msg(String(err), false); }
  });
}
