/* =====================================================================
   Cámara de Diputados Escolar · lógica de la aplicación
   Todo el control de acceso y permisos vive en el servidor (schema.sql).
   Este archivo solo muestra pantallas y llama a las funciones (RPC).
   ===================================================================== */
import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";
import { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY } from "./config.js";

const supabase = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

/* ---------- Utilidades ---------- */
const $ = (id) => document.getElementById(id);

// Escapa texto para insertarlo de forma segura en HTML (evita XSS)
const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );

const fmt = (iso) =>
  iso ? new Date(iso).toLocaleString("es-MX", { dateStyle: "medium", timeStyle: "short" }) : "";

const CARGOS = {
  diputado: "Diputado",
  presidente: "Presidente de la Mesa Directiva",
  secretario: "Secretario de la Mesa Directiva"
};
const CHOICES = { favor: "A favor", contra: "En contra", abstencion: "Abstención" };
const RESULTS = { aprobada: "Aprobada", rechazada: "Rechazada", empate: "Empate" };

const ERRORS = {
  SESION_INVALIDA: "Tu sesión expiró. Vuelve a ingresar.",
  SIN_PERMISO: "No tienes permiso para esa acción.",
  DATOS_INCOMPLETOS: "Completa todos los campos.",
  CODIGO_DUPLICADO: "Ya existe un partido con esas siglas.",
  NUMERO_DUPLICADO: "Ese número de diputado ya está registrado.",
  PIN_CORTO: "El PIN debe tener al menos 4 caracteres.",
  PIN_ADMIN_CORTO: "El PIN de administrador debe tener al menos 6 caracteres.",
  PIN_REQUERIDO: "Asigna un PIN al diputado.",
  PIN_ADMIN_REQUERIDO: "Asigna un PIN de administrador.",
  ULTIMO_ADMIN: "Debe quedar al menos un administrador activo.",
  CARGO_INVALIDO: "Cargo no válido.",
  NO_ENCONTRADO: "No se encontró el registro.",
  YA_HAY_SESION: "Ya hay una sesión abierta.",
  NO_HAY_SESION: "No hay una sesión abierta.",
  HAY_VOTACION_ABIERTA: "Cierra la votación abierta antes de cerrar la sesión.",
  SESION_CERRADA: "La sesión ya está cerrada.",
  YA_HAY_VOTACION: "Ya hay otra iniciativa en votación. Ciérrala primero.",
  ESTADO_INVALIDO: "La iniciativa no está en el estado correcto para esa acción.",
  NO_PUEDE_VOTAR: "Tu cargo o tu tipo de acceso no permite votar.",
  VOTO_INVALIDO: "Voto no válido.",
  VOTACION_CERRADA: "Esta votación ya no está abierta.",
  NO_PRESENTE: "Tu asistencia no está registrada en esta sesión.",
  YA_VOTO: "Ya registraste tu voto en esta iniciativa.",
  TITULO_CORTO: "El título debe tener al menos 5 caracteres."
};
const LOGIN_ERRORS = {
  CREDENCIALES_INVALIDAS: "Número o PIN incorrectos.",
  CUENTA_BLOQUEADA: "Demasiados intentos fallidos. Espera 5 minutos."
};

function friendly(message = "") {
  const code = Object.keys(ERRORS).find((k) => message.includes(k));
  return code ? ERRORS[code] : "No se pudo completar la acción. Revisa tu conexión e intenta de nuevo.";
}

let toastTimer;
function toast(msg, type = "ok") {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (type === "error" ? "error" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = "toast hidden"), 4500);
}

// Reemplaza el HTML de un contenedor sin cerrar los <details> que estén abiertos
function setHTML(el, html) {
  const open = new Set([...el.querySelectorAll("details[open]")].map((d) => d.dataset.k));
  el.innerHTML = html;
  el.querySelectorAll("details").forEach((d) => {
    if (open.has(d.dataset.k)) d.open = true;
  });
}

/* ---------- Estado ---------- */
let token = sessionStorage.getItem("legis_token"); // se borra al cerrar la pestaña
let snap = null; // última foto de datos del servidor
let lastJson = "";
let loginMode = "diputado";
let currentTab = "inicio";
let pollTimer = null;
let seq = 0;

/* ---------- Llamadas al servidor ---------- */
async function rpc(name, args = {}) {
  const { data, error } = await supabase.rpc(name, { p_token: token, ...args });
  if (error) {
    if ((error.message || "").includes("SESION_INVALIDA")) endSession("Tu sesión expiró. Vuelve a ingresar.");
    throw new Error(friendly(error.message));
  }
  return data;
}

// Ejecuta una acción, avisa el resultado y recarga los datos
async function act(btn, name, args, okMsg) {
  if (btn) btn.disabled = true;
  try {
    await rpc(name, args);
    if (okMsg) toast(okMsg);
    await refresh(true);
    return true;
  } catch (e) {
    toast(e.message, "error");
    return false;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function refresh(force = false) {
  if (!token) return;
  const mine = ++seq;
  const { data, error } = await supabase.rpc("app_snapshot", { p_token: token });
  if (mine !== seq) return; // llegó una respuesta más nueva
  if (error) {
    if ((error.message || "").includes("SESION_INVALIDA")) endSession("Tu sesión expiró. Vuelve a ingresar.");
    return;
  }
  const json = JSON.stringify(data);
  if (!force && json === lastJson) return;
  lastJson = json;
  snap = data;
  renderAll();
}

function startPolling() {
  stopPolling();
  pollTimer = setInterval(() => {
    if (!document.hidden && token) refresh();
  }, 5000);
}
function stopPolling() {
  clearInterval(pollTimer);
  pollTimer = null;
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && token) refresh();
});

/* ---------- Entrar y salir ---------- */
function showPublic() {
  $("publicView").hidden = false;
  $("appView").hidden = true;
  $("userBar").hidden = true;
}

function showApp() {
  $("publicView").hidden = true;
  $("appView").hidden = false;
  $("userBar").hidden = false;
  showTab("inicio");
  window.scrollTo(0, 0);
  startPolling();
}

function endSession(message) {
  token = null;
  snap = null;
  lastJson = "";
  sessionStorage.removeItem("legis_token");
  stopPolling();
  showPublic();
  if (message) toast(message, "error");
}

document.querySelectorAll("[data-login]").forEach((b) =>
  b.addEventListener("click", () => {
    loginMode = b.dataset.login;
    $("loginTitle").textContent =
      loginMode === "admin" ? "Acceso de administrador general" : "Acceso de diputado";
    $("loginPinLabel").textContent = loginMode === "admin" ? "PIN de administrador" : "PIN";
    $("loginMessage").textContent = "";
    $("loginForm").hidden = false;
    $("loginNumber").focus();
    $("loginForm").scrollIntoView({ behavior: "smooth", block: "center" });
  })
);

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = e.submitter;
  const msg = $("loginMessage");
  msg.textContent = "";
  btn.disabled = true;
  try {
    const { data, error } = await supabase.rpc("app_login", {
      p_number: $("loginNumber").value,
      p_pin: $("loginPin").value,
      p_mode: loginMode
    });
    if (error) throw new Error("No se pudo conectar. Revisa tu internet.");
    if (!data.ok) throw new Error(LOGIN_ERRORS[data.error] || "No se pudo ingresar.");

    token = data.token;
    sessionStorage.setItem("legis_token", token);
    $("loginPin").value = "";
    $("loginNumber").value = "";
    $("loginForm").hidden = true;
    await refresh(true);
    if (snap) showApp();
  } catch (err) {
    msg.textContent = err.message;
    $("loginPin").value = "";
  } finally {
    btn.disabled = false;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  const t = token;
  endSession();
  try { await supabase.rpc("app_logout", { p_token: t }); } catch { /* ya salió */ }
});

/* ---------- Pestañas ---------- */
function showTab(name) {
  currentTab = name;
  document.querySelectorAll(".tabpanel").forEach((p) => (p.hidden = p.id !== "tab-" + name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
}
$("tabs").addEventListener("click", (e) => {
  const t = e.target.closest("[data-tab]");
  if (t) showTab(t.dataset.tab);
});

/* ---------- Dibujar pantallas ---------- */
function renderAll() {
  const me = snap.me;

  $("tabSesion").hidden = !me.is_mesa;
  $("tabAdmin").hidden = !me.is_admin_mode;
  const tabHidden =
    (currentTab === "sesion" && !me.is_mesa) || (currentTab === "admin" && !me.is_admin_mode);
  if (tabHidden) showTab("inicio");

  $("userChip").textContent =
    me.name + (me.is_admin_mode ? " · Administración" : " · " + (CARGOS[me.cargo] || ""));

  renderHome();
  renderInitiatives();
  renderHistory();
  renderSessionControl();
  renderAdmin();
}

function renderHome() {
  const me = snap.me;
  $("welcomeTitle").textContent = "Hola, " + me.name.split(" ")[0];

  $("credential").innerHTML = `
    <div class="credential">
      <img src="logo-camara.png" alt="">
      <div>
        <small>${me.is_admin_mode ? "ADMINISTRADOR GENERAL" : "CREDENCIAL DE DIPUTADO"}</small>
        <h3>${esc(me.name)}</h3>
        <dl>
          <dt>Número</dt><dd>${esc(me.number)}</dd>
          <dt>Partido</dt><dd>${me.party ? esc(me.party) + " (" + esc(me.party_code) + ")" : "Sin partido"}</dd>
          <dt>Cargo</dt><dd>${esc(CARGOS[me.cargo])}</dd>
          <dt>Acceso</dt><dd>${me.is_admin_mode ? "Administración" : "Diputado"}</dd>
        </dl>
      </div>
    </div>`;

  const s = snap.active_session;
  if (!s) {
    $("sessionStatus").innerHTML = `<p class="muted">No hay una sesión en curso.</p>`;
  } else {
    const att = me.present_now
      ? `<p class="notice ok">Tu asistencia está registrada.</p>`
      : `<p class="notice">Tu asistencia aún no está registrada en esta sesión.</p>`;
    $("sessionStatus").innerHTML = `
      <div class="card">
        <h4>${esc(s.title)}</h4>
        <p class="meta">Sesión abierta desde ${esc(fmt(s.opened_at))}</p>
        ${att}
      </div>`;
  }

  const voting = snap.initiatives.filter((i) => i.status === "en_votacion");
  setHTML(
    $("votingNow"),
    voting.map(voteCard).join("") || `<p class="muted">No hay votaciones abiertas en este momento.</p>`
  );
}

function initiativeHead(i) {
  const cargo = i.author_cargo !== "diputado" ? " (" + esc(CARGOS[i.author_cargo]) + ")" : "";
  return `
    <h4>${esc(i.title)}</h4>
    <p class="meta">Presentada por ${esc(i.author)}${cargo} · ${esc(fmt(i.created_at))}</p>
    ${i.description ? `<p class="desc">${esc(i.description)}</p>` : ""}`;
}

function voteCard(i) {
  const me = snap.me;
  let action;
  if (me.can_vote) {
    if (i.my_vote) {
      action = `<p class="notice ok">Tu voto quedó registrado: <b>${esc(CHOICES[i.my_vote])}</b>.</p>`;
    } else if (!me.present_now) {
      action = `<p class="notice">Para votar, la Mesa Directiva debe registrar tu asistencia en la sesión.</p>`;
    } else {
      action = `<div class="votebtns">${["favor", "contra", "abstencion"]
        .map(
          (c) =>
            `<button class="btn vote ${c}" type="button" data-action="vote" data-id="${esc(i.id)}" data-choice="${c}">${CHOICES[c]}</button>`
        )
        .join("")}</div>`;
    }
  } else if (me.is_admin_mode) {
    action = `<p class="notice">Estás en modo administración. Los votos se emiten desde el acceso de diputado.</p>`;
  } else {
    action = `<p class="notice">La Presidencia y la Secretaría no emiten voto.</p>`;
  }
  return `
    <div class="card">
      <span class="badge votando">EN VOTACIÓN</span>
      ${initiativeHead(i)}
      ${action}
      <p class="meta">Votos emitidos: ${i.votes_cast}</p>
    </div>`;
}

function closedCard(i) {
  const nominal = i.votes.length
    ? i.votes
        .map(
          (v) =>
            `<li><span>${esc(v.name)}${v.party_code ? " · " + esc(v.party_code) : ""}</span><b>${esc(CHOICES[v.choice])}</b></li>`
        )
        .join("")
    : "<li>Sin votos registrados.</li>";
  return `
    <div class="card">
      <span class="badge ${esc(i.result)}">${esc(RESULTS[i.result] || "")}</span>
      ${initiativeHead(i)}
      <div class="counts">
        <span>A favor: ${i.favor}</span><span>En contra: ${i.contra}</span><span>Abstención: ${i.abstencion}</span>
      </div>
      ${i.my_vote ? `<p class="meta">Tu voto: <b>${esc(CHOICES[i.my_vote])}</b></p>` : ""}
      <details data-k="n-${esc(i.id)}"><summary>Registro nominal</summary><ul class="nominal">${nominal}</ul></details>
    </div>`;
}

function renderInitiatives() {
  const list = snap.initiatives;
  const voting = list.filter((i) => i.status === "en_votacion").map(voteCard).join("");
  const proposed = list
    .filter((i) => i.status === "propuesta")
    .map(
      (i) => `
      <div class="card">
        <span class="badge">PROPUESTA</span>
        ${initiativeHead(i)}
      </div>`
    )
    .join("");
  const closed = list.filter((i) => i.status === "cerrada").map(closedCard).join("");

  setHTML(
    $("iniList"),
    (voting ? `<h3 class="sub">En votación</h3>${voting}` : "") +
      (proposed ? `<h3 class="sub">Propuestas</h3>${proposed}` : "") +
      (closed ? `<h3 class="sub">Votadas</h3>${closed}` : "") ||
      `<p class="muted">Todavía no hay iniciativas. ¡Presenta la primera!</p>`
  );
}

function renderHistory() {
  const me = snap.me;

  const mine = snap.initiatives.filter((i) => i.my_vote && i.status === "cerrada");
  $("myVotesBox").hidden = !me.can_vote && mine.length === 0;
  setHTML(
    $("myVotes"),
    mine
      .map(
        (i) => `
        <div class="record">
          <span>${esc(i.title)}</span>
          <span><span class="badge">${esc(CHOICES[i.my_vote])}</span> <span class="badge ${esc(i.result)}">${esc(RESULTS[i.result])}</span></span>
        </div>`
      )
      .join("") || `<p class="muted">Aún no has votado en ninguna iniciativa cerrada.</p>`
  );

  setHTML(
    $("sessionHistory"),
    snap.sessions
      .map((s) => {
        const present = s.attendance.filter((a) => a.present).length;
        const inis = snap.initiatives.filter((i) => i.session_id === s.id && i.status === "cerrada");
        return `
        <div class="card">
          <h4>${esc(s.title)} ${s.status === "abierta" ? '<span class="badge votando">EN CURSO</span>' : ""}</h4>
          <p class="meta">${esc(fmt(s.opened_at))}${s.closed_at ? " → " + esc(fmt(s.closed_at)) : ""} · Asistencia: ${present} de ${s.attendance.length}</p>
          <details data-k="s-${esc(s.id)}">
            <summary>Ver detalle</summary>
            <ul class="nominal">${
              s.attendance
                .map(
                  (a) =>
                    `<li><span>${esc(a.name)}${a.party_code ? " · " + esc(a.party_code) : ""}</span><b>${a.present ? "Presente" : "Ausente"}</b></li>`
                )
                .join("") || "<li>Sin registro de asistencia.</li>"
            }</ul>
            ${
              inis.length
                ? `<h4 style="margin-top:14px">Iniciativas votadas</h4><ul class="nominal">${inis
                    .map(
                      (i) =>
                        `<li><span>${esc(i.title)}</span><b>${esc(RESULTS[i.result])} (${i.favor}-${i.contra}-${i.abstencion})</b></li>`
                    )
                    .join("")}</ul>`
                : ""
            }
          </details>
          <div class="rowbtns" style="margin-top:12px">
            <button class="mini" type="button" data-action="acta" data-id="${esc(s.id)}">Ver / imprimir acta</button>
          </div>
        </div>`;
      })
      .join("") || `<p class="muted">Aún no hay sesiones registradas.</p>`
  );
}

function renderSessionControl() {
  const me = snap.me;
  if (!me.is_mesa) return;

  const s = snap.active_session;
  $("sessionOpenForm").hidden = !!s;
  const box = $("sessionLive");

  if (!s) {
    box.innerHTML = `<p class="muted">No hay una sesión abierta. Inicia una para pasar lista y habilitar votaciones.</p>`;
    return;
  }

  const rows = snap.sessions.find((x) => x.id === s.id)?.attendance || [];
  const att = new Map(rows.map((r) => [r.deputy_id, r.present]));
  const deps = (snap.deputies || []).filter((d) => d.active);
  const present = deps.filter((d) => att.get(d.id)).length;

  const attendanceHTML = deps
    .map(
      (d) => `
      <label class="attrow">
        <input type="checkbox" data-att="${esc(d.id)}" ${att.get(d.id) ? "checked" : ""}>
        <span>${esc(d.name)}<small>${esc(d.number)}${d.party_code ? " · " + esc(d.party_code) : ""} · ${esc(CARGOS[d.cargo])}</small></span>
      </label>`
    )
    .join("");

  const voting = snap.initiatives.filter((i) => i.status === "en_votacion");
  const proposed = snap.initiatives.filter((i) => i.status === "propuesta");

  const votingHTML = voting
    .map(
      (i) => `
      <div class="card">
        <span class="badge votando">EN VOTACIÓN</span>
        ${initiativeHead(i)}
        <p class="meta">Votos emitidos: ${i.votes_cast} de ${present} presentes</p>
        <button class="btn" type="button" data-action="close-vote" data-id="${esc(i.id)}">Cerrar votación</button>
      </div>`
    )
    .join("");

  const proposedHTML = proposed
    .map(
      (i) => `
      <div class="card">
        <span class="badge">PROPUESTA</span>
        ${initiativeHead(i)}
        <button class="btn" type="button" data-action="open-vote" data-id="${esc(i.id)}">Habilitar votación</button>
      </div>`
    )
    .join("");

  setHTML(
    box,
    `
    <div class="card">
      <h4>${esc(s.title)}</h4>
      <p class="meta">Abierta desde ${esc(fmt(s.opened_at))}</p>
      <button class="btn" type="button" data-action="close-session">Cerrar sesión</button>
    </div>

    <h3 class="sub">Votaciones</h3>
    ${votingHTML}
    ${proposedHTML}
    ${votingHTML || proposedHTML ? "" : `<p class="muted">No hay iniciativas pendientes.</p>`}

    <h3 class="sub">Asistencia · ${present} de ${deps.length} presentes</h3>
    <div class="panel">${attendanceHTML || '<p class="muted">No hay diputados registrados.</p>'}</div>`
  );
}

function renderAdmin() {
  if (!snap.me.is_admin_mode) return;
  const parties = snap.parties || [];
  const deputies = snap.deputies || [];

  setHTML(
    $("partyList"),
    parties
      .map(
        (p) => `
        <div class="record ${p.active ? "" : "off"}">
          <span>${esc(p.name)} (${esc(p.code)}) · ${p.active ? "Activo" : "Inactivo"}</span>
          <span class="rowbtns">
            <button class="mini" type="button" data-action="edit-party" data-id="${esc(p.id)}">Editar</button>
            <button class="mini ${p.active ? "danger" : ""}" type="button" data-action="toggle-party" data-id="${esc(p.id)}" data-active="${p.active}">${p.active ? "Desactivar" : "Reactivar"}</button>
          </span>
        </div>`
      )
      .join("") || `<p class="muted">No hay partidos registrados.</p>`
  );

  const sel = $("depParty");
  const cur = sel.value;
  sel.innerHTML =
    `<option value="">Sin partido / independiente</option>` +
    parties
      .filter((p) => p.active)
      .map((p) => `<option value="${esc(p.id)}">${esc(p.code)} · ${esc(p.name)}</option>`)
      .join("");
  sel.value = cur;

  setHTML(
    $("depList"),
    deputies
      .map(
        (d) => `
        <div class="record ${d.active ? "" : "off"}">
          <span>${esc(d.name)} · ${esc(d.number)}${d.party_code ? " · " + esc(d.party_code) : ""}<br>
            <small>${esc(CARGOS[d.cargo])}${d.is_admin ? " · Administrador general" : ""} · ${d.active ? "Activo" : "Inactivo"}</small></span>
          <span class="rowbtns">
            <button class="mini" type="button" data-action="edit-dep" data-id="${esc(d.id)}">Editar</button>
            <button class="mini ${d.active ? "danger" : ""}" type="button" data-action="toggle-dep" data-id="${esc(d.id)}" data-active="${d.active}">${d.active ? "Desactivar" : "Reactivar"}</button>
          </span>
        </div>`
      )
      .join("") || `<p class="muted">No hay diputados registrados.</p>`
  );
}

/* ---------- Acta imprimible ---------- */
function printActa(sessionId) {
  const s = snap.sessions.find((x) => x.id === sessionId);
  if (!s) return;
  const inis = snap.initiatives
    .filter((i) => i.session_id === sessionId && i.status === "cerrada")
    .reverse();
  const present = s.attendance.filter((a) => a.present).length;

  $("actaPrint").innerHTML = `
    <h1>Acta de sesión</h1>
    <p><b>${esc(s.title)}</b><br>
    Apertura: ${esc(fmt(s.opened_at))}${s.closed_at ? "<br>Cierre: " + esc(fmt(s.closed_at)) : ""}</p>

    <h2>Asistencia (${present} de ${s.attendance.length})</h2>
    <table>
      <tr><th>Diputado</th><th>Número</th><th>Partido</th><th>Cargo</th><th>Asistencia</th></tr>
      ${s.attendance
        .map(
          (a) =>
            `<tr><td>${esc(a.name)}</td><td>${esc(a.number)}</td><td>${esc(a.party_code || "—")}</td><td>${esc(CARGOS[a.cargo])}</td><td>${a.present ? "Presente" : "Ausente"}</td></tr>`
        )
        .join("")}
    </table>

    <h2>Iniciativas votadas</h2>
    ${
      inis
        .map(
          (i) => `
        <p><b>${esc(i.title)}</b> — ${esc(RESULTS[i.result])}<br>
        A favor: ${i.favor} · En contra: ${i.contra} · Abstención: ${i.abstencion}<br>
        <small>Presentada por ${esc(i.author)}</small></p>
        <table>
          <tr><th>Diputado</th><th>Partido</th><th>Voto</th></tr>
          ${i.votes
            .map(
              (v) =>
                `<tr><td>${esc(v.name)}</td><td>${esc(v.party_code || "—")}</td><td>${esc(CHOICES[v.choice])}</td></tr>`
            )
            .join("")}
        </table>`
        )
        .join("") || "<p>No se votaron iniciativas en esta sesión.</p>"
    }

    <div class="sign"><div>Presidente de la Mesa Directiva</div><div>Secretario de la Mesa Directiva</div></div>`;
  window.print();
}
window.addEventListener("afterprint", () => ($("actaPrint").innerHTML = ""));

/* ---------- Formularios ---------- */
$("iniForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ok = await act(
    e.submitter,
    "initiative_create",
    { p_title: $("iniTitle").value, p_description: $("iniDesc").value },
    "Iniciativa presentada."
  );
  if (ok) $("iniForm").reset();
});

$("sessionOpenForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ok = await act(e.submitter, "session_open", { p_title: $("sessionTitle").value }, "Sesión iniciada.");
  if (ok) $("sessionOpenForm").reset();
});

// Partidos
function resetPartyForm() {
  $("partyForm").reset();
  $("partyId").value = "";
  $("partyFormTitle").textContent = "Agregar partido";
  $("partySubmit").textContent = "Agregar partido";
  $("partyCancel").hidden = true;
}
$("partyCancel").addEventListener("click", resetPartyForm);
$("partyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ok = await act(
    e.submitter,
    "admin_save_party",
    { p_id: $("partyId").value || null, p_name: $("partyName").value, p_code: $("partyCode").value },
    "Partido guardado."
  );
  if (ok) resetPartyForm();
});

// Diputados
function syncAdminFields() {
  $("depAdminPinWrap").hidden = !$("depIsAdmin").checked;
}
$("depIsAdmin").addEventListener("change", syncAdminFields);

function resetDepForm() {
  $("depForm").reset();
  $("depId").value = "";
  $("depFormTitle").textContent = "Registrar diputado";
  $("depSubmit").textContent = "Registrar diputado";
  $("depPinLabel").textContent = "PIN del diputado (mínimo 4)";
  $("depAdminPinLabel").textContent = "PIN de administrador (mínimo 6)";
  $("depCancel").hidden = true;
  syncAdminFields();
}
$("depCancel").addEventListener("click", resetDepForm);
$("depForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ok = await act(
    e.submitter,
    "admin_save_deputy",
    {
      p_id: $("depId").value || null,
      p_name: $("depName").value,
      p_number: $("depNumber").value,
      p_party: $("depParty").value || null,
      p_cargo: $("depCargo").value,
      p_is_admin: $("depIsAdmin").checked,
      p_pin: $("depPin").value,
      p_admin_pin: $("depAdminPin").value
    },
    "Diputado guardado."
  );
  if (ok) resetDepForm();
});

/* ---------- Clics en botones generados dinámicamente ---------- */
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-action]");
  if (!b || !snap) return;
  const id = b.dataset.id;

  switch (b.dataset.action) {
    case "vote": {
      const label = CHOICES[b.dataset.choice];
      if (!confirm(`¿Registrar tu voto "${label}"? No podrás cambiarlo.`)) return;
      await act(b, "vote_cast", { p_initiative: id, p_choice: b.dataset.choice }, "Voto registrado.");
      break;
    }
    case "open-vote":
      await act(b, "initiative_open_vote", { p_id: id }, "Votación habilitada.");
      break;
    case "close-vote":
      if (!confirm("¿Cerrar la votación? Ya no se podrán emitir más votos.")) return;
      await act(b, "initiative_close_vote", { p_id: id }, "Votación cerrada.");
      break;
    case "close-session":
      if (!confirm("¿Cerrar la sesión?")) return;
      await act(b, "session_close", {}, "Sesión cerrada.");
      break;
    case "acta":
      printActa(id);
      break;
    case "edit-party": {
      const p = (snap.parties || []).find((x) => x.id === id);
      if (!p) return;
      $("partyId").value = p.id;
      $("partyName").value = p.name;
      $("partyCode").value = p.code;
      $("partyFormTitle").textContent = "Editar partido";
      $("partySubmit").textContent = "Guardar cambios";
      $("partyCancel").hidden = false;
      $("partyForm").scrollIntoView({ behavior: "smooth", block: "center" });
      break;
    }
    case "toggle-party": {
      const activate = b.dataset.active !== "true";
      if (!activate && !confirm("¿Desactivar este partido? También se desactivarán sus diputados (excepto administradores). El historial se conserva.")) return;
      await act(b, "admin_set_party_active", { p_id: id, p_active: activate }, activate ? "Partido reactivado." : "Partido desactivado.");
      break;
    }
    case "edit-dep": {
      const d = (snap.deputies || []).find((x) => x.id === id);
      if (!d) return;
      $("depId").value = d.id;
      $("depName").value = d.name;
      $("depNumber").value = d.number;
      $("depParty").value = d.party_id || "";
      $("depCargo").value = d.cargo;
      $("depIsAdmin").checked = d.is_admin;
      $("depPin").value = "";
      $("depAdminPin").value = "";
      $("depFormTitle").textContent = "Editar diputado";
      $("depSubmit").textContent = "Guardar cambios";
      $("depPinLabel").textContent = "Nuevo PIN (déjalo vacío para no cambiarlo)";
      $("depAdminPinLabel").textContent = "Nuevo PIN de administrador (vacío = no cambiar)";
      $("depCancel").hidden = false;
      syncAdminFields();
      $("depForm").scrollIntoView({ behavior: "smooth", block: "center" });
      break;
    }
    case "toggle-dep": {
      const activate = b.dataset.active !== "true";
      if (!activate && !confirm("¿Desactivar este registro? Se conserva el historial.")) return;
      await act(b, "admin_set_deputy_active", { p_id: id, p_active: activate }, activate ? "Diputado reactivado." : "Diputado desactivado.");
      break;
    }
  }
});

// Casillas de asistencia
document.addEventListener("change", async (e) => {
  const cb = e.target.closest("[data-att]");
  if (!cb || !snap?.active_session) return;
  const ok = await act(null, "attendance_set", {
    p_session: snap.active_session.id,
    p_deputy: cb.dataset.att,
    p_present: cb.checked
  });
  if (!ok) cb.checked = !cb.checked;
});

/* ---------- Inicio ---------- */
(async function boot() {
  if (!token) return showPublic();
  await refresh(true);
  if (snap) showApp();
  else showPublic();
})();
