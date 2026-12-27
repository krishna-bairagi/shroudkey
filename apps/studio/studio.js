"use strict";
const $ = (id) => document.getElementById(id);
const node = (tag, text = "", cls = "") => {
  const n = document.createElement(tag);
  n.textContent = text;
  n.className = cls;
  return n;
};
function svg(tag, attrs) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) n.setAttribute(key, value);
  return n;
}
function icon(name) {
  const image = svg("svg", { "aria-hidden": "true" });
  image.append(svg("use", { href: "#i-" + name }));
  return image;
}
function empty(title, hint) {
  const div = node("div", "", "empty");
  div.append(icon("layers"), node("strong", title), node("p", hint));
  return div;
}
function say(id, text, cls = "") {
  $(id).textContent = text;
  $(id).className = cls;
}
function action(title, fn, cls = "") {
  const b = node("button", title, cls);
  b.onclick = fn;
  return b;
}
let toastTimer;
function toast(text, error = false) {
  say("toast", text, error ? "bad" : "good");
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").hidden = true), 5500);
}
function theme(light) {
  const value = light ? "light" : "dark";
  document.documentElement.dataset.theme = value;
  $("theme").setAttribute("aria-pressed", String(light));
  $("theme").replaceChildren(icon(light ? "moon" : "sun"));
  try {
    localStorage.setItem("theme", value);
  } catch {}
}
try {
  theme(localStorage.getItem("theme") === "light");
} catch {}
$("theme").onclick = () => theme(document.documentElement.dataset.theme !== "light");
const nav = [...document.querySelectorAll("nav a")];
function navigate() {
  const target = nav.find((a) => a.hash === location.hash) ?? nav[0];
  for (const a of nav) {
    $(a.hash.slice(1)).hidden = a !== target;
    if (a === target) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  if (target.hash === "#policy") simulate();
}
window.addEventListener("hashchange", () => {
  navigate();
  $("main").focus({ preventScroll: true });
});

const CONTROL_TOKEN = document.querySelector('meta[name="shroudkey-token"]')?.getAttribute("content") ?? "";

async function api(path, body) {
  const headers = {};
  if (CONTROL_TOKEN) headers["X-ShroudKey-Token"] = CONTROL_TOKEN;
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetch("/api/" + path, {
    cache: "no-store",
    signal: AbortSignal.timeout(12000),
    headers,
    ...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
  });
  const json = await response.json();
  if (!response.ok) throw Error(json.error || "HTTP " + response.status);
  return json;
}
const time = (t) =>
  new Date(t).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
const pretty = (text) => text.replaceAll("_", " ");
const format = (data) => JSON.stringify(data, null, 2);
const sample = [
  ["sandbox_launch", "Claude Code launched in sandbox"],
  ["mcp_tool_pinned", "docs · read_docs"],
  ["egress_allowed", "GET registry.npmjs.org"],
  ["egress_allowed", "GET api.github.com"],
  ["secret_hydrated", "GITHUB_TOKEN · api.github.com"],
  ["egress_blocked", "POST collector.example"],
  ["egress_allowed", "POST api.anthropic.com"],
  ["secret_hydrated", "ANTHROPIC_API_KEY · Messages"],
  ["mcp_tool_allowed", "docs · read_docs"],
  ["egress_allowed", "GET api.stripe.com/v1/charges"],
  ["secret_exfil_blocked", "STRIPE_KEY · outside route scope"],
  ["egress_allowed", "POST api.anthropic.com/v1/messages"],
]
  .map(([kind, summary], i) => ({
    kind,
    summary,
    seq: i + 1,
    timestamp: new Date(Date.now() - [99, 96, 95, 72, 71, 55, 39, 37, 35, 24, 4, 1][i] * 1000).toISOString(),
  }))
  .reverse();
let status,
  sessions = [],
  pending = [],
  selected = null,
  events = [];
let source,
  loaded = false,
  saved = "",
  dirty = false;
let refreshId = 0,
  eventId = 0,
  approvalId = 0,
  simulationId = 0;
let mode = "all";
const failures = new Map();
function failure(name, error) {
  if (error) failures.set(name, error.message ?? String(error));
  else failures.delete(name);
  $("errors").hidden = !failures.size;
  $("errors").replaceChildren(
    ...Array.from(failures, ([name, msg]) => node("div", name + " · " + msg + " · Retry with Refresh.")),
  );
}
function eventGroup(ev) {
  if (ev.action === "deny" || /blocked|denied|quarantined|timeout/.test(ev.kind)) return "Blocked";
  if (ev.action === "ask" || ev.kind.includes("held")) return "Held";
  if (ev.action === "allow" || /allowed|granted/.test(ev.kind)) return "Allowed";
  return "Other";
}
function metric(title, list, cls, key) {
  const box = node("div", "", cls);
  const label = node("div", "", "row");
  label.append(node("span", "", "dot " + cls), title);
  const chart = svg("svg", { viewBox: "0 0 112 34", "aria-hidden": "true", preserveAspectRatio: "none" });
  const buckets = new Array(14).fill(0);
  const recent = [...events].reverse();
  const start = Date.parse(recent[0]?.timestamp);
  const span = Date.parse(recent.at(-1)?.timestamp) - start;
  recent.forEach((ev, i) => {
    const bucket =
      span > 0
        ? Math.max(0, Math.min(13, Math.floor((14 * (Date.parse(ev.timestamp) - start)) / span)))
        : Math.floor((14 * i) / events.length);
    if (list.includes(ev)) buckets[bucket]++;
  });
  const max = Math.max(1, ...buckets);
  chart.append(
    svg("path", {
      d: buckets.map((n, i) => "M" + (i * 8 + 4) + " 33v-" + (n ? 8 + (22 * n) / max : 2)).join(" "),
    }),
  );
  box.title = key + " · grouped by time, oldest to newest";
  box.append(label, node("strong", list.length.toLocaleString()), chart);
  return box;
}
function metrics() {
  $("metrics").replaceChildren(
    metric("Flight events", events, "", "Loaded events"),
    metric(
      "Allowed",
      events.filter((e) => eventGroup(e) === "Allowed"),
      "good",
      "Allowed actions",
    ),
    metric(
      "Blocked",
      events.filter((e) => eventGroup(e) === "Blocked"),
      "bad",
      "Denied actions",
    ),
    metric(
      "Hydrations",
      events.filter((e) => e.kind === "secret_hydrated"),
      "info",
      "Secret hydrations",
    ),
  );
}
function renderFeed() {
  const term = $("search").value.toLowerCase();
  const category = $("category").value;
  const filtered = events.filter(
    (e) =>
      (!category ||
        (category === "MCP"
          ? e.kind.startsWith("mcp_")
          : category === "Secrets"
            ? e.secretName || e.kind.startsWith("secret_")
            : eventGroup(e) === category)) &&
      (!term || format(e).toLowerCase().includes(term)),
  );
  const feed = $("feed");
  const opened = new Set([...feed.querySelectorAll("details[open]")].map((d) => d.dataset.key));
  const focused = document.activeElement.closest("details")?.dataset.key;
  const elements = filtered.map((ev) => {
    const item = node("details");
    item.dataset.key = ev.eventHash ?? String(ev.seq);
    item.open = opened.has(item.dataset.key);
    const head = node("summary");
    const cls = { Allowed: "good", Blocked: "bad", Held: "warn", Other: "info" }[eventGroup(ev)];
    const badge = node("span", pretty(ev.kind), "tag " + cls);
    badge.prepend(node("span", "", "dot"));
    head.append(node("time", time(ev.timestamp)), badge, node("span", ev.summary));
    item.append(head, node("pre", format(ev)));
    return item;
  });
  feed.replaceChildren(...elements);
  if (focused) elements.find((n) => n.dataset.key === focused)?.firstChild.focus({ preventScroll: true });
  if (!elements.length)
    feed.append(
      events.length
        ? empty("No matches", "Try another filter or search term.")
        : empty("No flight events", "Launch a session or wait for the next agent action."),
    );
}
$("category").onchange = $("search").oninput = renderFeed;
function showEvents(data, label, cls = "") {
  events = data;
  say("chain", label, "tag " + cls);
  metrics();
  renderFeed();
}
async function loadEvents() {
  const stamp = ++eventId;
  const sid = selected?.sessionId;
  if (!sid && !sessions.length) {
    showEvents(sample, "Sample data", "warn");
    return;
  }
  try {
    const data = await api("events" + (sid ? "?sessionId=" + encodeURIComponent(sid) : ""));
    if (stamp !== eventId) return;
    failure("Events");
    const chain = data.chain;
    const list = sid ? data.events.reverse() : data.events;
    const limit = list.length === 500;
    const label = chain
      ? chain.valid
        ? limit
          ? "First 500 verified"
          : "Chain verified"
        : "Chain error · seq " + chain.firstTamperedSeq
      : limit
        ? "Latest 500"
        : "All sessions";
    showEvents(list, label, chain ? (chain.valid ? "good" : "bad") : "");
    $("chain").title = chain?.reason ?? "Choose a session to check its hash chain";
  } catch (err) {
    if (stamp === eventId) {
      failure("Events", err);
      say("chain", "Unavailable", "tag bad");
    }
  }
}
function displaySession() {
  selected = sessions.find((s) => s.sessionId === mode) ?? null;
  const demo = !sessions.length;
  const running = sessions.some((s) => s.status === "running");
  const notice = $("notice");
  notice.hidden = running;
  notice.replaceChildren();
  if (!running) {
    const hint = node("span");
    hint.append(
      node("strong", demo ? "Demo preview" : "Session history"),
      demo
        ? " · " + (status ? "No active session." : "Daemon unavailable.") + " Showing sample events."
        : " · No active session. Showing recorded data.",
    );
    notice.append(hint, node("code", "shroudkey run --studio -- <command>"));
  }
  const options = [new Option(demo ? "Demo · Claude Code" : "All sessions", "all")];
  for (const s of sessions)
    options.push(new Option(s.agent + " · " + s.sessionId + " · " + pretty(s.status), s.sessionId));
  $("session").replaceChildren(...options);
  $("session").value = selected?.sessionId ?? "all";
  $("session").disabled = demo;
  say("mode", selected?.mode ?? status?.mode ?? "preview", "tag " + (demo ? "warn" : "good"));
  $("kill").disabled = !status || !selected || selected.status !== "running" || status.canKill === false;
  $("kill").title =
    status?.canKill === false
      ? "Use the Studio launched with the agent to stop it"
      : "Stop the selected session";
  $("rollback").disabled = !status || !selected?.checkpointRef || selected.status === "rolled_back";
  $("rollback").title = selected?.checkpointRef
    ? "Restore the pre-session checkpoint"
    : "No checkpoint available";
  $("receipt").disabled = !selected;
  $("learn").hidden = selected?.mode !== "learn";
  const details = selected
    ? {
        Agent: selected.agent,
        Status: pretty(selected.status),
        Started: new Date(selected.startedAt).toLocaleString(),
        PID: selected.pid ?? "—",
        Session: selected.sessionId,
        Workspace: selected.cwd,
        Checkpoint: selected.checkpointRef ?? "None",
      }
    : demo
      ? { Agent: "Claude Code", Status: "Preview", Workspace: "Sample project", Session: "Read only" }
      : {
          Sessions: sessions.length,
          Running: sessions.filter((s) => s.status === "running").length,
          Workspace: status?.workspaceDir,
        };
  $("details").replaceChildren(
    ...Object.entries(details).flatMap(([key, value]) => [node("dt", key), node("dd", value)]),
  );
  const rows = sessions.map((s) => {
    const b = action("", () => {
      switchSession(s.sessionId);
      location.hash = "overview";
    });
    b.append(
      node("strong", s.agent),
      node("code", s.sessionId),
      node("span", pretty(s.status), s.status === "running" ? "good" : "muted"),
      node("time", new Date(s.startedAt).toLocaleString()),
    );
    return b;
  });
  $("list").replaceChildren(
    ...(demo ? [empty("No sessions", "Start an agent with shroudkey run --studio.")] : rows),
  );
}
function switchSession(id) {
  mode = id;
  displaySession();
  showEvents([], "Loading…");
  loadEvents();
}
$("session").onchange = (e) => switchSession(e.target.value);
function records(id, rows, title, hint, label, digest, publicData = (x) => x) {
  $(id).replaceChildren(
    ...rows.map((r) => {
      const row = node("details", "", "item");
      const head = node("summary");
      head.append(node("strong", label(r)), node("code", digest(r)));
      row.append(head, node("pre", format(publicData(r))));
      return row;
    }),
  );
  if (!rows.length) $(id).append(empty(title, hint));
}
function renderApprovals() {
  $("pendingCount").textContent = pending.length || "";
  for (const id of ["queue", "requests"]) {
    const target = $(id);
    const focused = target.contains(document.activeElement) ? document.activeElement.dataset.action : null;
    const items = (id === "queue" ? pending.slice(0, 2) : pending).map((item) => {
      const article = node("article", "", "flow pad");
      const buttons = node("div", "", "row");
      for (const [title, decision, cls] of [
        ["Allow once", "approved_once", "primary"],
        ["Allow session", "approved_session", ""],
        ["Deny", "denied", "danger"],
      ]) {
        const b = action(
          title,
          async () => {
            for (const control of buttons.children) control.disabled = true;
            try {
              await api("approvals/" + encodeURIComponent(item.id) + "/decide", { decision });
              pending = pending.filter((p) => p.id !== item.id);
              approvalId++;
              renderApprovals();
              toast(title + " · " + item.title);
            } catch (e) {
              toast(e.message, true);
              refresh();
            }
          },
          cls,
        );
        b.dataset.action = item.id + decision;
        buttons.append(b);
      }
      article.append(
        node("strong", item.title),
        node("p", item.detail),
        node(
          "code",
          [item.method, item.targetHost, item.path, item.toolName, item.secretName].filter(Boolean).join(" "),
        ),
        node("code", item.sessionId + " · expires " + time(item.expiresAt)),
        buttons,
      );
      return article;
    });
    target.replaceChildren(...items);
    if (!items.length)
      target.append(empty("No pending approvals", "Requests that need a decision appear here."));
    if (focused && !target.closest("[hidden]"))
      [...target.querySelectorAll("button")]
        .find((b) => b.dataset.action === focused)
        ?.focus({ preventScroll: true });
  }
}
function stream() {
  if (source || !window.EventSource) return;
  const streamUrl = CONTROL_TOKEN ? "/api/stream?token=" + encodeURIComponent(CONTROL_TOKEN) : "/api/stream";
  source = new EventSource(streamUrl);
  let disconnected = false;
  source.addEventListener("ready", () => {
    say("connection", "Live", "tag good");
    if (disconnected) refresh();
    disconnected = false;
  });
  source.onerror = () => {
    disconnected = true;
    say("connection", "Reconnecting", "tag warn");
  };
  source.addEventListener("approvals", (e) => {
    approvalId++;
    pending = JSON.parse(e.data);
    failure("approvals");
    renderApprovals();
  });
  source.addEventListener("flight", (e) => {
    const ev = JSON.parse(e.data);
    if (
      !sessions.some((s) => s.sessionId === ev.sessionId) ||
      /session_|rollback_|sandbox_launch|mcp_tool_pinned/.test(ev.kind)
    ) {
      refresh();
      return;
    }
    if (selected && ev.sessionId !== selected.sessionId) return;
    if (events.some((old) => old.eventHash === ev.eventHash)) return;
    eventId++;
    showEvents([ev, ...events].slice(0, 500), selected ? "Checking…" : "All sessions");
    clearTimeout(stream.timer);
    if (selected)
      stream.timer = setTimeout(() => {
        if (events[0]?.seq > 500) say("chain", "Latest 500 · partial chain", "tag warn");
        else loadEvents();
      }, 350);
  });
}
async function refresh() {
  const id = ++refreshId;
  const approvalsAtStart = approvalId;
  $("refresh").disabled = true;
  if (location.protocol === "file:") {
    for (const id of ["secrets", "tools", "list"])
      $(id).replaceChildren(empty("Local preview", "Open shroudkey studio to connect to the daemon."));
    say("connection", "Offline", "tag warn");
    say("workspace", "Local preview", "mono");
    displaySession();
    renderApprovals();
    showEvents(sample, "Sample data", "warn");
    $("refresh").disabled = false;
    say("feedback", "Open Studio from shroudkey studio to edit policy.", "mono warn");
    return;
  }
  const sections = ["status", "sessions", "vault", "pins", "approvals", "policy"];
  const data = {};
  await Promise.all(
    sections.map(async (name) => {
      try {
        const result = await api(name);
        if (id !== refreshId) return;
        if (name === "status" && !result.service) throw Error("Daemon unavailable");
        data[name] = result;
        failure(name);
      } catch (err) {
        if (id === refreshId) failure(name, err);
      }
    }),
  );
  if (id !== refreshId) return;
  status = data.status;
  if (status) {
    if (!source) say("connection", "Connected", "tag good");
    stream();
  } else {
    source?.close();
    source = undefined;
    say("connection", "Offline", "tag warn");
  }
  if (!Object.keys(data).length) {
    failures.clear();
    failure("Studio", Error("Open shroudkey studio to connect to the local daemon"));
  }
  say("version", status ? status.service + " v" + status.version : "Studio", "tag");
  say("workspace", status?.workspaceDir ?? "Local preview", "mono");
  if (data.sessions?.sessions) {
    sessions = data.sessions.sessions;
    if (
      !loaded ||
      (!selected && events === sample) ||
      (selected && !sessions.some((s) => s.sessionId === mode))
    ) {
      mode = (sessions.find((s) => s.status === "running") ?? sessions[0])?.sessionId ?? "all";
    }
    loaded = true;
  }
  if (data.approvals?.pending && approvalId === approvalsAtStart) pending = data.approvals.pending;
  displaySession();
  renderApprovals();
  records(
    "secrets",
    data.vault?.secrets ?? [],
    "No vault records",
    "Use shroudkey vault to add a key.",
    (r) => r.name,
    (r) => r.ghostFingerprint,
    ({ name, provider, ghostFingerprint, scopes, createdAt }) => ({
      name,
      provider,
      ghostFingerprint,
      scopes,
      createdAt,
    }),
  );
  records(
    "tools",
    data.pins?.pins ?? [],
    "No pinned tools",
    "Connect an MCP server to record its tool definitions.",
    (r) => r.serverName + " · " + r.toolName,
    (r) => r.sha256,
  );
  const available = typeof data.policy?.toml === "string";
  if (available && !dirty) {
    saved = data.policy.toml;
    $("toml").value = saved;
    say("feedback", "Loaded from the daemon.", "mono muted");
  } else if (!available) say("feedback", "Policy unavailable. Refresh to reconnect.", "mono warn");
  $("toml").disabled = $("simulate").disabled = !available;
  $("save").disabled = $("revert").disabled = !available || !dirty;
  $("refresh").disabled = false;
  if (location.hash === "#policy") simulate();
  await loadEvents();
}
$("refresh").onclick = refresh;

const dialog = document.querySelector("dialog");
function modal(title) {
  $("modalTitle").textContent = title;
  $("body").replaceChildren();
  dialog.showModal();
  return $("body");
}
$("close").onclick = () => dialog.close();
const sessionPath = (s, op) => "sessions/" + encodeURIComponent(s.sessionId) + "/" + op;
async function inspect(op) {
  const s = selected;
  const learned = op === "learn";
  const body = modal(learned ? "Learned policy" : "Signed Ed25519 receipt");
  const progress = node("p", "Loading " + s.sessionId + "…");
  body.append(progress);
  try {
    const data = await api(sessionPath(s, op));
    if (!progress.isConnected) return;
    const text = learned ? data.toml : format(data);
    const pre = node("pre", text);
    pre.tabIndex = 0;
    body.replaceChildren(
      node(
        "p",
        learned
          ? data.addedHosts.length + " hosts · " + data.addedMcpTools.length + " tools added"
          : s.sessionId + " · " + data.eventCount + " events",
      ),
      pre,
    );
    const download = node("a", "Download " + (learned ? "TOML" : "JSON"), "button primary");
    const url = URL.createObjectURL(new Blob([text], { type: learned ? "text/plain" : "application/json" }));
    download.href = url;
    download.download = s.sessionId + (learned ? ".learned.toml" : ".receipt.json");
    dialog.addEventListener("close", () => URL.revokeObjectURL(url), { once: true });
    body.append(download);
  } catch (e) {
    progress.textContent = e.message;
    progress.className = "bad";
  }
}
$("receipt").onclick = () => inspect("receipt");
$("learn").onclick = () => inspect("learn");
function incident(op) {
  const s = selected;
  const kill = op === "kill";
  const body = modal(kill ? "Stop this session?" : "Restore checkpoint?");
  const confirm = action(
    kill ? "Kill session" : "Restore workspace",
    async () => {
      confirm.disabled = true;
      try {
        const result = await api(sessionPath(s, op), {});
        if (kill && !result.killed) throw Error("The daemon could not stop this session.");
        if (!kill && !result.restored) throw Error("The checkpoint was not restored.");
        dialog.close();
        toast(kill ? "Stop requested · " + s.sessionId : "Restored " + result.commit);
        await refresh();
      } catch (err) {
        confirm.disabled = false;
        body.append(node("p", err.message, "bad"));
      }
    },
    "danger",
  );
  body.append(
    node("code", s.agent + " · " + s.sessionId + "\n" + s.cwd),
    node(
      "p",
      kill
        ? "Terminate the managed process and deny its pending requests."
        : "Restore " +
            s.checkpointRef +
            ". This can overwrite local changes. Rollback does not stop a running agent.",
    ),
    action("Cancel", () => dialog.close()),
    confirm,
  );
}
$("kill").onclick = () => incident("kill");
$("rollback").onclick = () => incident("rollback");
$("toml").oninput = () => {
  dirty = $("toml").value !== saved;
  $("save").disabled = $("revert").disabled = !dirty;
  say("feedback", dirty ? "Unsaved changes" : "No changes", "mono muted");
};
$("revert").onclick = () => {
  $("toml").value = saved;
  $("toml").oninput();
};
$("save").onclick = async () => {
  const toml = $("toml").value;
  $("save").disabled = $("toml").disabled = $("revert").disabled = true;
  say("feedback", "Saving…", "mono");
  try {
    const data = await api("policy", { toml });
    saved = toml;
    dirty = false;
    if (status) status.mode = data.config.mode;
    say(
      "feedback",
      "Saved · " + data.config.mode + ". Restart the agent to reload secret bindings and sandbox settings.",
      "mono good",
    );
    simulate();
  } catch (err) {
    say("feedback", err.message, "mono bad");
  } finally {
    $("toml").disabled = false;
    $("save").disabled = $("revert").disabled = !dirty;
  }
};
let simulationTimer;
async function simulate() {
  const id = ++simulationId;
  if ($("simulate").disabled) return;
  const url = $("url").value.trim();
  if (!url) {
    say("evaluation", "Enter a URL.", "muted");
    return;
  }
  try {
    const { evaluation: r } = await api("policy/simulate", {
      url,
      method: $("method").value,
      hasCredentials: $("creds").checked,
    });
    if (id !== simulationId) return;
    $("evaluation").replaceChildren(
      node("strong", r.action.toUpperCase(), { deny: "bad", allow: "good", ask: "warn" }[r.action]),
      node("p", r.reason),
      node("code", r.matchedRule),
    );
  } catch (e) {
    if (id === simulationId) say("evaluation", e.message, "bad");
  }
}
$("simulate").onclick = simulate;
for (const id of ["url", "method", "creds"])
  $(id).oninput = () => {
    simulationId++;
    clearTimeout(simulationTimer);
    simulationTimer = setTimeout(simulate, 220);
  };
navigate();
refresh();
