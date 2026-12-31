// 控制台界面。来自服务器的内容可能由攻击者构造，一律作为纯文本显示，不使用 innerHTML。

const $ = (id) => document.getElementById(id);

// clean 替换掉不可见的控制字符，它们能让文件名看起来像另一个名字。
const clean = (value) => String(value).replace(/[\p{Cc}\p{Cf}]/gu, (c) => (c === "\n" || c === "\t" ? c : "\uFFFD"));

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "onclick") node.addEventListener("click", value);
    else node[key] = value;
  }
  node.append(...children.filter((c) => c != null).map((c) => (c instanceof Node ? c : clean(c))));
  return node;
}

function when(value) {
  const date = new Date(value);
  const pad = (n) => String(n).padStart(2, "0");
  const clock = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
  return date.toDateString() === new Date().toDateString() ? clock : `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${clock}`;
}

const time = (value) => el("time", { dateTime: value, title: new Date(value).toLocaleString("zh-CN") }, when(value));

async function call(method, path, body) {
  const response = await fetch(path, { method, body: body && JSON.stringify(body) });
  if (response.status === 401) throw new Error("登录已失效，请使用最近一次启动时显示的地址重新打开。");
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

function say(text, error = false) {
  $("message").textContent = clean(text);
  $("message").className = error ? "error" : "";
  $("message").hidden = false;
}

// act 执行一次操作，期间停用按钮，结束后刷新界面。
async function act(button, done, work) {
  button.disabled = true;
  try {
    await work();
    say(done);
  } catch (error) {
    say(error.message, true);
  }
  button.disabled = false;
  await refresh();
}

/* ---- 概览和监控事件 ---- */

function decide(action, verb, label, done, question) {
  return el("button", {
    class: verb === "approve" ? "primary" : "",
    onclick: (e) => (!question || confirm(question)) && act(e.target, done, () => call("POST", `/api/actions/${action.id}/${verb}`)),
  }, label);
}

function facts(action) {
  const rows = [["理由", action.reason], ["核实结果", action.evidence], ["影响", action.impact], ["详情", (action.details || []).join("\n")],
    ["执行结果", action.result], ["决定人", action.by]];
  return el("dl", {}, ...rows.filter(([, value]) => value).flatMap(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
}

function decision(action) {
  const question = action.can_undo ? "" : `${action.kind}无法撤销，确定执行吗？`;
  return el("article", { class: "decision" },
    el("h3", {}, `${action.kind}：${action.target}`),
    facts(action),
    el("p", { class: "buttons" },
      decide(action, "approve", `确认${action.kind}`, `已${action.kind}。`, question),
      decide(action, "reject", "拒绝", "已拒绝，以后不会再为它申请。")));
}

function actionRow(action) {
  const undo = action.status === "done" && action.can_undo;
  return el("li", {}, time(action.time),
    el("details", {},
      el("summary", {}, el("span", { class: action.status === "failed" ? "level bad" : "level" }, action.state), `${action.kind}：${action.target}`),
      facts(action)),
    undo ? decide(action, "undo", "撤销", "已撤销。", `撤销后会恢复原状，以后也不会再为它申请处置。确定撤销吗？`) : null);
}

function alertRow(alert, feishu) {
  return el("li", {}, time(alert.time),
    el("details", {},
      el("summary", {}, el("span", { class: alert.level === "严重" ? "level bad" : "level" }, alert.level), alert.title),
      el("p", { class: "prose" }, alert.detail)),
    feishu ? el("button", { onclick: (e) => act(e.target, "已发到飞书。", () => call("POST", "/api/feishu/alert", { time: alert.time })) }, "发到飞书") : null);
}

function eventRow(event) {
  const records = (event.records || []).map((r) => el("li", {}, `${when(r.time)}  ${r.reason}`, el("br"), r.detail));
  if (event.omitted) records.push(el("li", {}, `另有 ${event.omitted} 条记录没有保存`));
  return el("li", {}, time(event.time),
    el("details", {}, el("summary", {}, el("span", { class: "level" }, event.normal ? "正常" : "可疑"), event.reasons), el("ul", { class: "records" }, ...records)),
    event.normal ? null : el("button", { onclick: (e) => act(e.target, "已记为正常，同样的行为以后不再提醒。", () => call("POST", `/api/events/${event.id}/ok`)) }, "记为正常"));
}

function fill(id, items, row, empty) {
  $(id).replaceChildren(...(items.length ? items.map(row) : [el("li", { class: "empty" }, empty)]));
}

function headline(state, pending) {
  if (pending) return `有 ${pending} 件事等你决定`;
  if (!state.ready) return "还没有开始检查";
  if (state.checking) return "正在检查";
  return state.error ? "上次检查没有完成" : "没有需要你处理的事";
}

function render(state) {
  const pending = state.actions.filter((a) => a.status === "pending");
  $("headline").textContent = headline(state, pending.length);
  document.title = pending.length ? `（${pending.length}）宝剑侍从控制台` : "宝剑侍从控制台";
  $("card").classList.toggle("reversed", pending.length > 0);
  $("schedule").textContent = [
    state.checking && pending.length ? "正在检查" : "",
    !state.checking && state.finished ? `上次检查 ${when(state.finished)}` : "",
    state.ready ? `下次检查 ${when(state.next)}` : "",
  ].filter(Boolean).join("\n");
  $("check").hidden = !state.ready;
  $("check").disabled = state.checking;

  const missing = [];
  if (!state.ready) missing.push("填写大模型的 API Key，才能开始检查");
  if (state.no_site) missing.push("填写网站目录，才能检查网站文件");
  $("setup").replaceChildren(...(missing.length
    ? [el("p", { class: "setup" }, `${missing.join("；")}。`, el("a", { href: "#settings" }, "前往设置"))] : []));
  $("pending").replaceChildren(...(pending.length ? [el("h2", {}, "等你决定"), ...pending.map(decision)] : []));
  $("summary").textContent = clean(state.error || state.summary || "还没有完成过检查。");
  $("summary").classList.toggle("bad", Boolean(state.error));
  fill("alerts", state.alerts, (alert) => alertRow(alert, state.feishu), "还没有报警。");
  fill("actions", state.actions.filter((a) => a.status !== "pending"), actionRow, "还没有执行过处置。");
  fill("event-list", state.events, eventRow, state.monitored
    ? "还没有可疑事件。" : "监控还没有运行过。在服务器上运行 page-of-swords monitor 启动。");
}

let shown = "";
async function refresh() {
  try {
    const state = await call("GET", "/api/state");
    const text = JSON.stringify(state);
    if (text !== shown) { // 没有变化时不重画，以免收起正在查看的详情
      shown = text;
      render(state);
    }
  } catch (error) {
    $("headline").textContent = "无法读取状态";
    shown = "";
    say(error instanceof TypeError ? "连接不上宝剑侍从，它可能已经停止运行。" : error.message, true);
  }
}

/* ---- 设置 ---- */

const lines = (text) => text.split("\n").map((line) => line.trim()).filter(Boolean);

async function loadSettings() {
  const form = $("form").elements;
  const settings = await call("GET", "/api/settings");
  form.model.value = settings.model;
  form.interval_minutes.value = settings.interval_minutes;
  for (const name of ["site_dirs", "access_logs", "trusted_ips"]) form[name].value = settings[name].join("\n");
  for (const name of ["api_key", "feishu_webhook", "feishu_secret"]) form[name].value = "";
  $("key-hint").textContent = settings.api_key_set ? "已填写，不会显示。留空表示不修改。" : "还没有填写。只保存在这台服务器的配置文件中。";
  $("webhook-hint").textContent = settings.feishu_set ? "已填写，不会显示。留空表示不修改。" : "以 https://open.feishu.cn/open-apis/bot/v2/hook/ 开头。";
  $("secret-hint").textContent = settings.feishu_secret_set ? "已填写，不会显示。留空表示不修改。" : "机器人开启“签名校验”后得到，建议开启。";
  $("feishu-buttons").hidden = !settings.feishu_set;
  $("kinds").replaceChildren(...settings.kinds.map((kind) => el("label", {},
    el("input", { type: "checkbox", value: kind.id, checked: settings.auto_repair.includes(kind.id) }),
    kind.can_undo ? kind.name : `${kind.name}（无法撤销，建议每次确认）`)));
}

function save(button, done, secrets) {
  const form = $("form").elements;
  const change = {
    model: form.model.value.trim(),
    interval_minutes: Number(form.interval_minutes.value),
    site_dirs: lines(form.site_dirs.value),
    access_logs: lines(form.access_logs.value),
    trusted_ips: lines(form.trusted_ips.value),
    auto_repair: [...$("kinds").querySelectorAll("input:checked")].map((box) => box.value),
    ...secrets,
  };
  return act(button, done, async () => {
    await call("PUT", "/api/settings", change);
    await loadSettings();
  });
}

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  const secrets = {};
  for (const name of ["api_key", "feishu_webhook", "feishu_secret"]) {
    if (e.target.elements[name].value) secrets[name] = e.target.elements[name].value;
  }
  save(e.submitter, "设置已保存。", secrets);
});
$("feishu-off").addEventListener("click", (e) => save(e.target, "已断开飞书。", { feishu_webhook: "", feishu_secret: "" }));
$("feishu-test").addEventListener("click", (e) => act(e.target, "测试消息已发送，请到飞书群中查看。", () => call("POST", "/api/feishu/test")));
$("check").addEventListener("click", (e) => act(e.target, "已经开始检查。", () => call("POST", "/api/check")));

/* ---- 切换页面 ---- */

function show() {
  const page = ["overview", "events", "settings"].find((name) => location.hash === `#${name}`) || "overview";
  for (const section of document.querySelectorAll("main > section")) section.hidden = section.id !== `page-${page}`;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === `#${page}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  $("message").hidden = true;
  if (page === "settings") loadSettings().catch((error) => say(error.message, true));
}

window.addEventListener("hashchange", () => { show(); scrollTo(0, 0); });
show();
refresh();
setInterval(() => document.hidden || refresh(), 5000);
