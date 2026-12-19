(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const els = {
    statusBadge: $("statusBadge"),
    elapsed: $("elapsed"),
    runBtn: $("runBtn"),
    stopBtn: $("stopBtn"),
    coresBtn: $("coresBtn"),
    refreshBtn: $("refreshBtn"),
    tokenBox: $("tokenBox"),
    tokenInput: $("tokenInput"),
    tokenSaveBtn: $("tokenSaveBtn"),
    message: $("message"),
    lastRun: $("lastRun"),
    environment: $("environment"),
    quality: $("quality"),
    feeds: $("feeds"),
    manifestMeta: $("manifestMeta"),
    log: $("log"),
    scrollBottomBtn: $("scrollBottomBtn"),
    clearLogBtn: $("clearLogBtn"),
    filesBody: $("filesBody"),
    filesMeta: $("filesMeta"),
    timings: $("timings"),
    modal: $("modal"),
    modalTitle: $("modalTitle"),
    modalMeta: $("modalMeta"),
    modalContent: $("modalContent"),
    modalDownload: $("modalDownload"),
    modalClose: $("modalClose"),
  };

  let token = sessionStorage.getItem("bunkerPanelToken") || "";
  const queryToken = new URLSearchParams(location.search).get("token");
  if (queryToken) {
    token = queryToken;
    sessionStorage.setItem("bunkerPanelToken", token);
    const url = new URL(location.href);
    url.searchParams.delete("token");
    history.replaceState(null, "", url.pathname + url.search + url.hash);
  }

  const state = {
    seq: 0,
    status: "idle",
    kind: null,
    startedAt: null,
    autoScroll: true,
    logEmpty: true,
    overviewLoaded: false,
    polling: false,
  };

  function showTokenBox() {
    els.tokenBox.classList.remove("hidden");
  }

  function setMessage(text, type = "info", autoHide = false) {
    els.message.textContent = text;
    els.message.className = `message ${type}`;
    els.message.classList.remove("hidden");
    if (autoHide) {
      clearTimeout(setMessage._timer);
      setMessage._timer = setTimeout(() => els.message.classList.add("hidden"), 6000);
    }
  }

  function clearMessage() {
    els.message.classList.add("hidden");
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function formatSize(bytes) {
    if (!Number.isFinite(bytes)) return "—";
    if (bytes < 1024) return `${bytes} Б`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} МБ`;
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "medium" });
  }

  function formatDuration(seconds) {
    if (!Number.isFinite(seconds)) return "—";
    if (seconds < 60) return `${seconds.toFixed(1)} с`;
    const total = Math.round(seconds);
    const minutes = Math.floor(total / 60);
    const rest = total % 60;
    if (minutes < 60) return `${minutes} мин ${rest} с`;
    const hours = Math.floor(minutes / 60);
    return `${hours} ч ${minutes % 60} мин`;
  }

  function formatClock(iso) {
    if (!iso) return "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleTimeString("ru-RU");
  }

  function encodePath(path) {
    return path.split("/").map(encodeURIComponent).join("/");
  }

  function fileUrl(path, download = false) {
    let url = `/files/${encodePath(path)}`;
    const params = new URLSearchParams();
    if (download) params.set("download", "1");
    if (token) params.set("token", token);
    const query = params.toString();
    if (query) url += `?${query}`;
    return url;
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (token) headers.set("X-Panel-Token", token);
    const method = (options.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      headers.set("X-Bunker-Panel", "1");
      if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    }
    const response = await fetch(path, {
      ...options,
      method,
      headers,
      cache: "no-store",
    });
    if (response.status === 401) {
      showTokenBox();
      throw new Error("Требуется токен доступа");
    }
    let data = {};
    try {
      data = await response.json();
    } catch (_) {
      data = {};
    }
    if (!response.ok || data.ok === false) {
      throw new Error(data.error || `HTTP ${response.status}`);
    }
    return data;
  }

  function kvRow(key, value, valueClass = "") {
    const row = el("div", "kv");
    row.append(el("span", "key", key));
    row.append(el("span", `value ${valueClass}`.trim(), value));
    return row;
  }

  function renderOverview(data) {
    state.overviewLoaded = true;

    // Environment and cores
    const envBox = els.environment;
    envBox.replaceChildren();
    envBox.append(kvRow("Python", `${data.python} · ${data.platform}`));
    const cores = data.cores || {};
    for (const [key, label] of [["xray", "Xray-core"], ["singbox", "sing-box"]]) {
      const core = cores[key] || {};
      const status = core.ready ? `готов · ${core.path}` : `не найден · ${core.path || "—"}`;
      envBox.append(kvRow(label, status, core.ready ? "ok-text" : "warn-text"));
    }
    const deps = data.dependencies || {};
    const missing = Object.entries(deps).filter(([, ok]) => !ok).map(([name]) => name);
    envBox.append(
      kvRow(
        "Python-зависимости",
        missing.length ? `не хватает: ${missing.join(", ")}` : "все установлены",
        missing.length ? "bad-text" : "ok-text",
      ),
    );

    // Quality and sources
    const qualityBox = els.quality;
    qualityBox.replaceChildren();
    const quality = data.quality || {};
    qualityBox.append(kvRow("Глубоко проверено нод", quality.verified_node_count ?? "—"));
    qualityBox.append(kvRow("Отчёт качества", formatDate(quality.generated_at)));
    const health = (data.source_health && data.source_health.summary) || {};
    if (Object.keys(health).length) {
      qualityBox.append(
        kvRow(
          "Источники",
          `ok ${health.ok ?? 0} · empty ${health.empty ?? 0} · error ${health.error ?? 0} (всего ${health.total ?? 0})`,
        ),
      );
    } else {
      qualityBox.append(kvRow("Источники", "нет данных", "muted"));
    }
    qualityBox.append(kvRow("Отчёт источников", formatDate(data.source_health && data.source_health.generated_at)));

    // Feeds
    const manifest = data.manifest || {};
    els.manifestMeta.textContent = manifest.generated_at
      ? `обновлён ${formatDate(manifest.generated_at)} · всего ${manifest.total ?? 0}`
      : "манифест ещё не создан";
    els.feeds.replaceChildren();
    const feeds = manifest.feeds || [];
    if (!feeds.length) {
      els.feeds.append(el("span", "muted", "Данных пока нет — запусти движок."));
    } else {
      for (const feed of feeds) {
        const item = el("div", "feed-item");
        item.append(el("span", "feed-name", feed.name));
        item.append(el("span", "feed-count", feed.count));
        els.feeds.append(item);
      }
    }

    // Files table
    const files = data.files || [];
    els.filesMeta.textContent = `${files.length} файлов`;
    els.filesBody.replaceChildren();
    if (!files.length) {
      const row = el("tr");
      const cell = el("td", "muted", "Файлы появятся после запуска движка.");
      cell.colSpan = 4;
      row.append(cell);
      els.filesBody.append(row);
    } else {
      for (const file of files) {
        const row = el("tr");
        row.append(el("td", "file-path", file.path));
        row.append(el("td", "", formatSize(file.size)));
        row.append(el("td", "", formatDate(file.mtime)));
        const actions = el("td", "file-actions");

        const previewBtn = el("button", "btn small secondary", "Открыть");
        previewBtn.type = "button";
        previewBtn.addEventListener("click", () => openPreview(file.path));
        actions.append(previewBtn);

        const downloadLink = el("a", "btn small ghost", "Скачать");
        downloadLink.href = fileUrl(file.path, true);
        downloadLink.setAttribute("download", file.path.split("/").pop());
        actions.append(downloadLink);

        const copyBtn = el("button", "btn small ghost", "URL");
        copyBtn.type = "button";
        copyBtn.title = "Скопировать локальную ссылку на файл";
        copyBtn.addEventListener("click", () => copyFileUrl(file.path));
        actions.append(copyBtn);

        row.append(actions);
        els.filesBody.append(row);
      }
    }

    // Timings
    const timings = data.timings || {};
    const stages = timings.stages || [];
    els.timings.replaceChildren();
    if (!stages.length) {
      els.timings.append(el("p", "muted", "Отчёт о таймингах появится после первого запуска."));
    } else {
      const summary = el(
        "p",
        "muted",
        `Статус: ${timings.status || "—"} · всего ${formatDuration(Number(timings.total_seconds || 0))} · ${formatDate(timings.generated_at)}`,
      );
      els.timings.append(summary);
      const list = el("div", "timings-list");
      const maxSeconds = Math.max(...stages.map((stage) => Number(stage.total_seconds) || 0), 0.001);
      for (const stage of stages) {
        const row = el("div", "timing-row");
        row.append(el("span", "timing-name", stage.name));
        row.append(el("span", "", `${Number(stage.total_seconds).toFixed(2)} с`));
        const countText = stage.count === null || stage.count === undefined ? "—" : `n=${stage.count}`;
        row.append(el("span", "timing-count muted", countText));
        const bar = el("div", "timing-bar");
        const fill = el("span");
        fill.style.width = `${Math.max(2, (Number(stage.total_seconds) / maxSeconds) * 100)}%`;
        bar.append(fill);
        row.append(bar);
        list.append(row);
      }
      els.timings.append(list);
    }
  }

  async function loadOverview() {
    try {
      const data = await api("/api/overview");
      renderOverview(data);
    } catch (error) {
      if (error.message !== "Требуется токен доступа") {
        setMessage(`Не удалось загрузить обзор: ${error.message}`, "error");
      }
    }
  }

  function statusMeta(job) {
    const labels = {
      idle: "Готов",
      running: job.kind === "cores" ? "Подготовка ядер" : "Выполняется",
      success: "Успех",
      failed: "Ошибка",
      stopped: "Остановлен",
    };
    const status = job.status || "idle";
    let label = labels[status] || status;
    if (status === "running" && job.stopping) label = "Остановка...";
    return { status, label };
  }

  function renderJob(job) {
    const { status, label } = statusMeta(job);
    state.status = status;
    state.kind = job.kind;

    els.statusBadge.textContent = label;
    els.statusBadge.className = `badge ${status}`;

    if (job.started_at) {
      const duration = formatDuration(Number(job.elapsed_seconds || 0));
      els.elapsed.textContent = job.running ? `⏱ ${duration}` : `последний: ${duration}`;
    } else {
      els.elapsed.textContent = "";
    }

    const running = Boolean(job.running);
    els.runBtn.disabled = running;
    els.coresBtn.disabled = running;
    els.stopBtn.disabled = !running;
    els.stopBtn.textContent = job.stopping ? "⏳ Остановка..." : "■ Остановить";

    // Last run card
    els.lastRun.replaceChildren();
    els.lastRun.append(kvRow("Статус", label, status === "failed" ? "bad-text" : status === "success" ? "ok-text" : ""));
    els.lastRun.append(kvRow("Задача", job.kind === "cores" ? "подготовка ядер" : job.kind === "pipeline" ? "движок (engine.main)" : "—"));
    els.lastRun.append(kvRow("Начало", formatDate(job.started_at)));
    els.lastRun.append(kvRow("Завершение", formatDate(job.finished_at)));
    els.lastRun.append(kvRow("Длительность", job.started_at ? formatDuration(Number(job.elapsed_seconds || 0)) : "—"));
    els.lastRun.append(kvRow("Код выхода", job.returncode === null || job.returncode === undefined ? "—" : job.returncode));

    // Logs
    if (job.reset) {
      els.log.replaceChildren();
      state.logEmpty = true;
      state.seq = 0;
    }
    appendLogs(job.logs || []);
    if (typeof job.log_seq === "number") {
      state.seq = Math.max(state.seq, job.log_seq);
    }
  }

  function classifyLine(text) {
    if (/(ERROR|Traceback|❌|Failed|Exception)/.test(text)) return "error";
    if (/(WARNING|⚠|warning)/.test(text)) return "warn";
    if (/(Stage timing|Downloading|Deep check progress)/.test(text)) return "stage";
    if (/(===|▶|✅|■|Pipeline timing)/.test(text)) return "banner";
    return "";
  }

  function appendLogs(entries) {
    if (!entries.length) return;
    if (state.logEmpty) {
      els.log.replaceChildren();
      state.logEmpty = false;
    }
    const fragment = document.createDocumentFragment();
    for (const entry of entries) {
      const line = el("span", `log-line ${classifyLine(entry.text || "")}`.trim());
      const clock = formatClock(entry.time);
      if (clock) line.append(el("span", "log-time", clock));
      line.append(document.createTextNode(entry.text ?? ""));
      fragment.append(line);
    }
    els.log.append(fragment);
    while (els.log.childElementCount > 2500) {
      els.log.removeChild(els.log.firstElementChild);
    }
    if (state.autoScroll) {
      els.log.scrollTop = els.log.scrollHeight;
    }
  }

  async function pollJob() {
    if (state.polling) return;
    state.polling = true;
    let previousStatus = state.status;
    let previousKind = state.kind;
    try {
      const job = await api(`/api/job?since=${state.seq}`);
      renderJob(job);
      if (previousStatus === "running" && job.status !== "running") {
        if (job.status === "success") {
          setMessage(
            job.kind === "cores" ? "Ядра Xray/sing-box готовы." : "Движок завершил работу успешно.",
            "ok",
            true,
          );
        } else if (job.status === "stopped") {
          setMessage("Задача остановлена.", "info", true);
        } else {
          setMessage(`Задача завершилась с ошибкой (код ${job.returncode ?? "?"}). Смотри журнал.`, "error");
        }
        setTimeout(loadOverview, 250);
      }
      state.finishedAt = job.finished_at;
      if (previousKind !== job.kind && job.status === "running") {
        clearMessage();
      }
    } catch (error) {
      if (error.message !== "Требуется токен доступа") {
        setMessage(`Нет связи с панелью: ${error.message}`, "error");
      }
    } finally {
      state.polling = false;
      setTimeout(pollJob, 900);
    }
  }

  async function startTask(path, label) {
    clearMessage();
    try {
      const response = await api(path, { method: "POST" });
      state.seq = 0;
      state.logEmpty = true;
      if (response.job) renderJob(response.job);
      setMessage(label, "ok", true);
      setTimeout(loadOverview, 600);
    } catch (error) {
      setMessage(`Не удалось запустить: ${error.message}`, "error");
    }
  }

  async function stopTask() {
    try {
      const response = await api("/api/stop", { method: "POST" });
      if (response.job) renderJob(response.job);
      setMessage("Останавливаю задачу...", "info");
    } catch (error) {
      setMessage(`Не удалось остановить: ${error.message}`, "error");
    }
  }

  async function copyFileUrl(path) {
    const url = new URL(fileUrl(path), location.origin).toString();
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(url);
        setMessage(`Скопировано: ${url}`, "ok", true);
      } else {
        window.prompt("Скопируй ссылку:", url);
      }
    } catch (_) {
      window.prompt("Скопируй ссылку:", url);
    }
  }

  async function openPreview(path) {
    try {
      const data = await api(`/api/file?path=${encodeURIComponent(path)}`);
      els.modalTitle.textContent = path;
      const meta = `${formatSize(data.size)}${data.truncated ? " · показано начало файла" : ""}`;
      els.modalMeta.textContent = meta;
      els.modalContent.textContent = data.content || "";
      els.modalDownload.href = fileUrl(path, true);
      els.modalDownload.setAttribute("download", path.split("/").pop());
      els.modal.classList.remove("hidden");
    } catch (error) {
      setMessage(`Не удалось открыть файл: ${error.message}`, "error");
    }
  }

  function closeModal() {
    els.modal.classList.add("hidden");
  }

  // Events
  els.runBtn.addEventListener("click", () =>
    startTask("/api/run", "Движок запущен в фоне. Журнал обновляется автоматически."),
  );
  els.coresBtn.addEventListener("click", () =>
    startTask("/api/prepare-cores", "Загрузка Xray-core и sing-box запущена."),
  );
  els.stopBtn.addEventListener("click", stopTask);
  els.refreshBtn.addEventListener("click", () => {
    clearMessage();
    loadOverview();
  });
  els.tokenSaveBtn.addEventListener("click", () => {
    token = els.tokenInput.value.trim();
    if (token) sessionStorage.setItem("bunkerPanelToken", token);
    else sessionStorage.removeItem("bunkerPanelToken");
    els.tokenBox.classList.add("hidden");
    clearMessage();
    loadOverview();
  });
  els.tokenInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") els.tokenSaveBtn.click();
  });
  els.clearLogBtn.addEventListener("click", () => {
    els.log.replaceChildren();
    state.logEmpty = true;
  });
  els.scrollBottomBtn.addEventListener("click", () => {
    state.autoScroll = true;
    els.log.scrollTop = els.log.scrollHeight;
  });
  els.log.addEventListener("scroll", () => {
    const distance = els.log.scrollHeight - els.log.scrollTop - els.log.clientHeight;
    state.autoScroll = distance < 60;
  });
  els.modalClose.addEventListener("click", closeModal);
  els.modal.addEventListener("click", (event) => {
    if (event.target === els.modal) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeModal();
  });

  if (!token) {
    // Keep the token box hidden unless the server actually asks for a token.
  }
  loadOverview();
  pollJob();
})();
