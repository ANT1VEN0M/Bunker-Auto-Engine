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
    progressCard: $("progressCard"),
    progressSubtitle: $("progressSubtitle"),
    progressPercent: $("progressPercent"),
    progressFill: $("progressFill"),
    stageSteps: $("stageSteps"),
    selectionChips: $("selectionChips"),
    metricTiles: $("metricTiles"),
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

  const STAGE_LABELS = {
    source_fetch_total: ["📡", "Сбор источников"],
    parsing: ["🧩", "Парсинг"],
    deduplication: ["🧹", "Дедупликация"],
    geo_database_init: ["🌍", "GeoIP база"],
    candidate_selection: ["🎯", "Отбор кандидатов"],
    precheck_wall: ["⚡", "Быстрая проверка"],
    deep_check_wall: ["🛡️", "Глубокая проверка"],
    subscription_generation: ["📦", "Генерация подписок"],
  };

  function stageMeta(name) {
    const known = STAGE_LABELS[name];
    if (known) return { icon: known[0], title: known[1] };
    return { icon: "▫", title: name };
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
        const meta = stageMeta(stage.name);
        const row = el("div", "timing-row");
        const nameBox = el("span", "timing-name");
        nameBox.append(el("span", "timing-icon", meta.icon));
        nameBox.append(el("span", "", meta.title));
        row.append(nameBox);
        row.append(el("span", "timing-time", `${Number(stage.total_seconds).toFixed(2)} с`));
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

  function renderProgress(progress) {
    if (!progress || !progress.applicable) {
      els.progressCard.classList.add("hidden");
      return;
    }
    els.progressCard.classList.remove("hidden");
    els.progressCard.classList.toggle("is-active", Boolean(progress.active));
    els.progressCard.classList.toggle("is-failed", Boolean(progress.failed));
    els.progressCard.classList.toggle("is-done", Boolean(progress.finished));

    const percent = Math.max(0, Math.min(100, Number(progress.percent || 0)));
    els.progressPercent.textContent = `${Math.round(percent)}%`;
    els.progressFill.style.width = `${percent}%`;

    const current = progress.current;
    if (progress.finished) {
      const total = progress.total_seconds ? ` · ${formatDuration(Number(progress.total_seconds))}` : "";
      els.progressSubtitle.textContent = `Прогон завершён${total}`;
    } else if (progress.failed) {
      els.progressSubtitle.textContent = current
        ? `${current.icon} ${current.title}: ${current.detail || "ошибка"}`
        : "Прогон завершился с ошибкой";
    } else if (progress.stopped) {
      els.progressSubtitle.textContent = "Прогон остановлен";
    } else if (current) {
      els.progressSubtitle.textContent = `${current.icon} ${current.title}${current.detail ? ` · ${current.detail}` : ""}`;
    } else {
      els.progressSubtitle.textContent = progress.active ? "Запуск…" : "Ожидание запуска";
    }

    els.stageSteps.replaceChildren();
    for (const step of progress.steps || []) {
      const card = el("div", `stage-step ${step.status}`);
      const head = el("div", "stage-head");
      head.append(el("span", "stage-icon", step.icon));
      head.append(el("span", "stage-title", step.title));
      const statusIcon =
        step.status === "done" ? "✓" : step.status === "active" ? "…" : step.status === "error" ? "✕" : "·";
      head.append(el("span", "stage-status", statusIcon));
      card.append(head);
      if (step.detail) card.append(el("div", "stage-detail", step.detail));
      if (step.elapsed !== null && step.elapsed !== undefined) {
        card.append(el("div", "stage-meta", `${Number(step.elapsed).toFixed(1)} с`));
      }
      if (step.status === "active" && typeof step.progress === "number") {
        const mini = el("div", "mini-track");
        const fill = el("span");
        fill.style.width = `${Math.max(3, step.progress * 100)}%`;
        mini.append(fill);
        card.append(mini);
      }
      els.stageSteps.append(card);
    }

    const selection = (progress.metrics && progress.metrics.selection) || {};
    els.selectionChips.replaceChildren();
    for (const [name, count] of Object.entries(selection)) {
      const chip = el("span", "chip");
      chip.append(el("span", "chip-name", name));
      chip.append(el("span", "chip-count", count));
      els.selectionChips.append(chip);
    }

    const m = progress.metrics || {};
    const tiles = [];
    const pushTile = (label, value, tone = "") => {
      if (value === undefined || value === null) return;
      tiles.push({ label, value, tone });
    };
    pushTile("Отобрано кандидатов", m.selected);
    pushTile("Живых после precheck", m.alive ?? m.precheck_alive);
    pushTile("TCP доступно", m.precheck_tcp);
    pushTile("UDP кандидаты", m.precheck_udp);
    pushTile("WL-хостинги", m.precheck_wl);
    if (m.deep_total !== undefined) {
      pushTile("Проверено глубоко", `${m.deep_checked ?? 0} / ${m.deep_total}`);
    }
    if (m.hy2_total) pushTile("Hysteria 2", `${m.hy2_verified ?? 0} / ${m.hy2_total}`);
    pushTile("Рабочих узлов", m.verified ?? m.deep_verified, "ok-text");
    els.metricTiles.replaceChildren();
    for (const tile of tiles) {
      const box = el("div", `metric-tile ${tile.tone}`.trim());
      box.append(el("span", "metric-label", tile.label));
      box.append(el("span", "metric-value", tile.value));
      els.metricTiles.append(box);
    }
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

    renderProgress(job.progress);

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

  const ENGINE_LOG_RE = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}),\d{3} \[(DEBUG|INFO|WARNING|ERROR|CRITICAL)\]\s?(.*)$/;

  function stripAnsi(text) {
    return String(text).replace(/\x1b\[[0-9;]*m/g, "");
  }

  function classifyLine(text) {
    if (/(ERROR|Traceback|❌|Failed|Exception)/.test(text)) return "error";
    if (/(WARNING|⚠|warning)/.test(text)) return "warn";
    if (/(Deep check progress|Precheck progress|Hy2 check progress|Selection breakdown)/.test(text)) return "progress";
    if (/(Stage timing|Downloading|Starting health|Starting DEEP|Testing \d+)/.test(text)) return "stage";
    if (/(===|▶|✅|■|PIPELINE FINISHED|DEEP VERIFICATION COMPLETE|Precheck completed|Selected \d+ balanced)/.test(text)) return "banner";
    return "";
  }

  function makeLogLine(entry) {
    const raw = stripAnsi(entry.text || "");
    const match = raw.match(ENGINE_LOG_RE);
    let level = "";
    let message = raw;
    if (match) {
      level = match[3];
      message = match[4];
    }
    let kind = classifyLine(message || raw);
    if (level === "ERROR" || level === "CRITICAL") kind = `${kind} error`.trim();
    if (level === "WARNING") kind = `${kind} warn`.trim();
    const line = el("div", `log-line ${kind}`.trim());
    const clock = formatClock(entry.time);
    if (clock) line.append(el("span", "log-time", clock));
    if (level) {
      const short = level === "INFO" ? "i" : level === "WARNING" ? "!" : level === "DEBUG" ? "·" : "×";
      const badge = el("span", `log-level ${level.toLowerCase()}`, short);
      badge.title = level;
      line.append(badge);
    } else {
      line.append(el("span", "log-level panel", "›"));
    }
    line.append(el("span", "log-msg", message || raw));
    return line;
  }

  function appendLogs(entries) {
    if (!entries.length) return;
    if (state.logEmpty) {
      els.log.replaceChildren();
      state.logEmpty = false;
    }
    const fragment = document.createDocumentFragment();
    for (const entry of entries) {
      fragment.append(makeLogLine(entry));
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
