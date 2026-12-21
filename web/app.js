(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const els = {
    statusBadge: $("statusBadge"),
    elapsed: $("elapsed"),
    lastUpdated: $("lastUpdated"),
    runBtn: $("runBtn"),
    stopBtn: $("stopBtn"),
    coresBtn: $("coresBtn"),
    refreshBtn: $("refreshBtn"),
    tokenBox: $("tokenBox"),
    tokenInput: $("tokenInput"),
    tokenSaveBtn: $("tokenSaveBtn"),
    message: $("message"),
    kpiStatus: $("kpiStatus"),
    kpiStatusSub: $("kpiStatusSub"),
    kpiNodes: $("kpiNodes"),
    kpiNodesSub: $("kpiNodesSub"),
    kpiFeeds: $("kpiFeeds"),
    kpiFeedsSub: $("kpiFeedsSub"),
    kpiSources: $("kpiSources"),
    kpiSourcesSub: $("kpiSourcesSub"),
    kpiTime: $("kpiTime"),
    kpiTimeSub: $("kpiTimeSub"),
    kpiProgress: $("kpiProgress"),
    kpiProgressSub: $("kpiProgressSub"),
    miniProgressSubtitle: $("miniProgressSubtitle"),
    miniProgressPercent: $("miniProgressPercent"),
    miniProgressFill: $("miniProgressFill"),
    miniProgressDetail: $("miniProgressDetail"),
    chartHistory: $("chartHistory"),
    chartHistoryMeta: $("chartHistoryMeta"),
    chartFeeds: $("chartFeeds"),
    chartFeedsMeta: $("chartFeedsMeta"),
    chartSources: $("chartSources"),
    chartSourcesMeta: $("chartSourcesMeta"),
    chartTimings: $("chartTimings"),
    chartTimingsMeta: $("chartTimingsMeta"),
    chartProtocols: $("chartProtocols"),
    chartProtocolsMeta: $("chartProtocolsMeta"),
    chartPrecheck: $("chartPrecheck"),
    chartPrecheckMeta: $("chartPrecheckMeta"),
    chartDeep: $("chartDeep"),
    chartDeepMeta: $("chartDeepMeta"),
    chartHy2: $("chartHy2"),
    chartHy2Meta: $("chartHy2Meta"),
    lastRun: $("lastRun"),
    environment: $("environment"),
    quality: $("quality"),
    log: $("log"),
    logEmpty: $("logEmpty"),
    logLines: $("logLines"),
    logMeta: $("logMeta"),
    scrollBottomBtn: $("scrollBottomBtn"),
    clearLogBtn: $("clearLogBtn"),
    filesBody: $("filesBody"),
    filesMeta: $("filesMeta"),
    filesEmpty: $("filesEmpty"),
    progressCard: $("progressCard"),
    progressSubtitle: $("progressSubtitle"),
    progressPercent: $("progressPercent"),
    progressFill: $("progressFill"),
    stageSteps: $("stageSteps"),
    selectionChips: $("selectionChips"),
    selectionEmpty: $("selectionEmpty"),
    metricTiles: $("metricTiles"),
    metricEmpty: $("metricEmpty"),
    modal: $("modal"),
    modalTitle: $("modalTitle"),
    modalMeta: $("modalMeta"),
    modalContent: $("modalContent"),
    modalDownload: $("modalDownload"),
    modalClose: $("modalClose"),
    themeToggleBtn: $("themeToggleBtn"),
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
    lastLogSeq: 0,
    logLines: 0,
    status: "idle",
    kind: null,
    job: { status: "idle", kind: null },
    overview: null,
    progress: null,
    autoScroll: true,
    overviewLoaded: false,
    overviewLoading: false,
    polling: false,
    pollTimer: null,
    activeTab: sessionStorage.getItem("bunkerPanelTab") || "overview",
    liveSamples: [],
    liveSampleSig: "",
    liveRunStartedAt: null,
  };

  const DEFAULT_STEPS = [
    { id: "scrape", title: "Сбор источников", icon: "📡", status: "pending" },
    { id: "parse", title: "Парсинг", icon: "🧩", status: "pending" },
    { id: "dedupe", title: "Дедупликация", icon: "🧹", status: "pending" },
    { id: "select", title: "Отбор кандидатов", icon: "🎯", status: "pending" },
    { id: "precheck", title: "Быстрая проверка", icon: "⚡", status: "pending" },
    { id: "deep", title: "Глубокая проверка", icon: "🛡️", status: "pending" },
    { id: "generate", title: "Генерация подписок", icon: "📦", status: "pending" },
  ];

  const SELECTION_ORDER = ["RU", "Hy2", "Reality", "Trojan", "TLS", "VMess", "Other"];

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

  // ---------------------------------------------------------------------
  // Small DOM helpers: update in place, never recreate unchanged nodes.
  // ---------------------------------------------------------------------
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setText(node, value) {
    const text = value === undefined || value === null ? "" : String(value);
    if (node.textContent !== text) node.textContent = text;
  }

  function setClassName(node, cls) {
    if (node.className !== cls) node.className = cls;
  }

  function setHidden(node, hidden) {
    node.classList.toggle("hidden", Boolean(hidden));
  }

  function setWidth(node, percent) {
    const value = `${Math.max(0, Math.min(100, Number(percent) || 0))}%`;
    if (node.style.width !== value) node.style.width = value;
  }

  const SVG_NS = "http://www.w3.org/2000/svg";

  function svgNode(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value !== undefined && value !== null) node.setAttribute(key, String(value));
      }
    }
    return node;
  }

  function setAttr(node, name, value) {
    const text = value === undefined || value === null ? "" : String(value);
    if (node.getAttribute(name) !== text) node.setAttribute(name, text);
  }

  function setSvgClass(node, cls) {
    if (node.getAttribute("class") !== cls) node.setAttribute("class", cls);
  }

  function reconcileList(container, items, keyFn, createFn, updateFn) {
    const map = container.__keyed || (container.__keyed = new Map());
    const desired = [];
    const seen = new Set();
    for (const item of items) {
      const key = String(keyFn(item));
      if (seen.has(key)) continue;
      seen.add(key);
      let entry = map.get(key);
      if (!entry) {
        entry = createFn(item);
        map.set(key, entry);
      }
      updateFn(entry, item);
      desired.push(entry.node);
    }
    for (const [key, entry] of Array.from(map)) {
      if (!seen.has(key)) {
        if (entry.node.parentNode === container) container.removeChild(entry.node);
        map.delete(key);
      }
    }
    for (let i = 0; i < desired.length; i++) {
      const current = container.children[i];
      if (current !== desired[i]) container.insertBefore(desired[i], current || null);
    }
    while (container.children.length > desired.length) {
      container.removeChild(container.lastElementChild);
    }
  }

  // ---------------------------------------------------------------------
  // Formatting
  // ---------------------------------------------------------------------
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

  function formatClock(value) {
    if (!value) return "";
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleTimeString("ru-RU");
  }

  function formatChartTime(value) {
    if (value === null || value === undefined) return "";
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleTimeString("ru-RU", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatHistoryTime(value) {
    if (!value) return "";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatCompact(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return "0";
    if (Math.abs(number) >= 1000000) return `${(number / 1000000).toFixed(1)}M`;
    if (Math.abs(number) >= 10000) return `${Math.round(number / 1000)}k`;
    if (Math.abs(number) >= 1000) return `${(number / 1000).toFixed(1)}k`;
    if (Math.abs(number) >= 10 || Number.isInteger(number)) return String(Math.round(number));
    return number.toFixed(1);
  }

  function niceMax(value) {
    const number = Number(value);
    if (!Number.isFinite(number) || number <= 0) return 1;
    const exponent = Math.floor(Math.log10(number));
    const base = Math.pow(10, exponent);
    const normalized = number / base;
    let step;
    if (normalized <= 1) step = 1;
    else if (normalized <= 2) step = 2;
    else if (normalized <= 5) step = 5;
    else step = 10;
    return step * base;
  }

  function stageMeta(name) {
    const known = STAGE_LABELS[name];
    if (known) return { icon: known[0], title: known[1] };
    return { icon: "▫", title: name };
  }

  function statusMeta(job) {
    const data = job || {};
    const labels = {
      idle: "Готов",
      running: data.kind === "cores" ? "Подготовка ядер" : "Выполняется",
      success: "Успех",
      failed: "Ошибка",
      stopped: "Остановлен",
    };
    const status = data.status || "idle";
    let label = labels[status] || status;
    if (status === "running" && data.stopping) label = "Остановка...";
    return { status, label };
  }

  // ---------------------------------------------------------------------
  // Charts (inline SVG, updated in place)
  // ---------------------------------------------------------------------
  function createLineChart(container, seriesDefs, options = {}) {
    const W = 400;
    const H = 180;
    const P = { l: 36, r: 12, t: 10, b: 24 };
    const plotW = W - P.l - P.r;
    const plotH = H - P.t - P.b;

    const legend = el("div", "chart-legend");
    const svg = svgNode("svg", {
      viewBox: `0 0 ${W} ${H}`,
      class: "chart-svg",
      role: "img",
    });
    const gridG = svgNode("g", { class: "svg-grid" });
    const yTicks = [];
    for (let i = 0; i <= 3; i++) {
      const y = P.t + (plotH * i) / 3;
      gridG.append(
        svgNode("line", { x1: P.l, x2: W - P.r, y1: y, y2: y, class: "grid-line" }),
      );
      const tick = svgNode("text", {
        x: P.l - 6,
        y: y + 3,
        class: "axis-text",
        "text-anchor": "end",
      });
      gridG.append(tick);
      yTicks.push(tick);
    }

    const linesG = svgNode("g", { class: "chart-lines" });
    const dotsG = svgNode("g", { class: "chart-dots" });
    const labelsG = svgNode("g", { class: "chart-labels" });
    const xLeft = svgNode("text", { x: P.l, y: H - 7, class: "axis-text" });
    const xRight = svgNode("text", {
      x: W - P.r,
      y: H - 7,
      class: "axis-text",
      "text-anchor": "end",
    });
    const emptyText = svgNode("text", {
      x: W / 2,
      y: H / 2,
      class: "chart-empty-text",
      "text-anchor": "middle",
    });
    emptyText.textContent = options.emptyText || "Нет данных";

    const series = seriesDefs.map((def) => {
      const item = el("span", "legend-item");
      const dot = el("span", `legend-dot dot-${def.id}`);
      const label = el("span", "", def.label);
      const value = el("span", "legend-value", "—");
      item.append(dot, label, value);
      legend.append(item);

      const area = def.area ? svgNode("path", { class: `series-area s-${def.id}` }) : null;
      const line = svgNode("path", { class: `series-line s-${def.id}` });
      if (area) linesG.append(area);
      linesG.append(line);
      const dotNode = svgNode("circle", {
        r: 3.2,
        class: `series-dot s-${def.id}`,
        visibility: "hidden",
      });
      dotsG.append(dotNode);
      return { def, area, line, dotNode, valueNode: value };
    });

    svg.append(gridG, linesG, dotsG, labelsG, xLeft, xRight, emptyText);
    container.replaceChildren(legend, svg);

    function update(samples, opts = {}) {
      const list = Array.isArray(samples) ? samples : [];
      if (!list.length) {
        for (const s of series) {
          setAttr(s.line, "d", "");
          if (s.area) setAttr(s.area, "d", "");
          setAttr(s.dotNode, "visibility", "hidden");
          setText(s.valueNode, "—");
        }
        for (const tick of yTicks) setText(tick, "");
        setText(xLeft, "");
        setText(xRight, "");
        setAttr(emptyText, "visibility", "visible");
        return;
      }
      setAttr(emptyText, "visibility", "hidden");

      let yMax = Number(opts.yMax) || 0;
      for (const s of series) {
        for (const sample of list) {
          const value = Number(s.def.getValue(sample)) || 0;
          if (value > yMax) yMax = value;
        }
      }
      yMax = niceMax(yMax || 1);
      for (let i = 0; i <= 3; i++) {
        const value = yMax * (1 - i / 3);
        setText(yTicks[i], formatCompact(value));
      }

      const count = list.length;
      const xAt = (index) =>
        count === 1 ? P.l + plotW / 2 : P.l + (plotW * index) / (count - 1);
      const yAt = (value) =>
        P.t + plotH * (1 - Math.max(0, Math.min(yMax, value)) / yMax);

      for (const s of series) {
        const points = [];
        let lastValue = 0;
        for (let i = 0; i < count; i++) {
          const value = Number(s.def.getValue(list[i])) || 0;
          lastValue = value;
          points.push([xAt(i), yAt(value)]);
        }
        const path = points
          .map((point, index) => `${index ? "L" : "M"}${point[0].toFixed(1)} ${point[1].toFixed(1)}`)
          .join(" ");
        setAttr(s.line, "d", path);
        if (s.area) {
          const baseY = (P.t + plotH).toFixed(1);
          const lastX = points[count - 1][0].toFixed(1);
          const firstX = points[0][0].toFixed(1);
          setAttr(s.area, "d", `${path} L${lastX} ${baseY} L${firstX} ${baseY} Z`);
        }
        const last = points[count - 1];
        setAttr(s.dotNode, "cx", last[0].toFixed(1));
        setAttr(s.dotNode, "cy", last[1].toFixed(1));
        setAttr(s.dotNode, "visibility", "visible");
        setText(s.valueNode, formatCompact(lastValue));
      }
      setText(xLeft, opts.xLabel ? opts.xLabel(list[0]) : "");
      setText(xRight, opts.xLabel ? opts.xLabel(list[count - 1]) : "");
    }

    update([]);
    return { update };
  }

  function createBarChart(container, options = {}) {
    const W = 400;
    const rowH = options.rowHeight || 23;
    const labelW = options.labelWidth || 112;
    const valueW = options.valueWidth || 58;

    const svg = svgNode("svg", { viewBox: `0 0 ${W} 80`, class: "chart-svg", role: "img" });
    const rowsG = svgNode("g", { class: "bar-rows" });
    const emptyText = svgNode("text", {
      x: W / 2,
      y: 40,
      class: "chart-empty-text",
      "text-anchor": "middle",
    });
    emptyText.textContent = options.emptyText || "Нет данных";
    svg.append(rowsG, emptyText);
    container.replaceChildren(svg);

    const map = new Map();

    function update(items) {
      const list = Array.isArray(items) ? items : [];
      const H = list.length ? list.length * rowH + 10 : 80;
      setAttr(svg, "viewBox", `0 0 ${W} ${H}`);
      setAttr(emptyText, "visibility", list.length ? "hidden" : "visible");
      setAttr(emptyText, "y", (H / 2).toFixed(1));

      const maxValue = Math.max(1, ...list.map((item) => Number(item.value) || 0));
      const barX = labelW + 6;
      const barMax = Math.max(20, W - barX - valueW - 4);
      const seen = new Set();
      const orderedKeys = [];

      list.forEach((item) => {
        const key = String(item.key);
        if (seen.has(key)) return;
        seen.add(key);
        orderedKeys.push(key);
        let entry = map.get(key);
        if (!entry) {
          const g = svgNode("g");
          const label = svgNode("text", {
            x: labelW,
            class: "bar-label",
            "text-anchor": "end",
          });
          const track = svgNode("rect", { x: barX, height: 11, rx: 5, class: "bar-track" });
          const fill = svgNode("rect", { x: barX, height: 11, rx: 5, class: "bar-fill" });
          const value = svgNode("text", {
            x: W - 2,
            class: "bar-value",
            "text-anchor": "end",
          });
          g.append(label, track, fill, value);
          rowsG.append(g);
          entry = { g, label, track, fill, value };
          map.set(key, entry);
        }
        const index = orderedKeys.length - 1;
        const y = index * rowH + 4;
        setAttr(entry.g, "transform", `translate(0 ${y})`);
        setAttr(entry.label, "y", 12);
        setAttr(entry.track, "y", 1);
        setAttr(entry.track, "width", barMax);
        setAttr(entry.fill, "y", 1);
        const width = Math.max(2, ((Number(item.value) || 0) / maxValue) * barMax);
        setAttr(entry.fill, "width", width.toFixed(1));
        setAttr(entry.value, "y", 12);
        setText(entry.label, item.label);
        setText(
          entry.value,
          options.formatValue ? options.formatValue(item.value, item) : formatCompact(item.value),
        );
      });

      for (const [key, entry] of Array.from(map)) {
        if (!seen.has(key)) {
          entry.g.remove();
          map.delete(key);
        }
      }
      for (let i = 0; i < orderedKeys.length; i++) {
        const node = map.get(orderedKeys[i]).g;
        const current = rowsG.children[i];
        if (current !== node) rowsG.insertBefore(node, current || null);
      }
    }

    update([]);
    return { update };
  }

  function createDonutChart(container) {
    const W = 220;
    const H = 190;
    const cx = 110;
    const cy = 95;
    const r = 64;
    const strokeWidth = 20;

    const svg = svgNode("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart-svg", role: "img" });
    const track = svgNode("circle", {
      cx,
      cy,
      r,
      class: "donut-track",
      "stroke-width": strokeWidth,
      fill: "none",
    });
    const defs = [
      { key: "ok", cls: "donut-ok", label: "ok" },
      { key: "empty", cls: "donut-empty", label: "empty" },
      { key: "error", cls: "donut-error", label: "error" },
    ];
    const segments = defs.map((def) => {
      const circle = svgNode("circle", {
        cx,
        cy,
        r,
        fill: "none",
        "stroke-width": strokeWidth,
        pathLength: 100,
        class: `donut-seg ${def.cls}`,
        transform: `rotate(-90 ${cx} ${cy})`,
        "stroke-dasharray": "0 100",
        "stroke-dashoffset": "0",
        visibility: "hidden",
      });
      return { ...def, circle };
    });
    const valueText = svgNode("text", {
      x: cx,
      y: cy + 2,
      class: "donut-value",
      "text-anchor": "middle",
    });
    const labelText = svgNode("text", {
      x: cx,
      y: cy + 18,
      class: "donut-label",
      "text-anchor": "middle",
    });
    labelText.textContent = "источников";
    svg.append(track, ...segments.map((seg) => seg.circle), valueText, labelText);

    const legend = el("div", "donut-legend");
    const legendItems = {};
    for (const [key, label] of [
      ["ok", "ok"],
      ["empty", "empty"],
      ["error", "error"],
    ]) {
      const row = el("div", "donut-legend-item");
      const dot = el("span", `legend-dot dot-${key}`);
      const name = el("span", "donut-legend-name", label);
      const value = el("span", "donut-legend-value", "—");
      row.append(dot, name, value);
      legend.append(row);
      legendItems[key] = value;
    }
    container.replaceChildren(svg, legend);

    function update(summary) {
      const data = summary || {};
      const ok = Math.max(0, Number(data.ok) || 0);
      const empty = Math.max(0, Number(data.empty) || 0);
      const error = Math.max(0, Number(data.error) || 0);
      const total = Number(data.total) || ok + empty + error;
      setText(valueText, total ? String(total) : "—");
      const parts = { ok, empty, error };
      const denom = ok + empty + error || 1;
      let offset = 0;
      for (const seg of segments) {
        const value = parts[seg.key] || 0;
        const pct = (value / denom) * 100;
        setAttr(seg.circle, "stroke-dasharray", `${pct.toFixed(2)} ${(100 - pct).toFixed(2)}`);
        setAttr(seg.circle, "stroke-dashoffset", (-offset).toFixed(2));
        setAttr(seg.circle, "visibility", pct > 0 ? "visible" : "hidden");
        offset += pct;
        setText(legendItems[seg.key], total ? `${value} · ${Math.round(pct)}%` : String(value));
      }
    }

    update({});
    return { update };
  }

  const charts = {
    history: createLineChart(
      els.chartHistory,
      [
        { id: "total", label: "Всего", area: true, getValue: (entry) => entry.total },
        {
          id: "gold",
          label: "gold",
          getValue: (entry) => (entry.counts && entry.counts.gold) || 0,
        },
        {
          id: "mix",
          label: "mix",
          getValue: (entry) => (entry.counts && entry.counts.mix) || 0,
        },
      ],
      { emptyText: "История появится после первого прогона" },
    ),
    feeds: createBarChart(els.chartFeeds, {
      labelWidth: 108,
      valueWidth: 44,
      formatValue: (value) => String(value),
      emptyText: "Манифест ещё не создан",
    }),
    sources: createDonutChart(els.chartSources),
    timings: createBarChart(els.chartTimings, {
      labelWidth: 150,
      valueWidth: 72,
      formatValue: (value) => `${Number(value).toFixed(2)} с`,
      emptyText: "Тайминги появятся после первого запуска",
    }),
    protocols: createBarChart(els.chartProtocols, {
      labelWidth: 90,
      valueWidth: 44,
      formatValue: (value) => String(value),
      emptyText: "Нет данных отбора",
    }),
    precheck: createLineChart(
      els.chartPrecheck,
      [
        { id: "checked", label: "Проверено", getValue: (sample) => sample.precheck_checked },
        { id: "alive", label: "Живых", getValue: (sample) => sample.precheck_alive },
      ],
      { emptyText: "Запусти движок — график появится здесь" },
    ),
    deep: createLineChart(
      els.chartDeep,
      [
        { id: "checked", label: "Проверено", getValue: (sample) => sample.deep_checked },
        { id: "verified", label: "Рабочих", getValue: (sample) => sample.deep_verified },
      ],
      { emptyText: "Запусти движок — график появится здесь" },
    ),
    hy2: createLineChart(
      els.chartHy2,
      [
        { id: "checked", label: "Проверено", getValue: (sample) => sample.hy2_checked },
        { id: "verified", label: "Рабочих", getValue: (sample) => sample.hy2_verified },
      ],
      { emptyText: "Запусти движок — график появится здесь" },
    ),
  };

  // ---------------------------------------------------------------------
  // Tabs
  // ---------------------------------------------------------------------
  function activateTab(name, persist = true) {
    const target = document.querySelector(`.tab[data-tab="${name}"]`);
    if (!target) return;
    state.activeTab = name;
    for (const button of document.querySelectorAll(".tab")) {
      const active = button.dataset.tab === name;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (const panel of document.querySelectorAll(".tab-panel")) {
      panel.classList.toggle("active", panel.id === `tab-${name}`);
    }
    if (persist) sessionStorage.setItem("bunkerPanelTab", name);
    if (name === "log" && state.autoScroll) scrollLogToBottom();
  }

  // ---------------------------------------------------------------------
  // Messaging / API
  // ---------------------------------------------------------------------
  function showTokenBox() {
    els.tokenBox.classList.remove("hidden");
  }

  function setMessage(text, type = "info", autoHide = false) {
    const node = els.message;
    if (node.textContent !== text || node.className !== `message ${type}`) {
      node.textContent = text;
      node.className = `message ${type}`;
    }
    node.classList.remove("hidden");
    if (autoHide) {
      clearTimeout(setMessage._timer);
      setMessage._timer = setTimeout(() => node.classList.add("hidden"), 6000);
    }
  }

  function clearMessage() {
    els.message.classList.add("hidden");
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

  // ---------------------------------------------------------------------
  // Key/value cards
  // ---------------------------------------------------------------------
  function renderKvList(container, rows) {
    reconcileList(
      container,
      rows,
      (row) => row.key,
      () => {
        const node = el("div", "kv");
        const keyNode = el("span", "key");
        const valueNode = el("span", "value");
        node.append(keyNode, valueNode);
        return { node, keyNode, valueNode };
      },
      (entry, row) => {
        setText(entry.keyNode, row.label);
        setText(entry.valueNode, row.value === undefined || row.value === null ? "—" : row.value);
        setClassName(entry.valueNode, `value${row.tone ? ` ${row.tone}` : ""}`);
      },
    );
  }

  function renderLastRun(job) {
    const data = job || {};
    const meta = statusMeta(data);
    const tone =
      meta.status === "failed" ? "bad-text" : meta.status === "success" ? "ok-text" : "";
    const rows = [
      { key: "status", label: "Статус", value: meta.label, tone },
      {
        key: "kind",
        label: "Задача",
        value:
          data.kind === "cores"
            ? "подготовка ядер"
            : data.kind === "pipeline"
              ? "движок (engine.main)"
              : "—",
      },
      { key: "started", label: "Начало", value: formatDate(data.started_at) },
      { key: "finished", label: "Завершение", value: formatDate(data.finished_at) },
      {
        key: "elapsed",
        label: "Длительность",
        value: data.started_at ? formatDuration(Number(data.elapsed_seconds || 0)) : "—",
      },
      {
        key: "code",
        label: "Код выхода",
        value:
          data.returncode === null || data.returncode === undefined ? "—" : data.returncode,
      },
    ];
    renderKvList(els.lastRun, rows);
  }

  // ---------------------------------------------------------------------
  // KPI + overview
  // ---------------------------------------------------------------------
  function renderKpis() {
    const data = state.overview || {};
    const quality = data.quality || {};
    const manifest = data.manifest || {};
    const health = (data.source_health && data.source_health.summary) || {};
    const timings = data.timings || {};
    const job = state.job || {};
    const meta = statusMeta(job);

    setText(els.kpiStatus, meta.label);
    setClassName(
      els.kpiStatus,
      `kpi-value${meta.status === "failed" ? " bad-text" : meta.status === "success" ? " ok-text" : ""}`,
    );
    setText(
      els.kpiStatusSub,
      job.kind === "cores" ? "подготовка ядер" : job.kind === "pipeline" ? "движок" : "нет запусков",
    );

    const verified = quality.verified_node_count;
    setText(els.kpiNodes, verified === undefined || verified === null ? "—" : verified);
    setText(
      els.kpiNodesSub,
      quality.generated_at ? `отчёт ${formatDate(quality.generated_at)}` : "нет отчёта",
    );

    setText(els.kpiFeeds, manifest.total === undefined || manifest.total === null ? "—" : manifest.total);
    setText(
      els.kpiFeedsSub,
      manifest.generated_at ? `обновлён ${formatDate(manifest.generated_at)}` : "манифест не создан",
    );

    const healthTotal =
      health.total !== undefined && health.total !== null
        ? Number(health.total) || 0
        : (Number(health.ok) || 0) + (Number(health.empty) || 0) + (Number(health.error) || 0);
    setText(els.kpiSources, healthTotal ? `${health.ok ?? 0} / ${healthTotal}` : "—");
    setText(
      els.kpiSourcesSub,
      healthTotal
        ? `empty ${health.empty ?? 0} · error ${health.error ?? 0}`
        : "нет данных",
    );

    setText(
      els.kpiTime,
      timings.total_seconds === undefined || timings.total_seconds === null
        ? "—"
        : formatDuration(Number(timings.total_seconds)),
    );
    setText(
      els.kpiTimeSub,
      timings.generated_at ? formatDate(timings.generated_at) : "нет таймингов",
    );

    const progress = state.progress;
    const percent =
      progress && progress.applicable
        ? Math.max(0, Math.min(100, Number(progress.percent) || 0))
        : 0;
    setText(els.kpiProgress, `${Math.round(percent)}%`);
    let progressSub = "ожидание";
    if (progress && progress.applicable) {
      if (progress.finished) progressSub = "завершён";
      else if (progress.failed) progressSub = "ошибка";
      else if (progress.stopped) progressSub = "остановлен";
      else if (progress.active) {
        progressSub = progress.current ? progress.current.title : "выполняется";
      }
    }
    setText(els.kpiProgressSub, progressSub);
  }

  function renderFiles(files) {
    setText(els.filesMeta, `${files.length} файлов`);
    setHidden(els.filesEmpty, files.length > 0);
    reconcileList(
      els.filesBody,
      files,
      (file) => file.path,
      (file) => {
        const row = el("tr");
        const pathCell = el("td", "file-path");
        const sizeCell = el("td");
        const mtimeCell = el("td");
        const actions = el("td", "file-actions");

        const openBtn = el("button", "btn small secondary", "Открыть");
        openBtn.type = "button";
        openBtn.addEventListener("click", () => openPreview(file.path));

        const downloadLink = el("a", "btn small ghost", "Скачать");

        const copyBtn = el("button", "btn small ghost", "URL");
        copyBtn.type = "button";
        copyBtn.title = "Скопировать локальную ссылку на файл";
        copyBtn.addEventListener("click", () => copyFileUrl(file.path));

        actions.append(openBtn, downloadLink, copyBtn);
        row.append(pathCell, sizeCell, mtimeCell, actions);
        return { node: row, pathCell, sizeCell, mtimeCell, downloadLink };
      },
      (entry, file) => {
        setText(entry.pathCell, file.path);
        setText(entry.sizeCell, formatSize(file.size));
        setText(entry.mtimeCell, formatDate(file.mtime));
        const href = fileUrl(file.path, true);
        if (entry.downloadLink.getAttribute("href") !== href) {
          entry.downloadLink.setAttribute("href", href);
        }
        const filename = file.path.split("/").pop();
        if (entry.downloadLink.getAttribute("download") !== filename) {
          entry.downloadLink.setAttribute("download", filename);
        }
      },
    );
  }

  function renderOverview(data) {
    state.overview = data;
    state.overviewLoaded = true;
    setText(els.lastUpdated, `обновлено ${formatClock(data.generated_at)}`);

    const manifest = data.manifest || {};
    const feeds = manifest.feeds || [];
    const history = (data.history && data.history.entries) || [];
    const timings = data.timings || {};
    const stages = timings.stages || [];
    const quality = data.quality || {};
    const health = (data.source_health && data.source_health.summary) || {};

    charts.history.update(history, {
      xLabel: (entry) => formatHistoryTime(entry.generated_at),
    });
    if (history.length) {
      const last = history[history.length - 1];
      setText(
        els.chartHistoryMeta,
        `${history.length} запусков · последний ${formatHistoryTime(last.generated_at)} · всего ${last.total}`,
      );
    } else {
      setText(els.chartHistoryMeta, "нет истории");
    }

    charts.feeds.update(
      feeds.map((feed) => ({ key: feed.name, label: feed.name, value: feed.count })),
    );
    setText(
      els.chartFeedsMeta,
      manifest.generated_at
        ? `${feeds.length} фидов · всего ${manifest.total ?? 0}`
        : "манифест ещё не создан",
    );

    charts.sources.update(health);
    setText(
      els.chartSourcesMeta,
      data.source_health && data.source_health.generated_at
        ? `отчёт ${formatDate(data.source_health.generated_at)}`
        : "нет данных",
    );

    charts.timings.update(
      stages.map((stage) => {
        const meta = stageMeta(stage.name);
        return {
          key: stage.name,
          label: `${meta.icon} ${meta.title}`,
          value: Number(stage.total_seconds) || 0,
        };
      }),
    );
    setText(
      els.chartTimingsMeta,
      stages.length
        ? `${timings.status || "—"} · всего ${formatDuration(Number(timings.total_seconds || 0))}`
        : "нет таймингов",
    );

    renderLastRun(state.job);

    const qualityRows = [
      {
        key: "verified",
        label: "Глубоко проверено нод",
        value: quality.verified_node_count ?? "—",
        tone: "ok-text",
      },
      {
        key: "generated",
        label: "Отчёт качества",
        value: formatDate(quality.generated_at),
      },
    ];
    const healthKeys = Object.keys(health);
    if (healthKeys.length) {
      qualityRows.push({
        key: "sources",
        label: "Источники",
        value: `ok ${health.ok ?? 0} · empty ${health.empty ?? 0} · error ${health.error ?? 0} (всего ${health.total ?? 0})`,
      });
    } else {
      qualityRows.push({ key: "sources", label: "Источники", value: "нет данных", tone: "muted" });
    }
    qualityRows.push({
      key: "sources_at",
      label: "Отчёт источников",
      value: formatDate(data.source_health && data.source_health.generated_at),
    });
    renderKvList(els.quality, qualityRows);

    const cores = data.cores || {};
    const envRows = [
      { key: "python", label: "Python", value: `${data.python} · ${data.platform}` },
    ];
    for (const [key, label] of [
      ["xray", "Xray-core"],
      ["singbox", "sing-box"],
    ]) {
      const core = cores[key] || {};
      envRows.push({
        key,
        label,
        value: core.ready ? `готов · ${core.path}` : `не найден · ${core.path || "—"}`,
        tone: core.ready ? "ok-text" : "warn-text",
      });
    }
    const deps = data.dependencies || {};
    const missing = Object.entries(deps)
      .filter(([, ok]) => !ok)
      .map(([name]) => name);
    envRows.push({
      key: "deps",
      label: "Python-зависимости",
      value: missing.length ? `не хватает: ${missing.join(", ")}` : "все установлены",
      tone: missing.length ? "bad-text" : "ok-text",
    });
    renderKvList(els.environment, envRows);

    renderFiles(data.files || []);
    renderKpis();
  }

  async function loadOverview() {
    if (state.overviewLoading) return;
    state.overviewLoading = true;
    try {
      const data = await api("/api/overview");
      renderOverview(data);
    } catch (error) {
      if (error.message !== "Требуется токен доступа") {
        setMessage(`Не удалось загрузить обзор: ${error.message}`, "error");
      }
    } finally {
      state.overviewLoading = false;
    }
  }

  // ---------------------------------------------------------------------
  // Progress, stages, metrics
  // ---------------------------------------------------------------------
  function renderProgress(progress) {
    state.progress = progress || null;
    const applicable = Boolean(progress && progress.applicable);
    const percent = applicable
      ? Math.max(0, Math.min(100, Number(progress.percent) || 0))
      : 0;
    const percentText = `${Math.round(percent)}%`;

    setText(els.progressPercent, percentText);
    setWidth(els.progressFill, percent);
    setText(els.miniProgressPercent, percentText);
    setWidth(els.miniProgressFill, percent);

    const current = applicable ? progress.current : null;
    let subtitle = "Этапы текущего прогона";
    let miniSubtitle = "Ожидание запуска";
    let miniDetail = "Нажми «Запустить движок», чтобы начать проверку и отбор.";
    let cardClass = "card progress-card";

    if (applicable) {
      cardClass += progress.active ? " is-active" : progress.failed ? " is-failed" : progress.finished ? " is-done" : "";
      if (progress.finished) {
        const total = progress.total_seconds
          ? ` · ${formatDuration(Number(progress.total_seconds))}`
          : "";
        subtitle = `Прогон завершён${total}`;
        miniSubtitle = "Прогон завершён";
        miniDetail = total ? `Длительность${total}` : "Все этапы завершены.";
      } else if (progress.failed) {
        const detail = current ? `${current.icon} ${current.title}: ${current.detail || "ошибка"}` : "Прогон завершился с ошибкой";
        subtitle = detail;
        miniSubtitle = "Прогон завершился с ошибкой";
        miniDetail = detail;
      } else if (progress.stopped) {
        subtitle = "Прогон остановлен";
        miniSubtitle = "Прогон остановлен";
        miniDetail = "Задачу остановил пользователь.";
      } else if (current) {
        const line = `${current.icon} ${current.title}${current.detail ? ` · ${current.detail}` : ""}`;
        subtitle = line;
        miniSubtitle = `${current.icon} ${current.title}`;
        miniDetail = current.detail || "Выполняется…";
      } else if (progress.active) {
        subtitle = "Запуск…";
        miniSubtitle = "Запуск…";
        miniDetail = "Движок стартует…";
      }
    }
    setText(els.progressSubtitle, subtitle);
    setText(els.miniProgressSubtitle, miniSubtitle);
    setText(els.miniProgressDetail, miniDetail);
    setClassName(els.progressCard, cardClass);

    const steps = applicable && progress.steps && progress.steps.length
      ? progress.steps
      : DEFAULT_STEPS;
    reconcileList(
      els.stageSteps,
      steps,
      (step) => step.id,
      () => {
        const card = el("div", "stage-step pending");
        const head = el("div", "stage-head");
        const icon = el("span", "stage-icon");
        const title = el("span", "stage-title");
        const statusIcon = el("span", "stage-status", "·");
        head.append(icon, title, statusIcon);
        const detail = el("div", "stage-detail");
        const meta = el("div", "stage-meta");
        const mini = el("div", "mini-track");
        const miniFill = el("span");
        mini.append(miniFill);
        card.append(head, detail, meta, mini);
        return { node: card, icon, title, statusIcon, detail, meta, mini, miniFill };
      },
      (entry, step) => {
        const status = step.status || "pending";
        setClassName(entry.node, `stage-step ${status}`);
        setText(entry.icon, step.icon || "▫");
        setText(entry.title, step.title || step.id);
        const symbol =
          status === "done" ? "✓" : status === "active" ? "…" : status === "error" ? "✕" : "·";
        setText(entry.statusIcon, symbol);
        const hasDetail = Boolean(step.detail);
        setText(entry.detail, step.detail || "");
        setHidden(entry.detail, !hasDetail);
        const hasElapsed = step.elapsed !== null && step.elapsed !== undefined;
        setText(entry.meta, hasElapsed ? `${Number(step.elapsed).toFixed(1)} с` : "");
        setHidden(entry.meta, !hasElapsed);
        const hasMini = status === "active" && typeof step.progress === "number";
        setHidden(entry.mini, !hasMini);
        if (hasMini) setWidth(entry.miniFill, Math.max(3, step.progress * 100));
      },
    );

    const metrics = (applicable && progress.metrics) || {};
    const selection = metrics.selection || {};
    const selectionNames = Object.keys(selection).sort((a, b) => {
      const ai = SELECTION_ORDER.indexOf(a);
      const bi = SELECTION_ORDER.indexOf(b);
      if (ai === -1 && bi === -1) return a.localeCompare(b);
      if (ai === -1) return 1;
      if (bi === -1) return -1;
      return ai - bi;
    });
    setHidden(els.selectionChips, selectionNames.length === 0);
    setHidden(els.selectionEmpty, selectionNames.length > 0);
    reconcileList(
      els.selectionChips,
      selectionNames.map((name) => ({ name, count: selection[name] })),
      (item) => item.name,
      () => {
        const chip = el("span", "chip");
        const nameNode = el("span", "chip-name");
        const countNode = el("span", "chip-count");
        chip.append(nameNode, countNode);
        return { node: chip, nameNode, countNode };
      },
      (entry, item) => {
        setText(entry.nameNode, item.name);
        setText(entry.countNode, item.count);
      },
    );

    const tiles = [];
    const addTile = (key, label, value, tone = "") => {
      if (value === undefined || value === null || value === "") return;
      tiles.push({ key, label, value: String(value), tone });
    };
    addTile("raw_configs", "Сырых конфигов", metrics.raw_configs);
    addTile("parsed", "Валидных конфигов", metrics.parsed);
    addTile("unique", "Уникальных серверов", metrics.unique);
    addTile("selected", "Отобрано кандидатов", metrics.selected);
    if (metrics.precheck_total !== undefined && metrics.precheck_total !== null) {
      addTile(
        "precheck_progress",
        "Precheck проверено",
        `${metrics.precheck_checked ?? 0} / ${metrics.precheck_total}`,
      );
    }
    addTile("precheck_alive", "Живых после precheck", metrics.precheck_alive);
    addTile("precheck_tcp", "TCP доступно", metrics.precheck_tcp);
    addTile("precheck_udp", "UDP кандидаты", metrics.precheck_udp);
    addTile("precheck_wl", "WL-хостинги", metrics.precheck_wl);
    addTile("alive", "Живых к глубокой проверке", metrics.alive);
    addTile("other_total", "Xray-кандидатов", metrics.other_total);
    if (metrics.hy2_total !== undefined && metrics.hy2_total !== null) {
      addTile(
        "hy2",
        "Hysteria 2",
        `${metrics.hy2_verified ?? 0} / ${metrics.hy2_total}`,
      );
    }
    if (metrics.hy2_checked !== undefined && metrics.hy2_checked !== null) {
      addTile(
        "hy2_checked",
        "Проверено Hysteria 2",
        `${metrics.hy2_checked} / ${metrics.hy2_total ?? "—"}`,
      );
    }
    if (metrics.deep_total !== undefined && metrics.deep_total !== null) {
      const checkedTotal = (Number(metrics.hy2_checked) || 0) + (Number(metrics.deep_checked) || 0);
      addTile("deep_progress", "Глубокая проверка", `${checkedTotal} / ${metrics.deep_total}`);
    }
    if (metrics.deep_checked !== undefined && metrics.deep_checked !== null) {
      addTile(
        "deep_checked",
        "Проверено Xray",
        metrics.other_total !== undefined && metrics.other_total !== null
          ? `${metrics.deep_checked} / ${metrics.other_total}`
          : metrics.deep_checked,
      );
    }
    addTile("deep_verified", "Рабочих Xray", metrics.deep_verified);
    addTile(
      "verified",
      "Рабочих узлов всего",
      metrics.verified ?? metrics.deep_verified,
      "ok-text",
    );

    setHidden(els.metricTiles, tiles.length === 0);
    setHidden(els.metricEmpty, tiles.length > 0);
    reconcileList(
      els.metricTiles,
      tiles,
      (tile) => tile.key,
      () => {
        const box = el("div", "metric-tile");
        const label = el("span", "metric-label");
        const value = el("span", "metric-value");
        box.append(label, value);
        return { node: box, label, value };
      },
      (entry, tile) => {
        setClassName(entry.node, `metric-tile${tile.tone ? ` ${tile.tone}` : ""}`);
        setText(entry.label, tile.label);
        setText(entry.value, tile.value);
      },
    );

    charts.protocols.update(
      selectionNames.map((name) => ({ key: name, label: name, value: selection[name] })),
    );
    const selectionSum = selectionNames.reduce(
      (sum, name) => sum + (Number(selection[name]) || 0),
      0,
    );
    setText(
      els.chartProtocolsMeta,
      selectionNames.length ? `всего отобрано ${selectionSum}` : "нет данных",
    );

    renderKpis();
  }

  // ---------------------------------------------------------------------
  // Live charts
  // ---------------------------------------------------------------------
  function buildLiveSample(progress) {
    const metrics = (progress && progress.metrics) || {};
    const num = (value) => {
      const number = Number(value);
      return Number.isFinite(number) ? number : 0;
    };
    return {
      t: Date.now(),
      percent: num(progress && progress.percent),
      precheck_checked: num(metrics.precheck_checked),
      precheck_total: num(metrics.precheck_total),
      precheck_alive: num(metrics.precheck_alive),
      deep_checked: num(metrics.hy2_checked) + num(metrics.deep_checked),
      deep_verified: num(metrics.hy2_verified) + num(metrics.deep_verified),
      deep_total: num(metrics.deep_total),
      hy2_checked: num(metrics.hy2_checked),
      hy2_verified: num(metrics.hy2_verified),
      hy2_total: num(metrics.hy2_total),
    };
  }

  function renderLiveCharts(progress) {
    const samples = state.liveSamples;
    const last = samples.length ? samples[samples.length - 1] : null;
    const xLabel = (sample) => formatChartTime(sample.t);
    charts.precheck.update(samples, {
      yMax: last ? last.precheck_total : 0,
      xLabel,
    });
    charts.deep.update(samples, {
      yMax: last ? last.deep_total : 0,
      xLabel,
    });
    charts.hy2.update(samples, {
      yMax: last ? last.hy2_total : 0,
      xLabel,
    });
    setText(
      els.chartPrecheckMeta,
      last
        ? `${last.precheck_checked} / ${last.precheck_total || "—"} · живых ${last.precheck_alive}`
        : "нет данных",
    );
    setText(
      els.chartDeepMeta,
      last
        ? `${last.deep_checked} / ${last.deep_total || "—"} · рабочих ${last.deep_verified}`
        : "нет данных",
    );
    setText(
      els.chartHy2Meta,
      last
        ? `${last.hy2_checked} / ${last.hy2_total || "—"} · рабочих ${last.hy2_verified}`
        : "нет данных",
    );
  }

  function updateLiveSamples(job, progress) {
    if (job.reset) {
      state.liveSamples = [];
      state.liveSampleSig = "";
      state.liveRunStartedAt = null;
    }
    const applicable = Boolean(progress && progress.applicable);
    if (job.kind === "pipeline" && applicable) {
      const started = progress.started_at || job.started_at || "";
      if (state.liveRunStartedAt !== started) {
        state.liveRunStartedAt = started;
        state.liveSamples = [];
        state.liveSampleSig = "";
      }
      const sample = buildLiveSample(progress);
      const sig = JSON.stringify([
        sample.percent,
        sample.precheck_checked,
        sample.precheck_total,
        sample.precheck_alive,
        sample.deep_checked,
        sample.deep_verified,
        sample.deep_total,
        sample.hy2_checked,
        sample.hy2_verified,
        sample.hy2_total,
      ]);
      if (sig !== state.liveSampleSig) {
        state.liveSampleSig = sig;
        state.liveSamples.push(sample);
        if (state.liveSamples.length > 180) {
          state.liveSamples.splice(0, state.liveSamples.length - 180);
        }
      }
    } else if (!job.kind) {
      state.liveSamples = [];
      state.liveSampleSig = "";
      state.liveRunStartedAt = null;
    }
    renderLiveCharts(progress);
  }

  // ---------------------------------------------------------------------
  // Logs (separate tab, appended incrementally)
  // ---------------------------------------------------------------------
  const ENGINE_LOG_RE =
    /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}),\d{3} \[(DEBUG|INFO|WARNING|ERROR|CRITICAL)\]\s?(.*)$/;

  function stripAnsi(text) {
    return String(text).replace(/\x1b\[[0-9;]*m/g, "");
  }

  function classifyLine(text) {
    if (/(ERROR|Traceback|❌|Failed|Exception)/.test(text)) return "error";
    if (/(WARNING|⚠|warning)/.test(text)) return "warn";
    if (/(Deep check progress|Precheck progress|Hy2 check progress|Selection breakdown)/.test(text)) {
      return "progress";
    }
    if (/(Stage timing|Downloading|Starting health|Starting DEEP|Testing \d+)/.test(text)) {
      return "stage";
    }
    if (
      /(===|▶|✅|■|PIPELINE FINISHED|DEEP VERIFICATION COMPLETE|Precheck completed|Selected \d+ balanced)/.test(
        text,
      )
    ) {
      return "banner";
    }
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
      const short =
        level === "INFO"
          ? "i"
          : level === "WARNING"
            ? "!"
            : level === "DEBUG"
              ? "·"
              : "×";
      const badge = el("span", `log-level ${level.toLowerCase()}`, short);
      badge.title = level;
      line.append(badge);
    } else {
      line.append(el("span", "log-level panel", "›"));
    }
    line.append(el("span", "log-msg", message || raw));
    return line;
  }

  function updateLogEmpty() {
    setHidden(els.logEmpty, state.logLines > 0);
    setText(els.logMeta, state.logLines ? `${state.logLines} строк` : "");
  }

  function clearLogView() {
    els.logLines.replaceChildren();
    state.logLines = 0;
    updateLogEmpty();
  }

  function resetLogView() {
    clearLogView();
    state.lastLogSeq = 0;
  }

  function appendLogEntry(entry) {
    els.logLines.append(makeLogLine(entry));
    state.logLines += 1;
    while (els.logLines.childElementCount > 1200) {
      els.logLines.removeChild(els.logLines.firstElementChild);
    }
  }

  function scrollLogToBottom() {
    els.log.scrollTop = els.log.scrollHeight;
  }

  // ---------------------------------------------------------------------
  // Job rendering
  // ---------------------------------------------------------------------
  function renderJob(job) {
    state.job = job || {};
    const data = state.job;
    const meta = statusMeta(data);
    state.status = meta.status;
    state.kind = data.kind || null;

    setText(els.statusBadge, meta.label);
    setClassName(els.statusBadge, `badge ${meta.status}`);

    if (data.started_at) {
      const duration = formatDuration(Number(data.elapsed_seconds || 0));
      setText(els.elapsed, data.running ? `⏱ ${duration}` : `последний: ${duration}`);
    } else {
      setText(els.elapsed, "");
    }

    const running = Boolean(data.running);
    els.runBtn.disabled = running;
    els.coresBtn.disabled = running;
    els.stopBtn.disabled = !running;
    setText(els.stopBtn, data.stopping ? "⏳ Остановка..." : "■ Остановить");

    renderLastRun(data);
    renderProgress(data.progress);
    updateLiveSamples(data, data.progress);

    if (data.reset) resetLogView();
    const entries = data.logs || [];
    for (const entry of entries) {
      if (entry.seq <= state.lastLogSeq) continue;
      appendLogEntry(entry);
      state.lastLogSeq = entry.seq;
    }
    if (typeof data.log_seq === "number") {
      state.seq = Math.max(state.seq, data.log_seq);
    }
    updateLogEmpty();
    if (state.activeTab === "log" && state.autoScroll && entries.length) {
      scrollLogToBottom();
    }
  }

  // ---------------------------------------------------------------------
  // Polling and actions
  // ---------------------------------------------------------------------
  function schedulePoll(delay) {
    if (state.pollTimer) clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(pollJob, delay);
  }

  async function pollJob() {
    if (state.polling) return;
    state.polling = true;
    const previousStatus = state.status;
    const previousKind = state.kind;
    try {
      const job = await api(`/api/job?since=${state.seq}`);
      renderJob(job);
      if (previousStatus === "running" && job.status !== "running") {
        if (job.status === "success") {
          setMessage(
            job.kind === "cores"
              ? "Ядра Xray/sing-box готовы."
              : "Движок завершил работу успешно.",
            "ok",
            true,
          );
        } else if (job.status === "stopped") {
          setMessage("Задача остановлена.", "info", true);
        } else {
          setMessage(
            `Задача завершилась с ошибкой (код ${job.returncode ?? "?"}). Смотри журнал.`,
            "error",
          );
        }
        setTimeout(loadOverview, 250);
      }
      if (previousKind !== job.kind && job.status === "running") {
        clearMessage();
      }
    } catch (error) {
      if (error.message !== "Требуется токен доступа") {
        setMessage(`Нет связи с панелью: ${error.message}`, "error");
      }
    } finally {
      state.polling = false;
      const delay = state.status === "running" ? 900 : document.hidden ? 4000 : 2500;
      schedulePoll(delay);
    }
  }

  async function startTask(path, label) {
    clearMessage();
    try {
      const response = await api(path, { method: "POST" });
      state.seq = 0;
      if (response.job) renderJob(response.job);
      setMessage(label, "ok", true);
      setTimeout(loadOverview, 600);
      schedulePoll(300);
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
      setText(els.modalTitle, path);
      const meta = `${formatSize(data.size)}${data.truncated ? " · показано начало файла" : ""}`;
      setText(els.modalMeta, meta);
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

  // ---------------------------------------------------------------------
  // Events and initialization
  // ---------------------------------------------------------------------
  for (const button of document.querySelectorAll(".tab")) {
    button.addEventListener("click", () => activateTab(button.dataset.tab));
  }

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
    pollJob();
  });
  els.tokenSaveBtn.addEventListener("click", () => {
    token = els.tokenInput.value.trim();
    if (token) sessionStorage.setItem("bunkerPanelToken", token);
    else sessionStorage.removeItem("bunkerPanelToken");
    els.tokenBox.classList.add("hidden");
    clearMessage();
    loadOverview();
    schedulePoll(100);
  });
  els.tokenInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") els.tokenSaveBtn.click();
  });
  els.clearLogBtn.addEventListener("click", () => {
    clearLogView();
    state.autoScroll = true;
  });
  els.scrollBottomBtn.addEventListener("click", () => {
    state.autoScroll = true;
    scrollLogToBottom();
  });
  els.log.addEventListener("scroll", () => {
    const distance = els.log.scrollHeight - els.log.scrollTop - els.log.clientHeight;
    state.autoScroll = distance < 60;
  });
  els.modalClose.addEventListener("click", closeModal);
  els.modal.addEventListener("click", (event) => {
    if (event.target === els.modal) closeModal();
  });
  // Theme switch: light / dark, remembered between visits.
  function applyTheme(theme, persist = true) {
    const normalized = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = normalized;
    if (persist) localStorage.setItem("bunkerPanelTheme", normalized);
    if (els.themeToggleBtn) {
      els.themeToggleBtn.textContent = normalized === "light" ? "☾" : "☀";
      els.themeToggleBtn.title = normalized === "light" ? "Включить тёмную тему" : "Включить светлую тему";
      els.themeToggleBtn.setAttribute("aria-pressed", normalized === "light" ? "true" : "false");
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", normalized === "light" ? "#f4f6f9" : "#07090b");
  }
  const savedTheme = localStorage.getItem("bunkerPanelTheme");
  applyTheme(savedTheme || (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"), false);
  if (els.themeToggleBtn) {
    els.themeToggleBtn.addEventListener("click", () => {
      applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    });
  }

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      closeModal();
      return;
    }
    const target = event.target;
    const typing = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
    if (typing) return;
    if (event.altKey && !event.ctrlKey && !event.metaKey) {
      const tabMap = { "1": "overview", "2": "process", "3": "files", "4": "log" };
      const tab = tabMap[event.key];
      if (tab) {
        event.preventDefault();
        activateTab(tab);
      }
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      loadOverview();
      if (!state.polling) pollJob();
    }
  });

  activateTab(state.activeTab, false);
  renderProgress(null);
  renderLiveCharts(null);
  renderKpis();
  loadOverview();
  pollJob();
  setInterval(() => {
    if (!document.hidden) loadOverview();
  }, 6000);
})();
