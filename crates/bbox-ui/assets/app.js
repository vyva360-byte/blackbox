// SPDX-License-Identifier: Apache-2.0
/* BLACKBOX Local Web Inspector — zero-dependency embedded frontend. */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const state = {
    activeSessionId: null,
    viewSession: null,
    status: null,
    detail: null,
    detailFresh: false,
    detailSelectionEpoch: 0,
    sessions: [],
    sessionsLoad: 'loading',
    sessionsActiveId: null,
    sessionsTabStopId: null,
    allApprovals: [],
    approvalIndex: new Map(),
    approvalAnswers: new Map(),
    approvalFeedback: new Map(),
    approvalErrors: new Map(),
    approvalFilter: 'plan',
    approvalFilterTouched: false,
    approvalPanelSigs: { plan: '', question: '', tool: '' },
    lastSessionSig: '',
    restoreSessionFocusId: null,
    knownPending: null,
    diff: null,
    diffError: null,
    diffLoading: false,
    diffInFlight: false,
    diffStep: null,
    rewindPlan: null,
    rewindContext: null,
    rewindEpoch: 0,
    rewindPhase: null,
    rewindResult: null,
    rewindError: null,
    expandedEvents: new Set(),
    filter: 'all',
    timelineQuery: '',
    // Event sequence last announced by the timeline live region. This is
    // deliberately independent of filters and search so a poll never
    // re-announces the same recorded events.
    timelineAnnouncedSeq: 0,
    tab: 'timeline',
    allSessions: true,
    connected: false,
    busy: {},
    refreshing: false,
    refreshQueued: false,
    lastTimelineSig: '',
    lastExpiredRefresh: 0,
    pollCount: 0,
    loadedOnce: false,
    setupGuideOffered: false,
  };

  // Keep the complete structured response below the server's 32 KiB bound.
  // Limits are per answer/feedback; required answers are never silently
  // dropped to make a payload fit.
  const MAX_ANSWER_BYTES = 1000;
  const MAX_FEEDBACK_BYTES = 2000;

  const DECISION_CLASS = {
    allow: 'green',
    approved: 'green',
    redact: 'yellow',
    block: 'red',
    deny: 'red',
    denied: 'red',
    error: 'red',
    ask_human: 'orange',
    pending: 'orange',
    timed_out: 'yellow',
  };

  const DECISION_LABEL = {
    allow: 'ALLOW',
    approved: 'APPROVED',
    redact: 'REDACTED',
    block: 'BLOCKED',
    deny: 'DENIED',
    denied: 'DENIED',
    error: 'ERROR',
    ask_human: 'ASK HUMAN',
    pending: 'PENDING',
    timed_out: 'TIMED OUT',
  };

  const STATUS_CLASS = { pending: 'orange', approved: 'green', denied: 'red', timed_out: 'yellow' };
  const STATUS_LABEL = { pending: 'PENDING', approved: 'APPROVED', denied: 'DENIED', timed_out: 'TIMED OUT' };
  const REWIND_ACTION = { restore: 'orange', recreate: 'blue', trash: 'yellow', unchanged: '' };

  // ------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------
  function esc(value) {
    return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (ch) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
    ));
  }

  function fmtUsd(n) {
    const v = Number.isFinite(Number(n)) ? Number(n) : 0;
    const abs = Math.abs(v);
    if (abs === 0) return '$0.00';
    if (abs < 0.01) return '$' + v.toFixed(5);
    if (abs < 1) return '$' + v.toFixed(4);
    return '$' + v.toFixed(2);
  }

  function fmtCap(n) {
    const v = Number.isFinite(Number(n)) ? Number(n) : 0;
    return '$' + v.toFixed(2);
  }

  function fmtInt(n) {
    const v = Number(n);
    if (!Number.isFinite(v)) return '0';
    return Math.round(v).toLocaleString('en-US');
  }

  function fmtTime(ms) {
    if (!ms) return '—';
    const d = new Date(Number(ms));
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function fmtDateTime(ms) {
    if (!ms) return '—';
    const d = new Date(Number(ms));
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleString('en-US', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
  }

  function fmtCountdown(msLeft) {
    const total = Math.max(0, Math.floor(msLeft / 1000));
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  }

  function padSeq(seq) {
    return '#' + String(seq).padStart(5, '0');
  }

  function parsePayload(json) {
    if (typeof json !== 'string') return json || null;
    try { return JSON.parse(json); } catch (_) { return null; }
  }

  function prettyJson(value, fallback) {
    if (value === null || value === undefined) return fallback || '';
    try { return JSON.stringify(value, null, 2); } catch (_) { return fallback || String(value); }
  }

  async function api(path, options) {
    const opts = options || {};
    const init = { method: opts.method || 'GET', headers: { Accept: 'application/json' } };
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = opts.body;
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (_) {
      const err = new Error('Local BLACKBOX server is unreachable.');
      err.status = 0;
      err.code = 'NETWORK';
      throw err;
    }
    const text = await res.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = null; }
    }
    if (!res.ok) {
      const err = new Error((data && data.error && data.error.message) || `Request failed (HTTP ${res.status})`);
      err.status = res.status;
      err.code = (data && data.error && data.error.code) || `HTTP_${res.status}`;
      throw err;
    }
    return data;
  }

  function toast(message, kind) {
    const wrap = $('toasts');
    if (!wrap) return;
    const el = document.createElement('div');
    el.className = 'toast ' + (kind || 'ok');
    el.textContent = message;
    wrap.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s ease'; }, 3800);
    setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, 4200);
  }

  function setBusy(key, value) { if (value) state.busy[key] = true; else delete state.busy[key]; }

  // ------------------------------------------------------------------
  // Rendering: overview
  // ------------------------------------------------------------------
  function renderOverview() {
    const st = state.status || {};
    const detail = state.detail;
    const session = detail && detail.session ? detail.session : null;
    const stats = detail && detail.stats ? detail.stats : null;
    const chain = detail && detail.chain ? detail.chain : null;
    const budget = st.budget || {};
    const activeId = state.activeSessionId || st.session_id || '';
    const viewId = session ? session.id : (state.viewSession || activeId || '—');
    const isLive = viewId === activeId;

    const sessionPill = $('sessionPill');
    sessionPill.textContent = viewId === '—' ? 's_------------' : viewId;
    sessionPill.className = 'pill mono' + (isLive ? ' orange' : '');
    sessionPill.title = isLive ? 'Live session' : 'Viewing recorded session';

    $('ovSessionId').textContent = viewId;
    $('ovHarness').textContent = session ? session.harness : (st.harness || '—');
    const statusText = session ? session.status : '—';
    const statusEl = $('ovStatus');
    statusEl.textContent = statusText;
    statusEl.className = 'chip status-' + esc(statusText);

    $('ovTitle').textContent = session
      ? (isLive ? 'Live Agent Session' : 'Recorded Session')
      : 'Flight Recorder';
    const ws = session ? session.cwd : (st.workspace_root || '');
    const wsEl = $('ovWorkspace');
    wsEl.textContent = ws || '—';
    wsEl.title = ws || '';

    // Chain badge
    const chainBadge = $('chainBadge');
    if (chain) {
      chainBadge.textContent = chain.valid ? 'CHAIN VERIFIED' : 'CHAIN BROKEN';
      chainBadge.className = 'pill ' + (chain.valid ? 'ok' : 'bad');
      chainBadge.title = chain.valid
        ? `${chain.events} events · head ${chain.head_hash}`
        : (chain.error || 'Ledger chain verification failed');
      $('kpiChainSub').textContent = chain.valid
        ? `head ${String(chain.head_hash || '').slice(0, 10)}… · verified`
        : 'integrity check failed';
    } else {
      chainBadge.textContent = 'CHAIN —';
      chainBadge.className = 'pill';
      chainBadge.title = 'Waiting for ledger data';
      $('kpiChainSub').textContent = 'hash-chained in SQLite WAL';
    }
    $('kpiChainSub').style.color = chain && !chain.valid ? 'var(--red-b)' : '';

    // Policy badge
    const profile = st.policy_profile || 'custom';
    const policyBadge = $('policyBadge');
    policyBadge.textContent = 'POLICY ' + String(profile).toUpperCase();
    policyBadge.className = 'pill ' + (profile === 'strict' ? 'orange' : profile === 'balanced' ? 'blue' : '');
    policyBadge.title = st.policy_hash ? `policy hash ${st.policy_hash}` : 'Active local policy';

    // Budget
    const max = Number(budget.max_session_usd !== undefined ? budget.max_session_usd : 5);
    const spent = session ? Number(session.total_cost_usd || 0) : Number(budget.spent_usd || 0);
    const pct = max > 0 ? (spent / max) * 100 : 100;
    const fillPct = Math.max(0, Math.min(100, pct));
    $('spendLabel').textContent = `${fmtUsd(spent)} / ${fmtCap(max)}`;
    const fill = $('spendFill');
    fill.style.width = fillPct.toFixed(1) + '%';
    fill.className = 'meter-fill' + (pct >= 90 || spent >= max ? ' danger' : pct >= 70 ? ' warn' : '');
    $('spendMeter').setAttribute('aria-valuenow', String(Math.round(fillPct)));
    const remaining = Math.max(max - spent, 0);
    $('budgetRemaining').textContent = `${fmtUsd(remaining)} remaining`;
    const stateTag = $('budgetState');
    let tagText = 'WITHIN CAP';
    let tagClass = 'state-tag';
    if (session && session.status === 'halted') { tagText = 'HALTED'; tagClass = 'state-tag danger'; }
    else if (max <= 0 || spent >= max) { tagText = 'CAP REACHED'; tagClass = 'state-tag danger'; }
    else if (budget.warn || pct >= 70) { tagText = 'APPROACHING CAP'; tagClass = 'state-tag warn'; }
    stateTag.textContent = tagText;
    stateTag.className = tagClass;

    // KPIs
    const tin = session ? Number(session.total_tokens_in || 0) : 0;
    const tout = session ? Number(session.total_tokens_out || 0) : 0;
    $('kpiLlm').textContent = fmtInt(stats ? stats.llm_calls : (session ? 0 : 0));
    $('kpiTokens').textContent = `${fmtInt(tin)} in · ${fmtInt(tout)} out tokens`;
    $('kpiTools').textContent = fmtInt(stats ? stats.tool_calls : 0);
    $('kpiRedact').textContent = fmtInt(stats ? stats.redacted_count : 0);
    $('kpiEvents').textContent = fmtInt(stats ? stats.events_count : (chain ? chain.events : 0));
    const pendingAll = state.allApprovals.filter((a) => a.status === 'pending').length;
    $('kpiPending').textContent = fmtInt(pendingAll);
    $('kpiPending').className = 'kpi-val ' + (pendingAll > 0 ? 'orange' : '');

    $('footVersion').textContent = 'v' + (st.version || '1.0.0');
    $('footLedger').textContent = st.ledger_path ? `ledger: ${st.ledger_path}` : '';
  }

  // ------------------------------------------------------------------
  // Rendering: timeline
  // ------------------------------------------------------------------
  function passesFilter(ev) {
    if (state.filter === 'all') return true;
    const kind = String(ev.kind || '');
    const dec = String(ev.decision || '');
    if (state.filter === 'llm') return kind.indexOf('llm') === 0;
    if (state.filter === 'tool') return kind.indexOf('tool') === 0;
    if (state.filter === 'blocked') {
      return ['block', 'redact', 'ask_human', 'error'].indexOf(dec) !== -1 || kind.indexOf('blocked') !== -1;
    }
    return true;
  }

  // Search only the event metadata already visible in the Inspector.
  // Never inspect raw payload content or make an additional request.
  function matchesTimelineQuery(ev, terms) {
    if (terms.length === 0) return true;
    const kind = String(ev.kind || '');
    const decision = String(ev.decision || '');
    const fields = [
      ev.seq, padSeq(ev.seq), kind, kind.replace(/_/g, ' '),
      decision, DECISION_LABEL[decision], ev.provider, ev.model, ev.tool_name,
    ].filter((field) => field !== null && field !== undefined);
    const text = fields.join(' ').toLowerCase();
    return terms.every((term) => text.includes(term));
  }

  function eventView(ev) {
    const p = parsePayload(ev.payload_json) || {};
    const kind = String(ev.kind || 'event');
    const dec = String(ev.decision || 'allow');
    const isLlm = kind.indexOf('llm') === 0;
    const isTool = kind.indexOf('tool') === 0;
    let kindLabel = kind.replace(/_/g, ' ').toUpperCase();
    let kindClass = '';
    if (isLlm && kind !== 'llm_blocked') { kindLabel = 'LLM CALL'; kindClass = 'blue'; }
    else if (isTool) { kindLabel = 'TOOL CALL'; kindClass = 'purple'; }
    else if (dec === 'block' || kind === 'llm_blocked') { kindLabel = 'BLOCKED'; kindClass = 'red'; }

    const chips = [];
    if (ev.tokens_in || ev.tokens_out) {
      chips.push(`<span class="metric">${fmtInt(ev.tokens_in)}↓ ${fmtInt(ev.tokens_out)}↑ tok</span>`);
    }
    if (Number(ev.cost_usd) > 0) chips.push(`<span class="metric cost">${fmtUsd(ev.cost_usd)}</span>`);
    if (Number(ev.redacted_count) > 0) {
      chips.push(`<span class="metric dlp">${fmtInt(ev.redacted_count)} secret${Number(ev.redacted_count) === 1 ? '' : 's'} redacted</span>`);
    }
    if (p.stream === true) chips.push('<span class="metric">stream</span>');

    let title;
    if (isLlm && kind === 'llm_call') {
      title = `${ev.provider || 'llm'} → ${ev.model || 'unknown model'}`;
    } else if (isTool) {
      title = ev.tool_name || 'tool';
    } else {
      const errObj = p.error && typeof p.error === 'object' ? p.error : {};
      title = errObj.code || p.code || kind.replace(/_/g, ' ');
    }

    const sub = [];
    if (isLlm && kind === 'llm_call') {
      if (p.status !== undefined) sub.push(`<span>HTTP ${esc(p.status)}</span>`);
      if (p.usage_source) sub.push(`<span class="dim">usage:</span> ${esc(p.usage_source)}`);
      if (p.finish_reason) sub.push(`<span class="dim">finish:</span> ${esc(p.finish_reason)}`);
      if (ev.model) sub.push(`<span class="dim">model:</span> ${esc(ev.model)}`);
    }
    const rule = p.rule || p.rule_name || (p.approval && p.approval.rule_name);
    if (rule) sub.push(`<span class="dim">rule:</span> ${esc(rule)}`);
    if (p.reason) sub.push(`<span class="dim">reason:</span> ${esc(p.reason)}`);
    if (p.error) {
      if (typeof p.error === 'string') sub.push(`<span class="dim">error:</span> ${esc(p.error)}`);
      else if (p.error.message) sub.push(`<span class="dim">error:</span> ${esc(p.error.code ? p.error.code + ' · ' : '')}${esc(p.error.message)}`);
    }
    if (p.outcome) sub.push(`<span class="dim">outcome:</span> ${esc(p.outcome)}`);
    if (p.error_code && !p.error) sub.push(`<span class="dim">code:</span> ${esc(p.error_code)}`);

    return {
      kind, dec, kindLabel, kindClass, chips, title, sub,
      decLabel: DECISION_LABEL[dec] || dec.toUpperCase(),
      decClass: DECISION_CLASS[dec] || '',
      decCss: dec.replace(/[^a-z0-9_]/gi, ''),
      kindCss: isLlm ? 'llm' : isTool ? 'tool' : 'other',
    };
  }

  // Fixed allowlisted examples only; never interpolate arbitrary executables
  // or arguments. Copy only the exact command currently shown by the guide.
  const SETUP_HARNESSES = new Set(['opencode', 'claude', 'codex', 'grok', 'hermes', 'openclaw', 'deepseek-harness']);
  const SETUP_UNKNOWN = 'No automatic command. Run bbox wrap --help and consult your client configuration.';

  function setupCommand(harness) {
    return SETUP_HARNESSES.has(harness)
      ? 'bbox wrap --port 0 --policy balanced --budget 5.00 -- ' + harness
      : SETUP_UNKNOWN;
  }

  function setupEvidence(detail, sessionId) {
    if (!sessionId || !detail || !detail.session || detail.session.id !== sessionId || !Array.isArray(detail.events)) {
      return { loaded: false, count: 0, llm: false, tool: false, step: 0, complete: false };
    }
    const events = detail.events;
    const llm = events.some((e) => e && (e.kind === 'llm_call' || e.kind === 'llm_blocked'));
    const tool = events.some((e) => e && (e.kind === 'tool_call' || e.kind === 'tool_blocked'));
    return {
      loaded: true,
      count: events.length,
      llm,
      tool,
      step: events.length === 0 ? 1 : llm ? 2 : 1,
      complete: llm && tool,
    };
  }

  function setupProgressModel(evidence, emptyLedger) {
    if (!evidence.loaded) {
      return {
        phase: 'unverified',
        headline: emptyLedger ? 'Start your first wrapped session' : 'Session evidence unavailable',
        detail: emptyLedger
          ? 'No sessions are recorded yet. Copy the fixed example below, run it yourself, then open the Inspector printed by that wrapped session.'
          : 'Load a matching session before making any recording claim. This is not a verified connection.',
        complete: false,
      };
    }
    if (evidence.count === 0) {
      return {
        phase: 'waiting',
        headline: 'Waiting for the first recorded event',
        detail: 'The selected session is empty. Run your harmless harness action, then select this session again if its event does not appear automatically.',
        complete: false,
      };
    }
    if (evidence.llm && evidence.tool) {
      return {
        phase: 'complete',
        headline: 'Recording verified for both routes',
        detail: 'This session contains matching LLM and MCP tool route events. That does not prove provider success, complete traffic coverage, or that every MCP server is wrapped.',
        complete: true,
      };
    }
    if (evidence.llm) {
      return {
        phase: 'llm',
        headline: 'LLM route recorded — MCP tool route not yet observed',
        detail: 'The selected session has an LLM route event. If you use MCP tools, route a test server through bbox mcp-shim and perform a harmless tool call. No provider success is inferred.',
        complete: false,
      };
    }
    if (evidence.tool) {
      return {
        phase: 'tool',
        headline: 'MCP tool route recorded — LLM route not yet observed',
        detail: 'The selected session has a tool route event. Perform a harmless model action through the wrapped harness to verify the LLM route. No provider success is inferred.',
        complete: false,
      };
    }
    return {
      phase: 'other',
      headline: 'Session activity recorded — routes not yet verified',
      detail: 'This session has events, but no LLM or MCP tool route event was found. Confirm your client actually routes through the wrapped harness.',
      complete: false,
    };
  }

  function setupProgress(evidence, emptyLedger) {
    return setupProgressModel(evidence, emptyLedger).headline;
  }

  function renderSetupGuide() {
    const guide = $('setupGuide');
    if (!guide) return;
    const harness = $('setupHarness');
    const copy = $('copySetupCommand');
    const evidence = setupEvidence(state.detail, state.viewSession);
    const emptyLedger = !state.viewSession && !state.activeSessionId && !state.sessionsActiveId &&
      state.sessionsLoad === 'ready' && state.sessions.length === 0;
    // A new standalone Inspector may already have its single active session.
    // Offer onboarding only when the current successful list and matching
    // detail both confirm it is empty; historical or stale rows never qualify.
    const firstActiveEmpty = state.sessionsLoad === 'ready' && state.viewSession &&
      state.viewSession === state.activeSessionId && state.viewSession === state.sessionsActiveId &&
      state.sessions.length === 1 && state.sessions[0].session.id === state.viewSession &&
      state.sessions[0].events_count === 0 && state.detailFresh && evidence.loaded && evidence.count === 0;
    let message = 'No matching session data loaded. Connection is not verified.';
    if (evidence.loaded) {
      message = 'Last loaded session: ' + fmtInt(evidence.count) + ' event(s). '
        + (evidence.llm ? 'LLM route event observed. ' : 'LLM route not yet evidenced. ')
        + (evidence.tool ? 'MCP tool event observed.' : 'MCP tool route not yet evidenced.');
    } else if (!state.viewSession && state.sessionsLoad === 'unavailable') {
      message = 'Session list unavailable. Use Refresh to retry the local ledger. Connection is not verified.';
    } else if (emptyLedger) {
      message = 'No recorded sessions in the local ledger. Follow the connection guide to get started.';
    }
    const model = setupProgressModel(evidence, emptyLedger);
    const progress = $('setupProgress');
    if (progress && progress.textContent !== model.headline) progress.textContent = model.headline;
    const progressDetail = $('setupProgressDetail');
    if (progressDetail && progressDetail.textContent !== model.detail) progressDetail.textContent = model.detail;
    const status = $('setupEvidence');
    if (status.textContent !== message) status.textContent = message;
    if (copy && harness) {
      const allowed = SETUP_HARNESSES.has(harness.value);
      copy.disabled = !allowed;
      copy.textContent = allowed ? 'Copy command' : 'Command unavailable';
      copy.setAttribute('aria-label', allowed
        ? 'Copy the fixed ' + harness.value + ' example command'
        : 'No automatic command to copy for manual setup');
      if (!allowed) copy.removeAttribute('data-copied');
    }
    if ((emptyLedger || firstActiveEmpty) && !state.setupGuideOffered) {
      state.setupGuideOffered = true;
      guide.open = true;
    }
  }

  function updateSetupCommand() {
    $('setupCommand').textContent = setupCommand($('setupHarness').value);
  }

  function exportCommand() {
    const candidate = String(state.viewSession || '');
    const session = /^s_[A-Za-z0-9_-]{1,64}$/.test(candidate) ? candidate : 'latest';
    return 'bbox export --session ' + session + ' --include-events --out blackbox-session.json';
  }

  function renderExportGuide() {
    const command = $('exportCommand');
    if (command) command.textContent = exportCommand();
  }


  // Announce only events appended after the selected session's initial load.
  // Filtering/searching never changes this cursor, and a mismatched detail
  // response cannot announce another session's events.
  function announceNewTimelineEvents(events) {
    const detail = state.detail;
    if (!state.loadedOnce || !detail || !detail.session || detail.session.id !== state.viewSession) return;
    const latest = events.reduce((max, ev) => Math.max(max, Number(ev.seq) || 0), 0);
    const previous = state.timelineAnnouncedSeq || 0;
    if (!latest) {
      state.timelineAnnouncedSeq = 0;
      return;
    }
    if (latest <= previous) return;
    state.timelineAnnouncedSeq = latest;
    if (!previous) return; // Initial hydration is not a new-event alert.
    const added = events.filter((ev) => Number(ev.seq) > previous).length;
    const announcer = $('timelineNewEvents');
    if (announcer) announcer.textContent = `${added} new event${added === 1 ? '' : 's'} recorded.`;
  }

  // A stable signature for exactly the rendered inputs. Payload toggles update
  // this after changing local state so the next poll does not rebuild the
  // timeline and steal focus from the button the operator just used.
  function timelineRenderSignature(events, filtered, terms, awaitingDetail, sessionsUnavailable) {
    return [
      state.viewSession || '',
      state.filter,
      terms.join(' '),
      awaitingDetail,
      sessionsUnavailable,
      events.length,
      filtered.map((e) => `${e.seq}:${e.decision}:${e.redacted_count}:${e.cost_usd}:${e.tokens_in}:${e.tokens_out}`).join(','),
      Array.from(state.expandedEvents).sort().join(','),
    ].join('|');
  }

  function currentTimelineSignature() {
    const detail = state.detail;
    const currentDetail = detail && detail.session && detail.session.id === state.viewSession;
    const sessionsUnavailable = !state.viewSession && state.sessionsLoad === 'unavailable';
    const awaitingDetail = (!state.viewSession && state.sessionsLoad === 'loading') ||
      Boolean(state.viewSession && !currentDetail);
    const events = currentDetail && Array.isArray(detail.events) ? detail.events.slice().reverse() : [];
    const terms = state.timelineQuery.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const filtered = events.filter((ev) => passesFilter(ev) && matchesTimelineQuery(ev, terms));
    return timelineRenderSignature(events, filtered, terms, awaitingDetail, sessionsUnavailable);
  }

  function renderTimeline(force) {
    const list = $('timelineList');
    const empty = $('timelineEmpty');
    const detail = state.detail;
    const currentDetail = detail && detail.session && detail.session.id === state.viewSession;
    const sessionsUnavailable = !state.viewSession && state.sessionsLoad === 'unavailable';
    const awaitingDetail = (!state.viewSession && state.sessionsLoad === 'loading') || Boolean(state.viewSession && !currentDetail);
    const events = currentDetail && Array.isArray(detail.events) ? detail.events.slice().reverse() : [];
    const terms = state.timelineQuery.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const filtered = events.filter((ev) => passesFilter(ev) && matchesTimelineQuery(ev, terms));
    announceNewTimelineEvents(events);
    renderSetupGuide();
    const count = $('timelineCount');
    const countText = sessionsUnavailable
      ? 'Session list unavailable'
      : awaitingDetail ? 'Waiting for session data'
        : `Showing ${fmtInt(filtered.length)} of ${fmtInt(events.length)} events`;
    if (count.textContent !== countText) count.textContent = countText;
    const sig = timelineRenderSignature(events, filtered, terms, awaitingDetail, sessionsUnavailable);
    if (!force && sig === state.lastTimelineSig) return;
    state.lastTimelineSig = sig;

    if (sessionsUnavailable) {
      list.innerHTML = '';
      empty.classList.remove('hidden');
      empty.innerHTML = '<strong>Session list unavailable.</strong>Use Refresh to retry. If this continues, check the local BLACKBOX server.';
      return;
    }
    if (awaitingDetail) {
      list.innerHTML = '';
      empty.classList.remove('hidden');
      empty.innerHTML = state.viewSession
        ? '<strong>Loading selected session…</strong>Waiting for its timeline from the BLACKBOX server.'
        : '<strong>Connecting to the local ledger…</strong>Waiting for session data from the BLACKBOX server.';
      return;
    }
    if (filtered.length === 0) {
      list.innerHTML = '';
      empty.classList.remove('hidden');
      if (events.length === 0) {
        empty.innerHTML = currentDetail && Array.isArray(detail.events)
          ? '<strong>No events recorded yet.</strong>Use the harness connection guide above. Only traffic routed through BLACKBOX or its MCP shim is recorded.'
          : '<strong>No session selected.</strong>Use the harness connection guide or choose a recorded session.';
      } else {
        empty.innerHTML = '<strong>No events match your search and filters.</strong>Clear the search or choose another event category.';
      }
      return;
    }
    empty.classList.add('hidden');
    list.innerHTML = filtered.map((ev) => {
      const v = eventView(ev);
      const expanded = state.expandedEvents.has(ev.seq);
      const payloadText = prettyJson(parsePayload(ev.payload_json), ev.payload_json || '');
      const subHtml = v.sub.length ? `<div class="event-sub">${v.sub.join(' · ')}</div>` : '';
      const hash = String(ev.event_hash || '').slice(0, 10);
      return `<article class="event dec-${esc(v.decCss)} kind-${esc(v.kindCss)}" data-seq="${esc(ev.seq)}">
        <div class="event-rail">
          <span class="seq">${esc(padSeq(ev.seq))}</span>
          <span class="ev-time" title="${esc(fmtDateTime(ev.ts_ms))}">${esc(fmtTime(ev.ts_ms))}</span>
        </div>
        <div class="event-main">
          <div class="event-top">
            <span class="badge ${esc(v.kindClass)}">${esc(v.kindLabel)}</span>
            <span class="badge ${esc(v.decClass)}">${esc(v.decLabel)}</span>
            <span class="event-title">${esc(v.title)}</span>
            ${v.chips.join('')}
            <button class="event-toggle" type="button" data-toggle-seq="${esc(ev.seq)}"
              aria-expanded="${expanded ? 'true' : 'false'}" aria-controls="event-payload-${esc(ev.seq)}"
              aria-label="${expanded ? 'Hide' : 'Show'} payload for event ${esc(padSeq(ev.seq))}">${expanded ? 'Hide payload' : 'Payload'}</button>
          </div>
          ${subHtml}
          <pre class="event-payload${expanded ? '' : ' hidden'}" id="event-payload-${esc(ev.seq)}"
            role="region" aria-label="Payload for event ${esc(padSeq(ev.seq))}"${expanded ? '' : ' hidden'}>${esc(payloadText)}</pre>
        </div>
        <div class="event-hash" title="event hash: ${esc(ev.event_hash || '')}">${esc(hash || '—')}</div>
      </article>`;
    }).join('');
  }

  // ------------------------------------------------------------------
  // Rendering: approvals
  // ------------------------------------------------------------------
  function visibleApprovals() {
    const all = state.allApprovals || [];
    if (state.allSessions) return all;
    return all.filter((a) => a.session_id === state.viewSession);
  }

  function approvalKind(approval) {
    const kind = String((approval && approval.kind) || 'tool').trim().toLowerCase();
    return kind === 'plan' || kind === 'question' ? kind : 'tool';
  }

  function approvalKindLabel(kind) {
    return kind === 'plan' ? 'Plan approval' : kind === 'question' ? 'Questions' : 'Tool call';
  }

  function approvalPayload(approval) {
    const parsed = parsePayload(approval && approval.payload_json);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  }

  function approvalQuestions(approval) {
    const payload = approvalPayload(approval);
    const source = Array.isArray(payload.questions) ? payload.questions
      : (payload.question ? [payload.question] : []);
    return source.filter((question) => question && typeof question === 'object').slice(0, 20);
  }

  function questionDeclaredId(question, index) {
    const raw = question && typeof question.id === 'string' ? question.id.trim() : '';
    return (raw || `question_${index + 1}`).slice(0, 128);
  }

  // Duplicate ids are legal in untrusted tool input; include the index so two
  // questions never share browser state or overwrite each other's answers.
  function questionKey(approval, index) {
    const questions = approvalQuestions(approval);
    const base = questionDeclaredId(questions[index], index);
    let duplicate = false;
    for (let i = 0; i < questions.length; i += 1) {
      if (i !== index && questionDeclaredId(questions[i], i) === base) duplicate = true;
    }
    return duplicate ? `${base}#${index + 1}` : base;
  }

  function questionText(question, index) {
    const text = question && typeof question.question === 'string' ? question.question
      : (question && typeof question.header === 'string' ? question.header : `Question ${index + 1}`);
    return (text.trim() || `Question ${index + 1}`).slice(0, 4000);
  }

  function questionOptions(question) {
    if (!question || !Array.isArray(question.options)) return [];
    return question.options.map((option) => {
      if (typeof option === 'string') {
        return { label: option.slice(0, 200), value: option.slice(0, 4000) };
      }
      if (!option || typeof option !== 'object') return null;
      const label = String(option.label || option.value || '').trim();
      if (!label) return null;
      return {
        label: label.slice(0, 200),
        value: fitUtf8(String(option.value == null ? label : option.value), MAX_ANSWER_BYTES),
      };
    }).filter((option) => option && option.value).slice(0, 20);
  }

  function questionAcceptsText(question) {
    return !!(question && (question.allow_other || question.allowOther)) || questionOptions(question).length === 0;
  }

  function approvalAnswers(approval) {
    const saved = approval && state.approvalAnswers.get(approval.id);
    return saved && typeof saved === 'object' ? saved : {};
  }

  function answerFor(approval, index) {
    const answer = approvalAnswers(approval)[questionKey(approval, index)];
    if (!answer || typeof answer !== 'object') return { kind: '', value: '' };
    return {
      kind: answer.kind === 'option' || answer.kind === 'text' ? answer.kind : '',
      value: typeof answer.value === 'string' ? answer.value : '',
    };
  }

  function setAnswer(approval, index, kind, value) {
    const answers = Object.assign({}, approvalAnswers(approval));
    answers[questionKey(approval, index)] = {
      kind: kind === 'option' ? 'option' : 'text',
      value: fitUtf8(String(value == null ? '' : value), MAX_ANSWER_BYTES),
    };
    state.approvalAnswers.set(approval.id, answers);
    state.approvalErrors.delete(approval.id);
  }

  function clearAnswer(approval, index) {
    const answers = Object.assign({}, approvalAnswers(approval));
    delete answers[questionKey(approval, index)];
    state.approvalAnswers.set(approval.id, answers);
    state.approvalErrors.delete(approval.id);
  }

  function unansweredQuestions(approval) {
    return approvalQuestions(approval).map((question, index) => ({ question, index }))
      .filter(({ question, index }) => {
        if (question.required === false) return false;
        const answer = answerFor(approval, index);
        return !answer.value.trim();
      });
  }

  function approvalFeedback(approval) {
    const saved = approval && state.approvalFeedback.get(approval.id);
    return saved && typeof saved.note === 'string' ? saved.note : '';
  }

  function setApprovalFeedback(approval, note) {
    state.approvalFeedback.set(approval.id, { note: fitUtf8(String(note == null ? '' : note), MAX_FEEDBACK_BYTES) });
  }

  function utf8Bytes(value) {
    const text = String(value == null ? '' : value);
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(text).length;
    return unescape(encodeURIComponent(text)).length;
  }

  function fitUtf8(value, maxBytes) {
    let text = String(value == null ? '' : value);
    if (utf8Bytes(text) <= maxBytes) return text;
    let low = 0;
    let high = text.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (utf8Bytes(text.slice(0, mid)) <= maxBytes) low = mid;
      else high = mid - 1;
    }
    return text.slice(0, low);
  }

  function responseForApproval(approval, decision) {
    const kind = approvalKind(approval);
    const response = {
      version: 1,
      kind,
      decision,
      recorded_at: new Date().toISOString(),
    };
    if (kind === 'question') {
      const answers = {};
      approvalQuestions(approval).forEach((question, index) => {
        const answer = answerFor(approval, index);
        if (answer.value.trim()) answers[questionKey(approval, index)] = answer.value;
      });
      response.answers = answers;
    }
    const note = approvalFeedback(approval).trim();
    if (note) {
      response.feedback = {
        sentiment: decision === 'deny' ? 'rejected' : 'accepted',
        note,
      };
    }
    return response;
  }

  function approvalSummaryHtml(approval) {
    const kind = approvalKind(approval);
    if (kind === 'plan') {
      const payload = approvalPayload(approval);
      const plan = payload.plan != null ? payload.plan : payload.summary;
      const text = typeof plan === 'string' ? plan : prettyJson(plan, '');
      return `<div class="approval-plan"><strong>Proposed plan</strong><p>${esc(text || approval.summary || '')}</p></div>`;
    }
    return `<div class="approval-summary">${esc(approval.summary || '')}</div>`;
  }

  function renderQuestionHtml(approval) {
    const questions = approvalQuestions(approval);
    if (!questions.length) return '';
    const errors = new Set(state.approvalErrors.get(approval.id) || []);
    return `<div class="approval-questions" data-approval-questions="${esc(approval.id)}">
      ${questions.map((question, index) => {
        const key = questionKey(approval, index);
        const text = questionText(question, index);
        const options = questionOptions(question);
        const answer = answerFor(approval, index);
        const optional = question.required === false;
        const acceptsText = questionAcceptsText(question);
        const inputId = `aq-${approval.id}-${index}`;
        const errorId = `aq-error-${approval.id}-${index}`;
        const invalid = errors.has(key);
        const optionHtml = options.length
          ? `<div class="approval-options" role="radiogroup" aria-label="${esc(text)}">${options.map((option) => {
              const checked = answer.kind === 'option' && option.value === answer.value;
              return `<label class="approval-option${checked ? ' selected' : ''}">
                <input type="radio" name="${esc(inputId)}" value="${esc(option.value)}"
                  data-approval-answer="${esc(approval.id)}" data-question-index="${index}"
                  data-question-key="${esc(key)}"${checked ? ' checked' : ''}
                  aria-required="${optional ? 'false' : 'true'}" aria-invalid="${invalid ? 'true' : 'false'}"
                  ${invalid ? `aria-describedby="${esc(errorId)}"` : ''}
                  ${state.busy['apr:' + approval.id] ? 'disabled' : ''}>
                <span>${esc(option.label)}</span>
              </label>`;
            }).join('')}</div>`
          : '';
        const textHtml = acceptsText
          ? `<label class="approval-freetext"><span>${options.length ? 'Other response' : 'Response'}</span>
              <textarea rows="2" maxlength="4000" data-approval-text="${esc(approval.id)}"
                data-question-index="${index}" data-question-key="${esc(key)}"
                aria-required="${optional ? 'false' : 'true'}" aria-invalid="${invalid ? 'true' : 'false'}"
                ${invalid ? `aria-describedby="${esc(errorId)}"` : ''}
                ${state.busy['apr:' + approval.id] ? 'disabled' : ''} placeholder="Type a response">${esc(answer.kind === 'text' ? answer.value : '')}</textarea>
            </label>`
          : '';
        return `<fieldset class="approval-question" data-question-key="${esc(key)}"
          aria-invalid="${invalid ? 'true' : 'false'}"${invalid ? ` aria-describedby="${esc(errorId)}"` : ''}>
          <legend>${esc(text)} <span class="${optional ? 'approval-optional' : 'approval-required'}">${optional ? 'optional' : 'required'}</span></legend>
          ${optionHtml}${textHtml}
          <button class="btn ghost sm approval-clear" type="button" data-clear-answer="${esc(approval.id)}"
            data-question-index="${index}" ${state.busy['apr:' + approval.id] ? 'disabled' : ''}>Clear answer</button>
          ${invalid ? `<div class="approval-error" id="${esc(errorId)}" role="alert">Answer this required question before approving.</div>` : ''}
        </fieldset>`;
      }).join('')}
    </div>`;
  }

  function renderFeedbackHtml(approval) {
    const kind = approvalKind(approval);
    const label = kind === 'plan' ? 'Accept/reject feedback'
      : kind === 'question' ? 'Additional feedback' : 'Approval note';
    const hint = kind === 'plan'
      ? 'Optional: explain why this plan is acceptable, unsafe, incomplete, or needs another pass.'
      : kind === 'question'
        ? 'Optional context to send with your answers.'
        : 'Optional reason for this allow or deny decision.';
    return `<label class="approval-freetext approval-feedback">
      <span>${esc(label)} <span class="approval-optional">optional</span></span>
      <textarea rows="2" maxlength="2000" data-approval-feedback="${esc(approval.id)}"
        ${state.busy['apr:' + approval.id] ? 'disabled' : ''} placeholder="${esc(hint)}">${esc(approvalFeedback(approval))}</textarea>
      <span class="approval-feedback-hint">Sent with the decision; it does not bypass policy or authority checks.</span>
    </label>`;
  }

  function approvalActionsHtml(approval) {
    const kind = approvalKind(approval);
    const disabled = state.busy['apr:' + approval.id] ? ' disabled' : '';
    if (kind === 'plan') {
      return `<button class="btn success" type="button" data-approval-id="${esc(approval.id)}" data-decision="allow_once" data-halt="0"${disabled}>✓ Approve Plan</button>
        <button class="btn danger" type="button" data-approval-id="${esc(approval.id)}" data-decision="deny" data-halt="0"${disabled}>✕ Reject Plan</button>`;
    }
    if (kind === 'question') {
      return `<button class="btn success" type="button" data-approval-id="${esc(approval.id)}" data-decision="allow_once" data-halt="0"${disabled}>✓ Submit Answers</button>
        <button class="btn danger" type="button" data-approval-id="${esc(approval.id)}" data-decision="deny" data-halt="0"${disabled}>✕ Decline</button>`;
    }
    return `<button class="btn success" type="button" data-approval-id="${esc(approval.id)}" data-decision="allow_once" data-halt="0"${disabled}>✓ Approve Once</button>
      <button class="btn solar" type="button" data-approval-id="${esc(approval.id)}" data-decision="allow_session" data-halt="0"${disabled}>⇢ Allow Session</button>
      <button class="btn danger" type="button" data-approval-id="${esc(approval.id)}" data-decision="deny" data-halt="1"${disabled}>✕ Deny &amp; Halt</button>`;
  }

  function approvalCardHtml(a) {
    const kind = approvalKind(a);
    const left = Number(a.expires_at_ms) - Date.now();
    const urgent = left <= 30000;
    const payloadText = prettyJson(parsePayload(a.payload_json), a.payload_json || '');
    return `<article class="approval-card${urgent ? ' urgent' : ''}" data-approval-card="${esc(a.id)}">
      <div class="approval-head">
        <div>
          <div class="approval-headline">
            <span class="badge red">HUMAN APPROVAL REQUIRED</span>
            <span class="badge approval-kind">${esc(approvalKindLabel(kind))}</span>
            <span class="approval-rule">${esc(a.rule_name || 'policy_gate')}</span>
            <span class="approval-tool">${esc(a.tool_name || 'tool')}</span>
          </div>
          <div class="approval-reason">${esc(a.risk_reason || 'High-risk action requires approval')}</div>
          ${approvalSummaryHtml(a)}
        </div>
        <div class="approval-meta">
          <span>${esc(a.session_id || '')}</span>
          <span>requested ${esc(fmtTime(a.ts_ms))}</span>
          <span class="approval-countdown${urgent ? ' urgent' : ''}" data-expires="${esc(a.expires_at_ms)}">expires in ${esc(fmtCountdown(left))}</span>
        </div>
      </div>
      ${kind === 'question' ? renderQuestionHtml(a) : ''}
      <pre class="approval-payload">${esc(payloadText)}</pre>
      ${renderFeedbackHtml(a)}
      <div class="approval-actions">${approvalActionsHtml(a)}</div>
    </article>`;
  }

  function approvalPanelSignature(list) {
    return JSON.stringify(list.map((a) => [
      a.id, a.kind, a.status, a.expires_at_ms, a.summary, a.risk_reason,
      a.rule_name, a.tool_name, a.payload_json,
      state.busy['apr:' + a.id] ? 1 : 0,
      approvalFeedback(a),
      Array.from(state.approvalAnswers.get(a.id) ? Object.entries(approvalAnswers(a)) : []),
      Array.from(state.approvalErrors.get(a.id) || []),
    ]));
  }

  function syncApprovalTabs() {
    const filter = state.approvalFilter;
    if (typeof document.querySelectorAll !== 'function') return;
    document.querySelectorAll('[data-approval-filter]').forEach((tab) => {
      const selected = tab.getAttribute('data-approval-filter') === filter;
      tab.setAttribute('aria-selected', String(selected));
      tab.setAttribute('tabindex', selected ? '0' : '-1');
      tab.classList.toggle('active', selected);
    });
    if (typeof document.querySelectorAll !== 'function') return;
    document.querySelectorAll('[data-approval-panel]').forEach((panel) => {
      const active = panel.getAttribute('data-approval-panel') === filter;
      panel.classList.toggle('active', active);
      if (active) panel.removeAttribute('hidden');
      else panel.setAttribute('hidden', '');
    });
  }

  function setApprovalFilter(filter) {
    if (filter !== 'plan' && filter !== 'question' && filter !== 'tool') return;
    state.approvalFilter = filter;
    state.approvalFilterTouched = true;
    syncApprovalTabs();
    renderApprovals();
  }

  function renderApprovals() {
    const history = $('approvalHistory');
    const all = state.allApprovals || [];
    const pendingAll = all.filter((a) => a.status === 'pending');
    const visible = visibleApprovals();
    const pending = visible.filter((a) => a.status === 'pending');
    const decided = visible
      .filter((a) => a.status !== 'pending')
      .sort((a, b) => (Number(b.decided_at_ms) || Number(a.decided_at_ms) || 0) - (Number(a.decided_at_ms) || Number(a.ts_ms) || 0))
      .slice(0, 12);

    const countEl = $('approvalsCount');
    if (pendingAll.length > 0) {
      countEl.textContent = String(pendingAll.length);
      countEl.classList.remove('hidden');
      countEl.classList.add('hot');
    } else {
      countEl.classList.add('hidden');
      countEl.classList.remove('hot');
    }

    const byKind = { plan: [], question: [], tool: [] };
    pending.forEach((approval) => byKind[approvalKind(approval)].push(approval));
    ['plan', 'question', 'tool'].forEach((kind) => {
      const badge = typeof document.querySelector === 'function' ? document.querySelector(`[data-approval-count="${kind}"]`) : null;
      if (badge) badge.textContent = String(byKind[kind].length);
    });
    if (!state.approvalFilterTouched && byKind[state.approvalFilter].length === 0) {
      const first = ['plan', 'question', 'tool'].find((kind) => byKind[kind].length > 0);
      if (first) state.approvalFilter = first;
    }
    syncApprovalTabs();

    const emptyText = {
      plan: 'No plan approvals waiting. Proposed multi-step plans will appear here for review.',
      question: 'No questions waiting. Agent questions that need your input will appear here.',
      tool: pendingAll.length > 0
        ? 'No tool-call approvals match this session filter.'
        : 'When an agent hits an ask_human rule, the call freezes here until you approve or deny it. Timeouts fail closed (deny).',
    };
    const panels = {
      plan: $('pendingWrap'),
      question: $('pendingQuestions'),
      tool: $('pendingTools'),
    };
    ['plan', 'question', 'tool'].forEach((kind) => {
      const panel = panels[kind];
      if (!panel) return;
      const list = byKind[kind];
      const signature = approvalPanelSignature(list);
      if (state.approvalPanelSigs[kind] === signature) return;
      const active = typeof document.activeElement !== 'undefined' ? document.activeElement : null;
      const editing = active && panel.contains && panel.contains(active)
        && ((active.tagName === 'TEXTAREA')
          || (active.tagName === 'INPUT' && active.getAttribute('type') === 'radio'));
      // Local typing/radio state must not replace a focused control every
      // polling cycle. The old signature is retained so the next poll after
      // focus leaves applies server changes.
      if (editing) return;
      state.approvalPanelSigs[kind] = signature;
      const scrollTop = panel.scrollTop || 0;
      panel.innerHTML = list.length
        ? list.map(approvalCardHtml).join('')
        : `<div class="empty"><strong>No pending ${kind === 'tool' ? 'tool calls' : kind === 'plan' ? 'plans' : 'questions'}.</strong>${esc(emptyText[kind])}</div>`;
      panel.scrollTop = scrollTop;
    });

    if (decided.length === 0) {
      history.innerHTML = '<div class="history-empty">No decisions recorded yet.</div>';
    } else {
      history.innerHTML = decided.map((a) => {
        const cls = STATUS_CLASS[a.status] || '';
        const label = STATUS_LABEL[a.status] || String(a.status).toUpperCase();
        const who = a.decided_by || '—';
        const when = a.decided_at_ms ? fmtDateTime(a.decided_at_ms) : fmtDateTime(a.ts_ms);
        const dec = a.decision ? ` · ${esc(a.decision)}` : '';
        const response = parsePayload(a.response_json);
        const note = response && response.feedback && typeof response.feedback.note === 'string'
          ? response.feedback.note : '';
        const answerCount = response && response.answers && typeof response.answers === 'object'
          ? Object.keys(response.answers).length : 0;
        return `<div class="history-row">
          <div><span class="badge ${esc(cls)}">${esc(label)}</span></div>
          <div class="history-main"><span class="mono">${esc(a.tool_name || 'tool')}</span> · rule <span class="mono">${esc(a.rule_name || '—')}</span>${dec}<div>${esc(a.risk_reason || '')}</div>
            ${answerCount ? `<div class="approval-response-note">${answerCount} answer${answerCount === 1 ? '' : 's'} sent to the agent.</div>` : ''}
            ${note ? `<div class="approval-response-note">Feedback: ${esc(note)}</div>` : ''}
          </div>
          <div class="history-meta">${esc(who)} · ${esc(when)}</div>
        </div>`;
      }).join('');
    }

    $('kpiPending').textContent = fmtInt(pendingAll.length);
    $('kpiPending').className = 'kpi-val ' + (pendingAll.length > 0 ? 'orange' : '');
  }

  function firstMissingControl(id) {
    const controls = typeof document.querySelectorAll === 'function'
      ? Array.from(document.querySelectorAll('[data-question-key]')) : [];
    const keys = state.approvalErrors.get(id) || [];
    if (!keys.length) return null;
    const key = keys[0];
    const approval = state.approvalIndex.get(id);
    return controls.find((node) => node.getAttribute('data-question-key') === key
      && node.closest(`[data-approval-card="${cssEscape(id)}"]`)
      && (node.tagName === 'TEXTAREA' || node.getAttribute('type') === 'radio')) || null;
  }

  async function decideApproval(id, decision, halt) {
    const key = 'apr:' + id;
    if (state.busy[key]) return;
    const approval = state.approvalIndex.get(id);
    if (!approval) {
      toast('Approval no longer exists. Refresh and try again.', 'warn');
      return;
    }
    const kind = approvalKind(approval);
    if (decision !== 'deny' && kind === 'question') {
      const missing = unansweredQuestions(approval).map(({ index }) => questionKey(approval, index));
      if (missing.length) {
        state.approvalErrors.set(id, missing);
        renderApprovals();
        const control = firstMissingControl(id);
        if (control && typeof control.focus === 'function') control.focus();
        toast(`Answer ${missing.length} required question${missing.length === 1 ? '' : 's'} before approving.`, 'warn');
        return;
      }
    }
    state.approvalErrors.delete(id);
    setBusy(key, true);
    renderApprovals();
    try {
      const response = responseForApproval(approval, decision);
      const responseBytes = utf8Bytes(JSON.stringify(response));
      if (responseBytes > 32 * 1024) {
        toast('The response is too large. Shorten the answers or feedback, then try again.', 'err');
        return;
      }
      const body = { decision, actor: 'web-ui', halt: !!halt, response };
      await api(`/api/approvals/${encodeURIComponent(id)}/decision`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      state.approvalAnswers.delete(id);
      state.approvalFeedback.delete(id);
      state.approvalErrors.delete(id);
      if (decision === 'deny') {
        toast(halt ? 'Denied — tool call blocked and session halted.' : 'Rejected — feedback returned to the agent.', 'warn');
      } else if (decision === 'allow_session') {
        toast('Allowed for this session — matching rule will pass without prompting.');
      } else if (kind === 'question') {
        toast('Answers submitted — the agent can continue with your response.');
      } else if (kind === 'plan') {
        toast('Plan approved — the agent received your decision and feedback.');
      } else {
        toast('Approved once — the agent may continue.');
      }
    } catch (err) {
      if (err.status === 409) {
        toast('This approval was already decided by another operator or timed out. Refresh shows the recorded outcome.', 'warn');
      } else if (err.status === 404) {
        toast('Approval no longer exists.', 'warn');
      } else if (err.status === 400 && err.code === 'INVALID_APPROVAL_RESPONSE') {
        state.approvalErrors.set(id, []);
        toast(err.message || 'The response is too large or invalid. Shorten your answer and try again.', 'err');
      } else {
        toast(err.message || 'Could not submit decision.', 'err');
      }
    } finally {
      setBusy(key, false);
      await refreshAll(false, true);
      renderApprovals();
    }
  }

  // ------------------------------------------------------------------
  // Rendering: sessions
  // ------------------------------------------------------------------
  function setSessionTabStop(id) {
    if (!id || !(state.sessions || []).some((entry) => entry && entry.session && entry.session.id === id)) return false;
    state.sessionsTabStopId = id;
    const list = $('sessionsList');
    if (list && typeof list.querySelectorAll === 'function') {
      list.querySelectorAll('[data-session-id]').forEach((card) => {
        card.setAttribute('tabindex', card.getAttribute('data-session-id') === id ? '0' : '-1');
      });
    }
    return true;
  }

  function renderSessions() {
    const list = $('sessionsList');
    renderExportGuide();
    const sessions = state.sessions || [];
    if (state.sessionsLoad === 'loading') {
      state.lastSessionSig = '';
      list.innerHTML = '<div class="empty" role="status"><strong>Loading sessions…</strong>Waiting for the local ledger.</div>';
      return;
    }
    const unavailable = state.sessionsLoad === 'unavailable';
    if (unavailable && sessions.length === 0) {
      state.lastSessionSig = '';
      list.innerHTML = '<div class="empty" role="status"><strong>Session list unavailable.</strong><p>The Inspector has not confirmed an empty ledger. Retry, or check the local BLACKBOX server.</p><div class="empty-actions"><button class="btn ghost sm" type="button" data-session-action="refresh">Retry session list</button></div></div>';
      return;
    }
    if (sessions.length === 0) {
      state.lastSessionSig = '';
      list.innerHTML = '<div class="empty" role="status"><strong>No sessions in this ledger yet.</strong><p>Open the connection guide for a fixed wrap or proxy command. This page does not start an agent.</p><div class="empty-actions"><button class="btn ghost sm" type="button" data-session-action="open-setup">Open connection guide</button></div></div>';
      return;
    }
    const notice = unavailable
      ? '<div class="empty" role="status"><strong>Session list unavailable.</strong><p>Showing last loaded sessions. Use Refresh to retry.</p><div class="empty-actions"><button class="btn ghost sm" type="button" data-session-action="refresh">Retry session list</button></div></div>'
      : '';
    const signature = JSON.stringify([state.viewSession || '', state.activeSessionId || '',
      state.sessionsLoad, sessions]);
    if (signature === state.lastSessionSig) return;
    const active = typeof document.activeElement !== 'undefined' ? document.activeElement : null;
    const focusedSession = active && typeof active.getAttribute === 'function'
      ? active.getAttribute('data-session-id') : null;
    state.lastSessionSig = signature;
    const selectedExists = sessions.some((entry) => entry && entry.session && entry.session.id === state.viewSession);
    // Roving tabindex keeps the session list to one Tab stop. Arrow keys
    // move focus between real cards; selection still happens on Enter/Space.
    if (!sessions.some((entry) => entry && entry.session && entry.session.id === state.sessionsTabStopId)) {
      state.sessionsTabStopId = selectedExists ? state.viewSession
        : (sessions[0] && sessions[0].session && sessions[0].session.id) || null;
    }
    let selectionNotice = '';
    if (!selectedExists) {
      const title = state.viewSession ? 'Selected session is not in the current list.' : 'No session selected.';
      const detail = state.viewSession
        ? 'Choose another recorded session, or retry the list. The Inspector will not substitute a different session silently.'
        : 'Choose a recorded session below to inspect its timeline, approvals, and export options.';
      const actionLabel = state.activeSessionId ? 'Open live session' : 'Open most recent session';
      selectionNotice = `<div class="empty" role="status"><strong>${title}</strong><p>${detail}</p><div class="empty-actions"><button class="btn ghost sm" type="button" data-session-action="select-current">${actionLabel}</button></div></div>`;
    }
    list.innerHTML = notice + selectionNotice + sessions.map((entry) => {
      const s = entry.session || {};
      const selected = s.id === state.viewSession;
      const live = s.id === state.activeSessionId;
      const statusCls = 'chip status-' + String(s.status || '');
      const pending = Number(entry.pending_approvals || 0);
      const tabStop = s.id === state.sessionsTabStopId;
      return `<button type="button" class="session-card${selected ? ' selected' : ''}" data-session-id="${esc(s.id)}" aria-pressed="${selected ? 'true' : 'false'}" tabindex="${tabStop ? '0' : '-1'}">
        <div>
          <div class="session-id">${esc(s.id)} ${live ? '<span class="badge orange">LIVE</span>' : ''} <span class="${esc(statusCls)}">${esc(s.status || 'unknown')}</span>${pending > 0 ? ` <span class="badge red">${pending} pending</span>` : ''}</div>
          <div class="session-sub">${esc(s.harness || 'generic')} · started ${esc(fmtDateTime(s.started_at))} · ${esc(s.cwd || '')}</div>
        </div>
        <div class="session-cell"><div class="kpi-label">Cost</div><div class="v">${esc(fmtUsd(s.total_cost_usd))}</div></div>
        <div class="session-cell"><div class="kpi-label">Tokens</div><div class="v">${esc(fmtInt(Number(s.total_tokens_in || 0) + Number(s.total_tokens_out || 0)))}</div></div>
        <div class="session-cell opt"><div class="kpi-label">Events</div><div class="v">${esc(fmtInt(entry.events_count || 0))}</div></div>
        <div class="session-cell opt"><div class="kpi-label">Chain</div><div class="v ${entry.chain_valid ? 'valid' : 'invalid'}">${entry.chain_valid ? '✓ valid' : '✕ broken'}</div></div>
        <div class="session-cell"><div class="kpi-label">LLM / Tools</div><div class="v">${esc(fmtInt(entry.llm_calls || 0))} / ${esc(fmtInt(entry.tool_calls || 0))}</div></div>
      </button>`;
    }).join('');
    const focusId = state.restoreSessionFocusId || focusedSession;
    state.restoreSessionFocusId = null;
    if (focusId && typeof list.querySelector === 'function') {
      let restore = list.querySelector(`[data-session-id="${cssEscape(focusId)}"]`);
      if (!restore) {
        // The focused row may have disappeared after a refresh. Keep keyboard
        // focus in the list instead of dropping it to the document body.
        const fallbackId = selectedExists ? state.viewSession
          : (sessions[0] && sessions[0].session && sessions[0].session.id);
        if (fallbackId) restore = list.querySelector(`[data-session-id="${cssEscape(fallbackId)}"]`);
      }
      if (!restore) restore = list.querySelector('[data-session-action]');
      if (restore && typeof restore.focus === 'function') {
        restore.focus();
        // Focus alone is enough for a real browser, but also synchronize the
        // roving tabindex for DOM implementations that do not dispatch a
        // focusin event when focus() is called programmatically.
        if (typeof restore.getAttribute === 'function') setSessionTabStop(restore.getAttribute('data-session-id'));
      }
    }
  }

  // ------------------------------------------------------------------
  // Rendering: diff & rewind
  // ------------------------------------------------------------------
  function renderDiff() {
    const statsEl = $('diffStats');
    const listEl = $('diffList');
    const emptyEl = $('diffEmpty');
    const panel = $('rewindPanel');
    const rollbackBtn = $('rollbackBtn');
    const diff = state.diff;
    if (rollbackBtn) rollbackBtn.disabled = !!state.busy['rewind'] ||
      !!(state.rewindError && state.rewindError.phase === 'commit');

    if (state.diffLoading && !diff) {
      statsEl.innerHTML = '';
      listEl.innerHTML = '';
      emptyEl.classList.remove('hidden', 'error');
      emptyEl.innerHTML = '<strong>Loading workspace diff…</strong>Comparing the workspace against the session baseline blobs.';
      return;
    }
    if (state.diffError) {
      statsEl.innerHTML = '';
      listEl.innerHTML = '';
      emptyEl.classList.remove('hidden');
      emptyEl.classList.add('error');
      emptyEl.innerHTML = `<strong>Diff unavailable for this session.</strong>${esc(state.diffError)}<br><br>Start a session with <code>bbox wrap</code> (shadow-FS snapshots enabled) to capture a baseline for <code>bbox diff</code> and <code>bbox rewind</code>.`;
      return;
    }
    if (!diff) {
      statsEl.innerHTML = '';
      listEl.innerHTML = '';
      emptyEl.classList.remove('hidden');
      emptyEl.classList.remove('error');
      emptyEl.innerHTML = '<strong>No diff loaded.</strong>Choose “Refresh Diff” to compare the workspace with the session baseline.';
      return;
    }
    const stats = diff.stats || {};
    statsEl.innerHTML = `
      <div class="diff-stat"><div class="kpi-label">Modified</div><div class="val orange">${fmtInt(stats.modified || 0)}</div></div>
      <div class="diff-stat"><div class="kpi-label">Created</div><div class="val" style="color:var(--blue-b)">${fmtInt(stats.created || 0)}</div></div>
      <div class="diff-stat"><div class="kpi-label">Deleted</div><div class="val red">${fmtInt(stats.deleted || 0)}</div></div>
      <div class="diff-stat"><div class="kpi-label">Line Delta</div><div class="val"><span style="color:var(--green-b)">+${fmtInt(stats.additions || 0)}</span> <span style="color:var(--red-b)">−${fmtInt(stats.deletions || 0)}</span></div></div>`;

    const files = []
      .concat((diff.modified || []).map((f) => ({ f, status: 'modified' })))
      .concat((diff.created || []).map((f) => ({ f, status: 'created' })))
      .concat((diff.deleted || []).map((f) => ({ f, status: 'deleted' })));

    if (files.length === 0) {
      listEl.innerHTML = '';
      emptyEl.classList.remove('hidden');
      emptyEl.classList.remove('error');
      emptyEl.innerHTML = '<strong>Workspace matches the session baseline.</strong>No files were modified, created or deleted in this session yet.';
      return;
    }
    emptyEl.classList.add('hidden');
    listEl.innerHTML = files.map(({ f, status }) => {
      const badgeCls = status === 'modified' ? 'orange' : status === 'created' ? 'blue' : 'red';
      let body;
      if (f.binary) {
        body = `<div class="diff-binary">Binary file differs · before ${esc(String(f.before_sha256 || 'none').slice(0, 10))} → after ${esc(String(f.after_sha256 || 'none').slice(0, 10))}</div>`;
      } else {
        const lines = String(f.unified || '').split('\n');
        if (lines.length && lines[lines.length - 1] === '') lines.pop();
        const limit = 260;
        const shown = lines.slice(0, limit).map((line) => {
          let cls = '';
          if (line.indexOf('+++') === 0 || line.indexOf('---') === 0 || line.indexOf('diff ') === 0 || line.indexOf('index ') === 0) cls = 'hdr';
          else if (line.indexOf('@@') === 0) cls = 'hunk';
          else if (line.charAt(0) === '+') cls = 'add';
          else if (line.charAt(0) === '-') cls = 'del';
          return `<span class="diff-line ${cls}">${esc(line)}</span>`;
        }).join('');
        const more = lines.length > limit ? `<span class="diff-line hdr">… diff truncated — ${lines.length - limit} more lines (run bbox diff for the full patch) …</span>` : '';
        body = `<pre class="diff-code">${shown}${more}</pre>`;
      }
      return `<section class="diff-file">
        <div class="diff-file-head">
          <span class="badge ${badgeCls}">${esc(status)}</span>
          <span class="diff-path">${esc(f.path)}</span>
          <span class="diff-count"><span class="add">+${fmtInt(f.additions || 0)}</span> · <span class="del">−${fmtInt(f.deletions || 0)}</span></span>
        </div>
        ${body}
      </section>`;
    }).join('');

    if (rollbackBtn) rollbackBtn.disabled = !!state.busy['rewind'] ||
      !!(state.rewindError && state.rewindError.phase === 'commit');
    if (panel && !state.rewindPlan && !state.rewindResult && !state.rewindError) panel.classList.add('hidden');
  }

  // A preview is consent for one session and step, not whichever tab is
  // selected when a network response or click arrives. The server binds the
  // preview to workspace state and consumes its plan id on confirmation.
  // External editors are not locked by BLACKBOX; keep the workspace quiet.
  function rewindTarget() {
    return { sessionId: state.viewSession, step: state.diffStep ?? null, epoch: state.rewindEpoch };
  }

  function sameRewindTarget(target) {
    return !!target && target.sessionId === state.viewSession &&
      target.step === (state.diffStep ?? null) && target.epoch === state.rewindEpoch;
  }

  function validRewindReport(report, target, dryRun) {
    if (!report || report.session_id !== target.sessionId || report.step !== target.step ||
        report.dry_run !== dryRun || !Array.isArray(report.actions)) return false;
    if (dryRun && (typeof report.plan_id !== 'string' || !/^rp_[0-9a-f]{12}$/.test(report.plan_id) ||
        !Number.isSafeInteger(report.expires_in_ms) || report.expires_in_ms <= 0 || report.expires_in_ms > 60000)) return false;
    const counts = { restore: 0, recreate: 0, trash: 0, unchanged: 0 };
    for (const action of report.actions) {
      if (!action || typeof action.path !== 'string' ||
          !Object.prototype.hasOwnProperty.call(counts, action.action)) return false;
      counts[action.action] += 1;
    }
    return report.restored === counts.restore && report.recreated === counts.recreate &&
      report.trashed === counts.trash && report.unchanged === counts.unchanged;
  }

  function invalidateRewind() {
    state.rewindEpoch += 1;
    state.rewindPlan = null;
    state.rewindContext = null;
    state.rewindResult = null;
    state.rewindError = null;
    renderRewindPanel();
  }

  function renderRewindPanel() {
    const panel = $('rewindPanel');
    if (!panel) return;
    const announce = (urgent) => {
      panel.setAttribute('role', urgent ? 'alert' : 'status');
      panel.setAttribute('aria-live', urgent ? 'assertive' : 'polite');
      panel.setAttribute('aria-atomic', 'true');
    };
    if (!state.rewindPlan && !state.rewindResult && !state.rewindError) {
      panel.className = 'rewind-panel hidden';
      panel.innerHTML = '';
      return;
    }
    if (state.rewindError) {
      const failure = state.rewindError;
      const commit = failure.phase === 'commit';
      announce(true);
      panel.className = 'rewind-panel broken';
      panel.innerHTML = `
        <div class="rewind-title">${commit ? '⚠ Rollback result needs review' : '⚠ Rollback preview failed'} <span class="badge red">${commit ? 'REVIEW REQUIRED' : 'NO CONFIRMATION'}</span></div>
        <div class="rewind-sub">${commit
          ? 'The rollback did not return a verified result. The workspace may have changed. Review the session timeline and workspace before continuing. The previous plan was consumed and will not be replayed.'
          : 'No rollback was confirmed. Review the error and create a fresh preview before any confirmation.'}</div>
        <div class="rewind-sub">Session <span class="mono">${esc(failure.sessionId)}</span> · ${failure.step === null ? 'session baseline' : 'step ' + esc(failure.step)}. <strong>Details:</strong> ${esc(failure.message)}</div>
        <div class="rewind-actions">
          ${commit ? '' : '<button class="btn ghost sm" type="button" data-rewind-action="retry-preview">↻ Create Fresh Preview</button>'}
          <button class="btn ghost sm" type="button" data-rewind-action="dismiss">Dismiss</button>
        </div>`;
      return;
    }
    announce(false);
    if (state.rewindResult) {
      const r = state.rewindResult;
      const clean = !!r.workspace_clean;
      panel.className = 'rewind-panel ' + (clean ? 'clean' : 'broken');
      panel.innerHTML = `
        <div class="rewind-title">⟲ Atomic Rollback Complete <span class="badge ${clean ? 'green' : 'red'}">${clean ? 'WORKSPACE CLEAN' : 'WORKSPACE DIRTY'}</span></div>
        <div class="rewind-sub">Session <span class="mono">${esc(r.session_id)}</span> processed in <strong class="mono">${esc(r.duration_ms)} ms</strong>. ${clean
          ? 'Every baseline file is bit-for-bit restored. Newly created files were moved to <code>~/.blackbox/rewound/&lt;session-id&gt;/</code> — nothing was deleted.'
          : 'Some files could not be restored. Check the actions below and run <code>bbox rewind</code> again.'}</div>
        <div class="rewind-counts">
          <span class="badge orange">${fmtInt(r.restored)} restored</span>
          <span class="badge blue">${fmtInt(r.recreated)} recreated</span>
          <span class="badge yellow">${fmtInt(r.trashed)} archived to trash</span>
          <span class="badge">${fmtInt(r.unchanged)} unchanged</span>
        </div>
        <div class="rewind-actions">
          <button class="btn ghost sm" type="button" data-rewind-action="dismiss">Dismiss</button>
        </div>`;
      return;
    }
    const plan = state.rewindPlan;
    if (!sameRewindTarget(state.rewindContext) ||
        !validRewindReport(plan, state.rewindContext, true)) {
      panel.className = 'rewind-panel hidden';
      panel.innerHTML = '';
      return;
    }
    const changes = (plan.actions || []).filter((a) => a.action !== 'unchanged');
    const nothing = Number(plan.restored || 0) + Number(plan.recreated || 0) + Number(plan.trashed || 0) === 0;
    const shown = changes.slice(0, 40);
    const busy = !!state.busy['rewind'];
    panel.className = 'rewind-panel';
    panel.innerHTML = `
      <div class="rewind-title">⟲ Rollback Plan <span class="badge orange">DRY RUN</span></div>
      <div class="rewind-sub">Session <span class="mono">${esc(plan.session_id)}</span> · ${plan.step === null ? 'session baseline' : 'step ' + esc(plan.step)}. ${nothing
        ? 'The workspace already matches the session baseline — nothing needs to be rewound.'
        : `This will restore <strong>${fmtInt(plan.restored)}</strong> modified file(s), recreate <strong>${fmtInt(plan.recreated)}</strong> deleted file(s), and archive <strong>${fmtInt(plan.trashed)}</strong> newly created file(s) to <code>~/.blackbox/rewound/${esc(plan.session_id)}/</code>. Nothing is deleted.`}</div>
      <p class="rewind-sub">This single-use preview expires in up to ${fmtInt(Math.ceil(plan.expires_in_ms / 1000))} seconds. Pause other workspace writers; changed state requires a fresh preview.</p>
      <div class="rewind-counts">
        <span class="badge orange">${fmtInt(plan.restored)} restore</span>
        <span class="badge blue">${fmtInt(plan.recreated)} recreate</span>
        <span class="badge yellow">${fmtInt(plan.trashed)} trash</span>
        <span class="badge">${fmtInt(plan.unchanged)} unchanged</span>
      </div>
      ${shown.length ? `<div class="plan-list">${shown.map((a) => `<div class="plan-row"><span class="badge ${REWIND_ACTION[a.action] || ''}">${esc(a.action)}</span><span>${esc(a.path)}</span></div>`).join('')}${changes.length > shown.length ? `<div class="plan-row">… and ${changes.length - shown.length} more action(s)</div>` : ''}</div>` : ''}
      <div class="rewind-actions">
        <button class="btn danger-solid" type="button" data-rewind-action="confirm"${nothing || busy ? ' disabled' : ''}>${busy ? 'Rewinding…' : '⟲ Confirm Atomic Rollback'}</button>
        <button class="btn ghost" type="button" data-rewind-action="cancel"${busy ? ' disabled' : ''}>Cancel</button>
      </div>`;
  }

  async function loadDiff(showLoading) {
    if (!state.viewSession || state.diffInFlight) return;
    const target = rewindTarget();
    state.diffInFlight = true;
    if (showLoading) { state.diffLoading = true; renderDiff(); }
    try {
      const q = target.step === null ? '' : '?step=' + encodeURIComponent(target.step);
      const data = await api(`/api/sessions/${encodeURIComponent(target.sessionId)}/diff${q}`);
      if (!sameRewindTarget(target)) return;
      if (!data || data.session_id !== target.sessionId) throw new Error('Diff does not match the selected session.');
      state.diff = data;
      state.diffError = null;
    } catch (err) {
      if (!sameRewindTarget(target)) return;
      state.diff = null;
      state.diffError = err.message || 'Diff unavailable';
    } finally {
      state.diffInFlight = false;
      state.diffLoading = false;
      renderDiff();
      if (!sameRewindTarget(target) && state.tab === 'diff') scheduleRefresh(60, true);
    }
  }

  async function startDryRun() {
    if (!state.viewSession || state.busy['rewind']) return;
    if (state.rewindError && state.rewindError.phase === 'commit') {
      toast('Review the previous rollback result before creating another preview.', 'warn');
      return;
    }
    invalidateRewind();
    const target = rewindTarget();
    setBusy('rewind', true);
    state.rewindPhase = 'preview';
    const btn = $('rollbackBtn');
    if (btn) btn.disabled = true;
    try {
      const body = { dry_run: true };
      if (target.step !== null) body.step = target.step;
      const report = await api(`/api/sessions/${encodeURIComponent(target.sessionId)}/rewind`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (!sameRewindTarget(target)) return;
      if (!validRewindReport(report, target, true)) throw new Error('Rollback preview does not match this session and step or has no valid server receipt.');
      state.rewindPlan = report;
      state.rewindContext = target;
      renderRewindPanel();
      const panel = $('rewindPanel');
      if (panel && panel.scrollIntoView) panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (err) {
      if (sameRewindTarget(target)) {
        state.rewindError = {
          phase: 'preview',
          sessionId: target.sessionId,
          step: target.step,
          message: err.message || 'Could not build rollback plan.',
        };
        toast(state.rewindError.message, 'err');
      }
    } finally {
      state.rewindPhase = null;
      setBusy('rewind', false);
      if (btn) btn.disabled = false;
      renderRewindPanel();
    }
  }

  async function confirmRewind() {
    if (state.busy['rewind']) return;
    if (state.rewindError && state.rewindError.phase === 'commit') {
      toast('Review the previous rollback result before trying again.', 'warn');
      return;
    }
    const target = state.rewindContext;
    const plan = state.rewindPlan;
    if (!sameRewindTarget(target) || !validRewindReport(plan, target, true) ||
        plan.restored + plan.recreated + plan.trashed === 0) {
      invalidateRewind();
      toast('Create a fresh rollback plan for the selected session and step.', 'warn');
      return;
    }
    // Consume the reviewed preview before the request: even a failed request
    // requires a fresh preview, never a replay of uncertain consent.
    state.rewindPlan = null;
    state.rewindContext = null;
    setBusy('rewind', true);
    state.rewindPhase = 'commit';
    const btn = $('rollbackBtn');
    if (btn) btn.disabled = true;
    renderRewindPanel();
    try {
      const body = { dry_run: false, plan_id: plan.plan_id };
      if (target.step !== null) body.step = target.step;
      const report = await api(`/api/sessions/${encodeURIComponent(target.sessionId)}/rewind`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (!validRewindReport(report, target, false) || typeof report.workspace_clean !== 'boolean') {
        throw new Error('Rollback response could not be verified. Review the original session before trying again.');
      }
      if (!sameRewindTarget(target)) {
        toast('Rollback response received for ' + target.sessionId + '. Return to that session to inspect the workspace.', 'warn');
        return;
      }
      state.rewindResult = report;
      renderRewindPanel();
      toast(report.workspace_clean
        ? `Atomic rollback complete in ${report.duration_ms} ms — workspace clean.`
        : 'Rollback finished, but the workspace is not fully clean.', report.workspace_clean ? 'ok' : 'warn');
      await refreshAll(false, true);
      if (sameRewindTarget(target)) {
        state.diff = null;
        await loadDiff(true);
      }
    } catch (err) {
      if (sameRewindTarget(target)) {
        state.rewindError = {
          phase: 'commit',
          sessionId: target.sessionId,
          step: target.step,
          message: err.message || 'Rollback failed. Review the original session before trying again.',
        };
        toast(state.rewindError.message, 'err');
      }
      renderRewindPanel();
    } finally {
      state.rewindPhase = null;
      setBusy('rewind', false);
      if (btn) btn.disabled = false;
      renderDiff();
      renderRewindPanel();
    }
  }

  // ------------------------------------------------------------------
  // Data loading
  // ------------------------------------------------------------------
  async function refreshAll(includeDiff, forceTimeline) {
    if (state.refreshing) { state.refreshQueued = true; return; }
    state.refreshing = true;
    state.detailFresh = false;
    try {
      const jobs = [];
      jobs.push(api('/api/status').then((d) => {
        state.status = d;
        if (d && d.session_id) {
          if (!state.activeSessionId) state.activeSessionId = d.session_id;
          if (!state.viewSession) state.viewSession = d.session_id;
        }
      }).catch(() => {}));
      jobs.push(api('/api/sessions').then((d) => {
        if (!d || !Array.isArray(d.sessions) || d.sessions.some((entry) =>
          !entry || !entry.session || typeof entry.session.id !== 'string' || !entry.session.id.trim())) {
          throw new Error('Invalid session list.');
        }
        state.sessions = d.sessions;
        state.sessionsLoad = 'ready';
        state.sessionsActiveId = typeof d.active_session_id === 'string' && d.active_session_id
          ? d.active_session_id : null;
        if (state.sessionsActiveId && !state.activeSessionId) state.activeSessionId = state.sessionsActiveId;
      }).catch(() => {
        // Retain the last verified list/selection. A failed read is not an
        // empty ledger and must not trigger first-run onboarding.
        state.sessionsLoad = 'unavailable';
      }));
      jobs.push(api('/api/approvals').then((d) => {
        const approvals = (d && d.approvals) || [];
        state.allApprovals = approvals;
        state.approvalIndex = new Map(approvals.map((a) => [a.id, a]));
        const pending = approvals.filter((a) => a.status === 'pending');
        const ids = new Set(pending.map((a) => a.id));
        if (state.knownPending === null) {
          state.knownPending = ids;
        } else {
          pending.forEach((a) => {
            if (!state.knownPending.has(a.id)) {
              toast(`Approval required: ${a.tool_name || 'tool call'} — ${a.risk_reason || a.rule_name || 'policy gate'}`, 'warn');
              scheduleRefresh(120, true);
            }
          });
          state.knownPending = ids;
        }
      }).catch(() => {}));
      await Promise.all(jobs);

      if (state.viewSession) {
        const detailId = state.viewSession;
        const selectionEpoch = state.detailSelectionEpoch;
        try {
          const detail = await api(`/api/sessions/${encodeURIComponent(detailId)}`);
          if (state.viewSession === detailId && state.detailSelectionEpoch === selectionEpoch &&
            detail?.session?.id === detailId && Array.isArray(detail.events)) {
            state.detail = detail;
            state.detailFresh = true;
          }
        } catch (err) {
          if (err.status === 404 && state.viewSession === detailId && state.activeSessionId && detailId !== state.activeSessionId) {
            selectSession(state.activeSessionId);
          }
        }
      }
      state.loadedOnce = true;
      renderOverview();
      renderTimeline(!!forceTimeline);
      renderApprovals();
      renderSessions();
      if (includeDiff && state.tab === 'diff') await loadDiff(false);
      else if (state.tab === 'diff' && state.loadedOnce && !state.rewindPlan && !state.rewindResult) {
        // Periodic light refresh while the diff tab is open (picks up filesystem edits).
        state.pollCount += 1;
        if (state.pollCount % 2 === 0) await loadDiff(false);
      }
    } finally {
      state.refreshing = false;
      if (state.refreshQueued) {
        state.refreshQueued = false;
        scheduleRefresh(60, false);
      }
    }
  }

  let refreshTimer = null;
  let queuedDiff = false;
  function scheduleRefresh(delay, includeDiff) {
    if (includeDiff) queuedDiff = true;
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      const withDiff = queuedDiff;
      queuedDiff = false;
      refreshAll(withDiff, false);
    }, delay === undefined ? 150 : delay);
  }

  // ------------------------------------------------------------------
  // Tabs, SSE, events
  // ------------------------------------------------------------------
  function setTab(tab) {
    state.tab = tab;
    document.querySelectorAll('.tab').forEach((btn) => {
      const active = btn.getAttribute('data-tab') === tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.setAttribute('tabindex', active ? '0' : '-1');
    });
    document.querySelectorAll('.view').forEach((view) => {
      const active = view.id === 'view-' + tab;
      view.classList.toggle('active', active);
      if (active) {
        view.removeAttribute('hidden');
        view.removeAttribute('inert');
        view.setAttribute('aria-hidden', 'false');
      } else {
        view.setAttribute('hidden', '');
        view.setAttribute('inert', '');
        view.setAttribute('aria-hidden', 'true');
      }
    });
    if (tab === 'diff') {
      if (!state.diff && !state.diffError) loadDiff(true);
      else renderDiff();
    } else if (tab === 'timeline') {
      renderTimeline(true);
    } else if (tab === 'approvals') {
      renderApprovals();
    } else if (tab === 'sessions') {
      renderSessions();
    }
  }

  function selectSession(id) {
    if (!id || id === state.viewSession) return;
    state.viewSession = id;
    if (state.tab === 'sessions') state.restoreSessionFocusId = id;
    state.detail = null;
    state.detailFresh = false;
    state.detailSelectionEpoch += 1;
    state.diff = null;
    state.diffError = null;
    state.diffStep = null;
    invalidateRewind();
    renderDiff();
    state.expandedEvents = new Set();
    state.lastTimelineSig = '';
    renderTimeline(true);
    refreshAll(state.tab === 'diff', true).then(() => {
      if (state.tab === 'diff') loadDiff(true);
    });
  }

  function setConn(online, text) {
    state.connected = online;
    const wrap = $('connState');
    const dot = $('liveDot');
    if (wrap) wrap.className = 'conn ' + (online ? 'online' : 'offline');
    if ($('connText')) $('connText').textContent = text || (online ? 'live stream' : 'polling fallback');
    if (dot) dot.classList.toggle('offline', !online);
  }

  function connectSSE() {
    if (typeof window.EventSource !== 'function') {
      setConn(false, 'polling');
      return;
    }
    let es;
    try { es = new EventSource('/api/stream'); } catch (_) { setConn(false, 'polling'); return; }
    es.addEventListener('hello', () => setConn(true, 'live stream'));
    es.addEventListener('bus', (event) => {
      setConn(true, 'live stream');
      let ev = null;
      try { ev = JSON.parse(event.data); } catch (_) { ev = null; }
      const isRewound = ev && ev.kind === 'rewound';
      scheduleRefresh(130, true);
      if (isRewound) {
        // A commit consumes its plan before POST; its own SSE can arrive
        // before the response. Other previews must be discarded.
        if (state.rewindPhase !== 'commit') invalidateRewind();
        state.diff = null;
        if (state.tab === 'diff') scheduleRefresh(250, true);
      }
    });
    es.onopen = () => setConn(true, 'live stream');
    es.onerror = () => {
      if (es.readyState === 2) {
        setConn(false, 'reconnecting');
        setTimeout(connectSSE, 2500);
      } else {
        setConn(false, 'reconnecting');
      }
    };
  }

  function bindApprovalGates() {
    const tabs = typeof document.querySelectorAll === 'function'
      ? Array.from(document.querySelectorAll('[data-approval-filter]')) : [];
    const activate = (tab) => {
      const filter = tab.getAttribute('data-approval-filter');
      setApprovalFilter(filter);
      tab.focus();
    };
    tabs.forEach((tab) => {
      tab.addEventListener('click', () => activate(tab));
      tab.addEventListener('keydown', (event) => {
        const current = tabs.indexOf(tab);
        let next = null;
        if (event.key === 'ArrowRight') next = (current + 1) % tabs.length;
        else if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = tabs.length - 1;
        if (next === null || current < 0 || !tabs[next]) return;
        event.preventDefault();
        activate(tabs[next]);
      });
    });

    const approvalForTarget = (target, attr) => {
      const node = target && typeof target.closest === 'function' ? target.closest(`[${attr}]`) : null;
      if (!node) return { node: null, approval: null };
      const id = node.getAttribute(attr);
      return { node, approval: state.approvalIndex.get(id) || null };
    };

    if (typeof document.querySelectorAll !== 'function') return;
    document.querySelectorAll('[data-approval-panel]').forEach((panel) => {
      panel.addEventListener('click', (event) => {
        const decisionButton = event.target.closest('[data-approval-id]');
        if (decisionButton) {
          const id = decisionButton.getAttribute('data-approval-id');
          const decision = decisionButton.getAttribute('data-decision');
          const halt = decisionButton.getAttribute('data-halt') === '1';
          decideApproval(id, decision, halt);
          return;
        }
        const clear = event.target.closest('[data-clear-answer]');
        if (!clear) return;
        const id = clear.getAttribute('data-clear-answer');
        const index = Number(clear.getAttribute('data-question-index'));
        const approval = state.approvalIndex.get(id);
        if (!approval) return;
        clearAnswer(approval, index);
        renderApprovals();
        const key = questionKey(approval, index);
        const control = typeof document.querySelectorAll === 'function'
          ? Array.from(document.querySelectorAll('[data-question-key]')).find((node) =>
              node.getAttribute('data-question-key') === key
              && node.closest(`[data-approval-card="${cssEscape(approval.id)}"]`)
              && (node.tagName === 'TEXTAREA' || node.getAttribute('type') === 'radio'))
          : null;
        if (control && typeof control.focus === 'function') control.focus();
      });

      panel.addEventListener('change', (event) => {
        const radio = event.target.closest && event.target.closest('[data-approval-answer]');
        if (!radio) return;
        const approval = state.approvalIndex.get(radio.getAttribute('data-approval-answer'));
        if (!approval) return;
        const index = Number(radio.getAttribute('data-question-index'));
        setAnswer(approval, index, 'option', radio.value);
        const textarea = panel.querySelector(
          `[data-approval-text="${cssEscape(approval.id)}"][data-question-index="${index}"]`
        );
        if (textarea) textarea.value = '';
        // Update only the radio group's visual state; do not replace an active
        // textarea or another control while the operator is using it.
        panel.querySelectorAll(`[data-approval-answer="${cssEscape(approval.id)}"][data-question-index="${index}"]`)
          .forEach((input) => {
            const selected = input === radio;
            input.checked = selected;
            const label = input.closest ? input.closest('.approval-option') : null;
            if (label) label.classList.toggle('selected', selected);
          });
      });

      panel.addEventListener('input', (event) => {
        const text = event.target.closest && event.target.closest('[data-approval-text]');
        if (text) {
          const approval = state.approvalIndex.get(text.getAttribute('data-approval-text'));
          if (!approval) return;
          const index = Number(text.getAttribute('data-question-index'));
          const limited = fitUtf8(text.value, MAX_ANSWER_BYTES);
          if (limited !== text.value) text.value = limited;
          setAnswer(approval, index, 'text', limited);
          panel.querySelectorAll(`[data-approval-answer="${cssEscape(approval.id)}"][data-question-index="${index}"]`)
            .forEach((input) => {
              input.checked = false;
              const label = input.closest ? input.closest('.approval-option') : null;
              if (label) label.classList.remove('selected');
            });
          return;
        }
        const feedback = event.target.closest && event.target.closest('[data-approval-feedback]');
        if (feedback) {
          const approval = state.approvalIndex.get(feedback.getAttribute('data-approval-feedback'));
          if (approval) {
            const limited = fitUtf8(feedback.value, MAX_FEEDBACK_BYTES);
            if (limited !== feedback.value) feedback.value = limited;
            setApprovalFeedback(approval, limited);
          }
        }
      });
    });
  }

  function cssEscape(value) {
    return String(value).replace(/[\"\]]/g, '\$&');
  }

  function countdownTick() {
    const nodes = document.querySelectorAll('.approval-countdown[data-expires]');
    let expired = false;
    nodes.forEach((node) => {
      const expires = Number(node.getAttribute('data-expires'));
      const left = expires - Date.now();
      if (left <= 0) {
        node.textContent = 'expired — failing closed';
        node.classList.add('urgent');
        expired = true;
      } else {
        node.textContent = 'expires in ' + fmtCountdown(left);
        node.classList.toggle('urgent', left <= 30000);
      }
    });
    if (expired && Date.now() - state.lastExpiredRefresh > 2500) {
      state.lastExpiredRefresh = Date.now();
      scheduleRefresh(800, false);
    }
  }

  function bind() {
    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => setTab(btn.getAttribute('data-tab')));
      btn.addEventListener('keydown', (event) => {
        const tabs = Array.from(document.querySelectorAll('.tab'));
        const current = tabs.indexOf(btn);
        let next = null;
        if (event.key === 'ArrowRight') next = (current + 1) % tabs.length;
        else if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = tabs.length - 1;
        if (next === null || current < 0 || !tabs[next]) return;
        event.preventDefault();
        setTab(tabs[next].getAttribute('data-tab'));
        tabs[next].focus();
      });
    });

    $('refreshBtn').addEventListener('click', () => {
      refreshAll(true, true);
      if (state.tab === 'diff') loadDiff(true);
    });

    $('eventFilters').addEventListener('click', (event) => {
      const btn = event.target.closest('[data-filter]');
      if (!btn) return;
      state.filter = btn.getAttribute('data-filter');
      document.querySelectorAll('#eventFilters .chip-btn').forEach((b) => {
        b.classList.toggle('active', b === btn);
        b.setAttribute('aria-pressed', String(b === btn));
      });
      renderTimeline(true);
    });

    if ($('setupGuide')) {
      $('setupHarness').addEventListener('change', () => {
        updateSetupCommand();
        renderSetupGuide();
      });
      const copy = $('copySetupCommand');
      const harness = $('setupHarness');
      if (copy && harness) {
        copy.addEventListener('click', async () => {
          const selectedHarness = harness.value;
          if (!SETUP_HARNESSES.has(selectedHarness)) return;
          const command = setupCommand(selectedHarness);
          try {
            if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
              throw new Error('Clipboard API unavailable');
            }
            await navigator.clipboard.writeText(command);
            copy.textContent = 'Copied';
            copy.setAttribute('data-copied', 'true');
          } catch (_) {
            copy.textContent = 'Copy failed — select the command';
            copy.removeAttribute('data-copied');
          }
        });
      }
      updateSetupCommand();
      renderSetupGuide();
    }
    const exportCopy = $('copyExportCommand');
    if (exportCopy) {
      exportCopy.addEventListener('click', async () => {
        const command = exportCommand();
        const status = $('exportCopyStatus');
        try {
          if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
            throw new Error('Clipboard API unavailable');
          }
          await navigator.clipboard.writeText(command);
          if (status) status.textContent = 'Command copied. Run it in your own terminal.';
          exportCopy.textContent = 'Copied';
        } catch (_) {
          if (status) status.textContent = 'Copy failed. Select the command and copy it manually.';
          exportCopy.textContent = 'Copy failed — select the command';
        }
      });
    }
    renderExportGuide();

    const search = $('timelineSearch');
    const clearSearch = $('clearTimelineSearch');
    const updateSearch = () => {
      state.timelineQuery = search.value;
      clearSearch.disabled = search.value.length === 0;
      renderTimeline(false);
    };
    const resetSearch = () => {
      search.value = '';
      updateSearch();
      search.focus();
    };
    search.addEventListener('input', updateSearch);
    search.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && search.value) {
        event.preventDefault();
        event.stopPropagation();
        resetSearch();
      }
    });
    clearSearch.addEventListener('click', resetSearch);

    $('timelineList').addEventListener('click', (event) => {
      const btn = event.target.closest('[data-toggle-seq]');
      if (!btn) return;
      const seq = Number(btn.getAttribute('data-toggle-seq'));
      if (!Number.isSafeInteger(seq)) return;
      const expanded = !state.expandedEvents.has(seq);
      if (expanded) state.expandedEvents.add(seq);
      else state.expandedEvents.delete(seq);
      // Update only this event's existing controls. Rebuilding the whole
      // timeline on every toggle loses keyboard focus and selection context.
      btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
      btn.setAttribute('aria-label', (expanded ? 'Hide' : 'Show') + ' payload for event ' + padSeq(seq));
      btn.textContent = expanded ? 'Hide payload' : 'Payload';
      const article = typeof btn.closest === 'function' ? btn.closest('[data-seq]') : null;
      const payload = article && typeof article.querySelector === 'function'
        ? article.querySelector('.event-payload') : null;
      if (payload) {
        payload.classList.toggle('hidden', !expanded);
        if (expanded) payload.removeAttribute('hidden');
        else payload.setAttribute('hidden', '');
      }
      // Record the post-toggle signature without replacing the timeline.
      // The next background poll can then keep this exact button focused.
      state.lastTimelineSig = currentTimelineSignature();
    });

    bindApprovalGates();

    $('allSessionsToggle').addEventListener('change', (event) => {
      state.allSessions = !!event.target.checked;
      renderApprovals();
    });

    $('sessionsList').addEventListener('keydown', (event) => {
      const current = event.target.closest('[data-session-id]');
      if (!current) return;
      const cards = Array.from($('sessionsList').querySelectorAll('[data-session-id]'));
      const index = cards.indexOf(current);
      if (index < 0 || cards.length === 0) return;
      let next = null;
      if (event.key === 'ArrowDown') next = (index + 1) % cards.length;
      else if (event.key === 'ArrowUp') next = (index - 1 + cards.length) % cards.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = cards.length - 1;
      if (next === null || !cards[next]) return;
      event.preventDefault();
      const nextId = cards[next].getAttribute('data-session-id');
      if (!setSessionTabStop(nextId)) return;
      const target = $('sessionsList').querySelector(`[data-session-id="${cssEscape(nextId)}"]`);
      if (target && typeof target.focus === 'function') target.focus();
      else if (cards[next] && typeof cards[next].focus === 'function') cards[next].focus();
    });
    $('sessionsList').addEventListener('focusin', (event) => {
      const card = event.target.closest('[data-session-id]');
      if (!card) return;
      setSessionTabStop(card.getAttribute('data-session-id'));
    });
    $('sessionsList').addEventListener('click', (event) => {
      const action = event.target.closest('[data-session-action]');
      if (action) {
        const name = action.getAttribute('data-session-action');
        if (name === 'refresh') {
          if ($('refreshBtn')) $('refreshBtn').focus();
          refreshAll(true, true);
        } else if (name === 'open-setup') {
          setTab('timeline');
          const guide = $('setupGuide');
          if (guide) guide.open = true;
          const harness = $('setupHarness');
          if (harness && typeof harness.focus === 'function') harness.focus();
        } else if (name === 'select-current') {
          const sessions = state.sessions || [];
          const current = sessions.some((entry) => entry && entry.session && entry.session.id === state.activeSessionId)
            ? state.activeSessionId
            : (sessions[0] && sessions[0].session && sessions[0].session.id);
          if (current) {
            state.restoreSessionFocusId = current;
            selectSession(current);
          }
        }
        return;
      }
      const card = event.target.closest('[data-session-id]');
      if (!card) return;
      selectSession(card.getAttribute('data-session-id'));
    });

    $('selectLiveBtn').addEventListener('click', () => {
      if (state.activeSessionId) selectSession(state.activeSessionId);
      else toast('No live session yet.', 'warn');
    });

    $('diffRefreshBtn').addEventListener('click', () => {
      invalidateRewind();
      state.diff = null;
      loadDiff(true);
    });
    $('rollbackBtn').addEventListener('click', startDryRun);
    $('rewindPanel').addEventListener('click', (event) => {
      const btn = event.target.closest('[data-rewind-action]');
      if (!btn || btn.disabled) return;
      const action = btn.getAttribute('data-rewind-action');
      if (action === 'confirm') confirmRewind();
      else if (action === 'cancel') invalidateRewind();
      else if (action === 'retry-preview') startDryRun();
      else if (action === 'dismiss') {
        state.rewindResult = null;
        state.rewindError = null;
        renderRewindPanel();
      }
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        if (state.rewindPlan || state.rewindPhase === 'preview') invalidateRewind();
      }
    });
  }

  function init() {
    bind();
    setConn(false, 'connecting');
    refreshAll(false, true);
    connectSSE();
    setInterval(() => {
      if (document.hidden) return;
      refreshAll(false, false);
    }, 2000);
    setInterval(countdownTick, 1000);
    // If the server is not ready yet on first paint, retry shortly.
    setTimeout(() => { if (!state.loadedOnce) refreshAll(false, true); }, 1200);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
