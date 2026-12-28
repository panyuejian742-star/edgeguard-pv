'use strict';

const $ = id => document.getElementById(id);
const DEVICE_API = '/api/v1/live/devices/';
const DIAGNOSIS_API = '/api/v1/diagnoses';
const EVIDENCE_API = {
  session: '/api/v1/live/evidence/',
  history: '/api/v1/unified/evidence/'
};
const EVIDENCE_ID = /^[a-f0-9]{64}$/;
const STATES = {
  INSUFFICIENT_ACTIVE_EVIDENCE: ['记录不足，暂无法判断', ''],
  RECORDED_NO_VALID_DATA_CAUSE_UNDETERMINED: ['数据停更，原因待查', 'warning'],
  GATEWAY_MODBUS_READ_ERROR_OBSERVED: ['采集读取异常', 'warning'],
  GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS: ['读取异常，数据可能过期', 'warning'],
  WATCHDOG_CLEAR_FC03_RECOVERY_UNVERIFIED: ['停更告警已解除，采集恢复待核实', 'warning'],
  FC03_AND_VALID_DATA_RECOVERY_OBSERVED: ['已观察到采集恢复', 'success']
};
const CERTAINTY = { OBSERVED: '已观察', ASSOCIATED: '观察到相关性' };
const EVIDENCE_TYPES = { FC03: '设备读取（FC03）', JOURNAL: '网关日志' };
const MODEL_STATUS = {
  MODEL_NOT_REQUIRED: '规则诊断',
  MODEL_DISABLED_RULE_ONLY: '模型未启用',
  MODEL_BUDGET_EXHAUSTED_RULE_ONLY: '模型用量已达上限',
  MODEL_DRAFT_PENDING_HUMAN_REVIEW: '已有模型草稿',
  MODEL_RESERVED: '模型请求状态待核对',
  MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY: '模型结果待核对',
  MODEL_FAILED_NO_AUTO_RETRY: '模型执行失败'
};
const DECISIONS = {
  APPROVED_FOR_REFERENCE: '已批准，仅供参考',
  REJECTED: '已驳回',
  ESCALATED: '已转交人工处理'
};
const dateFormat = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'medium' });

function node(tag, className, content) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (content !== undefined) element.textContent = content;
  return element;
}

function setText(id, content) {
  const element = $(id);
  if (element.textContent !== String(content)) element.textContent = content;
}

function placeholder(id, message, failed = false) {
  $(id).replaceChildren(node('p', failed ? 'placeholder failure' : 'placeholder', message));
}

function badge(text, tone = '') {
  return node('span', ['badge', tone].filter(Boolean).join(' '), text);
}

function stateInfo(verdict) {
  return Object.hasOwn(STATES, verdict) ? STATES[verdict] : ['状态未识别', ''];
}

function dateLabel(ms) {
  const date = new Date(ms);
  return Number.isFinite(ms) && Number.isFinite(date.getTime()) ? dateFormat.format(date) : '时间未提供';
}

async function getJSON(path) {
  const response = await fetch(path, { cache: 'no-store', signal: AbortSignal.timeout(8000) });
  if (!response.ok) {
    const error = new Error(`HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

function evidenceButton(id, source) {
  const button = node('button', 'evidence-link', `证据 ${id.slice(0, 12)}…`);
  button.type = 'button';
  button.title = id;
  button.addEventListener('click', () => {
    $('evidence-source').value = source;
    $('evidence-input').value = id;
    navigate('evidence');
    void inspectEvidence();
  });
  return button;
}

function evidenceLinks(ids, source) {
  const links = node('div', 'evidence-links');
  for (const id of ids) {
    if (typeof id === 'string' && EVIDENCE_ID.test(id)) {
      links.append(evidenceButton(id, source));
    } else {
      links.append(node('span', 'failure', '证据编号无效'));
    }
  }
  return links;
}

function renderDevices(data) {
  setText('device-count', data.device_states.length);
  setText('pending-count', data.pending);
  setText('issue-count', data.device_states.filter(device => stateInfo(device.verdict)[1] === 'warning').length);
  setText('session-activity', data.source_activity === 'RECENT_LEDGER_CURSOR_ADVANCE'
    ? '近期有采集记录更新' : '近期未观察到记录更新');
  setText('gateway-state', data.gateway_process_confirmed === true
    ? '已确认网关进程运行。' : '网关运行状态尚未核实。');
  if (!data.device_states.length) {
    placeholder('device-list', '暂无设备采集记录。');
    return;
  }
  const cards = data.device_states.map(device => {
    const card = node('article', 'record');
    const [label, tone] = stateInfo(device.verdict);
    card.append(node('h3', 'device-id', device.device_id), badge(label, tone));
    return card;
  });
  $('device-list').replaceChildren(...cards);
}

function renderTimeline(records) {
  const rows = records.flatMap(record => record.transitions.map(event => ({ ...event, device_id: record.device_id })));
  rows.sort((a, b) => b.at_ms - a.at_ms || b.transition_id - a.transition_id);
  setText('transition-count', `${records.some(record => record.truncated) ? '最近 ' : ''}${rows.length} 条`);
  if (!rows.length) {
    placeholder('timeline-content', '暂无异常或恢复记录。');
    return;
  }
  const cards = rows.map(event => {
    const card = node('article', 'record timeline-record');
    const [label, tone] = stateInfo(event.current);
    const [previous] = stateInfo(event.previous);
    card.append(
      badge(label, tone),
      node('p', 'meta', `记录 #${event.transition_id} · ${event.device_id} · ${dateLabel(event.at_ms)}`),
      node('p', 'meta', `变化前：${previous}`),
      evidenceLinks(event.evidence_ids, 'session')
    );
    return card;
  });
  $('timeline-content').replaceChildren(...cards);
}

function claimBlock(claim, source) {
  const block = node('div', 'claim');
  block.append(
    badge(Object.hasOwn(CERTAINTY, claim.certainty) ? CERTAINTY[claim.certainty] : '判断依据'),
    node('p', '', claim.statement_cn),
    evidenceLinks(claim.evidence_ids, source)
  );
  return block;
}

function renderHistory({ count, detail }) {
  setText('diagnosis-count', count);
  setText('model-name', `${detail.device_id} · ${detail.model} · ${detail.diagnosis_id}`);
  setText('review-label', detail.review_status === 'PENDING_REVIEW' ? '待人工确认' : '审核状态未核实');
  $('diagnosis-claims').replaceChildren(...detail.claims.map(claim => claimBlock(claim, 'history')));
  $('check-list').replaceChildren(...detail.recommended_checks.map(check => node('li', '', check.text_cn)));
  $('checks').hidden = !detail.recommended_checks.length;
}

function renderLinkage(data) {
  const matched = data.linkage_result === 'LEDGER_PIN_AND_ALL_REFERENCES_MATCH';
  const summary = node('p', 'linkage-summary');
  summary.append(
    badge(matched ? '证据引用已匹配' : '证据引用未全部匹配', matched ? 'success' : 'warning'),
    node('span', '', `${data.references_found_count} / ${data.referenced_count} 条历史证据`)
  );
  const details = node('details', 'verification');
  details.append(
    node('summary', '', '查看校验信息'),
    node('p', 'meta', `采集记录文件的 SHA-256：${data.configured_ledger_sha256_verified ?? '未提供'}`)
  );
  $('linkage-status').replaceChildren(summary, details);
}

function evidenceFields(data, source) {
  const fields = node('dl', 'evidence-fields');
  const entries = [
    ['来源', source === 'history' ? 'AI 历史报告' : '本次采集记录'],
    ['设备', data.device_id],
    ['记录时间', dateLabel(data.at_ms)],
    ['记录类型', Object.hasOwn(EVIDENCE_TYPES, data.layer) ? EVIDENCE_TYPES[data.layer] : '类型未识别'],
    ['原始记录', data.raw_observation_included ? '已提供' : '当前服务未公开原文']
  ];
  for (const [label, value] of entries) fields.append(node('dt', '', label), node('dd', '', value));
  return fields;
}

let evidenceQuery = 0;

async function inspectEvidence() {
  const query = ++evidenceQuery;
  const source = $('evidence-source').value;
  const id = $('evidence-input').value.trim().toLowerCase();
  if (!EVIDENCE_ID.test(id)) {
    placeholder('evidence-result', '请输入 64 位证据编号，可使用数字 0–9 和字母 A–F。', true);
    return;
  }
  placeholder('evidence-result', '正在查询…');
  try {
    const data = await getJSON(EVIDENCE_API[source] + id);
    if (query !== evidenceQuery) return;
    const expectedSource = source === 'history' ? 'FROZEN_READONLY' : 'LIVE_READONLY';
    if (data.evidence_id !== id || data.source_mode !== expectedSource || !data.reference_found_in_ledger) {
      throw new Error('Evidence response does not match query');
    }
    const result = $('evidence-result');
    result.replaceChildren(
      node('strong', '', '已找到采集记录'),
      node('p', 'evidence-id', data.evidence_id),
      evidenceFields(data, source)
    );
    if (data.raw_observation_included && typeof data.observation === 'string') {
      result.append(node('pre', 'observation', data.observation));
    }
    const verification = node('details', 'verification');
    verification.append(
      node('summary', '', '查看校验信息'),
      node('p', 'meta', `原始记录的 SHA-256：${data.raw_observation_sha256 ?? '未提供'}`),
      node('p', 'meta', data.evidence_id_content_digest_independently_verified
        ? '证据编号与原始内容的对应关系已独立核验。' : '证据编号与原始内容的对应关系尚未独立核验。')
    );
    result.append(verification);
  } catch (error) {
    if (query !== evidenceQuery) return;
    placeholder('evidence-result', error.status === 404
      ? '所选来源中没有找到这条证据。'
      : '暂时无法查询证据，请稍后重试。', true);
  }
}

function verifiedDecision(item, schema) {
  return schema === 'INITIALIZED' && item.review_authority === 'VERIFIED_PERSISTED_DECISION'
    && Object.hasOwn(DECISIONS, item.review_state)
    && Number.isSafeInteger(item.review_audit_seq) && item.review_audit_seq > 0;
}

function reviewStatus(item, schema) {
  if (verifiedDecision(item, schema)) return DECISIONS[item.review_state];
  if (item.review_authority === 'VERIFIED_MODEL_STATUS_NO_DECISION') {
    if (item.review_state === 'PENDING_REVIEW' && item.model_status === 'MODEL_DRAFT_PENDING_HUMAN_REVIEW') {
      return '待人工确认';
    }
    if (item.review_state === 'MODEL_OUTCOME_UNKNOWN') return '模型结果需核对';
    if (item.review_state === 'RULE_ONLY') return '无需模型审核';
  }
  return '审核状态未核实';
}

function renderReview(payload) {
  const { items, review_schema: schema } = payload;
  const pending = [];
  const decisions = [];
  const other = [];
  for (const item of items) {
    const label = reviewStatus(item, schema);
    const card = node('article', 'record');
    card.append(
      node('h3', '', label),
      node('p', 'meta', `记录 #${item.transition_id} · ${item.device_id} · ${dateLabel(item.at_ms)}`)
    );
    if (verifiedDecision(item, schema)) {
      card.append(node('p', 'meta', `审核记录编号 ${item.review_audit_seq}`));
      decisions.push(card);
    } else if (label === '待人工确认') {
      pending.push(card);
    } else if (label !== '无需模型审核') {
      other.push(card);
    }
  }
  setText('review-schema', schema === 'INITIALIZED' ? '审核记录已启用' : '审核记录尚未建立');
  setText('review-pending', pending.length);
  setText('review-reviewed', decisions.length);
  const rows = [...pending, ...other, ...decisions];
  if (!rows.length) {
    placeholder('review-items', '本次返回的诊断中，暂无需要确认的模型建议或已核验的审核决定。');
    return;
  }
  $('review-items').replaceChildren(...rows);
}

function renderDiagnoses(payload) {
  const { items, count, review_schema: schema } = payload;
  if (payload.scope !== 'NEW_D2_TRANSITIONS_ONLY' || !Array.isArray(items) || items.length !== count
      || !['INITIALIZED', 'NOT_INITIALIZED'].includes(schema)) {
    throw new Error('Invalid diagnosis response');
  }
  setText('latest-d3', count ? `${count} 条诊断记录` : '暂无新增诊断');
  setText('d3-count', `${count} 条${count === payload.truncated_to_latest ? '（最近）' : ''}`);
  renderReview(payload);
  if (!count) {
    placeholder('d3-new-events', '本次采集暂无新增故障诊断。');
    return;
  }
  const cards = items.map(item => {
    const card = node('article', 'record diagnosis-record');
    const [label] = stateInfo(item.current);
    const heading = node('div', 'panel-heading');
    heading.append(node('h3', '', label), badge(reviewStatus(item, schema)));
    const model = Object.hasOwn(MODEL_STATUS, item.model_status) ? MODEL_STATUS[item.model_status] : '模型状态未识别';
    card.append(
      heading,
      node('p', 'meta', `记录 #${item.transition_id} · ${item.device_id} · ${dateLabel(item.at_ms)}`),
      node('p', 'meta', model),
      ...item.claims_verified_by_rules.map(claim => claimBlock(claim, 'session'))
    );
    return card;
  });
  $('d3-new-events').replaceChildren(...cards);
}

const rendered = new Map();

async function refreshSection(key, load, render, onError) {
  try {
    const data = await load();
    const signature = JSON.stringify(data);
    if (rendered.get(key) !== signature) {
      render(data);
      rendered.set(key, signature);
    }
    return true;
  } catch {
    if (rendered.get(key) !== null) {
      onError();
      rendered.set(key, null);
    }
    return false;
  }
}

async function loadHistory() {
  const list = await getJSON(DIAGNOSIS_API);
  const id = list.items?.[0]?.diagnosis_id;
  if (list.count !== 1 || list.items.length !== 1 || !/^d3-[0-9a-f]{16}$/.test(id)) {
    throw new Error('Invalid historical diagnosis list');
  }
  const detail = await getJSON(`${DIAGNOSIS_API}/${id}`);
  if (detail.diagnosis_id !== id || detail.temporal_scope !== 'HISTORICAL_FROZEN_SNAPSHOT') {
    throw new Error('Invalid historical diagnosis detail');
  }
  return { count: list.count, detail };
}

async function refresh() {
  const button = $('refresh');
  if (button.disabled) return;
  button.disabled = true;
  const status = getJSON('/api/v1/live/status').then(data => {
    if (data.source_temporal_scope !== 'LIVE_SOURCE_ON_DEMAND') throw new Error('Invalid device source');
    return data;
  });
  try {
    const results = await Promise.all([
      getJSON('/healthz').then(health => health?.status === 'READY_LIVE_SOURCE_READONLY_PLUS_HISTORICAL_D3', () => false),
      refreshSection('devices', async () => {
        const { device_states, pending, source_activity, gateway_process_confirmed } = await status;
        return { device_states, pending, source_activity, gateway_process_confirmed };
      }, renderDevices, () => {
        for (const id of ['device-count', 'issue-count', 'pending-count']) setText(id, '—');
        setText('session-activity', '暂时无法读取采集记录');
        setText('gateway-state', '网关运行状态尚未核实。');
        placeholder('device-list', '暂时无法读取设备采集状态。', true);
      }),
      refreshSection('timeline', async () => {
        const data = await status;
        return Promise.all(data.device_states.map(device => getJSON(`${DEVICE_API}${device.device_id}/transitions`)));
      }, renderTimeline, () => {
        setText('transition-count', '—');
        placeholder('timeline-content', '暂时无法读取异常与恢复记录。', true);
      }),
      refreshSection('history', loadHistory, renderHistory, () => {
        setText('diagnosis-count', '—');
        setText('model-name', '暂时无法读取历史报告。');
        setText('review-label', '审核状态未核实');
        $('diagnosis-claims').replaceChildren();
        $('checks').hidden = true;
      }),
      refreshSection('linkage', () => getJSON('/api/v1/unified/d3-linkage'), renderLinkage, () => {
        placeholder('linkage-status', '暂时无法核对历史证据引用。', true);
      }),
      refreshSection('diagnoses', () => getJSON('/api/v1/live/d3-events'), renderDiagnoses, () => {
        setText('latest-d3', '暂时无法读取诊断');
        for (const id of ['d3-count', 'review-pending', 'review-reviewed']) setText(id, '—');
        setText('review-schema', '审核状态未核实');
        placeholder('review-items', '暂时无法读取人工审核记录。', true);
        placeholder('d3-new-events', '暂时无法读取故障诊断记录。', true);
      })
    ]);
    setText('load-state', results.every(Boolean) ? '数据已读取' : '部分数据暂不可用');
    $('load-state').classList.toggle('failure', results.some(result => !result));
  } finally {
    button.disabled = false;
  }
}

const PAGE_NAMES = {
  overview: '总览',
  devices: '设备管理',
  diagnosis: '故障诊断',
  history: 'AI 诊断历史',
  review: '人工审核',
  evidence: '证据查询'
};
const LEGACY_PAGES = { timeline: 'devices', 'live-d3': 'diagnosis', diagnoses: 'history' };
const panels = document.querySelectorAll('[data-page]');
const sidebarLinks = document.querySelectorAll('.nav [data-nav]');
let activePage;

function pageFromHash() {
  let route;
  try {
    route = decodeURIComponent(location.hash.slice(1));
  } catch {
    return 'overview';
  }
  if (Object.hasOwn(LEGACY_PAGES, route)) return LEGACY_PAGES[route];
  return Object.hasOwn(PAGE_NAMES, route) ? route : 'overview';
}

// The fragment names a route. No content element uses the route as its ID.
function showPage(page, focusHeading) {
  if (page === activePage) return;
  activePage = page;
  for (const panel of panels) panel.hidden = panel.dataset.page !== page;
  for (const link of sidebarLinks) {
    if (link.dataset.nav === page) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  document.title = `${PAGE_NAMES[page]} · 智链卫士 EdgeGuard`;
  window.scrollTo(0, 0);
  if (focusHeading) $(`${page}-title`).focus({ preventScroll: true });
}

function syncPage() {
  const page = pageFromHash();
  if (location.hash && location.hash !== `#${page}`) history.replaceState(null, '', `#${page}`);
  showPage(page, activePage !== undefined);
}

function navigate(page) {
  if (page === activePage) return;
  history.pushState(null, '', `#${page}`);
  showPage(page, true);
}

history.scrollRestoration = 'manual';
for (const link of document.querySelectorAll('[data-nav]')) {
  link.addEventListener('click', event => {
    if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(link.dataset.nav);
  });
}
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  $(`${activePage}-title`).focus();
});
window.addEventListener('popstate', syncPage);
window.addEventListener('hashchange', syncPage);
syncPage();

$('refresh').addEventListener('click', () => {
  setText('load-state', '正在刷新数据…');
  void refresh();
});
$('evidence-form').addEventListener('submit', event => {
  event.preventDefault();
  void inspectEvidence();
});
$('evidence-form').addEventListener('input', () => {
  evidenceQuery += 1;
  $('evidence-result').replaceChildren();
});

void refresh();
setInterval(() => {
  if (!document.hidden) void refresh();
}, 5000);
