'use strict';

const queryInput = document.getElementById('query-input');
const analyzeBtn = document.getElementById('analyze-btn');
const loadingEl = document.getElementById('loading');
const loadingText = document.getElementById('loading-text');
const errorBanner = document.getElementById('error-banner');
const resultsEl = document.getElementById('results');
const verdictBanner = document.getElementById('verdict-banner');
const verdictIcon = document.getElementById('verdict-icon');
const verdictLabel = document.getElementById('verdict-label');
const inputInfo = document.getElementById('input-info');
const threatScoreNum = document.getElementById('threat-score-num');
const ringFill = document.getElementById('ring-fill');
const confidenceText = document.getElementById('confidence-text');
const cardsContainer = document.getElementById('cards-container');

// Example buttons
document.querySelectorAll('.example-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    queryInput.value = btn.dataset.value;
    queryInput.focus();
  });
});

// Enter key
queryInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') analyze();
});

analyzeBtn.addEventListener('click', analyze);

async function analyze() {
  const value = queryInput.value.trim();
  if (!value) return;

  setLoading(true);
  hideError();
  hideResults();

  try {
    const res = await fetch('/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ value }),
    });
    const data = await res.json();
    if (!res.ok) {
      showError(data.detail || 'An unexpected error occurred.');
      return;
    }
    renderResults(data);
  } catch (err) {
    showError('Could not reach the server. Is it running?');
  } finally {
    setLoading(false);
  }
}

function setLoading(on) {
  analyzeBtn.disabled = on;
  loadingEl.classList.toggle('hidden', !on);
  if (on) {
    const type = guessInputType(queryInput.value.trim());
    loadingText.textContent = type === 'url' || type === 'domain'
      ? 'Querying threat intelligence sources (urlscan may take ~30s)...'
      : 'Querying threat intelligence sources...';
  }
}

function guessInputType(v) {
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return 'ip';
  if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(v)) return 'hash';
  return 'domain';
}

function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.classList.remove('hidden');
}

function hideError() {
  errorBanner.classList.add('hidden');
}

function hideResults() {
  resultsEl.classList.add('hidden');
}

// ---- Verdict Rendering ----

const VERDICT_CONFIG = {
  malicious: { label: 'MALICIOUS', icon: '🚨', cls: 'malicious', ringColor: '#ef4444' },
  suspicious: { label: 'SUSPICIOUS', icon: '⚠️', cls: 'suspicious', ringColor: '#f59e0b' },
  clean:      { label: 'CLEAN',      icon: '✅', cls: 'clean',     ringColor: '#22c55e' },
  unknown:    { label: 'UNKNOWN',    icon: '❓', cls: 'unknown',   ringColor: '#94a3b8' },
};

function renderResults(data) {
  const cfg = VERDICT_CONFIG[data.verdict] || VERDICT_CONFIG.unknown;

  // Verdict banner
  verdictBanner.className = `verdict-banner ${cfg.cls}`;
  verdictIcon.textContent = cfg.icon;
  verdictLabel.textContent = cfg.label;
  inputInfo.textContent = `${data.input_type.toUpperCase()}  ·  ${data.input_value}`;

  // Score ring (circumference = 2π×32 ≈ 201)
  const circumference = 201;
  const offset = circumference - (data.threat_score / 100) * circumference;
  ringFill.style.strokeDashoffset = offset;
  ringFill.style.stroke = cfg.ringColor;
  threatScoreNum.textContent = data.threat_score;
  confidenceText.textContent = `Confidence: ${data.confidence}%`;

  // Cards
  cardsContainer.innerHTML = '';
  data.results.forEach(r => {
    const card = buildCard(r, data.input_type);
    cardsContainer.appendChild(card);
  });

  resultsEl.classList.remove('hidden');
}

// ---- Card Builders ----

function buildCard(result, inputType) {
  const card = document.createElement('div');
  card.className = 'card';

  const header = buildCardHeader(result);
  card.appendChild(header);

  const body = document.createElement('div');
  body.className = 'card-body';

  if (result.status !== 'ok' || !result.data) {
    const msg = document.createElement('p');
    msg.className = 'card-error';
    msg.textContent = result.error_message || statusMessage(result.status);
    body.appendChild(msg);

    // Show result URL for urlscan timeout
    if (result.status === 'timeout' && result.data?.result_url) {
      const link = makeReportLink(result.data.result_url, 'View scan result');
      body.appendChild(link);
    }
  } else {
    if (result.source === 'virustotal') {
      renderVTBody(body, result.data, inputType);
    } else if (result.source === 'abuseipdb') {
      renderAbuseBody(body, result.data);
    } else if (result.source === 'urlscan') {
      renderUrlscanBody(body, result.data);
    }
  }

  // Raw data toggle
  if (result.data) {
    const toggle = document.createElement('button');
    toggle.className = 'raw-toggle';
    toggle.textContent = 'Show raw data';
    const raw = document.createElement('pre');
    raw.className = 'raw-data hidden';
    raw.textContent = JSON.stringify(result.data, null, 2);
    toggle.addEventListener('click', () => {
      const open = raw.classList.toggle('hidden');
      toggle.textContent = open ? 'Show raw data' : 'Hide raw data';
    });
    body.appendChild(toggle);
    body.appendChild(raw);
  }

  card.appendChild(body);
  return card;
}

function buildCardHeader(result) {
  const header = document.createElement('div');
  header.className = 'card-header';

  const title = document.createElement('div');
  title.className = 'card-title';

  const SOURCE_LABELS = {
    virustotal: 'VirusTotal',
    abuseipdb: 'AbuseIPDB',
    urlscan: 'urlscan.io',
  };

  title.innerHTML = `<span>${SOURCE_LABELS[result.source] || result.source}</span>`;

  const badge = document.createElement('span');
  badge.className = `card-status status-${result.status}`;
  badge.textContent = result.status.replace('_', ' ');

  header.appendChild(title);
  header.appendChild(badge);
  return header;
}

function renderVTBody(body, data, inputType) {
  const malicious = data.malicious || 0;
  const suspicious = data.suspicious || 0;
  const total = data.total_engines || 0;

  // Detection bar
  if (total > 0) {
    const barDiv = document.createElement('div');
    barDiv.className = 'detection-bar';

    const ratioRow = document.createElement('div');
    ratioRow.className = 'detection-ratio-text';
    const flagged = malicious + suspicious;
    ratioRow.innerHTML = `
      <span>
        <span class="engines-flagged ${malicious > 0 ? 'malicious-text' : suspicious > 0 ? 'suspicious-text' : ''}">${flagged} / ${total}</span>
        engines detected
      </span>
      <span style="color:var(--text-muted); font-size:0.75rem">${data.detection_ratio}</span>
    `;

    const track = document.createElement('div');
    track.className = 'bar-track';
    const fill = document.createElement('div');
    fill.className = 'bar-fill';
    const pct = (flagged / total) * 100;
    fill.style.width = pct + '%';
    fill.style.background = malicious > 0 ? 'var(--malicious)' : suspicious > 0 ? 'var(--suspicious)' : 'var(--clean)';
    track.appendChild(fill);
    barDiv.appendChild(ratioRow);
    barDiv.appendChild(track);
    body.appendChild(barDiv);
  }

  // Additional metadata by type
  const rows = [];
  if (data.country) rows.push(['Country', data.country]);
  if (data.asn) rows.push(['ASN', `AS${data.asn} ${data.as_owner || ''}`]);
  if (data.file_type) rows.push(['File Type', data.file_type]);
  if (data.file_size) rows.push(['Size', formatBytes(data.file_size)]);
  if (data.sha256) rows.push(['SHA256', truncate(data.sha256, 20)]);
  if (data.registrar) rows.push(['Registrar', data.registrar]);
  if (data.title) rows.push(['Page Title', data.title]);
  if (data.last_analysis_date) rows.push(['Last Analysis', formatDate(data.last_analysis_date)]);

  rows.forEach(([label, value]) => body.appendChild(metricRow(label, value)));

  // Flagged engines
  if (data.flagged_engines && data.flagged_engines.length > 0) {
    const enginesDiv = document.createElement('div');
    enginesDiv.className = 'engines-list';
    const engTitle = document.createElement('div');
    engTitle.className = 'engines-list-title';
    engTitle.textContent = `Detected by (${data.flagged_engines.length})`;
    enginesDiv.appendChild(engTitle);
    data.flagged_engines.forEach(e => {
      const tag = document.createElement('span');
      tag.className = 'engine-tag';
      tag.textContent = e.result ? `${e.engine}: ${e.result}` : e.engine;
      enginesDiv.appendChild(tag);
    });
    body.appendChild(enginesDiv);
  }

  if (data.report_url) body.appendChild(makeReportLink(data.report_url, 'View on VirusTotal'));
}

function renderAbuseBody(body, data) {
  const score = data.abuse_confidence_score || 0;
  const scoreEl = document.createElement('div');
  scoreEl.className = `abuse-score ${score >= 70 ? 'score-high' : score >= 25 ? 'score-medium' : 'score-low'}`;
  scoreEl.textContent = `${score}%`;
  const scoreLabel = document.createElement('div');
  scoreLabel.style.cssText = 'color:var(--text-muted); font-size:0.8rem; margin-bottom:12px';
  scoreLabel.textContent = 'Abuse Confidence Score';
  body.appendChild(scoreEl);
  body.appendChild(scoreLabel);

  const rows = [];
  if (data.total_reports != null) rows.push(['Total Reports', data.total_reports]);
  if (data.country) rows.push(['Country', data.country]);
  if (data.isp) rows.push(['ISP', data.isp]);
  if (data.usage_type) rows.push(['Usage Type', data.usage_type]);
  if (data.domain) rows.push(['Domain', data.domain]);
  if (data.last_reported) rows.push(['Last Reported', formatDate(data.last_reported)]);

  rows.forEach(([label, value]) => {
    const row = metricRow(label, value);
    if (label === 'Country' && data.is_tor) {
      const badge = document.createElement('span');
      badge.className = 'tor-badge';
      badge.textContent = 'TOR';
      row.querySelector('.metric-value').appendChild(badge);
    }
    body.appendChild(row);
  });

  if (data.report_url) body.appendChild(makeReportLink(data.report_url, 'View on AbuseIPDB'));
}

function renderUrlscanBody(body, data) {
  // Screenshot
  if (data.screenshot_url) {
    const imgWrap = document.createElement('div');
    imgWrap.className = 'screenshot-container';
    const img = document.createElement('img');
    img.src = data.screenshot_url;
    img.alt = 'Page screenshot';
    img.loading = 'lazy';
    imgWrap.appendChild(img);
    body.appendChild(imgWrap);
  }

  const rows = [];
  if (data.page_title) rows.push(['Page Title', data.page_title]);
  if (data.page_ip) rows.push(['Server IP', data.page_ip]);
  if (data.page_country) rows.push(['Country', data.page_country]);
  if (data.verdict_malicious != null) rows.push(['Malicious', data.verdict_malicious ? 'Yes' : 'No']);
  if (data.verdict_score != null) rows.push(['Verdict Score', data.verdict_score]);
  if (data.domains && data.domains.length) rows.push(['Domains Contacted', data.domains.slice(0, 3).join(', ')]);
  if (data.verdict_tags && data.verdict_tags.length) rows.push(['Tags', data.verdict_tags.join(', ')]);

  rows.forEach(([label, value]) => body.appendChild(metricRow(label, value)));

  if (data.report_url) body.appendChild(makeReportLink(data.report_url, 'View on urlscan.io'));
}

// ---- Helpers ----

function metricRow(label, value) {
  const row = document.createElement('div');
  row.className = 'metric-row';
  const lEl = document.createElement('span');
  lEl.className = 'metric-label';
  lEl.textContent = label;
  const vEl = document.createElement('span');
  vEl.className = 'metric-value';
  vEl.textContent = String(value);
  row.appendChild(lEl);
  row.appendChild(vEl);
  return row;
}

function makeReportLink(url, text) {
  const a = document.createElement('a');
  a.className = 'report-link';
  a.href = url;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.innerHTML = `${text} <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`;
  return a;
}

function statusMessage(status) {
  const map = {
    not_found: 'No data found for this indicator.',
    error: 'Service returned an error.',
    timeout: 'Scan timed out.',
    disabled: 'Service not configured (API key missing).',
  };
  return map[status] || 'Unknown status.';
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

function formatDate(val) {
  if (!val) return '';
  const d = typeof val === 'number' ? new Date(val * 1000) : new Date(val);
  return isNaN(d) ? String(val) : d.toLocaleDateString();
}

function truncate(str, n) {
  return str && str.length > n ? str.slice(0, n) + '…' : str;
}
