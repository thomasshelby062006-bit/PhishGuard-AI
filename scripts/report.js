/**
 * PhishGuard AI — Report Renderer
 * Builds and displays the visual threat analysis report
 */

class ReportRenderer {
  constructor() {
    this._animationDelay = 80; // ms stagger for finding cards
  }

  /**
   * Render the full report into a container element
   * @param {HTMLElement} container
   * @param {Object} result - Result from AIEngine.score()
   * @param {string} inputValue - The analyzed URL or email text
   */
  render(container, result, inputValue) {
    container.innerHTML = '';

    // 1. Gauge + summary card
    container.appendChild(this._buildGaugeCard(result));

    // 2. Severity breakdown bar
    container.appendChild(this._buildSeverityBar(result));

    // 3. Advice panel
    if (result.advice && result.advice.length > 0) {
      container.appendChild(this._buildAdvicePanel(result));
    }

    // 4. Findings section
    container.appendChild(this._buildFindingsSection(result));

    // 5. Action buttons
    container.appendChild(this._buildActions(result, inputValue));

    // 6. Meta info
    container.appendChild(this._buildMeta(result, inputValue));

    // Animate gauge needle
    this._animateGauge(result.score, result.color);
  }

  // ──────────────────────────────────────────────────────────────────
  // GAUGE CARD
  // ──────────────────────────────────────────────────────────────────
  _buildGaugeCard(result) {
    const card = document.createElement('div');
    card.className = 'gauge-container';

    // SVG Gauge
    const svg = this._buildGaugeSVG(result.score, result.color);
    card.appendChild(svg);

    // Threat badge
    const badge = document.createElement('div');
    badge.className = `threat-badge ${result.badgeClass}`;
    badge.innerHTML = `${result.emoji} ${result.label}`;
    card.appendChild(badge);

    // Confidence
    const conf = document.createElement('div');
    conf.style.cssText = 'font-size:12px;color:var(--text-muted);margin-top:6px;font-family:var(--font-mono)';
    conf.textContent = `AI Confidence: ${result.confidence}%`;
    card.appendChild(conf);

    // Summary
    const summary = document.createElement('p');
    summary.className = 'gauge-summary';
    summary.textContent = result.summary;
    card.appendChild(summary);

    return card;
  }

  _buildGaugeSVG(score, color) {
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('class', 'gauge-svg');
    svg.setAttribute('viewBox', '0 0 280 155');

    // Background arc (grey)
    const bgArc = document.createElementNS(svgNS, 'path');
    bgArc.setAttribute('d', this._describeArc(140, 130, 100, 180, 0));
    bgArc.setAttribute('fill', 'none');
    bgArc.setAttribute('stroke', 'rgba(255,255,255,0.06)');
    bgArc.setAttribute('stroke-width', '18');
    bgArc.setAttribute('stroke-linecap', 'round');
    svg.appendChild(bgArc);

    // Color zones (safe → suspicious → high → phishing)
    const zones = [
      { start: 180, end: 135, color: '#00ff87', opacity: 0.25 },  // safe
      { start: 135, end: 90, color: '#ffd000', opacity: 0.25 },   // suspicious
      { start: 90, end: 45, color: '#ff8c00', opacity: 0.25 },    // high
      { start: 45, end: 0, color: '#ff2d55', opacity: 0.25 }      // phishing
    ];
    for (const z of zones) {
      const arc = document.createElementNS(svgNS, 'path');
      arc.setAttribute('d', this._describeArc(140, 130, 100, z.start, z.end));
      arc.setAttribute('fill', 'none');
      arc.setAttribute('stroke', z.color);
      arc.setAttribute('stroke-width', '18');
      arc.setAttribute('stroke-linecap', 'butt');
      arc.setAttribute('stroke-opacity', z.opacity);
      svg.appendChild(arc);
    }

    // Score arc (colored, animated from 0)
    const scoreArc = document.createElementNS(svgNS, 'path');
    const scoreAngle = 180 - (score * 1.8);
    scoreArc.setAttribute('id', 'score-arc');
    scoreArc.setAttribute('d', this._describeArc(140, 130, 100, 180, 180)); // Start at 0
    scoreArc.setAttribute('fill', 'none');
    scoreArc.setAttribute('stroke', color);
    scoreArc.setAttribute('stroke-width', '18');
    scoreArc.setAttribute('stroke-linecap', 'round');
    scoreArc.setAttribute('filter', `drop-shadow(0 0 6px ${color})`);
    svg.appendChild(scoreArc);

    // Needle
    const needle = document.createElementNS(svgNS, 'line');
    needle.setAttribute('id', 'gauge-needle');
    needle.setAttribute('class', 'gauge-needle');
    needle.setAttribute('x1', '140');
    needle.setAttribute('y1', '130');
    needle.setAttribute('x2', '140');  // Will be updated
    needle.setAttribute('y2', '38');
    needle.setAttribute('stroke', '#ffffff');
    needle.setAttribute('stroke-width', '2.5');
    needle.setAttribute('stroke-linecap', 'round');
    needle.setAttribute('transform', 'rotate(-90, 140, 130)'); // Start at 0 (left)
    svg.appendChild(needle);

    // Needle center dot
    const dot = document.createElementNS(svgNS, 'circle');
    dot.setAttribute('cx', '140');
    dot.setAttribute('cy', '130');
    dot.setAttribute('r', '6');
    dot.setAttribute('fill', '#ffffff');
    dot.setAttribute('filter', `drop-shadow(0 0 4px ${color})`);
    svg.appendChild(dot);

    // Score text
    const scoreText = document.createElementNS(svgNS, 'text');
    scoreText.setAttribute('id', 'gauge-score-text');
    scoreText.setAttribute('x', '140');
    scoreText.setAttribute('y', '110');
    scoreText.setAttribute('text-anchor', 'middle');
    scoreText.setAttribute('dominant-baseline', 'middle');
    scoreText.setAttribute('font-size', '36');
    scoreText.setAttribute('font-weight', '900');
    scoreText.setAttribute('font-family', 'Inter, sans-serif');
    scoreText.setAttribute('fill', color);
    scoreText.textContent = '0';
    svg.appendChild(scoreText);

    // "/100" label
    const label = document.createElementNS(svgNS, 'text');
    label.setAttribute('x', '140');
    label.setAttribute('y', '125');
    label.setAttribute('text-anchor', 'middle');
    label.setAttribute('font-size', '11');
    label.setAttribute('font-family', 'Inter, sans-serif');
    label.setAttribute('fill', 'rgba(255,255,255,0.3)');
    label.textContent = 'THREAT SCORE / 100';
    svg.appendChild(label);

    // Zone labels
    const labelData = [
      { x: 30, y: 145, text: 'SAFE', anchor: 'start' },
      { x: 140, y: 25, text: 'HIGH', anchor: 'middle' },
      { x: 250, y: 145, text: 'PHISHING', anchor: 'end' }
    ];
    for (const l of labelData) {
      const t = document.createElementNS(svgNS, 'text');
      t.setAttribute('x', l.x);
      t.setAttribute('y', l.y);
      t.setAttribute('text-anchor', l.anchor);
      t.setAttribute('font-size', '9');
      t.setAttribute('font-weight', '600');
      t.setAttribute('font-family', 'Inter, sans-serif');
      t.setAttribute('fill', 'rgba(255,255,255,0.2)');
      t.setAttribute('letter-spacing', '0.5');
      t.textContent = l.text;
      svg.appendChild(t);
    }

    return svg;
  }

  /**
   * Animate the gauge needle and score counter
   */
  _animateGauge(targetScore, color) {
    const needle = document.getElementById('gauge-needle');
    const scoreText = document.getElementById('gauge-score-text');
    const scoreArc = document.getElementById('score-arc');

    if (!needle || !scoreText) return;

    // Animate needle after short delay
    setTimeout(() => {
      // Needle: rotate from -90deg (left=0) to final position
      // At score 0: rotate(-90, 140, 130) → points left
      // At score 100: rotate(90, 140, 130) → points right
      // Linear mapping: angle = -90 + (score * 1.8)
      const angle = -90 + (targetScore * 1.8);
      needle.setAttribute('transform', `rotate(${angle}, 140, 130)`);

      // Animate score arc
      if (scoreArc) {
        const endAngle = 180 - (targetScore * 1.8);
        scoreArc.setAttribute('d', this._describeArc(140, 130, 100, 180, Math.max(0, endAngle)));
      }

      // Animate score counter
      let current = 0;
      const duration = 1200;
      const startTime = performance.now();
      const tick = (now) => {
        const elapsed = now - startTime;
        const progress = Math.min(elapsed / duration, 1);
        // Ease out cubic
        const eased = 1 - Math.pow(1 - progress, 3);
        current = Math.round(targetScore * eased);
        if (scoreText) scoreText.textContent = current;
        if (progress < 1) requestAnimationFrame(tick);
        else if (scoreText) scoreText.textContent = targetScore;
      };
      requestAnimationFrame(tick);
    }, 300);
  }

  /**
   * SVG arc path helper
   */
  _describeArc(cx, cy, r, startAngle, endAngle) {
    if (startAngle === endAngle) {
      // Empty arc
      return `M ${cx} ${cy}`;
    }
    const toRad = a => (a * Math.PI) / 180;
    const sx = cx + r * Math.cos(toRad(startAngle));
    const sy = cy + r * Math.sin(toRad(-startAngle));
    const ex = cx + r * Math.cos(toRad(endAngle));
    const ey = cy + r * Math.sin(toRad(-endAngle));
    // Determine large arc flag
    const angleDiff = startAngle - endAngle;
    const largeArc = angleDiff > 180 ? 1 : 0;
    return `M ${sx} ${sy} A ${r} ${r} 0 ${largeArc} 1 ${ex} ${ey}`;
  }

  // ──────────────────────────────────────────────────────────────────
  // SEVERITY BREAKDOWN BAR
  // ──────────────────────────────────────────────────────────────────
  _buildSeverityBar(result) {
    const { severityCounts, findingCount } = result;
    const wrapper = document.createElement('div');
    wrapper.style.cssText = 'margin-bottom:16px;';

    const title = document.createElement('div');
    title.className = 'findings-header';
    title.innerHTML = `
      <span class="findings-title">Signal Breakdown</span>
      <span class="findings-count">${findingCount} total signal${findingCount !== 1 ? 's' : ''}</span>
    `;
    wrapper.appendChild(title);

    const bar = document.createElement('div');
    bar.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;';

    const items = [
      { key: 'critical', label: 'Critical', color: 'var(--red)' },
      { key: 'high', label: 'High', color: 'var(--orange)' },
      { key: 'medium', label: 'Medium', color: 'var(--yellow)' },
      { key: 'low', label: 'Low', color: 'var(--cyan)' }
    ];

    for (const item of items) {
      const count = severityCounts[item.key] || 0;
      if (count === 0) continue;
      const chip = document.createElement('div');
      chip.style.cssText = `
        display:inline-flex;align-items:center;gap:6px;
        padding:5px 12px;border-radius:99px;
        background:rgba(255,255,255,0.04);
        border:1px solid rgba(255,255,255,0.08);
        font-size:12px;font-weight:600;color:${item.color};
      `;
      chip.innerHTML = `
        <span style="width:7px;height:7px;border-radius:50%;background:${item.color};box-shadow:0 0 6px ${item.color}"></span>
        ${count} ${item.label}
      `;
      bar.appendChild(chip);
    }

    if (findingCount === 0) {
      const none = document.createElement('span');
      none.style.cssText = 'font-size:13px;color:var(--text-muted)';
      none.textContent = 'No threat signals detected';
      bar.appendChild(none);
    }

    wrapper.appendChild(bar);
    return wrapper;
  }

  // ──────────────────────────────────────────────────────────────────
  // ADVICE PANEL
  // ──────────────────────────────────────────────────────────────────
  _buildAdvicePanel(result) {
    const colors = {
      safe: { border: 'rgba(0,255,135,0.2)', bg: 'rgba(0,255,135,0.05)', text: 'var(--safe)' },
      suspicious: { border: 'rgba(255,208,0,0.2)', bg: 'rgba(255,208,0,0.05)', text: 'var(--suspicious)' },
      high: { border: 'rgba(255,140,0,0.25)', bg: 'rgba(255,140,0,0.06)', text: 'var(--high-risk)' },
      phishing: { border: 'rgba(255,45,85,0.3)', bg: 'rgba(255,45,85,0.07)', text: 'var(--phishing)' }
    };
    const c = colors[result.level] || colors.suspicious;

    const panel = document.createElement('div');
    panel.style.cssText = `
      background:${c.bg};border:1px solid ${c.border};
      border-radius:var(--r-lg);padding:18px 20px;margin-bottom:16px;
    `;

    const title = document.createElement('div');
    title.style.cssText = `font-size:13px;font-weight:700;color:${c.text};margin-bottom:12px;letter-spacing:0.5px;`;
    title.textContent = '🛡️ Recommended Actions';
    panel.appendChild(title);

    const list = document.createElement('ul');
    list.style.cssText = 'list-style:none;display:flex;flex-direction:column;gap:8px;';
    for (const advice of result.advice) {
      const li = document.createElement('li');
      li.style.cssText = 'font-size:13px;color:var(--text-secondary);padding-left:18px;position:relative;line-height:1.5;';
      li.innerHTML = `<span style="position:absolute;left:0;color:${c.text}">›</span>${advice}`;
      list.appendChild(li);
    }
    panel.appendChild(list);
    return panel;
  }

  // ──────────────────────────────────────────────────────────────────
  // FINDINGS SECTION
  // ──────────────────────────────────────────────────────────────────
  _buildFindingsSection(result) {
    const section = document.createElement('div');

    if (result.findingCount === 0 || result.level === 'safe') {
      const noFindings = document.createElement('div');
      noFindings.className = 'no-findings';
      noFindings.innerHTML = `
        <div class="icon">✅</div>
        <h3>No Threats Detected</h3>
        <p>Our heuristic engine found no significant threat signals. This ${result.type === 'url' ? 'URL' : 'email'} appears clean based on available checks.</p>
      `;
      section.appendChild(noFindings);
      return section;
    }

    const header = document.createElement('div');
    header.className = 'findings-header';
    header.innerHTML = `
      <span class="findings-title">Threat Findings</span>
      <span class="findings-count">${result.findingCount} issue${result.findingCount !== 1 ? 's' : ''} found</span>
    `;
    section.appendChild(header);

    result.findings.forEach((finding, index) => {
      const item = this._buildFindingItem(finding, index);
      section.appendChild(item);
    });

    return section;
  }

  _buildFindingItem(finding, index) {
    const item = document.createElement('div');
    item.className = 'finding-item';
    item.style.animationDelay = `${index * this._animationDelay}ms`;

    const sevClass = `sev-${finding.severity}`;
    const sevBadgeClass = `sev-badge-${finding.severity}`;

    item.innerHTML = `
      <div class="finding-header" role="button" tabindex="0" aria-expanded="false">
        <div class="finding-severity ${sevClass}"></div>
        <span class="finding-title">${finding.title}</span>
        <span class="finding-sev-badge ${sevBadgeClass}">${finding.severity}</span>
        <span class="finding-chevron">▼</span>
      </div>
      <div class="finding-body">
        <p class="finding-description">${finding.description}</p>
        ${finding.evidence ? `
          <div>
            <div class="evidence-label">Evidence</div>
            <div class="finding-evidence">${this._escapeHTML(finding.evidence)}</div>
          </div>
        ` : ''}
      </div>
    `;

    // Toggle expand/collapse
    const header = item.querySelector('.finding-header');
    const toggle = () => {
      const expanded = item.classList.toggle('expanded');
      header.setAttribute('aria-expanded', expanded);
    };
    header.addEventListener('click', toggle);
    header.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') toggle(); });

    // Auto-expand critical findings
    if (finding.severity === 'critical') {
      setTimeout(() => toggle(), 100 + index * 50);
    }

    return item;
  }

  // ──────────────────────────────────────────────────────────────────
  // ACTION BUTTONS
  // ──────────────────────────────────────────────────────────────────
  _buildActions(result, inputValue) {
    const div = document.createElement('div');
    div.className = 'result-actions';

    // Copy Report button
    const copyBtn = document.createElement('button');
    copyBtn.className = 'btn btn-secondary btn-sm';
    copyBtn.innerHTML = `
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none"><rect x="9" y="9" width="13" height="13" rx="2" ry="2" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
      Copy Report
    `;
    copyBtn.addEventListener('click', () => this._copyReport(result, inputValue, copyBtn));
    div.appendChild(copyBtn);

    // New Scan button
    const newBtn = document.createElement('button');
    newBtn.className = 'btn btn-secondary btn-sm';
    newBtn.innerHTML = `
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none"><polyline points="23 4 23 10 17 10" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
      New Scan
    `;
    newBtn.addEventListener('click', () => {
      document.getElementById('url-input').value = '';
      document.getElementById('email-input').value = '';
      document.getElementById('results-panel').style.display = 'none';
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
    div.appendChild(newBtn);

    return div;
  }

  // ──────────────────────────────────────────────────────────────────
  // META INFO
  // ──────────────────────────────────────────────────────────────────
  _buildMeta(result, inputValue) {
    const meta = document.createElement('div');
    meta.className = 'result-scan-info';
    const date = new Date(result.timestamp);
    const timeStr = date.toLocaleString();
    meta.textContent = `Analyzed at ${timeStr} • PhishGuard AI v1.0 • Offline Engine`;
    return meta;
  }

  // ──────────────────────────────────────────────────────────────────
  // COPY REPORT
  // ──────────────────────────────────────────────────────────────────
  _copyReport(result, inputValue, btn) {
    const lines = [
      '═══════════════════════════════════',
      '  PhishGuard AI — Threat Report',
      '═══════════════════════════════════',
      `Type: ${result.type === 'url' ? 'URL Analysis' : 'Email Analysis'}`,
      `Input: ${inputValue.substring(0, 100)}${inputValue.length > 100 ? '...' : ''}`,
      `Threat Score: ${result.score}/100`,
      `Classification: ${result.label}`,
      `Confidence: ${result.confidence}%`,
      ``,
      `Findings (${result.findingCount}):`,
      ...result.findings.map(f => `  [${f.severity.toUpperCase()}] ${f.title}`),
      ``,
      `Summary:`,
      result.summary,
      ``,
      `Recommendations:`,
      ...result.advice.map(a => `  • ${a}`),
      ``,
      `═══════════════════════════════════`,
      `Analyzed: ${new Date(result.timestamp).toLocaleString()}`,
      `Tool: PhishGuard AI v1.0 (Offline)`
    ];

    navigator.clipboard.writeText(lines.join('\n')).then(() => {
      const orig = btn.innerHTML;
      btn.innerHTML = '✓ Copied!';
      btn.style.color = 'var(--green)';
      setTimeout(() => { btn.innerHTML = orig; btn.style.color = ''; }, 2000);
    }).catch(() => {
      // Fallback for browsers without clipboard API
      const ta = document.createElement('textarea');
      ta.value = lines.join('\n');
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      btn.innerHTML = '✓ Copied!';
      setTimeout(() => { btn.innerHTML = 'Copy Report'; }, 2000);
    });
  }

  _escapeHTML(str) {
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
}

window.ReportRenderer = ReportRenderer;
