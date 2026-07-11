/**
 * PhishGuard AI — Main App Controller
 * Handles routing, events, analysis orchestration, and history
 */

class PhishGuardApp {
  constructor() {
    this.urlAnalyzer = new URLAnalyzer();
    this.emailAnalyzer = new EmailAnalyzer();
    this.aiEngine = new AIEngine();
    this.reportRenderer = new ReportRenderer();

    this.HISTORY_KEY = 'phishguard_history';
    this.MAX_HISTORY = 50;

    this._isAnalyzing = false;
  }

  init() {
    this._setupParticles();
    this._setupNavigation();
    this._setupTabs();
    this._setupAnalyzeButtons();
    this._setupExampleButtons();
    this._setupPasteButton();
    this._setupHistoryActions();
    this._updateHistoryBadge();
    this._setupScrollEffect();

    // Check URL hash for deep linking
    const hash = window.location.hash.replace('#', '');
    if (hash === 'analyzer' || hash === 'history') {
      this._navigate(hash);
    }

    console.log('%c PhishGuard AI v1.0 Online ', 'background:#00d4ff;color:#000;font-weight:bold;border-radius:4px;padding:2px 6px;');
    console.log('All analysis is 100% offline. No data is sent anywhere.');
  }

  // ────────────────────────────────────────────────────────────────
  // PARTICLES BACKGROUND
  // ────────────────────────────────────────────────────────────────
  _setupParticles() {
    const canvas = document.getElementById('particles-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');

    let particles = [];
    let animFrame;

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };

    const createParticle = () => ({
      x: Math.random() * canvas.width,
      y: Math.random() * canvas.height,
      vx: (Math.random() - 0.5) * 0.4,
      vy: (Math.random() - 0.5) * 0.4,
      r: Math.random() * 1.5 + 0.5,
      opacity: Math.random() * 0.5 + 0.1,
      color: Math.random() > 0.7 ? '#00d4ff' : '#ffffff'
    });

    const init = () => {
      resize();
      particles = Array.from({ length: 80 }, createParticle);
    };

    const draw = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Draw connections
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const dx = particles[i].x - particles[j].x;
          const dy = particles[i].y - particles[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 120) {
            ctx.beginPath();
            ctx.moveTo(particles[i].x, particles[i].y);
            ctx.lineTo(particles[j].x, particles[j].y);
            ctx.strokeStyle = `rgba(0, 212, 255, ${0.06 * (1 - dist / 120)})`;
            ctx.lineWidth = 0.5;
            ctx.stroke();
          }
        }
      }

      // Draw particles
      for (const p of particles) {
        p.x += p.vx;
        p.y += p.vy;

        // Wrap around
        if (p.x < 0) p.x = canvas.width;
        if (p.x > canvas.width) p.x = 0;
        if (p.y < 0) p.y = canvas.height;
        if (p.y > canvas.height) p.y = 0;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        ctx.globalAlpha = p.opacity;
        ctx.fill();
        ctx.globalAlpha = 1;
      }

      animFrame = requestAnimationFrame(draw);
    };

    init();
    draw();

    window.addEventListener('resize', () => {
      resize();
      particles = Array.from({ length: 80 }, createParticle);
    });
  }

  // ────────────────────────────────────────────────────────────────
  // NAVIGATION
  // ────────────────────────────────────────────────────────────────
  _setupNavigation() {
    // All elements with data-view attribute navigate to that view
    document.addEventListener('click', (e) => {
      const target = e.target.closest('[data-view]');
      if (!target) return;

      const view = target.getAttribute('data-view');
      const tab = target.getAttribute('data-tab');

      this._navigate(view);

      // If navigating to analyzer with a specific tab
      if (tab === 'email') {
        this._switchTab('email');
      }
    });
  }

  _navigate(viewName) {
    // Hide all views
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));

    // Show target view
    const view = document.getElementById(`view-${viewName}`);
    if (view) view.classList.add('active');

    // Activate nav link
    const link = document.querySelector(`.nav-link[data-view="${viewName}"]`);
    if (link) link.classList.add('active');

    // Update URL hash (no page reload)
    if (viewName !== 'home') {
      window.history.replaceState(null, '', `#${viewName}`);
    } else {
      window.history.replaceState(null, '', window.location.pathname);
    }

    // If navigating to history, refresh the list
    if (viewName === 'history') {
      this._renderHistory();
    }

    // Scroll to top
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // ────────────────────────────────────────────────────────────────
  // TABS
  // ────────────────────────────────────────────────────────────────
  _setupTabs() {
    document.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        this._switchTab(btn.getAttribute('data-tab'));
      });
    });
  }

  _switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
      b.setAttribute('aria-selected', b.getAttribute('data-tab') === tabName);
    });
    document.querySelectorAll('.tab-panel').forEach(p => {
      p.classList.toggle('active', p.id === `panel-${tabName}`);
    });

    // Hide results when switching tabs
    const resultsPanel = document.getElementById('results-panel');
    if (resultsPanel) resultsPanel.style.display = 'none';
  }

  // ────────────────────────────────────────────────────────────────
  // ANALYZE BUTTONS
  // ────────────────────────────────────────────────────────────────
  _setupAnalyzeButtons() {
    // URL Analyze
    document.getElementById('analyze-url-btn').addEventListener('click', () => {
      const input = document.getElementById('url-input').value.trim();
      if (!input) {
        this._shakeInput('url-input', 'Please enter a URL to analyze');
        return;
      }
      this._runAnalysis('url', input);
    });

    // Email Analyze
    document.getElementById('analyze-email-btn').addEventListener('click', () => {
      const input = document.getElementById('email-input').value.trim();
      if (!input) {
        this._shakeInput('email-input', 'Please paste an email to analyze');
        return;
      }
      this._runAnalysis('email', input);
    });

    // Enter key for URL input
    document.getElementById('url-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        document.getElementById('analyze-url-btn').click();
      }
    });
  }

  // ────────────────────────────────────────────────────────────────
  // EXAMPLE BUTTONS
  // ────────────────────────────────────────────────────────────────
  _setupExampleButtons() {
    // URL example pills
    document.querySelectorAll('.pill[data-example]').forEach(pill => {
      pill.addEventListener('click', () => {
        const urlInput = document.getElementById('url-input');
        urlInput.value = pill.getAttribute('data-example');
        urlInput.focus();
        this._highlightInput('url-input');
      });
    });

    // Email example buttons
    const scamEmail = `SUBJECT: URGENT: Your PayPal Account Has Been SUSPENDED!!!

Dear Customer,

We have detected SUSPICIOUS ACTIVITY on your PayPal account and your access will be TERMINATED within 24 HOURS unless you take IMMEDIATE action.

Legal action will be taken against you if you do not respond immediately. The IRS has been notified of possible fraudulent transactions.

To verify your account, provide the following information:
- Full Name and Date of Birth
- Credit Card Number and CVV
- Social Security Number (SSN)
- Bank Account and Routing Number
- Your PayPal Password

Click here to avoid ARREST: http://paypa1-secure.tk/verify?id=abc123

You MUST respond within 24 hours or face criminal charges!!!

Dear Valued Customer, act now before it's too late!

PayPal Security Team`;

    const suspiciousEmail = `Subject: Your Amazon Order Has Been Delayed

Dear Member,

We noticed your recent Amazon order may have been delayed due to an issue with your billing information.

Please update your payment details as soon as possible to avoid further delays. 

Click the link below to confirm your account:
https://amazon-billing-update.xyz/account

Action required within 48 hours.

Amazon Customer Service`;

    const safeEmail = `Subject: Your GitHub weekly digest

Hi Sarah,

Here's what happened on GitHub this week:

★ 3 new pull requests in your repositories
★ 12 issues were closed across your projects
★ 2 new followers started following you

Top repositories this week:
- my-portfolio: 5 stars
- react-components: 12 forks

Visit your dashboard: https://github.com/dashboard

You're receiving this because you signed up for GitHub weekly digests.
Unsubscribe: https://github.com/settings/notifications

— The GitHub Team`;

    document.getElementById('example-scam-email')?.addEventListener('click', () => {
      document.getElementById('email-input').value = scamEmail;
      this._highlightInput('email-input');
    });

    document.getElementById('example-suspicious-email')?.addEventListener('click', () => {
      document.getElementById('email-input').value = suspiciousEmail;
      this._highlightInput('email-input');
    });

    document.getElementById('example-safe-email')?.addEventListener('click', () => {
      document.getElementById('email-input').value = safeEmail;
      this._highlightInput('email-input');
    });
  }

  // ────────────────────────────────────────────────────────────────
  // PASTE BUTTON
  // ────────────────────────────────────────────────────────────────
  _setupPasteButton() {
    document.getElementById('paste-url-btn')?.addEventListener('click', async () => {
      try {
        const text = await navigator.clipboard.readText();
        document.getElementById('url-input').value = text.trim();
        this._highlightInput('url-input');
      } catch {
        document.getElementById('url-input').focus();
        document.getElementById('url-input').placeholder = 'Press Ctrl+V to paste';
      }
    });
  }

  // ────────────────────────────────────────────────────────────────
  // ANALYSIS ORCHESTRATION
  // ────────────────────────────────────────────────────────────────
  async _runAnalysis(type, input) {
    if (this._isAnalyzing) return;
    this._isAnalyzing = true;

    const btnId = type === 'url' ? 'analyze-url-btn' : 'analyze-email-btn';
    const btn = document.getElementById(btnId);
    const btnText = btn.querySelector('.btn-text');
    const btnLoader = btn.querySelector('.btn-loader');

    // Show loading state
    btnText.style.display = 'none';
    btnLoader.style.display = 'flex';
    btn.disabled = true;

    // Show scanning animation
    const resultsPanel = document.getElementById('results-panel');
    const resultsContent = document.getElementById('results-content');
    resultsPanel.style.display = 'block';
    resultsContent.innerHTML = this._buildScanAnimation(type, input);

    // Scroll to results
    setTimeout(() => resultsPanel.scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);

    // Simulate AI processing delay (makes it feel authentic)
    await this._delay(type === 'url' ? 1200 : 1800);

    // Run analysis
    let findings;
    if (type === 'url') {
      findings = this.urlAnalyzer.analyze(input);
    } else {
      findings = this.emailAnalyzer.analyze(input);
    }

    // Score the findings
    const result = this.aiEngine.score(findings, type);

    // Save to history
    this._saveToHistory(result, input);

    // Render report
    this.reportRenderer.render(resultsContent, result, input);

    // Reset button
    btnText.style.display = 'flex';
    btnLoader.style.display = 'none';
    btn.disabled = false;
    this._isAnalyzing = false;

    // Update history badge
    this._updateHistoryBadge();

    // Scroll to results smoothly
    setTimeout(() => resultsPanel.scrollIntoView({ behavior: 'smooth', block: 'start' }), 150);
  }

  _buildScanAnimation(type, input) {
    const messages = type === 'url' ? [
      'Parsing URL structure...',
      'Checking domain reputation...',
      'Detecting typosquatting...',
      'Analyzing TLD patterns...',
      'Running heuristic engine...'
    ] : [
      'Scanning email content...',
      'Detecting urgency patterns...',
      'Checking for brand impersonation...',
      'Analyzing request patterns...',
      'Computing threat score...'
    ];

    return `
      <div class="scan-animation">
        <div class="scan-ring"></div>
        <div class="scan-text">🔍 Analyzing ${type === 'url' ? 'URL' : 'email'}...</div>
        <div class="scan-subtext" id="scan-msg">${messages[0]}</div>
      </div>
    `;
  }

  _delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  // ────────────────────────────────────────────────────────────────
  // HISTORY
  // ────────────────────────────────────────────────────────────────
  _saveToHistory(result, input) {
    const history = this._loadHistory();
    const entry = {
      id: Date.now(),
      type: result.type,
      input: input.substring(0, 200),
      score: result.score,
      level: result.level,
      label: result.label,
      findingCount: result.findingCount,
      timestamp: result.timestamp,
      emoji: result.emoji,
      color: result.color
    };

    history.unshift(entry); // Add to front
    if (history.length > this.MAX_HISTORY) history.pop(); // Keep max entries

    try {
      localStorage.setItem(this.HISTORY_KEY, JSON.stringify(history));
    } catch (e) {
      console.warn('Could not save to localStorage:', e);
    }
  }

  _loadHistory() {
    try {
      return JSON.parse(localStorage.getItem(this.HISTORY_KEY)) || [];
    } catch {
      return [];
    }
  }

  _updateHistoryBadge() {
    const count = this._loadHistory().length;
    const badge = document.getElementById('history-count');
    if (badge) {
      badge.textContent = count > 0 ? count : '';
      badge.style.display = count > 0 ? 'inline' : 'none';
    }
  }

  _renderHistory() {
    const history = this._loadHistory();
    const listEl = document.getElementById('history-list');
    const emptyEl = document.getElementById('history-empty');

    if (!listEl) return;

    // Clear existing items (except empty state)
    listEl.querySelectorAll('.history-item').forEach(el => el.remove());

    if (history.length === 0) {
      if (emptyEl) emptyEl.style.display = 'flex';
      return;
    }

    if (emptyEl) emptyEl.style.display = 'none';

    history.forEach((entry, index) => {
      const item = document.createElement('div');
      item.className = 'history-item';
      item.style.animationDelay = `${index * 40}ms`;

      const typeEmoji = entry.type === 'url' ? '🔗' : '📧';
      const typeLabel = entry.type === 'url' ? 'URL' : 'Email';
      const date = new Date(entry.timestamp);
      const timeAgo = this._timeAgo(date);

      const levelColors = {
        safe: '#00ff87',
        suspicious: '#ffd000',
        high: '#ff8c00',
        phishing: '#ff2d55'
      };
      const levelColor = levelColors[entry.level] || '#7a9ab5';

      item.innerHTML = `
        <div class="history-type-icon">${typeEmoji}</div>
        <div class="history-details">
          <div class="history-input" title="${this._escapeHTML(entry.input)}">${this._escapeHTML(entry.input.substring(0, 60))}${entry.input.length > 60 ? '...' : ''}</div>
          <div class="history-meta">
            <span>${typeLabel} scan</span>
            <span>•</span>
            <span>${entry.findingCount} signal${entry.findingCount !== 1 ? 's' : ''}</span>
            <span>•</span>
            <span>${timeAgo}</span>
          </div>
        </div>
        <div class="history-score">
          <span class="history-score-number" style="color:${levelColor}">${entry.score}</span>
          <span class="history-score-label">/ 100</span>
        </div>
        <div class="history-badge" style="background:${levelColor}22;color:${levelColor};border:1px solid ${levelColor}44">${entry.label}</div>
      `;

      // Click to re-run scan
      item.addEventListener('click', () => {
        this._navigate('analyzer');
        if (entry.type === 'url') {
          document.getElementById('url-input').value = entry.input;
          this._switchTab('url');
        } else {
          document.getElementById('email-input').value = entry.input;
          this._switchTab('email');
        }
        setTimeout(() => {
          this._runAnalysis(entry.type, entry.input);
        }, 300);
      });
      item.title = 'Click to re-analyze';
      item.style.cursor = 'pointer';

      listEl.appendChild(item);
    });
  }

  _setupHistoryActions() {
    document.getElementById('clear-history-btn')?.addEventListener('click', () => {
      if (confirm('Clear all scan history? This cannot be undone.')) {
        localStorage.removeItem(this.HISTORY_KEY);
        this._renderHistory();
        this._updateHistoryBadge();
      }
    });
  }

  // ────────────────────────────────────────────────────────────────
  // SCROLL EFFECT
  // ────────────────────────────────────────────────────────────────
  _setupScrollEffect() {
    const navbar = document.getElementById('navbar');
    window.addEventListener('scroll', () => {
      navbar?.classList.toggle('scrolled', window.scrollY > 20);
    }, { passive: true });
  }

  // ────────────────────────────────────────────────────────────────
  // HELPERS
  // ────────────────────────────────────────────────────────────────
  _shakeInput(inputId, message) {
    const el = document.getElementById(inputId);
    if (!el) return;
    el.style.borderColor = 'var(--red)';
    el.style.boxShadow = '0 0 0 3px rgba(255,45,85,0.2)';
    el.placeholder = message;
    el.focus();
    setTimeout(() => {
      el.style.borderColor = '';
      el.style.boxShadow = '';
      el.placeholder = el.id === 'url-input' ? 'https://example.com' : 'Paste the suspicious email text here...';
    }, 2000);
  }

  _highlightInput(inputId) {
    const el = document.getElementById(inputId);
    if (!el) return;
    el.style.borderColor = 'var(--cyan)';
    el.style.boxShadow = '0 0 0 3px var(--cyan-dim)';
    setTimeout(() => {
      el.style.borderColor = '';
      el.style.boxShadow = '';
    }, 1500);
  }

  _timeAgo(date) {
    const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
    if (seconds < 60) return 'just now';
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    return `${Math.floor(seconds / 86400)}d ago`;
  }

  _escapeHTML(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
}

// ────────────────────────────────────────────────────────────────────
// BOOT
// ────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  const app = new PhishGuardApp();
  app.init();
  window.__phishGuard = app; // Expose for debugging
});
