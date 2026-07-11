/**
 * PhishGuard AI — AI Scoring Engine
 * Aggregates findings into threat score + classification
 * Offline rule-based scoring with weighted signals
 */

class AIEngine {
  constructor() {
    // Threat level thresholds
    this.thresholds = {
      safe:       { min: 0,  max: 25 },
      suspicious: { min: 26, max: 50 },
      high:       { min: 51, max: 75 },
      phishing:   { min: 76, max: 100 }
    };

    // Severity multipliers for weighted scoring
    this.severityMultipliers = {
      critical: 1.5,
      high:     1.2,
      medium:   1.0,
      low:      0.6
    };
  }

  /**
   * Main scoring function
   * @param {Array} findings - Array of findings from URL or Email analyzer
   * @param {string} type - 'url' or 'email'
   * @returns {Object} Comprehensive threat assessment
   */
  score(findings, type = 'url') {
    if (!findings || findings.length === 0) {
      return this._buildResult(0, [], type);
    }

    // Filter out zero-weight informational findings
    const scoredFindings = findings.filter(f => f.weight > 0);

    // Calculate raw score with multipliers
    let rawScore = 0;
    for (const finding of scoredFindings) {
      const multiplier = this.severityMultipliers[finding.severity] || 1.0;
      rawScore += finding.weight * multiplier;
    }

    // Apply diminishing returns for very high scores (cap at 100)
    // Use a sigmoid-like curve to prevent artificial inflation
    const score = this._normalize(rawScore);

    return this._buildResult(score, findings, type);
  }

  /**
   * Build the full result object
   */
  _buildResult(score, findings, type) {
    const level = this._classifyScore(score);
    const severityCounts = this._countSeverities(findings);
    const topFindings = this._prioritizeFindings(findings);

    return {
      score,
      level,
      label: this._levelLabel(level),
      color: this._levelColor(level),
      emoji: this._levelEmoji(level),
      badgeClass: `threat-badge-${level}`,
      summary: this._generateSummary(score, level, findings, type),
      advice: this._generateAdvice(level, type),
      findings: topFindings,
      findingCount: findings.length,
      severityCounts,
      timestamp: new Date().toISOString(),
      type,
      confidence: this._computeConfidence(findings, score)
    };
  }

  /**
   * Normalize raw score to 0-100 with diminishing returns
   */
  _normalize(rawScore) {
    if (rawScore <= 0) return 0;
    // Soft cap using: score = 100 * (1 - e^(-k*raw))
    // Tuned so raw=30 → ~40, raw=60 → ~70, raw=100 → ~90, raw=150 → ~98
    const k = 0.018;
    const normalized = Math.round(100 * (1 - Math.exp(-k * rawScore)));
    return Math.min(100, Math.max(0, normalized));
  }

  /**
   * Classify score into threat level
   */
  _classifyScore(score) {
    if (score <= 25) return 'safe';
    if (score <= 50) return 'suspicious';
    if (score <= 75) return 'high';
    return 'phishing';
  }

  _levelLabel(level) {
    return {
      safe: 'SAFE',
      suspicious: 'SUSPICIOUS',
      high: 'HIGH RISK',
      phishing: 'CONFIRMED PHISHING'
    }[level] || 'UNKNOWN';
  }

  _levelColor(level) {
    return {
      safe: '#00ff87',
      suspicious: '#ffd000',
      high: '#ff8c00',
      phishing: '#ff2d55'
    }[level] || '#7a9ab5';
  }

  _levelEmoji(level) {
    return {
      safe: '🟢',
      suspicious: '🟡',
      high: '🟠',
      phishing: '🔴'
    }[level] || '⚪';
  }

  /**
   * Count findings by severity
   */
  _countSeverities(findings) {
    return findings.reduce((acc, f) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    }, { critical: 0, high: 0, medium: 0, low: 0 });
  }

  /**
   * Sort findings by severity priority
   */
  _prioritizeFindings(findings) {
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    return [...findings].sort((a, b) =>
      (order[a.severity] ?? 4) - (order[b.severity] ?? 4)
    );
  }

  /**
   * Generate a human-readable summary of the threat assessment
   */
  _generateSummary(score, level, findings, type) {
    const target = type === 'url' ? 'URL' : 'email';
    const critCount = findings.filter(f => f.severity === 'critical').length;
    const highCount = findings.filter(f => f.severity === 'high').length;

    if (level === 'safe') {
      return `No significant threats detected in this ${target}. Our heuristic engine found no strong indicators of phishing or fraud. Still, exercise normal caution.`;
    }

    if (level === 'suspicious') {
      return `This ${target} shows ${findings.length} suspicious signal${findings.length !== 1 ? 's' : ''} that warrant caution. While not confirmed malicious, we recommend verifying the source through official channels before taking any action.`;
    }

    if (level === 'high') {
      return `High-risk ${target} detected! We identified ${findings.length} threat indicators, including ${critCount} critical and ${highCount} high-severity signals. Strongly advise against interacting with this ${target}.`;
    }

    // Phishing
    return `⚠️ PHISHING CONFIRMED: This ${target} exhibits ${findings.length} strong threat indicators, including ${critCount} critical signals. Do NOT click, reply, or provide any information. Report this ${target} immediately.`;
  }

  /**
   * Generate actionable security advice
   */
  _generateAdvice(level, type) {
    const advice = {
      url: {
        safe: [
          'Still verify the site has a valid SSL certificate (padlock icon)',
          'Bookmark frequently visited sites instead of searching every time',
          'Keep your browser updated for the latest security patches'
        ],
        suspicious: [
          'Do NOT enter any login credentials or personal information',
          'Navigate to the official website by typing the address directly',
          'Search for the organization\'s official contact to verify',
          'Check if the URL was sent unsolicited — that\'s a red flag'
        ],
        high: [
          'Close this page immediately — do not enter any information',
          'If you already entered data, change passwords and monitor accounts',
          'Report the URL to Google Safe Browsing: safebrowsing.google.com',
          'Warn others who may have received the same link'
        ],
        phishing: [
          '🚨 Do NOT interact with this URL under any circumstances',
          'If you submitted any data, contact your bank/service immediately',
          'File a report with the Anti-Phishing Working Group: reportphishing@apwg.org',
          'Report to the FTC at reportfraud.ftc.gov',
          'Run a malware scan if you visited the site'
        ]
      },
      email: {
        safe: [
          'Even safe emails can contain deceptive links — hover before clicking',
          'Verify unexpected emails by contacting the sender through official channels',
          'Keep your email client\'s spam filter updated'
        ],
        suspicious: [
          'Do not click any links in this email — go to websites directly',
          'Do not reply with any personal information',
          'Forward to the impersonated company\'s abuse team if applicable',
          'Mark as spam/junk in your email client'
        ],
        high: [
          'Delete this email immediately after reading',
          'Do not forward to others — they may be tricked',
          'Report to your email provider\'s abuse reporting system',
          'If this claims to be from a bank, call them using the number on your card'
        ],
        phishing: [
          '🚨 This is a scam — delete immediately without clicking anything',
          'Report to your national cyber crime authority',
          'If you responded, contact relevant companies/banks immediately',
          'File a report at ic3.gov (US) or actionfraud.police.uk (UK)',
          'Warn people in your contact list if this appears to be a chain scam'
        ]
      }
    };

    return advice[type]?.[level] || [];
  }

  /**
   * Compute a confidence percentage based on finding count and severity
   */
  _computeConfidence(findings, score) {
    if (findings.length === 0) return score === 0 ? 92 : 60;
    const critAndHigh = findings.filter(f => ['critical', 'high'].includes(f.severity)).length;
    const base = Math.min(70 + critAndHigh * 8, 98);
    return base;
  }
}

// Make available globally
window.AIEngine = AIEngine;
