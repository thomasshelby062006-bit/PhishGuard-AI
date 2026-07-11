/**
 * PhishGuard AI — URL Analyzer
 * Heuristic engine for detecting phishing and fraudulent URLs
 * 100% offline — no external API needed
 */

class URLAnalyzer {
  constructor() {
    // Free domains frequently abused for phishing
    this.suspiciousTLDs = [
      '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club',
      '.online', '.site', '.live', '.click', '.link', '.work', '.pw',
      '.cc', '.ws', '.biz', '.info', '.mobi', '.name', '.tel',
      '.stream', '.download', '.gdn', '.bid', '.win', '.loan', '.review'
    ];

    // Known brands frequently impersonated
    this.knownBrands = [
      'paypal', 'amazon', 'google', 'microsoft', 'apple', 'facebook',
      'netflix', 'instagram', 'twitter', 'ebay', 'walmart', 'chase',
      'wellsfargo', 'bankofamerica', 'citibank', 'irs', 'usps', 'fedex',
      'ups', 'dhl', 'linkedin', 'dropbox', 'spotify', 'youtube',
      'whatsapp', 'telegram', 'coinbase', 'binance', 'steam'
    ];

    // Keywords commonly found in phishing URLs
    this.phishingKeywords = [
      'login', 'signin', 'sign-in', 'account', 'secure', 'verify',
      'verification', 'update', 'confirm', 'confirmation', 'authenticate',
      'authentication', 'banking', 'wallet', 'credential', 'password',
      'suspend', 'suspended', 'validate', 'authorize', 'authorization',
      'recover', 'recovery', 'support', 'helpdesk', 'invoice', 'billing',
      'payment', 'checkout', 'urgent', 'alert', 'warning'
    ];

    // URL shorteners used to mask destinations
    this.urlShorteners = [
      'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'short.link',
      'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy', 'lnkd.in',
      'dlvr.it', 'soo.gd', 'bc.vc', 'v.gd', 'clck.ru', 't2m.io'
    ];
  }

  /**
   * Main analysis entry point
   * @param {string} urlInput - The URL string to analyze
   * @returns {Array} Array of finding objects
   */
  analyze(urlInput) {
    const findings = [];
    let urlString = urlInput.trim();

    // Normalize: add protocol if missing
    if (!urlString.match(/^https?:\/\//i) && !urlString.match(/^\/\//)) {
      urlString = 'http://' + urlString;
    }

    // Try to parse the URL
    let url;
    try {
      url = new URL(urlString);
    } catch (e) {
      findings.push({
        id: 'invalid-url',
        severity: 'critical',
        title: 'Invalid or Malformed URL',
        description: 'The URL could not be parsed. Malformed URLs are a phishing technique to confuse security filters while still loading malicious content.',
        evidence: `Input: "${urlInput}"`,
        weight: 20
      });
      return findings;
    }

    const hostname = url.hostname.toLowerCase();
    const fullUrl = urlInput.toLowerCase();

    // ── Check 1: No HTTPS ──────────────────────────────────────────
    if (url.protocol === 'http:') {
      findings.push({
        id: 'no-https',
        severity: 'medium',
        title: 'No HTTPS (Unencrypted Connection)',
        description: 'This site uses HTTP, not HTTPS. All data sent is unencrypted. Legitimate websites, especially those handling logins or payments, always use HTTPS.',
        evidence: `Protocol used: http://`,
        weight: 8
      });
    }

    // ── Check 2: IP address as host ────────────────────────────────
    const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipv4Pattern.test(hostname)) {
      findings.push({
        id: 'ip-as-host',
        severity: 'critical',
        title: 'IP Address Used Instead of Domain Name',
        description: 'Phishing sites frequently use raw IP addresses (e.g. 192.168.1.1) instead of domain names to avoid domain-based reputation checks and hide their identity.',
        evidence: `Host: ${hostname}`,
        weight: 25
      });
    }

    // ── Check 3: Suspicious free TLD ──────────────────────────────
    const tldMatch = hostname.match(/\.[a-z]{2,}$/i);
    if (tldMatch) {
      const tld = tldMatch[0].toLowerCase();
      if (this.suspiciousTLDs.includes(tld)) {
        findings.push({
          id: 'suspicious-tld',
          severity: 'high',
          title: `Suspicious Free Domain (${tld})`,
          description: `The domain uses "${tld}", a free TLD that is disproportionately used for phishing and malware distribution. Legitimate businesses rarely use these.`,
          evidence: `TLD detected: ${tld}`,
          weight: 15
        });
      }
    }

    // ── Check 4: Excessive subdomains ─────────────────────────────
    const hostParts = hostname.split('.');
    if (hostParts.length > 4) {
      findings.push({
        id: 'excessive-subdomains',
        severity: 'high',
        title: 'Excessive Subdomain Depth',
        description: 'The URL has an unusual number of subdomain levels. Attackers exploit this to make fake URLs look legitimate: e.g., "secure.paypal.com.evil-domain.com".',
        evidence: `Domain: ${hostname} (${hostParts.length} levels deep)`,
        weight: 18
      });
    }

    // ── Check 5: Brand name in subdomain (not root domain) ─────────
    for (const brand of this.knownBrands) {
      if (hostname.includes(brand)) {
        const rootDomain = hostParts.length >= 2 ? hostParts[hostParts.length - 2].toLowerCase() : '';
        const isLegitimate = rootDomain === brand || rootDomain.startsWith(brand) || brand.startsWith(rootDomain);
        if (!isLegitimate) {
          findings.push({
            id: `brand-subdomain-${brand}`,
            severity: 'critical',
            title: `Brand Impersonation: "${brand.toUpperCase()}"`,
            description: `The URL includes "${brand}" in a subdomain, but the actual registered domain is different. This is a textbook phishing technique to make victims trust the URL.`,
            evidence: `"${brand}" appears in subdomain, but root domain is: "${rootDomain}"`,
            weight: 25
          });
          break; // Report first match only
        }
      }
    }

    // ── Check 6: Typosquatting ────────────────────────────────────
    const domainName = hostParts.length >= 2 ? hostParts[hostParts.length - 2] : '';
    for (const brand of this.knownBrands) {
      if (domainName !== brand && brand.length > 4) {
        const distance = this._levenshtein(domainName.toLowerCase(), brand);
        if (distance >= 1 && distance <= 2) {
          findings.push({
            id: `typosquatting-${brand}`,
            severity: 'critical',
            title: `Typosquatting Attack: Impersonating "${brand}"`,
            description: `The domain "${domainName}" closely resembles the legitimate "${brand}" domain. Typosquatting exploits common typos to trick users into visiting fake sites.`,
            evidence: `"${domainName}" is ${distance} character(s) away from "${brand}"`,
            weight: 22
          });
          break;
        }
      }
    }

    // ── Check 7: URL length ───────────────────────────────────────
    if (urlInput.length > 80) {
      const severity = urlInput.length > 160 ? 'high' : 'medium';
      const weight = urlInput.length > 160 ? 12 : 6;
      findings.push({
        id: 'long-url',
        severity,
        title: 'Unusually Long URL',
        description: `The URL is ${urlInput.length} characters long. Excessively long URLs are used to obscure the true destination and overwhelm visual inspection.`,
        evidence: `URL length: ${urlInput.length} characters`,
        weight
      });
    }

    // ── Check 8: @ symbol ─────────────────────────────────────────
    if (urlInput.includes('@')) {
      findings.push({
        id: 'at-symbol',
        severity: 'critical',
        title: '@ Symbol Detected in URL (Credential Trick)',
        description: 'URLs with @ redirect browsers to whatever comes after it. Everything before @ is ignored. For example: http://paypal.com@evil.com loads evil.com, not PayPal.',
        evidence: `@ symbol found in: "${urlInput}"`,
        weight: 25
      });
    }

    // ── Check 9: Multiple hyphens ─────────────────────────────────
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      findings.push({
        id: 'multiple-hyphens',
        severity: 'medium',
        title: 'Multiple Hyphens in Domain',
        description: 'Domains with 3 or more hyphens are statistically more likely to be phishing domains, often used to construct convincing-looking fake URLs.',
        evidence: `${hyphenCount} hyphens in domain: "${hostname}"`,
        weight: 7
      });
    }

    // ── Check 10: Phishing keywords in URL ────────────────────────
    const foundKeywords = this.phishingKeywords.filter(kw => fullUrl.includes(kw));
    if (foundKeywords.length > 0) {
      const severity = foundKeywords.length >= 3 ? 'high' : (foundKeywords.length >= 2 ? 'medium' : 'low');
      findings.push({
        id: 'phishing-keywords',
        severity,
        title: `Phishing Keywords in URL (${foundKeywords.length} found)`,
        description: 'The URL contains words strongly associated with credential-harvesting phishing pages. Attackers use these to impersonate account/login pages.',
        evidence: `Keywords detected: "${foundKeywords.slice(0, 4).join('", "')}"`,
        weight: Math.min(foundKeywords.length * 5, 18)
      });
    }

    // ── Check 11: Punycode / internationalized domain ─────────────
    if (hostname.includes('xn--')) {
      findings.push({
        id: 'punycode-domain',
        severity: 'high',
        title: 'Punycode / Internationalized Domain (Homograph Attack)',
        description: 'This domain uses punycode encoding (xn--...). Attackers use lookalike Unicode characters (e.g., Cyrillic "а" instead of Latin "a") to create visually identical but different domains.',
        evidence: `Punycode hostname: "${hostname}"`,
        weight: 20
      });
    }

    // ── Check 12: Excessive URL encoding ─────────────────────────
    const encodedMatches = urlInput.match(/%[0-9a-f]{2}/gi) || [];
    if (encodedMatches.length > 4) {
      findings.push({
        id: 'url-encoding-obfuscation',
        severity: 'medium',
        title: 'Excessive URL Encoding (Obfuscation)',
        description: 'The URL contains many percent-encoded characters. Attackers use heavy URL encoding to disguise malicious paths and bypass simple keyword filters.',
        evidence: `${encodedMatches.length} encoded sequences detected`,
        weight: 10
      });
    }

    // ── Check 13: URL shortener ───────────────────────────────────
    if (this.urlShorteners.some(s => hostname === s || hostname.endsWith('.' + s))) {
      findings.push({
        id: 'url-shortener',
        severity: 'medium',
        title: 'URL Shortener Detected',
        description: 'URL shorteners hide the true destination. Phishing attackers frequently use services like bit.ly or tinyurl.com to mask malicious URLs and bypass link filters.',
        evidence: `Shortener service: "${hostname}"`,
        weight: 12
      });
    }

    // ── Check 14: Double-slash redirect trick ─────────────────────
    const pathDoubleSlash = url.pathname.includes('//');
    if (pathDoubleSlash) {
      findings.push({
        id: 'path-redirect-trick',
        severity: 'low',
        title: 'Suspicious Double-Slash in Path',
        description: 'Double slashes in URL paths can be used for server-side redirect exploitation or to confuse URL parsers.',
        evidence: `Path: "${url.pathname}"`,
        weight: 5
      });
    }

    return findings;
  }

  /**
   * Compute Levenshtein distance between two strings
   * Used for typosquatting detection
   */
  _levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, (_, i) => [i]);
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        if (a[i - 1] === b[j - 1]) {
          dp[i][j] = dp[i - 1][j - 1];
        } else {
          dp[i][j] = 1 + Math.min(dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
        }
      }
    }
    return dp[m][n];
  }
}

// Make available globally
window.URLAnalyzer = URLAnalyzer;
