/**
 * PhishGuard AI — Email Scam Analyzer
 * Heuristic engine for detecting scam and phishing emails
 * 100% offline — no external API needed
 */

class EmailAnalyzer {
  constructor() {
    // Urgency / pressure tactics
    this.urgencyPhrases = [
      'act now', 'act immediately', 'respond immediately', 'immediately',
      'urgent', 'urgently', 'expires in', 'expiring soon', 'expiry',
      '24 hours', '48 hours', '72 hours', 'within 24', 'within 48',
      'limited time', 'time sensitive', 'time-sensitive', 'action required',
      'response required', 'last chance', 'final notice', 'final warning',
      'before it\'s too late', 'right away', 'without delay',
      'your account will be', 'account suspended', 'account terminated',
      'account blocked', 'account has been suspended', 'access will be revoked',
      'services will be terminated', 'will be closed', 'will be deactivated'
    ];

    // Threat / fear language
    this.threatPhrases = [
      'legal action', 'legal proceedings', 'lawsuit', 'sue you',
      'arrest', 'arrested', 'police', 'law enforcement', 'authorities',
      'fbi', 'irs audit', 'tax audit', 'criminal charges', 'criminal investigation',
      'court order', 'court summons', 'warrant', 'prosecute', 'prosecution',
      'fraud detected', 'fraudulent activity', 'suspicious activity detected',
      'unauthorized access detected', 'security breach', 'data breach',
      'identity theft', 'your ip has been', 'your computer has been',
      'hacked your', 'we have hacked'
    ];

    // Reward / prize lures
    this.rewardPhrases = [
      'you have won', 'you\'ve won', "you've been selected", 'you are the winner',
      'winner', 'winning', 'congratulations you', 'you are selected',
      'prize', 'lottery', 'jackpot', 'sweepstakes', 'raffle',
      'claim your prize', 'claim your reward', 'claim your gift',
      'free gift', 'gift card', 'you are entitled',
      'cash prize', 'million dollars', 'million pound', 'million euro',
      'inheritance', 'beneficiary', 'next of kin', 'unclaimed funds',
      'you are the lucky', 'lucky winner', 'exclusive reward',
      'you qualify for', 'congratulations! you'
    ];

    // Organizations frequently impersonated in phishing
    this.impersonationBrands = [
      'paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook',
      'meta', 'netflix', 'instagram', 'twitter', 'whatsapp',
      'irs', 'internal revenue service', 'social security',
      'social security administration', 'medicare', 'medicaid',
      'wells fargo', 'bank of america', 'chase bank', 'citibank',
      'barclays', 'hsbc', 'natwest', 'lloyds',
      'usps', 'ups', 'fedex', 'dhl', 'royal mail',
      'ebay', 'linkedin', 'dropbox', 'spotify', 'steam',
      'coinbase', 'binance', 'ethereum', 'bitcoin'
    ];

    // Requests for sensitive personal information
    this.sensitiveInfoRequests = [
      'social security number', 'social security no', 'ssn',
      'date of birth', 'date of birth:', 'dob:',
      'credit card number', 'card number', 'card details',
      'cvv', 'cvc', 'security code',
      'pin number', 'your pin', 'atm pin',
      'bank account number', 'account number', 'routing number',
      'password', 'your password', 'enter your password',
      'mother\'s maiden name', 'maiden name',
      'security question', 'secret question',
      'verify your identity', 'confirm your identity',
      'update your payment', 'billing information',
      'passport number', 'driver\'s license', 'national id',
      'tax identification', 'tax id number'
    ];

    // Money transfer / untraceable payment methods
    this.moneyTransferPhrases = [
      'wire transfer', 'bank wire', 'wire funds',
      'western union', 'moneygram', 'money order',
      'gift card', 'google play card', 'itunes card', 'amazon gift card',
      'apple gift card', 'steam gift card', 'ebay gift card',
      'prepaid card', 'visa gift card',
      'cryptocurrency', 'bitcoin', 'btc', 'ethereum', 'eth',
      'usdt', 'tether', 'crypto wallet', 'send crypto',
      'transfer funds', 'send money', 'wire the amount',
      'cash app', 'venmo', 'zelle', 'payoneer'
    ];

    // Advance-fee / "Nigerian prince" fraud signals
    this.advanceFeeSignals = [
      'prince', 'princess', 'royalty',
      'nigeria', 'nigerian', 'ghana', 'ghana africa',
      'advance fee', 'processing fee', 'transfer fee', 'release fee',
      'inheritance money', 'inheritance fund', 'inheritance transfer',
      'diplomat', 'diplomat box', 'consignment',
      'funds transfer', 'transfer of funds',
      'assistance moving', 'moving funds', 'move the funds',
      'percentage of the', 'percent of the', '% of the total',
      'my late father', 'my late husband', 'deceased husband',
      'i am the son of', 'i am the daughter of',
      'confidentiality', 'strictly confidential', 'top secret'
    ];

    // Generic/impersonal greetings
    this.genericGreetings = [
      'dear customer', 'dear user', 'dear account holder', 'dear member',
      'dear valued customer', 'dear valued member', 'dear client',
      'hello dear', 'good day dear', 'greetings dear',
      'dear friend', 'dear sir or madam', 'dear sir/madam',
      'to whom it may concern', 'dear email owner', 'dear beneficiary'
    ];

    // Common misspellings frequent in scam emails
    this.commonMisspellings = {
      'recieve': 'receive', 'recieved': 'received',
      'seperate': 'separate', 'seperately': 'separately',
      'definitly': 'definitely', 'definate': 'definite',
      'occured': 'occurred', 'occurance': 'occurrence',
      'priviledge': 'privilege', 'privledge': 'privilege',
      'succesful': 'successful', 'succesfull': 'successful',
      'accomodate': 'accommodate', 'acheive': 'achieve',
      'neccessary': 'necessary', 'reccomend': 'recommend',
      'concious': 'conscious', 'wierd': 'weird',
      'untill': 'until', 'beleive': 'believe',
      'begining': 'beginning', 'buisness': 'business'
    };
  }

  /**
   * Main email analysis entry point
   * @param {string} emailText - Raw email text content
   * @returns {Array} Array of finding objects
   */
  analyze(emailText) {
    if (!emailText || emailText.trim().length < 10) {
      return [{
        id: 'empty-input',
        severity: 'low',
        title: 'Insufficient Email Content',
        description: 'The email text provided is too short to analyze thoroughly. Please paste more of the email content.',
        evidence: `Input length: ${emailText.trim().length} characters`,
        weight: 0
      }];
    }

    const findings = [];
    const text = emailText.toLowerCase();

    // ── Check 1: Urgency / pressure tactics ───────────────────────
    const foundUrgency = this.urgencyPhrases.filter(p => text.includes(p));
    if (foundUrgency.length > 0) {
      const severity = foundUrgency.length >= 4 ? 'high' : (foundUrgency.length >= 2 ? 'medium' : 'low');
      findings.push({
        id: 'urgency-tactics',
        severity,
        title: `Urgency Pressure Tactics (${foundUrgency.length} signal${foundUrgency.length > 1 ? 's' : ''})`,
        description: 'The email uses urgency and time pressure to stop you from thinking critically — a hallmark tactic of phishing and scam emails. Legitimate organizations do not threaten immediate account closure without prior warning.',
        evidence: `Detected: "${foundUrgency.slice(0, 3).join('", "')}"`,
        weight: Math.min(5 + foundUrgency.length * 5, 22)
      });
    }

    // ── Check 2: Fear / threat language ──────────────────────────
    const foundThreats = this.threatPhrases.filter(p => text.includes(p));
    if (foundThreats.length > 0) {
      findings.push({
        id: 'threat-language',
        severity: 'high',
        title: `Fear & Intimidation Tactics (${foundThreats.length} signal${foundThreats.length > 1 ? 's' : ''})`,
        description: 'The email uses threats of legal action, arrest, or criminal prosecution to frighten you into immediate compliance. Government agencies and legitimate businesses do not communicate this way via email.',
        evidence: `Detected: "${foundThreats.slice(0, 3).join('", "')}"`,
        weight: Math.min(8 + foundThreats.length * 7, 28)
      });
    }

    // ── Check 3: Reward / prize lures ────────────────────────────
    const foundRewards = this.rewardPhrases.filter(p => text.includes(p));
    if (foundRewards.length > 0) {
      const severity = foundRewards.length >= 3 ? 'critical' : 'high';
      findings.push({
        id: 'reward-lure',
        severity,
        title: `Reward / Prize Lure Detected (${foundRewards.length} signal${foundRewards.length > 1 ? 's' : ''})`,
        description: 'The email promises unexpected prizes, lottery winnings, or rewards. This is one of the oldest and most common scam techniques. If it sounds too good to be true, it is.',
        evidence: `Detected: "${foundRewards.slice(0, 3).join('", "')}"`,
        weight: Math.min(10 + foundRewards.length * 6, 25)
      });
    }

    // ── Check 4: Brand impersonation ─────────────────────────────
    const foundBrands = this.impersonationBrands.filter(b => text.includes(b));
    if (foundBrands.length > 0) {
      findings.push({
        id: 'brand-impersonation',
        severity: 'high',
        title: `Brand Impersonation Signals`,
        description: `The email mentions well-known brands or organizations that are commonly impersonated in phishing attacks. Always verify sender email addresses and visit websites directly, never via email links.`,
        evidence: `Brands mentioned: ${foundBrands.slice(0, 4).join(', ')}`,
        weight: 15
      });
    }

    // ── Check 5: Sensitive information requests ───────────────────
    const foundSensitive = this.sensitiveInfoRequests.filter(p => text.includes(p));
    if (foundSensitive.length > 0) {
      findings.push({
        id: 'sensitive-info-request',
        severity: 'critical',
        title: `Sensitive Personal Information Requested`,
        description: 'The email asks for highly sensitive personal or financial information such as passwords, SSNs, or card numbers. Legitimate organizations NEVER request this information via email.',
        evidence: `Requests: "${foundSensitive.slice(0, 3).join('", "')}"`,
        weight: 28
      });
    }

    // ── Check 6: Money transfer / untraceable payments ────────────
    const foundMoney = this.moneyTransferPhrases.filter(p => text.includes(p));
    if (foundMoney.length > 0) {
      findings.push({
        id: 'untraceable-payment',
        severity: 'critical',
        title: `Untraceable Payment Method Requested`,
        description: 'The email requests payment via wire transfer, gift cards, or cryptocurrency — methods that are irreversible and untraceable. This is exclusively a scammer\'s demand. Legitimate entities do not request these payment methods unsolicited.',
        evidence: `Methods: "${foundMoney.slice(0, 3).join('", "')}"`,
        weight: 30
      });
    }

    // ── Check 7: Advance fee / 419 fraud ─────────────────────────
    const foundAdvanceFee = this.advanceFeeSignals.filter(p => text.includes(p));
    if (foundAdvanceFee.length >= 2) {
      findings.push({
        id: 'advance-fee-fraud',
        severity: 'critical',
        title: 'Advance Fee Fraud (419 / Nigerian Prince Scam)',
        description: 'This email matches the classic advance-fee fraud (also known as the 419 scam or "Nigerian Prince" scam). The promise of a large sum of money in exchange for upfront fees or personal information. Always ends in loss.',
        evidence: `Keywords: "${foundAdvanceFee.slice(0, 4).join('", "')}"`,
        weight: 35
      });
    } else if (foundAdvanceFee.length === 1) {
      findings.push({
        id: 'advance-fee-signal',
        severity: 'medium',
        title: 'Possible Advance Fee Fraud Signal',
        description: 'The email contains language associated with advance fee fraud schemes. Be cautious.',
        evidence: `Detected: "${foundAdvanceFee[0]}"`,
        weight: 10
      });
    }

    // ── Check 8: Suspicious URLs in email body ────────────────────
    const urlPattern = /(?:https?:\/\/|www\.)[^\s<>"']+/gi;
    const foundUrls = emailText.match(urlPattern) || [];

    if (foundUrls.length > 0) {
      const suspiciousUrlPatterns = [
        /bit\.ly/i, /tinyurl/i, /goo\.gl/i, /\.tk$/i, /\.ml$/i,
        /\.xyz/i, /\.top\//i, /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
        /xn--/i, /\.pw\//i, /\.cf\//i
      ];

      const suspiciousUrls = foundUrls.filter(u =>
        suspiciousUrlPatterns.some(p => p.test(u))
      );

      if (suspiciousUrls.length > 0) {
        findings.push({
          id: 'suspicious-embedded-links',
          severity: 'critical',
          title: 'Suspicious Links Embedded in Email',
          description: 'The email contains links that redirect to suspicious domains, URL shorteners, or IP addresses. Never click these links — they likely lead to phishing pages or malware downloads.',
          evidence: `Suspicious URLs: "${suspiciousUrls.slice(0, 2).join('", "')}"`,
          weight: 25
        });
      } else {
        findings.push({
          id: 'email-contains-links',
          severity: 'low',
          title: 'Email Contains Clickable Links',
          description: 'The email contains URLs. Always hover over links before clicking to verify the destination, and prefer navigating to websites directly rather than through email links.',
          evidence: `${foundUrls.length} link(s) detected`,
          weight: 3
        });
      }
    }

    // ── Check 9: Generic/impersonal greeting ─────────────────────
    const foundGreeting = this.genericGreetings.find(g => text.includes(g));
    if (foundGreeting) {
      findings.push({
        id: 'generic-greeting',
        severity: 'medium',
        title: 'Generic / Impersonal Greeting',
        description: 'Legitimate companies address you by your real name. Generic greetings like "Dear Customer" or "Dear Account Holder" indicate a mass phishing campaign where the sender doesn\'t know your name.',
        evidence: `Greeting: "${foundGreeting}"`,
        weight: 8
      });
    }

    // ── Check 10: Excessive exclamation marks ─────────────────────
    const exclamationCount = (emailText.match(/!/g) || []).length;
    if (exclamationCount > 4) {
      findings.push({
        id: 'excessive-exclamation',
        severity: 'low',
        title: `Excessive Exclamation Marks (${exclamationCount} found)`,
        description: 'Spam and scam emails frequently overuse exclamation marks to create a sense of excitement or urgency. Professional communications rarely use more than 1–2.',
        evidence: `${exclamationCount} "!" characters in email`,
        weight: 4
      });
    }

    // ── Check 11: Common spelling mistakes ────────────────────────
    const foundMisspellings = Object.entries(this.commonMisspellings)
      .filter(([wrong]) => text.includes(wrong))
      .map(([wrong, correct]) => `"${wrong}" → "${correct}"`);

    if (foundMisspellings.length >= 2) {
      findings.push({
        id: 'spelling-errors',
        severity: 'low',
        title: `Common Spelling Errors (${foundMisspellings.length} found)`,
        description: 'The email contains multiple common spelling mistakes. While not definitive, scam emails from non-native speakers often contain characteristic misspellings that native speakers rarely make.',
        evidence: `Errors: ${foundMisspellings.slice(0, 3).join(', ')}`,
        weight: 5
      });
    }

    return findings;
  }
}

// Make available globally
window.EmailAnalyzer = EmailAnalyzer;
