// PhishGuard Chrome Extension - Content Script
// Clean Production Version

console.log('🛡️ PhishGuard: Loading content script - v8 (better legit newsletter handling + IPTV detection + gibberish domains fix)');

const PHISHGUARD_VERSION = 'v8';

class SimplePhishDetector {
  constructor() {
    this.reputationData = { senders: {}, lastCleanup: Date.now() };
    this.processingEmails = new Set();
    this.version = PHISHGUARD_VERSION;
    this.loadReputationData();
    this.startMonitoring();
    console.log('🛡️ PhishGuard: SimplePhishDetector initialized');
  }

  // Main evaluation function - WEIGHTED SCORING SYSTEM
  evaluateEmail(evidence) {
    console.log('🔍 [evaluateEmail] Starting evaluation with evidence:', evidence);
    
    console.log('📧 [evaluateEmail] Email details:', {
      sender: evidence?.sender || 'unknown',
      domain: evidence?.from_domain || 'unknown',
      subject: (evidence?.subject || '').substring(0, 80),
      bodyLength: (evidence?.body || '').length,
      urlCount: (evidence?.urls || []).length,
      flags: {
        suspiciousDomain: evidence?.suspiciousDomain,
        gibberish: this.isGibberishDomain(evidence?.from_domain),
        urgency: evidence?.has_urgency_language,
        rewardScam: evidence?.has_reward_scam
      }
    });
    
    if (!evidence || typeof evidence !== 'object') {
      console.warn('⚠️ Invalid evidence, using defaults');
      evidence = {
        sender: 'unknown@unknown.com',
        from_domain: null, subject: '', body: '', urls: [], attachments: [],
        dmarc_aligned: null, dkim_pass: null, spf_pass: null,
      verified_sender: false, gmail_unsubscribe_ui: false,
        is_lookalike: false, suspiciousDomain: false, brandMismatch: false,
        risky_tld: false, has_credential_request: false, has_urgency_language: false,
        has_reward_scam: false, has_iptv_spam: false, has_dangerous_attachment: false, has_macros_doc: false,
        link_brand_mismatch: false, seen_count: 0, domain_age_days: null
      };
    }

    try {
      // Step 1: Check hard rules first
      const hardRules = this.applyHardRules(evidence);
      if (hardRules.length > 0) {
        console.log('🚨 Hard rule triggered:', hardRules[0]);
        return this.createResultFromHardRule(hardRules[0], evidence);
      }

      // Step 2: Calculate weighted risk scores
      const identityRisk = this.scoreIdentity(evidence);
      const contentRisk = this.scoreContent(evidence);
      const technicalRisk = this.scoreTechnical(evidence);

      // Step 3: Calculate total weighted risk (Identity 60%, Content 20%, Technical 20%)
      const totalRisk = (identityRisk * 0.6) + (contentRisk * 0.2) + (technicalRisk * 0.2);
      
      console.log('📊 [evaluateEmail] Risk scores:', {
        identityRisk, contentRisk, technicalRisk, totalRisk
      });

      // Step 4: Make decision based on total risk (produce a single final score for UI)
      const decision = this.decide(totalRisk, evidence);
      const finalRisk = decision.adjustedRisk;
      const verdict = { level: decision.level, note: decision.note };

      // Step 5: Generate reasons for the decision
      const reasons = this.generateReasons(evidence);

      return {
        rawRisk: Math.round(totalRisk),
        totalRisk: Math.round(finalRisk),
        identityRisk: Math.round(identityRisk),
        contentRisk: Math.round(contentRisk),
        technicalRisk: Math.round(technicalRisk),
        verdict: verdict,
        reasons: reasons,
        evidence: evidence
      };

    } catch (error) {
      console.error('❌ Error in evaluateEmail:', error);
      return {
        totalRisk: 50,
        identityRisk: 20,
        contentRisk: 20,
        technicalRisk: 10,
        verdict: { level: "YELLOW", note: "Analysis error - review manually" },
        reasons: ["Analysis failed"],
        evidence: evidence
      };
    }
  }

  // Decision function based on total risk score
  decide(totalRisk, evidence = null) {
    // Produce ONE "final risk score" used everywhere (UI, reputation, thresholds)
    let adjustedRisk = Number(totalRisk) || 0;

    // Reputation-based trust (only when there are NO strong phishing signals)
    const noHighConfidenceSignals = evidence && !(
      evidence.has_reward_scam ||
      evidence.has_iptv_spam ||
      evidence.has_credential_request ||
      evidence.suspiciousDomain ||
      evidence.is_lookalike ||
      this.isGibberishDomain(evidence.from_domain) ||
      evidence.link_brand_mismatch ||
      evidence.has_dangerous_attachment ||
      evidence.has_macros_doc
    );

    if (evidence && noHighConfidenceSignals) {
      const msgCount = evidence.sender_message_count || evidence.seen_count || 0;
      const cleanRate = typeof evidence.sender_clean_rate === 'number' ? evidence.sender_clean_rate : 0;
      const firstSeenDays = evidence.first_seen_days_ago || 0;

      // Only trust senders you have personally seen many times AND were clean
      if (msgCount >= 10 && cleanRate >= 0.95 && firstSeenDays >= 30) {
        const trustMultiplier = 0.85; // 15% reduction (conservative)
        adjustedRisk = adjustedRisk * trustMultiplier;
      }
    }

    // Safety floors (apply AFTER any trust reduction)
    if (evidence) {
      if (evidence.suspiciousDomain === true && adjustedRisk < 40) adjustedRisk = 40; // never GREEN
      if ((evidence.has_reward_scam || evidence.has_credential_request || evidence.has_iptv_spam) && (evidence.urls || []).length > 0 && adjustedRisk < 65) adjustedRisk = 65;
      if (this.isGibberishDomain(evidence.from_domain) && adjustedRisk < 65) adjustedRisk = 65;
    }

    // Risk thresholds (match UI + reputation logic)
    if (adjustedRisk < 30) return { level: "GREEN", note: "Low risk - likely legitimate", adjustedRisk };
    if (adjustedRisk < 65) return { level: "YELLOW", note: "Medium risk - review carefully", adjustedRisk };
    return { level: "RED", note: "High risk - likely phishing/scam", adjustedRisk };
  }

  // Identity risk scoring (40% weight)
  scoreIdentity(evidence) {
    console.log('🔐 [scoreIdentity] Starting with evidence:', evidence);
    
    if (!evidence || typeof evidence !== 'object') {
      console.log('🔐 [scoreIdentity] Invalid evidence, returning 30');
      return 30;
    }
    
    let risk = 0;
    
    // Authentication failures
    if (evidence.dmarc_aligned === false) {
      risk += 40;
      console.log('🔐 [scoreIdentity] +40 for DMARC fail');
    }
    if (evidence.dkim_pass === false) {
      risk += 30;
      console.log('🔐 [scoreIdentity] +30 for DKIM fail');
    }
    if (evidence.spf_pass === false) {
      risk += 20;
      console.log('🔐 [scoreIdentity] +20 for SPF fail');
    }
    
    // Unknown authentication
    if (evidence.dmarc_aligned === null) {
      risk += 5;
      console.log('🔐 [scoreIdentity] +5 for unknown DMARC');
    }
    if (evidence.dkim_pass === null) {
      risk += 3;
      console.log('🔐 [scoreIdentity] +3 for unknown DKIM');
    }
    if (evidence.spf_pass === null) {
      risk += 2;
      console.log('🔐 [scoreIdentity] +2 for unknown SPF');
    }
    
    // Verified sender (Gmail blue-check) - reduce identity risk
    if (evidence.verified_sender === true) {
      risk = Math.max(0, risk - 8);
      console.log('🔐 [scoreIdentity] -8 for Gmail verified sender');
    }

    // Gmail unsubscribe UI is a strong legitimacy signal for bulk senders
    if (evidence.gmail_unsubscribe_ui === true) {
      risk = Math.max(0, risk - 3);
      console.log('🔐 [scoreIdentity] -3 for Gmail Unsubscribe UI');
    }

// Domain intelligence
    if (evidence.is_lookalike === true) {
      risk += 50; // Increased from 35 for homoglyph attacks
      console.log('🔐 [scoreIdentity] +50 for lookalike/homoglyph domain');
    }
    if (evidence.suspiciousDomain === true) {
      risk += 60; // High penalty for suspicious domains
      console.log('🔐 [scoreIdentity] +60 for suspicious domain');
    }
    if (this.isGibberishDomain(evidence.from_domain)) {
      risk += 70; // Very high penalty for gibberish
      console.log('🔐 [scoreIdentity] +70 for gibberish domain');
    }
    if (evidence.brandMismatch === true) {
      risk += 40; // High penalty for brand impersonation
      console.log('🔐 [scoreIdentity] +40 for brand mismatch');
    }
    if (evidence.risky_tld === true) {
      risk += 15;
      console.log('🔐 [scoreIdentity] +15 for risky TLD');
    }
    
    // Sender reputation (reduce risk for trusted senders)
    const seenCount = evidence.seen_count || 0;
    if (seenCount > 5) {
      const reputationBonus = Math.min(15, Math.floor(seenCount / 2)); // -1 per 2 messages, max -15
      risk = Math.max(0, risk - reputationBonus);
      console.log(`🔐 [scoreIdentity] -${reputationBonus} reputation bonus for ${seenCount} messages`);
    }
    
    // Domain age bonus
    const daysSinceFirstSeen = evidence.first_seen_days_ago || 0;
    if (daysSinceFirstSeen > 30 && seenCount > 3) {
      const longevityBonus = Math.min(10, Math.floor(daysSinceFirstSeen / 30)); // -1 per month, max -10
      risk = Math.max(0, risk - longevityBonus);
      console.log(`🔐 [scoreIdentity] -${longevityBonus} longevity bonus for ${daysSinceFirstSeen} days history`);
    }
    
    console.log('🔐 [scoreIdentity] Final identity risk:', risk);
    return Math.min(100, risk);
  }

  // Content risk scoring (30% weight)
  scoreContent(evidence) {
    console.log('📝 [scoreContent] Starting with evidence:', {
      has_credential_request: evidence.has_credential_request,
      has_reward_scam: evidence.has_reward_scam,
      has_urgency_language: evidence.has_urgency_language,
      subject: evidence.subject?.substring(0, 50),
      body: evidence.body?.substring(0, 50)
    });
    
    if (!evidence || typeof evidence !== 'object') {
      console.log('📝 [scoreContent] Invalid evidence, returning 20');
      return 20;
    }
    
    let risk = 0;
    const text = `${evidence.subject || ''} ${evidence.body || ''}`.toLowerCase();
    
    // Credential requests (high priority)
    if (evidence.has_credential_request === true) {
      risk += 30;
      console.log('📝 [scoreContent] +30 for credential request');
    }
    
    // Reward scam detection (CRITICAL - highest priority)
    if (evidence.has_reward_scam === true) {
      risk += 60; // High penalty for reward scams
      console.log('📝 [scoreContent] +60 for reward scam');
    }


    // Adult/dating spam (often malicious redirects)
    if (evidence.has_adult_spam === true) {
      risk += 45;
      console.log('📝 [scoreContent] +45 for adult/dating spam content');
      if ((evidence.urls || []).length > 0) {
        risk += 15;
        console.log('📝 [scoreContent] +15 for adult/dating spam with link');
      }
    }

    // Pharma / weight-loss marketing from unknown senders (commonly scam/spam)
    if (evidence.has_pharma_spam === true) {
      risk += 25;
      console.log('📝 [scoreContent] +25 for pharma/weight-loss spam content');
      if ((evidence.urls || []).length > 0) {
        risk += 10;
        console.log('📝 [scoreContent] +10 for pharma/weight-loss spam with link');
      }
    
    // IPTV / piracy spam (commonly malicious or scammy)
    if (evidence.has_iptv_spam === true) {
      risk += 35;
      console.log('📝 [scoreContent] +35 for IPTV spam content');
      if ((evidence.urls || []).length > 0) {
        risk += 15;
        console.log('📝 [scoreContent] +15 for IPTV spam with link');
      }
    }
    }
    
    // Scam-specific patterns
    const scamPatterns = [
      { pattern: /\b(you\s+(have\s+)?won|winner|congratulations.*winner)\b/i, penalty: 25, name: 'winner language' },
      { pattern: /\b(claim.*prize|claim.*reward|claim.*gift)\b/i, penalty: 20, name: 'claim language' },
      { pattern: /\b(selected.*lucky|lucky.*selected|chosen.*winner)\b/i, penalty: 20, name: 'selection language' },
      { pattern: /\b(limited.*time.*offer|offer.*expires|expires.*today)\b/i, penalty: 15, name: 'urgency + offer' },
      { pattern: /\b(verify.*account.*suspended|account.*will.*be.*closed)\b/i, penalty: 25, name: 'account threat' }
    ];
    
    for (const scamPattern of scamPatterns) {
      if (scamPattern.pattern.test(text)) {
        risk += scamPattern.penalty;
        console.log(`📝 [scoreContent] +${scamPattern.penalty} for ${scamPattern.name}`);
      }
    }
    
    // Critical urgency patterns (high-priority threats)
    const criticalUrgencyPatterns = [
      { pattern: /\b(will be deleted|being deleted|photos.*deleted|videos.*deleted)\b/i, penalty: 35, name: 'deletion threat' },
      { pattern: /\b(final notice|last notice|final warning|last warning)\b/i, penalty: 30, name: 'final notice threat' },
      { pattern: /\b(take action|action required|immediate action|act immediately)\b/i, penalty: 25, name: 'action demand' },
      { pattern: /\b(account.*suspended|account.*locked|account.*frozen|access.*blocked)\b/i, penalty: 30, name: 'account threat' }
    ];
    
    for (const pattern of criticalUrgencyPatterns) {
      if (pattern.pattern.test(text)) {
        risk += pattern.penalty;
        console.log(`📝 [scoreContent] +${pattern.penalty} for ${pattern.name}`);
      }
    }
    
    // Context-aware urgency detection
    const senderDomain = evidence.from_domain || '';
    const isNewSender = (evidence.seen_count || 0) === 0;
    const isTrustedDomain = this.isTrustedEmailSender(evidence) || this.isLikelyLegitSender(evidence);
    
    const urgencyResult = this.hasUrgencyWithContext(text, senderDomain, isNewSender, evidence);
    if (urgencyResult.hasUrgency && !urgencyResult.isLegitimate) {
      const urgencyPenalty = isTrustedDomain ? 5 : 15;
      risk += urgencyPenalty;
      console.log(`📝 [scoreContent] +${urgencyPenalty} for suspicious urgency (trusted: ${isTrustedDomain})`);
    } else if (urgencyResult.hasUrgency && urgencyResult.isLegitimate) {
      console.log(`📝 [scoreContent] Urgency detected but legitimate context - no penalty`);
    }
    
    // "via" sending service mismatch (minor signal)
    if (evidence.via_domain && evidence.from_domain && evidence.via_domain !== evidence.from_domain) {
      risk += 8;
      console.log(`📝 [scoreContent] +8 for sender routed via different domain (${evidence.via_domain})`);
    }

    // Payment/financial requests (common in legit receipts and marketing)
    // Only treat as risky when combined with suspicious identity/context.
    if (this.hasPaymentRequest(text)) {
      const suspiciousContext =
        evidence.suspiciousDomain ||
        evidence.brandMismatch ||
        evidence.is_lookalike ||
        this.isGibberishDomain(evidence.from_domain) ||
        ((typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0) < 0.5;

      risk += suspiciousContext ? 18 : 6;
      console.log(`📝 [scoreContent] +${suspiciousContext ? 18 : 6} for payment-related content`);
    }
    
    // Emotional manipulation
    if (this.hasEmotionalManipulation(text)) {
      risk += 10;
      console.log('📝 [scoreContent] +10 for emotional manipulation');
    }
    
    // Spelling errors (basic check)
    if (this.hasSpellingErrors(text)) {
      risk += 5;
      console.log('📝 [scoreContent] +5 for spelling errors');
    }
    
    // Reduce risk for legitimate patterns from trusted domains
    if (isTrustedDomain) {
      const legitimatePatterns = [
        { pattern: /\b(event|conference|summit|webinar|meeting).*invite/i, reduction: 15, name: 'event invitation' },
        { pattern: /\b(newsletter|unsubscribe|subscription)/i, reduction: 10, name: 'newsletter' },
        { pattern: /\b(receipt|invoice|order.*confirmation)/i, reduction: 10, name: 'transaction confirmation' }
      ];
      
      for (const legitPattern of legitimatePatterns) {
        if (legitPattern.pattern.test(text)) {
          risk = Math.max(0, risk - legitPattern.reduction);
          console.log(`📝 [scoreContent] -${legitPattern.reduction} for ${legitPattern.name} from trusted domain`);
        }
      }
    }
    
    console.log('📝 [scoreContent] Final content risk:', risk);
    return Math.min(100, risk);
  }

  // Technical risk scoring (30% weight)
  scoreTechnical(evidence) {
    if (!evidence || typeof evidence !== 'object') return 10;

    let risk = 0;

    const bodyText = (evidence.body || '').trim();
    const urls = Array.isArray(evidence.urls) ? evidence.urls : [];
    const hasLinks = urls.length > 0;

    const linkAlignment = (typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0;
    const externalLinkCount = (typeof evidence.external_link_count === 'number') ? evidence.external_link_count : 0;
    const isVerified = evidence.verified_sender === true;

    // Many legitimate marketing emails are image-heavy and appear "short" in textContent.
    // Only treat "link-only" as risky when the links are mostly external/mismatched.
    if (bodyText.length < 120 && hasLinks) {
      if (!isVerified && linkAlignment < 0.45 && externalLinkCount >= 2) {
        risk += 35;
        console.log('🔧 [scoreTechnical] +35 for short body with mostly external/mismatched links');
      } else {
        risk += 5; // mild: common in legit newsletters
        console.log('🔧 [scoreTechnical] +5 for short body with links (likely marketing/newsletter)');
      }
    }

    if (evidence.link_brand_mismatch === true) risk += 15;

    // Shorteners are riskier when links don't align with sender
    if (hasLinks && urls.some(url => this.isUrlShortener(url))) {
      risk += (linkAlignment < 0.6 ? 10 : 3);
    }

    if (hasLinks && urls.some(url => this.isInsecureLink(url))) risk += 20;
    if (evidence.has_dangerous_attachment === true) risk += 30;
    if (evidence.has_macros_doc === true) risk += 25;

    // Reduce technical risk if sender is verified or links overwhelmingly align to sender base domain
    if ((isVerified || linkAlignment >= 0.8) && risk > 0) {
      risk = Math.max(0, risk - 10);
      console.log('🔧 [scoreTechnical] -10 for high link alignment / verified sender');
    }

    console.log('🔧 [scoreTechnical] Final technical risk:', risk);
    return Math.min(100, risk);
  }

  // Hard rules - immediate classification
  applyHardRules(evidence) {
    console.log('🚨 [applyHardRules] Checking hard rules with evidence:', evidence);
    const rules = [];

    const bodyText = (evidence.body || '').trim();
    const fullText = `${evidence.subject || ''} ${evidence.body || ''}`.toLowerCase();
    const urlCount = (evidence.urls || []).length;

    const likelyLegit = this.isLikelyLegitSender(evidence);

    // CRITICAL: Credential theft attempt (strong credential signal + link + suspicious identity/context)
// Avoid false positives from legit newsletters (e.g., "update account preferences").
// Only hard-fail when we have BOTH:
// - strong credential signal (already computed) + link
// - suspicious identity/context (domain issues, lookalike, brand/link mismatch, etc.)
if (evidence.has_credential_request && urlCount > 0) {
  const align = (typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0;

  // Treat verified senders and known-good senders as strong legitimacy signals.
  const strongLegit = Boolean(evidence.verified_sender) || Boolean(evidence.gmail_unsubscribe_ui) || this.isTrustedEmailSender(evidence) || likelyLegit;

  const suspiciousContext =
    evidence.suspiciousDomain ||
    evidence.brandMismatch ||
    evidence.is_lookalike ||
    this.isGibberishDomain(evidence.from_domain) ||
    evidence.link_brand_mismatch;

  // For verified / trusted senders, do NOT use low alignment alone as a reason to hard-fail
  // (marketing emails often include many tracking/cdn links).
  if (strongLegit && !suspiciousContext) {
    console.log('✅ Skipping credential hard rule: strong legit sender');
  } else {
    // For non-verified senders, weak alignment can contribute to suspicious context
    const weakAlignment = align > 0 ? (align < 0.35) : false;
    if (suspiciousContext || weakAlignment) {
      console.log('🚨 HARD RULE TRIGGERED: Credential request + link (suspicious context)');
      rules.push("CRITICAL: Credential request with link detected");
    }
  }
}


    // CRITICAL: Reward scam with link (most scams include a claim link)
    if (evidence.has_reward_scam && urlCount > 0) {
      console.log('🚨 HARD RULE TRIGGERED: Reward scam + link');
      rules.push("CRITICAL: Reward scam with link detected");
    }

    // CRITICAL: Adult/dating spam with link (very high likelihood of malicious redirects)
    if (evidence.has_adult_spam && urlCount > 0) {
      console.log('🚨 HARD RULE TRIGGERED: Adult/dating spam + link');
      rules.push("CRITICAL: Adult/dating spam with link detected");
    }

    // CRITICAL: IPTV spam with link (commonly malicious redirects / scams)
    if (evidence.has_iptv_spam && urlCount > 0 && !likelyLegit) {
      console.log('🚨 HARD RULE TRIGGERED: IPTV spam + link');
      rules.push("CRITICAL: IPTV spam with link detected");
    }


    // CRITICAL: Pharma/weight-loss spam from untrusted domain with link
    if (evidence.has_pharma_spam && urlCount > 0 &&
        (evidence.suspiciousDomain || this.isGibberishDomain(evidence.from_domain) || evidence.risky_tld)) {
      console.log('🚨 HARD RULE TRIGGERED: Pharma spam + untrusted domain + link');
      rules.push("CRITICAL: Pharma/weight-loss spam from untrusted domain with link detected");
    }

    // CRITICAL: Account lock/closure threats + link
    // To reduce false positives from legitimate bank/service notices, require BOTH:
    // - NOT likely legitimate (verified sender / strong link alignment / known-clean history)
    // - threat language + action-demand language
    const acctThreat = /\b(account|mailbox)\b.{0,80}\b(suspended|locked|disabled|closed|frozen|restricted)\b/i;
    const actionDemand = /\b(verify|confirm|update|sign\s?in|log\s?in|click|review|reactivate|unlock|restore|secure)\b/i;
    if (!likelyLegit && urlCount > 0 && acctThreat.test(fullText) && actionDemand.test(fullText)) {
      console.log('🚨 HARD RULE TRIGGERED: Account threat + link (action demand)');
      rules.push("CRITICAL: Account threat with link detected");
    }

    // CRITICAL: Brand impersonation with reward scam pattern
    if (evidence.brandMismatch && evidence.has_reward_scam) {
      console.log('🚨 HARD RULE TRIGGERED: Brand impersonation with reward scam');
      rules.push("CRITICAL: Brand impersonation with reward scam pattern");
    }

    // CRITICAL: Reward scam from suspicious domain
    if (evidence.suspiciousDomain && evidence.has_reward_scam) {
      console.log('🚨 HARD RULE TRIGGERED: Reward scam from suspicious domain');
      rules.push("CRITICAL: Reward scam from suspicious domain");
    }

    // CRITICAL: Suspicious domain + brand mismatch + scam patterns
    if (evidence.suspiciousDomain && evidence.brandMismatch && (evidence.has_reward_scam || evidence.has_urgency_language)) {
      console.log('🚨 HARD RULE TRIGGERED: Triple threat - domain + brand + scam');
      rules.push("CRITICAL: Suspicious domain + brand mismatch + scam patterns");
    }

    // CRITICAL: Suspicious domain with any phishing-like content
    if (evidence.suspiciousDomain && (evidence.has_reward_scam || evidence.has_urgency_language || evidence.has_credential_request)) {
      console.log('🚨 HARD RULE TRIGGERED: Suspicious domain with malicious content');
      rules.push("CRITICAL: Suspicious domain with phishing content");
    }

    // CRITICAL: Very risky TLD domains
    if (evidence.suspiciousDomain && evidence.from_domain &&
        (evidence.from_domain.endsWith('.my') || evidence.from_domain.endsWith('.tk') ||
         evidence.from_domain.endsWith('.ml') || evidence.from_domain.endsWith('.ga') || evidence.from_domain.endsWith('.cf'))) {
      console.log('🚨 HARD RULE TRIGGERED: Very risky TLD domain');
      rules.push("CRITICAL: Email from high-risk TLD domain");
    }

    // CRITICAL: Gibberish domain + urgency/threat language
    if (this.isGibberishDomain(evidence.from_domain) &&
        (evidence.has_urgency_language || /\b(deleted|suspended|locked|final notice)\b/i.test(`${evidence.subject} ${evidence.body}`))) {
      console.log('🚨 HARD RULE TRIGGERED: Gibberish domain with urgency/threats');
      rules.push("CRITICAL: Random domain with urgency language detected");
    }

    // CRITICAL: Link-only body from suspicious domain
    if (!likelyLegit && bodyText.length < 100 && urlCount > 0 && evidence.suspiciousDomain) {
      console.log('🚨 HARD RULE TRIGGERED: Link-only email from suspicious domain');
      rules.push("CRITICAL: Link-only email from untrusted domain");
    }

    console.log('🚨 [applyHardRules] Rules triggered:', rules);
    return rules;
  }

  createResultFromHardRule(rule, evidence) {
    return {
      rawRisk: 85,
      totalRisk: 85,
      identityRisk: 85,
      contentRisk: 85,
      technicalRisk: 85,
      verdict: { level: "RED", note: `High risk - ${rule}` },
      reasons: [rule],
      evidence: evidence
    };
  }

  // Generate reasons for the decision
  generateReasons(evidence) {
    const reasons = [];

    if (evidence.suspiciousDomain) reasons.push('Suspicious domain detected');
    if (this.isGibberishDomain(evidence.from_domain)) reasons.push('Random/gibberish domain detected');
    if (evidence.risky_tld) reasons.push('Risky TLD detected');
    if (evidence.is_lookalike) reasons.push('Lookalike domain detected');

    if (evidence.brandMismatch) reasons.push('Brand mismatch detected');
    if (evidence.link_brand_mismatch) reasons.push('Link domain mismatch detected');

    if (evidence.has_reward_scam) reasons.push('Reward scam pattern detected');
    if (evidence.has_urgency_language) reasons.push('Urgency language detected');
    if (evidence.has_credential_request) reasons.push('Credential request detected');

    if (evidence.has_adult_spam) reasons.push('Adult/dating spam content detected');
    if (evidence.has_pharma_spam) reasons.push('Pharma/weight-loss spam content detected');
    if (evidence.has_iptv_spam) reasons.push('IPTV spam/piracy marketing detected');

    if (evidence.verified_sender) reasons.push('Gmail verified sender');
    if (evidence.gmail_unsubscribe_ui) reasons.push('Gmail Unsubscribe UI present');

    if (evidence.via_domain) reasons.push(`Sent via ${evidence.via_domain}`);

    if (evidence.dmarc_aligned === false) reasons.push('DMARC authentication failed');
    if (evidence.dkim_pass === false) reasons.push('DKIM authentication failed');
    if (evidence.spf_pass === false) reasons.push('SPF authentication failed');

    return reasons;
  }

  // Check if sender is trusted using comprehensive whitelist
  isTrustedEmailSender(evidence) {
    if (!evidence || !evidence.sender) return false;

    const senderEmail = evidence.sender.toLowerCase();

    // IMPORTANT:
    // Do NOT treat free email providers (gmail/outlook/yahoo/etc.) as "trusted".
    // They are frequently used for phishing (compromised accounts).
    // Keep trust to explicit, known-good sender addresses only.
    const trustedEmails = [
      // Retail
      'no-reply@walmart.com', 'notifications@walmart.com', 'orders@walmart.com', 'alerts@walmart.com', 'guestservices@walmart.com',
      'guestservices@target.com', 'noreply@target.com', 'orders@target.com', 'notifications@target.com', 'support@target.com',
      'sephora@sephora.com', 'beautyinsider@sephora.com', 'noreply@sephora.com', 'promotions@sephora.com', 'rewards@sephora.com',
      'no-reply@amazon.com', 'auto-confirm@amazon.com', 'orders@amazon.com', 'notifications@amazon.com', 'support@amazon.com',
      'costco@costco.com', 'memberservices@costco.com', 'noreply@costco.com', 'orders@costco.com', 'customer.service@costco.com', 'membership@costco.com',
      'email@homedepot.com', 'noreply@homedepot.com', 'orders@homedepot.com', 'pro@homedepot.com', 'support@homedepot.com',

      // Finance/Banking
      'chase@jpmorganchase.com', 'noreply@chase.com', 'alerts@chase.com', 'notifications@chase.com', 'support@chase.com',
      'wellsfargo@wellsfargo.com', 'notifications@wellsfargo.com', 'alerts@wellsfargo.com', 'secure@wellsfargo.com', 'support@wellsfargo.com',
      'bankofamerica@bankofamerica.com', 'alerts@bankofamerica.com', 'noreply@bankofamerica.com', 'erica@bankofamerica.com', 'notifications@bankofamerica.com',
      'capitalone@capitalone.com', 'noreply@capitalone.com', 'alerts@capitalone.com', 'credit@capitalone.com', 'support@capitalone.com',

      // Tech
      'noreply@microsoft.com', 'azure@microsoft.com', 'support@microsoft.com', 'alerts@microsoft.com', 'notifications@microsoft.com',
      'apple@apple.com', 'dontreply@apple.com', 'noreply@apple.com', 'itunes@apple.com', 'support@apple.com',
      'no-reply@accounts.google.com', 'google@google.com', 'noreply@google.com', 'alerts@google.com', 'support@google.com',
      'info@netflix.com', 'noreply@netflix.com', 'billing@netflix.com', 'recommendations@netflix.com', 'support@netflix.com',

      // Social Media
      'notifications@instagram.com', 'support@instagram.com', 'noreply@instagram.com', 'alerts@instagram.com',
      'notifications@facebook.com', 'alerts@facebookmail.com', 'noreply@facebook.com', 'support@facebook.com',
      'notifications@twitter.com', 'noreply@twitter.com', 'alerts@x.com',

      // Subscriptions
      'billing@disney.com',
      'spotify@spotify.com', 'noreply@spotify.com', 'playlists@spotify.com', 'support@spotify.com',

      // Food/Delivery
      'mcdonalds@mcdonalds.com', 'app@mcdonalds.com', 'noreply@mcdonalds.com', 'deals@mcdonalds.com',
      'ubereats@uber.com', 'notifications@ubereats.com', 'noreply@uber.com', 'support@ubereats.com'
    ];

    return trustedEmails.includes(senderEmail);
  }

  // Enhanced urgency detection with legitimacy context
  hasUrgencyWithContext(text, senderDomain, isNewSender, evidence = {}) {
    const urgencyPatterns = [
      'urgent', 'immediately', 'asap', 'right away', 'expires today', 'limited time',
      'act now', 'don\'t delay', 'final notice', 'last chance', 'time sensitive',
      'expires soon', 'deadline', 'overdue', 'suspended', 'will be closed'
    ];
    
    const hasUrgency = urgencyPatterns.some(pattern => 
      text.toLowerCase().includes(pattern.toLowerCase())
    );
    
    if (!hasUrgency) {
      return { hasUrgency: false, isLegitimate: false };
    }
    
    // Legitimate urgency patterns (whitelist)
    const legitimateUrgencyPatterns = [
      { pattern: /payment.*due|invoice.*due|bill.*due/i, context: 'payment_due' },
      { pattern: /account.*expires|subscription.*expires|service.*expires/i, context: 'service_expiry' },
      { pattern: /security.*alert|fraud.*alert|suspicious.*activity/i, context: 'security_alert' },
      { pattern: /meeting.*reminder|appointment.*reminder|deadline.*reminder/i, context: 'business_reminder' },
      { pattern: /event.*registration|conference.*registration|webinar.*registration/i, context: 'event_registration' },
      { pattern: /order.*confirmation|shipping.*notification|delivery.*update/i, context: 'transaction_update' },
      { pattern: /system.*maintenance|scheduled.*downtime|service.*update/i, context: 'system_notification' },
      { pattern: /password.*reset|two.*factor|verification.*code/i, context: 'auth_notification' }
    ];
    
    // Check if urgency matches legitimate patterns
    for (const legitPattern of legitimateUrgencyPatterns) {
      if (legitPattern.pattern.test(text)) {
        console.log(`📝 [hasUrgencyWithContext] Legitimate urgency detected: ${legitPattern.context}`);
        
        const isTrustedSender = this.isTrustedEmailSender(evidence);
        const hasGoodReputation = (evidence.seen_count || 0) > 3;
        
        if (isTrustedSender || hasGoodReputation) {
          return { hasUrgency: true, isLegitimate: true, context: legitPattern.context };
        }
      }
    }
    
    // Check for scam-specific urgency (always suspicious)
    const scamUrgencyPatterns = [
      /claim.*prize.*now|claim.*reward.*immediately/i,
      /verify.*account.*suspended|account.*will.*be.*closed/i,
      /winner.*must.*act|selected.*must.*respond/i,
      /offer.*expires.*today.*only/i
    ];
    
    const isScamUrgency = scamUrgencyPatterns.some(pattern => pattern.test(text));
    if (isScamUrgency) {
      console.log(`📝 [hasUrgencyWithContext] Scam urgency pattern detected`);
      return { hasUrgency: true, isLegitimate: false, context: 'scam_urgency' };
    }
    
    // Default: urgency from new/unknown senders is suspicious
    if (isNewSender) {
      console.log(`📝 [hasUrgencyWithContext] Urgency from new sender - suspicious`);
      return { hasUrgency: true, isLegitimate: false, context: 'new_sender_urgency' };
    }
    
    // Established sender with generic urgency - neutral
    console.log(`📝 [hasUrgencyWithContext] Generic urgency from established sender`);
    return { hasUrgency: true, isLegitimate: true, context: 'established_sender' };
  }

  // Helper methods
  hasPaymentRequest(text) {
    const paymentPatterns = ['payment', 'invoice', 'bill', 'charge', 'fee', 'cost', 'price', 'amount'];
    return paymentPatterns.some(pattern => text.includes(pattern));
  }

  hasEmotionalManipulation(text) {
    const emotionalPatterns = ['fear', 'panic', 'shock', 'surprise', 'excitement', 'anxiety', 'worry'];
    return emotionalPatterns.some(pattern => text.includes(pattern));
  }

  hasSpellingErrors(text) {
    const commonErrors = ['recieve', 'seperate', 'occured', 'definately', 'accomodate'];
    return commonErrors.some(error => text.includes(error));
  }

  isUrlShortener(url) {
    const shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'short.link'];
    return shorteners.some(shortener => url.includes(shortener));
  }

  isInsecureLink(url) {
    return url.startsWith('http://') && !url.startsWith('https://');
  }

  // Domain helpers
  baseDomain(host) {
    const h = String(host || '').toLowerCase().trim();
    if (!h) return '';
    const parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    return parts.slice(-2).join('.');
  }

  computeLinkAlignment(urls, senderBase) {
    const sBase = String(senderBase || '').toLowerCase();
    if (!Array.isArray(urls) || urls.length === 0 || !sBase) return 0;

    let aligned = 0;
    let considered = 0;

    const neutral = [
      'list-manage.com', 'mailchimp.com', 'sendgrid.net', 'sgmail.com',
      'emltrk.com', 'mktoweb.com', 'marketo.com', 'campaign-archive.com',
      'constantcontact.com', 'cmail19.com', 'googleusercontent.com',
      'googleapis.com',
      'google.com',
      'gstatic.com',
      'cloudfront.net',
      'amazonaws.com',
      'akamaized.net',
      'akamaihd.net',
      'doubleclick.net',
      'googlesyndication.com',
      'google-analytics.com',
      'analytics.google.com',
      'fbcdn.net',
      'twimg.com',
      'licdn.com',
      'cdn.jsdelivr.net',
      'cdn.shopify.com',
      'imgix.net',
      'cloudinary.com'
    ];

    for (const u of urls) {
      try {
        const host = new URL(u).hostname.toLowerCase();
        if (neutral.some(n => host.endsWith(n))) {
          continue; // neutral: ignore for alignment
        }

        const b = this.baseDomain(host);
        considered += 1;
        if (b === sBase) aligned += 1;
      } catch {
        // ignore malformed
      }
    }

    if (considered === 0) return 0;
    return aligned / considered;
  }

  countExternalLinks(urls, senderBase) {
    const sBase = String(senderBase || '').toLowerCase();
    if (!Array.isArray(urls) || urls.length === 0 || !sBase) return 0;

    const neutral = [
      'list-manage.com', 'mailchimp.com', 'sendgrid.net', 'sgmail.com',
      'emltrk.com', 'mktoweb.com', 'marketo.com', 'campaign-archive.com',
      'constantcontact.com', 'cmail19.com', 'googleusercontent.com',
      'googleapis.com',
      'google.com',
      'gstatic.com',
      'cloudfront.net',
      'amazonaws.com',
      'akamaized.net',
      'akamaihd.net',
      'doubleclick.net',
      'googlesyndication.com',
      'google-analytics.com',
      'analytics.google.com',
      'fbcdn.net',
      'twimg.com',
      'licdn.com',
      'cdn.jsdelivr.net',
      'cdn.shopify.com',
      'imgix.net',
      'cloudinary.com'
    ];

    let external = 0;

    for (const u of urls) {
      try {
        const host = new URL(u).hostname.toLowerCase();
        if (neutral.some(n => host.endsWith(n))) {
          continue; // neutral: ignore for external-count signal
        }

        const b = this.baseDomain(host);
        if (b && b !== sBase) external += 1;
      } catch {
        // ignore
      }
    }
    return external;
  }

  isVerifiedSender(element) {
    try {
      const root = element || document;

      // Gmail shows a blue check with tooltip/aria-label like "Verified" or "Verified sender"
      const verifiedEl =
        root.querySelector('[aria-label*="Verified"]') ||
        root.querySelector('[aria-label*="Verified sender"]') ||
        root.querySelector('[data-tooltip*="Verified"]') ||
        root.querySelector('svg[aria-label*="Verified"]') ||
        document.querySelector('[aria-label*="Verified"]') ||
        document.querySelector('[aria-label*="Verified sender"]') ||
        document.querySelector('[data-tooltip*="Verified"]') ||
        document.querySelector('svg[aria-label*="Verified"]');

      return Boolean(verifiedEl);
    } catch {
      return false;
    }
  }

  hasGmailUnsubscribeUi() {
    try {
      // Gmail renders an "Unsubscribe" control near the subject/sender row for many legitimate bulk senders.
      // This is a strong legitimacy signal and should reduce false positives for newsletters.
      const el =
        document.querySelector('[data-tooltip="Unsubscribe"]') ||
        document.querySelector('[aria-label="Unsubscribe"]') ||
        document.querySelector('span[role="link"][data-tooltip*="Unsubscribe"]') ||
        Array.from(document.querySelectorAll('span, a, div')).find(n =>
          (n.textContent || '').trim().toLowerCase() === 'unsubscribe'
        );
      return Boolean(el);
    } catch {
      return false;
    }
  }
  isLikelyLegitSender(evidence) {
    if (!evidence) return false;

    if (evidence.verified_sender === true) return true;

    // Gmail's built-in Unsubscribe UI is a strong signal of a legitimate bulk sender.
    if (evidence.gmail_unsubscribe_ui === true) {
      const noIdentityRedFlags = !(evidence.suspiciousDomain || evidence.is_lookalike || this.isGibberishDomain(evidence.from_domain) || evidence.risky_tld);
      const linkAlignment = (typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0;
      if (noIdentityRedFlags && linkAlignment >= 0.4) return true;
    }

    const senderBase = evidence.sender_base_domain || this.baseDomain(evidence.from_domain || '');
    const linkAlignment = (typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0;

    // If you've seen the sender before and it was consistently clean
    const msgCount = evidence.sender_message_count || evidence.seen_count || 0;
    const cleanRate = typeof evidence.sender_clean_rate === 'number' ? evidence.sender_clean_rate : 0;
    if (msgCount >= 3 && cleanRate >= 0.9) return true;

    // If links overwhelmingly align with sender base domain and there are no strong identity red flags
    const noIdentityRedFlags = !(evidence.suspiciousDomain || evidence.is_lookalike || this.isGibberishDomain(evidence.from_domain) || evidence.risky_tld);
    if (noIdentityRedFlags && senderBase && linkAlignment >= 0.8) return true;

    return false;
  }

  // Email data extraction
  extractEmailData(element) {
    try {
      // Gmail list view (inbox rows) selectors
      const listSenderEl = element.querySelector('.yW span[email]') ||
                           element.querySelector('.yW') ||
                           element.querySelector('[email]') ||
                           element.querySelector('.sender');

      const listSubjectEl = element.querySelector('.bog') ||
                            element.querySelector('.subject') ||
                            element.querySelector('[data-thread-perm-id]');

      const listPreviewEl = element.querySelector('.y2') ||
                            element.querySelector('.body') ||
                            element.querySelector('.preview');

      // Gmail open message (reading pane) selectors
      const openSenderEl = element.querySelector('span.gD[email]') ||
                           element.querySelector('span.gD') ||
                           element.querySelector('[data-hovercard-id]');

      const openBodyEl = element.querySelector('.a3s') ||
                         element.querySelector('.ii') ||
                         element.querySelector('.adn .a3s');

      // Subject is often global in reading pane
      const openSubjectEl = element.querySelector('h2.hP') ||
                            document.querySelector('h2.hP') ||
                            element.querySelector('.hP');

      const openEmailEl = element.querySelector('span.g2') || element.querySelector('.g2') || element.querySelector('span[email]');

      const rawSender = (
        openSenderEl?.getAttribute?.('email') ||
        openSenderEl?.getAttribute?.('data-hovercard-id') ||
        openSenderEl?.getAttribute?.('data-email') ||
        listSenderEl?.getAttribute?.('email') ||
        listSenderEl?.getAttribute?.('data-hovercard-id') ||
        openEmailEl?.textContent ||
        openSenderEl?.textContent ||
        listSenderEl?.textContent ||
        ''
      ).trim();

      const sender = this.extractEmailAddressFromText(rawSender) || 'unknown@unknown.com';

      const subject = (listSubjectEl?.textContent || openSubjectEl?.textContent || '').trim();
      let body = (listPreviewEl?.textContent || openBodyEl?.textContent || '').trim();

      // Body can be huge; cap for performance
      if (body.length > 5000) body = body.slice(0, 5000);

      const isOpenMessage = Boolean(openBodyEl);

      return {
        sender,
        subject,
        body,
        isOpenMessage,
        seen_count: 0
      };
    } catch (error) {
      console.error('❌ Error extracting email data:', error);
      return null;
    }
  }

  // Evidence gathering
  gatherEvidence(emailData, element) {
    console.log('🔍 [gatherEvidence] Starting evidence gathering for:', emailData?.sender);

    if (!emailData || !emailData.sender) {
      console.warn('⚠️ Invalid email data provided');
      return this.getDefaultEvidence();
    }

    const senderRaw = String(emailData.sender).trim();
    const senderEmail = this.extractEmailAddressFromText(senderRaw) || senderRaw;
    const domain = senderEmail.includes('@') ? senderEmail.split('@')[1].toLowerCase() : null;

    const subject = (emailData.subject || '').trim();
    const body = (emailData.body || '').trim();
    const rawText = `${subject} ${body}`.trim();
    const text = rawText.toLowerCase();

    // URLs: prefer real hrefs if we are in an opened email, fall back to text parsing
    const urlsFromDom = this.extractUrlsFromElement(element);
    const urlsFromText = this.extractUrls(rawText);
    const urls = Array.from(new Set([...(urlsFromDom || []), ...(urlsFromText || [])])).slice(0, 30);

    // Sender reputation from localStorage (your personal history)
    const rep = this.getSenderReputation(senderEmail);
    const messageCount = rep?.messageCount || 0;
    const cleanRate = typeof rep?.cleanRate === 'number' ? rep.cleanRate : 0;
    const firstSeen = rep?.firstSeen || Date.now();
    const firstSeenDaysAgo = Math.floor((Date.now() - firstSeen) / (1000 * 60 * 60 * 24));

    const viaDomain = this.extractViaDomain(element);

    // Gmail UI sometimes marks senders as "Verified" (blue check). Treat as a strong legitimacy signal.
    const verifiedSender = this.isVerifiedSender(element);

    const hasUnsubscribeUi = this.hasGmailUnsubscribeUi();

    // Link alignment: if most links point to the sender's base domain (or its subdomains), that's a strong legit signal.
    const senderBase = this.baseDomain(domain || '');
    const linkAlignment = this.computeLinkAlignment(urls, senderBase);
    const externalLinkCount = this.countExternalLinks(urls, senderBase);


    const evidence = {
      sender: senderEmail,
      from_domain: domain,
      subject,
      body,
      urls,
      attachments: [],

      // Authentication (simplified - would need real email headers)
      dmarc_aligned: null,
      dkim_pass: null,
      spf_pass: null,

      // Domain analysis
      is_lookalike: this.isLookalikeDomain(domain),
      suspiciousDomain: this.isSuspiciousDomain(domain),
      brandMismatch: this.checkBrandMismatch({ subject, body }, domain),
      risky_tld: this.isRiskyTld(domain),

      // Content analysis
      has_credential_request: this.hasCredentialRequest(text),
      has_urgency_language: this.hasUrgencyLanguage(text),
      has_reward_scam: this.hasRewardScam(text),
      has_adult_spam: this.hasAdultSpam(text),
      has_pharma_spam: this.hasPharmaSpam(text),
      has_iptv_spam: this.hasIptvSpam(text),
      has_dangerous_attachment: this.hasDangerousAttachment(text),
      has_macros_doc: this.hasMacrosDoc(text),

      // Technical analysis
      link_brand_mismatch: this.hasLinkBrandMismatch(rawText, domain),
      via_domain: viaDomain,
      verified_sender: verifiedSender,
      gmail_unsubscribe_ui: hasUnsubscribeUi,
      sender_base_domain: senderBase,
      link_alignment: linkAlignment,
      external_link_count: externalLinkCount,

      // Sender reputation
      seen_count: messageCount,
      sender_message_count: messageCount,
      sender_clean_rate: cleanRate,
      first_seen_days_ago: firstSeenDaysAgo,

      domain_age_days: null
    };

    console.log('🔍 [gatherEvidence] Evidence gathered:', evidence);
    return evidence;
  }

  getDefaultEvidence() {
    return {
      sender: 'unknown@unknown.com',
      from_domain: null, subject: '', body: '', urls: [], attachments: [],
      dmarc_aligned: null, dkim_pass: null, spf_pass: null,
      is_lookalike: false, suspiciousDomain: false, brandMismatch: false,
      risky_tld: false, has_credential_request: false, has_urgency_language: false,
      has_reward_scam: false, has_dangerous_attachment: false, has_macros_doc: false,
      link_brand_mismatch: false, seen_count: 0, domain_age_days: null
    };
  }

  // Domain analysis methods
  isSuspiciousDomain(domain) {
    if (!domain) return false;

    const d = String(domain).toLowerCase().trim();

    // Punycode (IDN) domains are commonly used for lookalike attacks
    if (d.includes('xn--')) {
      console.log(`🚨 Suspicious domain: punycode detected: ${d}`);
      return true;
    }

    const suspiciousTlds = [
      '.my', '.tk', '.ml', '.ga', '.cf', '.gq', '.cc', '.pw',
      '.top', '.xyz', '.bid', '.win', '.vip',
      '.buzz', '.link', '.click', '.download', '.stream', '.webcam',
      '.loan', '.trade', '.review', '.men', '.gdn', '.zip',
      '.racing', '.party', '.science', '.work', '.faith',
      '.live', '.icu', '.cfd', '.sbs', '.rest', '.fit', '.bar', '.cam',
      '.today', '.support', '.help', '.finance', '.money'
    ];

    const hasSuspiciousTld = suspiciousTlds.some(tld => d.endsWith(tld));

    if (hasSuspiciousTld) {
      // Legitimate patterns to avoid false positives on certain ccTLD structures
      const legitimatePatterns = [
        /^[a-z0-9-]+\.(com\.my|edu\.my|gov\.my|net\.my)$/i,
        /^(google|microsoft|amazon|facebook|twitter)\./i
      ];
      const isLegitimatePattern = legitimatePatterns.some(pattern => pattern.test(d));

      if (!isLegitimatePattern) {
        console.log(`🚨 Suspicious domain: risky TLD detected: ${d}`);
        return true;
      }
    }

    // Excessive subdomains (phishing often uses many)
    const parts = d.split('.').filter(Boolean);
    if (parts.length > 3) {
      console.log(`🚨 Suspicious domain: too many subdomains (${parts.length}) detected: ${d}`);
      return true;
    }

    // Random-looking first label (very common in spam/phish)
    if (parts.length >= 2) {
      const first = parts[0] || '';
      const digitCount = (first.match(/[0-9]/g) || []).length;

      if (first.length > 15 && this.isRandomLooking(first)) {
        console.log(`🚨 Suspicious domain: random-looking label detected: ${d}`);
        return true;
      }

      if (digitCount >= 4 && first.length >= 10) {
        console.log(`🚨 Suspicious domain: high digit density detected: ${d}`);
        return true;
      }
    }

    return false;
  }

  isRandomLooking(text) {
    const vowels = 'aeiou';
    const vowelCount = text.split('').filter(char => vowels.includes(char.toLowerCase())).length;
    const vowelRatio = vowelCount / text.length;
    return vowelRatio < 0.2; // Less than 20% vowels suggests randomness
  }

  isGibberishDomain(domain) {
    if (!domain) return false;

    const parts = String(domain).toLowerCase().split('.').filter(Boolean);
    if (parts.length < 2) return false;

    // Check ALL labels except the TLD (spam often hides randomness in middle labels)
    const labels = parts.slice(0, -1);

    for (const label of labels) {
      if (!label) continue;

      // Repeated character patterns (e.g., aaaaa, xkxkxk)
      if (/(.)\1{3,}/.test(label)) {
        console.log(`🚨 Repeated character pattern in domain: ${domain}`);
        return true;
      }

      // Long random-looking labels
      if (label.length >= 10) {
        const vowelCount = (label.match(/[aeiou]/g) || []).length;
        const vowelRatio = vowelCount / label.length;

        const digitCount = (label.match(/[0-9]/g) || []).length;
        const digitRatio = digitCount / label.length;

        // Very few vowels suggests random characters
        if (vowelRatio < 0.18) {
          console.log(`🚨 Gibberish domain detected: ${domain} (label "${label}", vowel ratio: ${vowelRatio.toFixed(2)})`);
          return true;
        }

        // Digit-heavy labels are common in spam infrastructure
        if (digitCount >= 4 && digitRatio > 0.35) {
          console.log(`🚨 Digit-heavy label detected: ${domain} (label "${label}", digit ratio: ${digitRatio.toFixed(2)})`);
          return true;
        }
      }
    }

    return false;
  }

  isLookalikeDomain(domain) {
    if (!domain) return false;
    
    // 1. Check for mixed scripts (homoglyph attacks)
    const mixedScript = this.detectMixedScript(domain);
    if (mixedScript) {
      console.log(`🚨 Homoglyph attack detected: Mixed ${mixedScript.scripts.join('+')} characters in ${domain}`);
      return true;
    }
    
    // 2. Check for punycode (IDN encoding for Unicode domains)
    if (domain.includes('xn--')) {
      console.log(`🚨 Punycode/IDN domain detected: ${domain}`);
      return true;
    }
    
    // 3. Check for confusable characters against known brands
    const confusable = this.detectConfusableCharacters(domain);
    if (confusable) {
      console.log(`🚨 Confusable characters detected: ${domain} looks like ${confusable.brand}`);
      return true;
    }
    
    // 4. Legacy typosquatting checks (keep for now)
    const legacyTypos = [
      { original: 'paypal.com', fake: 'paypai.com' },
      { original: 'amazon.com', fake: 'amazom.com' },
      { original: 'google.com', fake: 'googIe.com' },
      { original: 'microsoft.com', fake: 'microsft.com' }
    ];
    
    if (legacyTypos.some(t => domain.toLowerCase().includes(t.fake.toLowerCase()))) {
      console.log(`🚨 Legacy typosquatting detected: ${domain}`);
      return true;
    }
    
    return false;
  }

  detectMixedScript(domain) {
    if (!domain) return null;
    
    const scripts = [];
    
    // Define character ranges for different scripts
    const scriptPatterns = {
      latin: /[a-zA-Z]/,
      cyrillic: /[а-яА-ЯЁё]/,  // Cyrillic characters
      greek: /[α-ωΑ-Ω]/,        // Greek characters
      arabic: /[\u0600-\u06FF]/, // Arabic
      chinese: /[\u4E00-\u9FFF]/, // Chinese
      hebrew: /[\u0590-\u05FF]/   // Hebrew
    };
    
    // Check which scripts are present
    for (const [scriptName, pattern] of Object.entries(scriptPatterns)) {
      if (pattern.test(domain)) {
        scripts.push(scriptName);
      }
    }
    
    // If domain has Latin + any other script = homoglyph attack
    if (scripts.includes('latin') && scripts.length > 1) {
      return { 
        detected: true, 
        scripts: scripts,
        reason: 'Mixed script homoglyph attack'
      };
    }
    
    // If domain has non-Latin scripts only (might be legitimate international domain)
    // but flag if it's pretending to be an English brand
    if (scripts.length > 0 && !scripts.includes('latin')) {
      // Check if domain contains suspicious patterns
      const suspiciousNonLatin = /^[а-яА-Я]+\.(com|net|org)$/i.test(domain); // Cyrillic .com domain
      if (suspiciousNonLatin) {
        return {
          detected: true,
          scripts: scripts,
          reason: 'Non-Latin characters with English TLD'
        };
      }
    }
    
    return null;
  }

  detectConfusableCharacters(domain) {
    if (!domain) return null;
    
    // Map of confusable characters (Unicode lookalikes)
    const confusables = {
      // Cyrillic → Latin
      'а': 'a',  // Cyrillic 'a' looks like Latin 'a'
      'е': 'e',  // Cyrillic 'e' looks like Latin 'e'
      'о': 'o',  // Cyrillic 'o' looks like Latin 'o'
      'р': 'p',  // Cyrillic 'r' looks like Latin 'p'
      'с': 'c',  // Cyrillic 's' looks like Latin 'c'
      'у': 'y',  // Cyrillic 'u' looks like Latin 'y'
      'х': 'x',  // Cyrillic 'h' looks like Latin 'x'
      'і': 'i',  // Cyrillic 'i' looks like Latin 'i'
      
      // Greek → Latin
      'α': 'a',  // Greek alpha
      'ο': 'o',  // Greek omicron
      'ν': 'v',  // Greek nu
      'ρ': 'p',  // Greek rho
      
      // Other confusables
      'ⅰ': 'i',  // Roman numeral
      'ⅼ': 'l',  // Roman numeral
      '０': '0',  // Fullwidth digit
      'Ο': 'O'   // Greek capital omicron
    };
    
    // Normalize domain by replacing confusable characters
    let normalized = domain.toLowerCase();
    for (const [confusable, normal] of Object.entries(confusables)) {
      normalized = normalized.replace(new RegExp(confusable, 'g'), normal);
    }
    
    // Check if normalized version matches known brands
    const knownBrands = [
      'paypal.com', 'amazon.com', 'google.com', 'microsoft.com',
      'apple.com', 'facebook.com', 'netflix.com', 'twitter.com',
      'instagram.com', 'linkedin.com', 'ebay.com', 'walmart.com',
      'chase.com', 'bankofamerica.com', 'wellsfargo.com'
    ];
    
    for (const brand of knownBrands) {
      // Check if normalized domain matches or contains the brand
      if (normalized.includes(brand) && domain !== brand) {
        // Found a confusable match - domain uses lookalike characters
        return {
          detected: true,
          brand: brand,
          original: domain,
          normalized: normalized,
          reason: 'Contains confusable characters mimicking ' + brand
        };
      }
    }
    
    return null;
  }

  isRiskyTld(domain) {
    if (!domain) return false;
    const riskyTlds = [
      '.tk', '.ml', '.ga', '.cf', '.gq',
      '.icu', '.top', '.xyz', '.click', '.link', '.live', '.zip',
      '.buzz', '.cam', '.lol', '.work', '.bid', '.win', '.vip'
    ];
    return riskyTlds.some(tld => domain.endsWith(tld));
  }

  checkBrandMismatch(emailData, domain) {
    if (!domain) return false;
    const text = `${emailData.subject || ''} ${emailData.body || ''}`.toLowerCase();
    const cleanText = text.replace(/[®™©\u00AE\u2122\u00A9]/g, '').replace(/[^\w\s]/g, ' ');
    
    console.log(`🔍 [checkBrandMismatch] Analyzing text: "${cleanText.substring(0, 100)}..."`);
    
    const brands = {
      'lowes': ['lowes', "lowe's", 'lowe'],
      'amazon': ['amazon'],
      'paypal': ['paypal'],
      'chase': ['chase'],
      'google': ['google'],
      'microsoft': ['microsoft', 'microsofts'],
      'apple': ['apple'],
      'netflix': ['netflix'],
      'linkedin': ['linkedin'],
      'facebook': ['facebook'],
      'twitter': ['twitter'],
      'instagram': ['instagram']
    };
    
    for (const [brandKey, variations] of Object.entries(brands)) {
      const brandMentioned = variations.some(variation => {
        const regex = new RegExp(`\\b${variation.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
        return regex.test(cleanText);
      });
      
      if (brandMentioned) {
        console.log(`🔍 [checkBrandMismatch] Brand detected: ${brandKey} (variations: ${variations.join(', ')})`);
        
        if (!domain.toLowerCase().includes(brandKey)) {
          console.log(`🚨 Brand mismatch detected: ${brandKey} mentioned but domain is ${domain}`);
          return true;
        } else {
          console.log(`✅ Brand match: ${brandKey} found in domain ${domain}`);
        }
      }
    }
    
    console.log(`🔍 [checkBrandMismatch] Results: brandMismatch=false, isRewardScam=false, detectedBrand=null`);
    return false;
  }

  // Content analysis methods
  hasCredentialRequest(text) {
    const t = String(text || '').toLowerCase();

    // If the email contains a security disclaimer ("we will never ask for your password/code"),
    // do NOT treat that as a credential request. This eliminates many false positives from banks/newsletters.
    const disclaimer =
      /\b(we\s+will\s+never\s+ask|never\s+ask|do\s+not\s+share|never\s+share)\b.{0,100}\b(password|passcode|otp|pin|verification\s*code|security\s*code)\b/;

    if (disclaimer.test(t)) return false;


    // Reduce false positives from legit newsletters/marketing:
    // Many legitimate emails say "update your account" / "manage preferences" but are not credential theft.
    const newsletterContext =
      /\b(unsubscribe|manage\s+preferences|email\s+preferences|subscription\s+preferences|newsletter|privacy\s+policy|terms\s+of\s+service)\b/.test(t);

    // Strong credential-theft signals
    const actionStrong = /\b(verify|confirm|reset|re-?authenticate|secure)\b/;
    const actionLogin  = /\b(sign\s?in|log\s?in|login)\b/;

    const targetStrong =
      /\b(password|passcode|credentials|username|user\s?id|security\s?code|verification\s?code|otp|2fa|two[-\s]?factor|pin)\b/;

    // "update your account" is common in legit emails; treat as risky only when paired with sensitive context.
    const hasAccount = /\baccount\b/.test(t);
    const sensitiveAccountContext =
      hasAccount && /\b(billing|payment|bank|card|identity|ssn|social|security|login|sign\s?in|password|verification|code|pin)\b/.test(t);

    // If it looks like a newsletter/preferences email and doesn't mention strong credential targets, don't flag.
    if (newsletterContext && !targetStrong.test(t) && !sensitiveAccountContext) return false;

    return (actionStrong.test(t) && (targetStrong.test(t) || sensitiveAccountContext)) ||
           (actionLogin.test(t) && targetStrong.test(t));
  }

  hasUrgencyLanguage(text) {
    const urgencyPatterns = [
      'urgent', 'immediately', 'asap', 'right away', 'expires today', 'limited time',
      'act now', 'don\'t delay', 'final notice', 'last chance', 'time sensitive',
      'expires soon', 'deadline', 'overdue', 'suspended', 'will be closed'
    ];
    return urgencyPatterns.some(pattern => text.includes(pattern.toLowerCase()));
  }

  hasRewardScam(text) {
    const t = String(text || '').toLowerCase();

    const reward = /\b(won|winner|prize|reward|gift\s?card|congratulations|selected|chosen)\b/;
    const claim = /\b(claim|redeem|collect|get\s?your|activate)\b/;
    const money = /(\$\s?\d+|\b\d+\s?(usd|dollars)\b|\bfree\b)/;

    // Need reward language + (claim language OR money/free) to reduce false positives
    return reward.test(t) && (claim.test(t) || money.test(t));
  }

  hasDangerousAttachment(text) {
    const dangerousExtensions = ['.exe', '.bat', '.cmd', '.scr', '.pif', '.com'];
    return dangerousExtensions.some(ext => text.includes(ext));
  }

  hasMacrosDoc(text) {
    const macroPatterns = ['enable macros', 'enable content', 'macro enabled', 'click to enable'];
    return macroPatterns.some(pattern => text.includes(pattern.toLowerCase()));
  }

  hasLinkBrandMismatch(text, domain) {
    if (!domain) return false;

    const senderDomain = domain.toLowerCase();

    // If sender is a free email provider, link-domain mismatch is not a reliable signal
    const freeProviders = ['gmail.com', 'outlook.com', 'yahoo.com', 'hotmail.com', 'icloud.com', 'aol.com', 'proton.me', 'protonmail.com'];
    if (freeProviders.includes(senderDomain)) return false;

    const baseDomain = (host) => {
      const parts = String(host).split('.').filter(Boolean);
      if (parts.length <= 2) return host;
      return parts.slice(-2).join('.');
    };

    const senderBase = baseDomain(senderDomain);
    const urls = this.extractUrls(text);

    return urls.some(url => {
      try {
        const urlHost = new URL(url).hostname.toLowerCase();
        const urlBase = baseDomain(urlHost);

        // ignore typical tracking/redirect domains (weak signal)
        if (urlHost.includes('redirect') || urlHost.includes('track')) return false;

        return urlBase !== senderBase;
      } catch {
        return false;
      }
    });
  }

  extractUrls(text) {
    if (!text) return [];

    const urls = new Set();

    // http/https links
    const httpPattern = /https?:\/\/[^\s<>"')]+/gi;
    (String(text).match(httpPattern) || []).forEach(u => urls.add(u));

    // www. links (common in phishing)
    const wwwPattern = /\bwww\.[^\s<>"')]+/gi;
    (String(text).match(wwwPattern) || []).forEach(u => urls.add('http://' + u)); // normalize so URL() can parse later

    return Array.from(urls);
  }

  extractEmailAddressFromText(text) {
    if (!text) return null;
    const match = String(text).match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    return match ? match[0] : null;
  }

  extractUrlsFromElement(element) {
    try {
      if (!element) return [];
      const anchors = element.querySelectorAll('a[href]');
      const urls = new Set();

      anchors.forEach(a => {
        let href = (a.getAttribute('href') || '').trim();
        if (!href) return;

        // Ignore direct image asset links (common in newsletters)
        const lowerHref = href.toLowerCase();
        if (/\.(png|jpe?g|gif|svg|webp)(\?|#|$)/.test(lowerHref)) return;

        // Gmail internal links or non-web links
        if (href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:') || href.startsWith('javascript:')) return;
        if (href.startsWith('/')) return;

        // Unwrap Google redirect URLs: https://www.google.com/url?q=<DEST>&... or &url=<DEST>
        if (/^https?:\/\/www\.google\.com\/url\?/i.test(href)) {
          try {
            const u = new URL(href);
            const q = u.searchParams.get('q') || u.searchParams.get('url');
            if (q && /^https?:\/\//i.test(q)) {
              href = q;
            }
          } catch (_) {}
        }

        // Ignore Gmail navigation
        if (/^https?:\/\/mail\.google\.com\//i.test(href)) return;

        urls.add(href);
      });

      return Array.from(urls);
    } catch (e) {
      return [];
    }
  }

  extractViaDomain(element) {
    try {
      const t = (element?.innerText || element?.textContent || '');
      const m = t.match(/\bvia\s+([a-z0-9.-]+\.[a-z]{2,})\b/i);
      return m ? String(m[1]).toLowerCase() : null;
    } catch (_) {
      return null;
    }
  }

  hasAdultSpam(text) {
    if (!text) return false;
    const patterns = [
      /\b(sexy|xxx|porn|nudes?|naked|adult|hookup|one\s*night|babe|hot\s+singles?|private\s+pics?|cam\s*girl|webcam)\b/i,
      /\b(stop\s+feeling\s+lonely|i\s*['’]?m\s+waiting\s+for\s+you|waiting\s+for\s+you\s+tonight|unlock(ed)?\s+her\s+private\s+pics)\b/i
    ];
    return patterns.some(p => p.test(text));
  }

  hasPharmaSpam(text) {
    if (!text) return false;
    const drug = /\b(ozempic|semaglutide|glp-1|wegovy|mounjaro|tirzepatide)\b/i;
    const weight = /\b(weight\s*loss|lose\s+weight|fat\s*loss|burn\s+fat|keto)\b/i;
    const offer = /\b(money\s*back\s*guarantee|limited\s+time|doctor[-\s]?approved|no\s+prescription|online\s+pharmacy|cheap|discount)\b/i;

    // Flag if it looks like pharmacy/weight-loss marketing, especially with hype terms
    return (drug.test(text) && (weight.test(text) || offer.test(text))) ||
           (weight.test(text) && offer.test(text));
  }



  hasIptvSpam(text) {
    if (!text) return false;
    return /\b(iptv|premium\s+iptv|live\s+channels?|10,?000\+?\s+live\s+channels|stream\s+live\s+tv|unlock\s+the\s+power\s+of\s+iptv)\b/i.test(String(text));
  }
  // Email monitoring and analysis
  startMonitoring() {
    console.log('🔍 Starting email monitoring...');
    
    // Monitor for new emails
    const observer = new MutationObserver((mutations) => {
      mutations.forEach((mutation) => {
        mutation.addedNodes.forEach((node) => {
          if (node.nodeType === Node.ELEMENT_NODE) {
            this.scanNewEmails(node);
          }
        });
      });
    });
    
    observer.observe(document.body, {
      childList: true,
      subtree: true
    });
    
    // Initial scan
    setTimeout(() => {
      this.scanAllEmails();
    }, 2000);
  }

  scanNewEmails(container) {
    const emailElements = container.querySelectorAll('[role="listitem"]');
    emailElements.forEach(element => {
      if (!element.querySelector('.phishguard-marker')) {
        this.processEmailElement(element);
      }
    });
  }

  scanAllEmails() {
    console.log('🔍 Scanning all emails on page...');
    
    const emailElements = document.querySelectorAll('[role="listitem"]');
    console.log(`🔍 Found ${emailElements.length} email elements`);
    
    let processedCount = 0;
    let skippedCount = 0;
    
    emailElements.forEach(element => {
      if (this.processEmailElement(element)) {
        processedCount++;
      } else {
        skippedCount++;
      }
    });
    
    console.log(`✅ Scan completed: ${processedCount} emails analyzed, ${skippedCount} skipped`);
  }

  processEmailElement(element) {
    try {
      const emailData = this.extractEmailData(element);
      if (!emailData || !emailData.sender || emailData.sender === 'unknown@unknown.com') {
        return false;
      }
      
      this.analyzeEmail(element, emailData);
      return true;
    } catch (error) {
      console.error('❌ Error processing email element:', error);
      return false;
    }
  }

  async analyzeEmail(element, emailData) {
    try {
      const emailId = `${emailData.sender}-${emailData.subject}`.replace(/[^a-zA-Z0-9]/g, '');
      
      if (this.processingEmails.has(emailId)) {
        console.log('⏭️ Email already being processed, skipping:', emailId);
        return;
      }
      
      this.processingEmails.add(emailId);
      console.log('🔍 Analyzing email:', emailData.sender, emailData.subject);
      
      const evidence = this.gatherEvidence(emailData, element);
      const result = this.evaluateEmail(evidence);
      
      console.log('📊 Analysis result:', result);
      this.markEmail(element, result);
      this.updateSenderReputationFromResult(emailData.sender, result);
      
    } catch (error) {
      console.error('❌ Analysis failed:', error);
    } finally {
      const emailId = `${emailData.sender}-${emailData.subject}`.replace(/[^a-zA-Z0-9]/g, '');
      this.processingEmails.delete(emailId);
    }
  }

  cleanupAllMarkers() {
    const allMarkers = document.querySelectorAll('.phishguard-marker');
    console.log('🧹 [cleanupAllMarkers] Removing', allMarkers.length, 'existing markers');
    allMarkers.forEach(marker => marker.remove());
  }

  markEmail(element, result) {
    try {
      const markerId = Math.random().toString(36).substr(2, 9);

      // Only remove markers on THIS email row (do NOT wipe the whole inbox)
      const existingMarkers = element.querySelectorAll('.phishguard-marker');
      existingMarkers.forEach(m => m.remove());

      const score = (result?.totalRisk ?? result?.phishing_score?.score ?? result?.score ?? 0);
      const verdictLevel = result?.verdict?.level ?? (score < 30 ? 'GREEN' : (score < 65 ? 'YELLOW' : 'RED'));

      let marker;
      if (verdictLevel === 'GREEN') marker = this.createSafeMarker(score, markerId);
      else if (verdictLevel === 'YELLOW') marker = this.createSuspiciousMarker(score, markerId);
      else marker = this.createDangerousMarker(score, markerId);

      const appendTargets = [
        // List view targets
        element.querySelector('.yW'), element.querySelector('.bog'), element.querySelector('.y6'),
        element.querySelector('.go'), element.querySelector('.bA4'), element.querySelector('.Cp'),
        element.querySelector('.zA'), element.querySelector('.ms-List-cell'), element.querySelector('.sender'),
        element.querySelector('.subject'),
        // Open-message targets
        element.querySelector('span.gD'), element.querySelector('[data-hovercard-id]'),
        element.firstElementChild, element
      ].filter(Boolean);

      const target = appendTargets[0] || element;
      target.appendChild(marker);

      marker.addEventListener('click', (e) => {
        e.stopPropagation();
        this.showEmailDetails(result, element);
      });

    } catch (error) {
      console.error('❌ [markEmail] Error marking email:', error);
    }
  }

  createSafeMarker(score, markerId) {
    const marker = document.createElement('span');
    marker.className = 'phishguard-marker phishguard-safe';
    marker.setAttribute('data-marker-id', markerId);
    marker.innerHTML = `✅ Safe (${score}/100)`;
    marker.style.cssText = `background: #d4edda; color: #155724; padding: 2px 6px; border-radius: 3px; font-size: 11px; font-weight: bold; margin-left: 8px; cursor: pointer; border: 1px solid #c3e6cb;`;
    return marker;
  }

  createSuspiciousMarker(score, markerId) {
    const marker = document.createElement('span');
    marker.className = 'phishguard-marker phishguard-suspicious';
    marker.setAttribute('data-marker-id', markerId);
    marker.innerHTML = `⚠️ Suspicious (${score}/100)`;
    marker.style.cssText = `background: #fff3cd; color: #856404; padding: 2px 6px; border-radius: 3px; font-size: 11px; font-weight: bold; margin-left: 8px; cursor: pointer; border: 1px solid #ffeaa7;`;
    return marker;
  }

  createDangerousMarker(score, markerId) {
    const marker = document.createElement('span');
    marker.className = 'phishguard-marker phishguard-dangerous';
    marker.setAttribute('data-marker-id', markerId);
    marker.innerHTML = `🚨 High Risk (${score}/100)`;
    marker.style.cssText = `background: #f8d7da; color: #721c24; padding: 2px 6px; border-radius: 3px; font-size: 11px; font-weight: bold; margin-left: 8px; cursor: pointer; border: 1px solid #f5c6cb; animation: pulse 2s infinite;`;
    return marker;
  }

  showEmailDetails(result, element) {
    const panel = document.createElement('div');
    panel.className = 'phishguard-details-panel';
    panel.style.cssText = `position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%); background: white; border: 2px solid #007bff; border-radius: 8px; padding: 20px; max-width: 500px; max-height: 80vh; overflow-y: auto; z-index: 10000; box-shadow: 0 4px 20px rgba(0,0,0,0.3); font-family: Arial, sans-serif;`;

    const score = (result?.totalRisk ?? result?.phishing_score?.score ?? result?.score ?? 0);
    const rawRisk = (result?.rawRisk ?? null);
    const verdict = result?.verdict ?? { level: 'UNKNOWN', note: 'Analysis incomplete' };

    panel.innerHTML = `
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px;">
        <h3 style="margin: 0; color: #333;">📋 PhishGuard Analysis</h3>
        <button id="phishguard-close-btn" style="background: #dc3545; color: white; border: none; border-radius: 3px; padding: 5px 10px; cursor: pointer;">✕</button>
      </div>

      <div style="margin-bottom: 15px;">
        <strong>Overall Score:</strong> ${score}/100 (${verdict.level})<br>
        <strong>Assessment:</strong> ${verdict.note}
        ${rawRisk !== null ? `<div style="margin-top:6px; font-size:12px; color:#666;">Raw score before adjustments: ${rawRisk}/100</div>` : ''}
      </div>

      <div style="margin-bottom: 15px;">
        <h4 style="color: #007bff; margin-bottom: 10px;">🎯 Risk Breakdown</h4>
        <div>🔐 Identity Risk: ${(result?.identityRisk ?? 'N/A')}/100</div>
        <div>📝 Content Risk: ${(result?.contentRisk ?? 'N/A')}/100</div>
        <div>🔧 Technical Risk: ${(result?.technicalRisk ?? 'N/A')}/100</div>
      </div>

      <div style="margin-bottom: 15px;">
        <h4 style="color: #007bff; margin-bottom: 10px;">📋 Key Factors</h4>
        ${(result?.reasons ?? []).map(reason => `<div>• ${reason}</div>`).join('')}
      </div>

      <div style="margin-top: 15px; padding-top: 15px; border-top: 1px solid #eee; font-size: 12px; color: #666;">
        💡 <strong>Security Tips:</strong><br>
        • Verify sender identity before clicking links<br>
        • Be cautious of unexpected attachments<br>
        • When in doubt, contact the sender via official channels
      </div>
    `;

    document.body.appendChild(panel);

    const closeButton = panel.querySelector('#phishguard-close-btn');
    if (closeButton) {
      closeButton.addEventListener('click', (e) => {
        e.stopPropagation();
        panel.remove();
      });
    }

    setTimeout(() => {
      document.addEventListener('click', (e) => {
        if (!panel.contains(e.target)) panel.remove();
      }, { once: true });
    }, 100);
  }

  updateSenderReputationFromResult(sender, result) {
    if (!sender || !result) return;

    try {
      const reputation = this.getSenderReputation(sender);

      const score = (result?.totalRisk ?? result?.phishing_score?.score ?? 0);
      const isPhishing = (result?.verdict?.level === 'RED') || score >= 65;

      if (!reputation.firstSeen) reputation.firstSeen = Date.now();
      reputation.messageCount = (reputation.messageCount || 0) + 1;
      reputation.lastSeen = Date.now();

      if (!isPhishing) reputation.cleanMessages = (reputation.cleanMessages || 0) + 1;
      reputation.cleanRate = (reputation.cleanMessages || 0) / (reputation.messageCount || 1);

      this.reputationData.senders[sender] = reputation;
      this.saveReputationData();

    } catch (error) {
      console.error('❌ Error updating sender reputation:', error);
    }
  }

  getSenderReputation(sender) {
    if (!sender) return { messageCount: 0, cleanMessages: 0, cleanRate: 0, lastSeen: Date.now() };
    
    return this.reputationData.senders[sender] || {
      messageCount: 0, cleanMessages: 0, cleanRate: 0,
      firstSeen: Date.now(), lastSeen: Date.now()
    };
  }

  loadReputationData() {
    try {
      const stored = localStorage.getItem('phishguard_reputation');
      if (stored) this.reputationData = JSON.parse(stored);
    } catch (error) {
      console.error('❌ Error loading reputation data:', error);
      this.reputationData = { senders: {}, lastCleanup: Date.now() };
    }
  }

  saveReputationData() {
    try {
      localStorage.setItem('phishguard_reputation', JSON.stringify(this.reputationData));
    } catch (error) {
      console.error('❌ Error saving reputation data:', error);
    }
  }
}

// Initialize detector
let detector;
if (typeof window !== 'undefined') {
  detector = new SimplePhishDetector();
  window.detector = detector;
  console.log('🛡️ PhishGuard loaded! Use window.detector to access the detector.');
}

// Chrome extension message handling
if (typeof chrome !== 'undefined' && chrome.runtime) {
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'ping') {
      sendResponse({ success: true, version: (detector && detector.version) ? detector.version : PHISHGUARD_VERSION });
      return;
    }

    if (request.action === 'scan') {
      try {
        detector.scanAllEmails();
        sendResponse({ success: true, message: 'Scan completed' });
      } catch (error) {
        sendResponse({ success: false, error: error.message });
      }
    }
  });

}