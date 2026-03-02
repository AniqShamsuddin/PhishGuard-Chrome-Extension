// PhishGuard Chrome Extension - Content Script
// Clean Production Version

console.log('🛡️ PhishGuard: Loading content script - v7 (legit-gated scoring: deemphasize content for legitimate senders)');

class SimplePhishDetector {
  constructor() {
    this.reputationData = { senders: {}, lastCleanup: Date.now() };
    this.processingEmails = new Set();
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
        is_lookalike: false, suspiciousDomain: false, brandMismatch: false,
        risky_tld: false, has_credential_request: false, has_urgency_language: false,
        has_reward_scam: false, has_dangerous_attachment: false, has_macros_doc: false,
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
  // Decision function based on total risk score
  decide(totalRisk, evidence = null) {
    // Produce ONE "final risk score" used everywhere (UI, reputation, thresholds)
    let adjustedRisk = Number(totalRisk) || 0;
    const e = evidence || {};

    const urlCount = Array.isArray(e.urls) ? e.urls.length : 0;
    const align = (typeof e.link_alignment === 'number') ? e.link_alignment : 0;
    const ext = (typeof e.external_link_count === 'number') ? e.external_link_count : 0;
    const mismatchRatio = (typeof e.link_mismatch_ratio === 'number') ? e.link_mismatch_ratio : 0;

    const identityRedFlags =
      Boolean(e.suspiciousDomain) ||
      Boolean(e.is_lookalike) ||
      Boolean(e.risky_tld) ||
      this.isGibberishDomain(e.from_domain);

    // Legitimacy score: if strong legitimacy signals are present, we should be less sensitive
    // to normal marketing/security language and expected tracking links.
    let legitScore = 0;
    if (e.verified_sender === true) legitScore += 3;
    if (e.gmail_unsubscribe_ui === true) legitScore += 2;
    if (!identityRedFlags && align >= 0.75) legitScore += 2;

    const msgCount = e.sender_message_count || e.seen_count || 0;
    const cleanRate = typeof e.sender_clean_rate === 'number' ? e.sender_clean_rate : 0;
    if (msgCount >= 3 && cleanRate >= 0.9) legitScore += 2;

    // Mild boost: aligned links + low mismatch and no identity red flags
    if (!identityRedFlags && align >= 0.6 && mismatchRatio < 0.65) legitScore += 1;

    const likelyLegit = (legitScore >= 3) && !identityRedFlags;

    // "Obvious scam/phishing" signals where we should take content seriously even if the sender looks legit
    const obviousScam =
      Boolean(e.has_dangerous_attachment) ||
      Boolean(e.has_macros_doc) ||
      (Boolean(e.has_adult_spam) && urlCount > 0) ||
      (Boolean(e.has_pharma_spam) && urlCount > 0 && (identityRedFlags || Boolean(e.suspiciousDomain))) ||
      (Boolean(e.has_credential_request) && urlCount > 0 && (
        identityRedFlags ||
        Boolean(e.suspiciousDomain) ||
        mismatchRatio >= 0.75 ||
        (align > 0 && align < 0.35 && ext >= 3)
      ));

    // If we believe it's legitimate AND there are no obvious scam signals,
    // dampen risk and cap it below RED. This addresses newsletters/marketing/security notices.
    if (likelyLegit && !obviousScam) {
      adjustedRisk = adjustedRisk * 0.55;

      // Link mismatch alone shouldn't make legit senders RED (tracking/asset domains are common)
      // Keep within GREEN/YELLOW unless other strong signals appear.
      adjustedRisk = Math.min(adjustedRisk, 49);
    } else {
      // Reputation-based trust (only when there are NO strong phishing signals)
      const noHighConfidenceSignals = evidence && !(
        e.has_reward_scam ||
        e.has_credential_request ||
        e.suspiciousDomain ||
        e.is_lookalike ||
        this.isGibberishDomain(e.from_domain) ||
        e.has_dangerous_attachment ||
        e.has_macros_doc ||
        e.has_adult_spam ||
        e.has_pharma_spam
      );

      if (evidence && noHighConfidenceSignals) {
        const firstSeenDays = e.first_seen_days_ago || 0;

        // Only trust senders you have personally seen many times AND were clean
        if (msgCount >= 10 && cleanRate >= 0.95 && firstSeenDays >= 30) {
          adjustedRisk = adjustedRisk * 0.85; // 15% reduction (conservative)
        }
      }
    }

    // If obvious scam signals exist, ensure we don't under-score it.
    if (obviousScam) adjustedRisk = Math.min(100, adjustedRisk + 25);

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

    // Gmail UI "Unsubscribe" link near header - strong legitimacy signal
    if (evidence.gmail_unsubscribe_ui === true) {
      risk = Math.max(0, risk - 5);
      console.log('🔐 [scoreIdentity] -5 for Gmail unsubscribe UI');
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
      risk += 20; // Penalty for brand impersonation
      console.log('🔐 [scoreIdentity] +20 for brand mismatch');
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
    const isVerified = (evidence.verified_sender === true) || (evidence.gmail_unsubscribe_ui === true);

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
  const ext = (typeof evidence.external_link_count === 'number') ? evidence.external_link_count : 0;

  const strongLegit = Boolean(evidence.verified_sender) ||
                      Boolean(evidence.gmail_unsubscribe_ui) ||
                      this.isTrustedEmailSender(evidence) ||
                      likelyLegit;

  const freeProvider = this.isFreeEmailProvider(evidence.from_domain || '');

  const mismatchRatio = (typeof evidence.link_mismatch_ratio === 'number') ? evidence.link_mismatch_ratio : 0;
  const suspiciousLinking = (mismatchRatio >= 0.75) || (align > 0 && align < 0.35 && ext >= 3);

  const suspiciousContext =
    evidence.suspiciousDomain ||
    evidence.brandMismatch ||
    evidence.is_lookalike ||
    evidence.risky_tld ||
    freeProvider ||
    this.isGibberishDomain(evidence.from_domain) ||
    suspiciousLinking;

  // For verified / newsletter-validated senders, do NOT hard-fail on "credential" wording alone.
  if (strongLegit && !suspiciousContext) {
    console.log('✅ Skipping credential hard rule: strong legit sender');
  } else {
    // Hard-fail when there's any identity/context suspicion
    if (suspiciousContext) {
      console.log('🚨 HARD RULE TRIGGERED: Credential request + link (suspicious context)');
      rules.push("CRITICAL: Credential request with link detected");
    } else {
      // Fallback: extremely low alignment + many external links (common phishing pattern)
      const veryLowAlign = (align > 0 && align < 0.25 && ext >= 3);
      if (veryLowAlign) {
        console.log('🚨 HARD RULE TRIGGERED: Credential request + link (very low alignment)');
        rules.push("CRITICAL: Credential request with link detected");
      }
    }
  }
}


    // CRITICAL: Reward scam with link (most scams include a claim link)
    // Reduce false positives: only hard-fail when NOT likely legit AND there is suspicious context.
    if (evidence.has_reward_scam && urlCount > 0) {
      const align = (typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0;
      const ext = (typeof evidence.external_link_count === 'number') ? evidence.external_link_count : 0;
    
      const strongLegit = likelyLegit ||
                          Boolean(evidence.verified_sender) ||
                          Boolean(evidence.gmail_unsubscribe_ui) ||
                          this.isTrustedEmailSender(evidence);
    
      const mismatchRatio = (typeof evidence.link_mismatch_ratio === 'number') ? evidence.link_mismatch_ratio : 0;
      const suspiciousLinking = (mismatchRatio >= 0.75) || (align > 0 && align < 0.35 && ext >= 3);

      const suspiciousContext =
        evidence.suspiciousDomain ||
        evidence.brandMismatch ||
        evidence.is_lookalike ||
        evidence.risky_tld ||
        this.isGibberishDomain(evidence.from_domain) ||
        this.isFreeEmailProvider(evidence.from_domain || '') ||
        suspiciousLinking;
    
      const veryLowAlign = (align > 0 && align < 0.25 && ext >= 3);
    
      if (!strongLegit && (suspiciousContext || veryLowAlign)) {
        console.log('🚨 HARD RULE TRIGGERED: Reward scam + suspicious context + link');
        rules.push("CRITICAL: Reward scam with link detected");
      } else {
        console.log('✅ Skipping reward hard rule: likely legit marketing/rewards email');
      }
    }

    // CRITICAL: Adult/dating spam with link (very high likelihood of malicious redirects)
    if (evidence.has_adult_spam && urlCount > 0) {
      console.log('🚨 HARD RULE TRIGGERED: Adult/dating spam + link');
      rules.push("CRITICAL: Adult/dating spam with link detected");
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

isFreeEmailProvider(domain) {
  const d = this.baseDomain(String(domain || '').toLowerCase());
  const free = new Set([
    'gmail.com', 'outlook.com', 'hotmail.com', 'live.com', 'yahoo.com', 'aol.com',
    'icloud.com', 'me.com', 'protonmail.com', 'pm.me'
  ]);
  return free.has(d);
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
      'cloudinary.com',
      'githubusercontent.com',
      'githubassets.com'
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
      'cloudinary.com',
      'githubusercontent.com',
      'githubassets.com'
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

  getAffiliateBases(senderBase) {
    const b = String(senderBase || '').toLowerCase();
    const map = {
      'github.com': ['github.com', 'githubassets.com', 'githubusercontent.com', 'githubapp.com'],
      'google.com': ['google.com', 'gstatic.com', 'googleusercontent.com', 'googleapis.com'],
      'venmo.com': ['venmo.com', 'paypal.com'],
      'redfin.com': ['redfin.com', 'redf.in', 'redfinmail.com', 'redfinemail.com']
    };
    return map[b] || [b];
  }

  computeLinkMismatch(urls, senderBase) {
    const sBase = String(senderBase || '').toLowerCase();
    if (!Array.isArray(urls) || urls.length === 0 || !sBase) {
      return { considered: 0, mismatched: 0, ratio: 0 };
    }

    const affiliates = this.getAffiliateBases(sBase);

    const neutral = [
      'list-manage.com', 'mailchimp.com', 'sendgrid.net', 'sgmail.com',
      'emltrk.com', 'mktoweb.com', 'marketo.com', 'campaign-archive.com',
      'constantcontact.com', 'cmail19.com', 'googleusercontent.com',
      'googleapis.com', 'gstatic.com', 'cloudfront.net', 'amazonaws.com',
      'akamaized.net', 'akamaihd.net', 'doubleclick.net', 'googlesyndication.com',
      'google-analytics.com', 'analytics.google.com', 'fbcdn.net', 'twimg.com',
      'licdn.com', 'cdn.jsdelivr.net', 'cdn.shopify.com', 'imgix.net',
      'cloudinary.com'
    ];

    let considered = 0;
    let mismatched = 0;

    for (const u of urls) {
      try {
        const urlObj = new URL(u);
        const host = urlObj.hostname.toLowerCase();
        if (!host) continue;

        // Ignore neutral CDN/analytics domains for mismatch detection
        if (neutral.some(n => host.endsWith(n))) continue;

        const b = this.baseDomain(host);
        if (!b) continue;

        considered += 1;

        const aligned = (b === sBase) || affiliates.includes(b);
        if (!aligned) mismatched += 1;
      } catch {
        // ignore
      }
    }

    const ratio = considered ? (mismatched / considered) : 0;
    return { considered, mismatched, ratio };
  }

  isVerifiedSender(element) {
    try {
      const root = element || document;

      // Gmail shows a blue check with tooltip/aria-label like "Verified"
      const verifiedEl =
        root.querySelector('[aria-label*="Verified"]') ||
        root.querySelector('[data-tooltip*="Verified"]') ||
        document.querySelector('[aria-label*="Verified"]') ||
        document.querySelector('[data-tooltip*="Verified"]');

      return Boolean(verifiedEl);
    } catch {
      return false;
    }
  }

hasGmailUnsubscribeUI(element) {
  try {
    // Gmail shows an "Unsubscribe" link near the sender header for recognized bulk senders.
    // This is a strong legitimacy signal (different from an "unsubscribe" footer inside the body).
    const root = document.querySelector('div[role="main"]') || document.body;
    const candidates = Array.from(root.querySelectorAll('a, span[role="link"], div[role="link"], button'));
    for (const el of candidates) {
      const txt = (el.textContent || '').trim().toLowerCase();
      if (txt !== 'unsubscribe') continue;
      const rect = el.getBoundingClientRect();
      if (rect && rect.width > 0 && rect.height > 0 && rect.top >= 0 && rect.top < 280) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}
isLikelyLegitSender(evidence) {
  if (!evidence) return false;

  if (evidence.verified_sender === true) return true;

  const senderBase = evidence.sender_base_domain || this.baseDomain(evidence.from_domain || '');
  const linkAlignment = (typeof evidence.link_alignment === 'number') ? evidence.link_alignment : 0;
  const mismatchRatio = (typeof evidence.link_mismatch_ratio === 'number') ? evidence.link_mismatch_ratio : 0;

  const noIdentityRedFlags = !(evidence.suspiciousDomain || evidence.is_lookalike || this.isGibberishDomain(evidence.from_domain) || evidence.risky_tld);

  // Gmail UI "Unsubscribe" link near header is a strong signal of a legitimate bulk sender
  if (evidence.gmail_unsubscribe_ui === true && noIdentityRedFlags && linkAlignment >= 0.45 && mismatchRatio < 0.75) return true;

  // If you've seen the sender before and it was consistently clean
  const msgCount = evidence.sender_message_count || evidence.seen_count || 0;
  const cleanRate = typeof evidence.sender_clean_rate === 'number' ? evidence.sender_clean_rate : 0;
  if (msgCount >= 3 && cleanRate >= 0.9) return true;

  // If links overwhelmingly align with sender base domain and there are no strong identity red flags
  if (noIdentityRedFlags && senderBase && linkAlignment >= 0.8 && mismatchRatio < 0.75) return true;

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

    // Gmail UI Unsubscribe link near the header (strong legitimacy signal)
    const gmailUnsubUI = this.hasGmailUnsubscribeUI(element);


    // Link alignment: if most links point to the sender's base domain (or its subdomains), that's a strong legit signal.
    const senderBase = this.baseDomain(domain || '');
    const linkAlignment = this.computeLinkAlignment(urls, senderBase);
    const externalLinkCount = this.countExternalLinks(urls, senderBase);


    

    const linkMismatch = this.computeLinkMismatch(urls, senderBase);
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
      has_dangerous_attachment: this.hasDangerousAttachment(text),
      has_macros_doc: this.hasMacrosDoc(text),

      // Technical analysis
      link_mismatch_ratio: (linkMismatch && typeof linkMismatch.ratio === "number") ? linkMismatch.ratio : 0,
      link_actionable_link_count: (linkMismatch && typeof linkMismatch.considered === "number") ? linkMismatch.considered : 0,
      link_brand_mismatch: (linkMismatch && linkMismatch.considered >= 2 && linkMismatch.ratio >= 0.65),
      via_domain: viaDomain,
      verified_sender: verifiedSender,
      gmail_unsubscribe_ui: gmailUnsubUI,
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
      verified_sender: false,
      gmail_unsubscribe_ui: false,
      sender_base_domain: '',
      link_alignment: 0,
      external_link_count: 0,
      link_mismatch_ratio: 0,
      link_actionable_link_count: 0,
      via_domain: null,
      sender_message_count: 0,
      sender_clean_rate: 0,
      first_seen_days_ago: 0,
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

  const d = String(domain).toLowerCase().trim();
  const parts = d.split('.').filter(Boolean);
  if (parts.length < 2) return false;

  // Check all labels except the TLD (spam often hides randomness in middle labels)
  const labels = parts.slice(0, -1);

  for (const label of labels) {
    if (!label) continue;

    // Repeated characters
    if (/(.)\1{3,}/.test(label)) return true;

    // Long random-looking strings (e.g., bkjbelbkhzbnjrlnkjlu)
    if (label.length >= 10) {
      const vowelCount = (label.match(/[aeiou]/g) || []).length;
      const vowelRatio = vowelCount / label.length;
      const digitCount = (label.match(/[0-9]/g) || []).length;
      const digitRatio = digitCount / label.length;

      if (label.length > 15 && vowelRatio < 0.15) return true;
      if (digitCount >= 4 && digitRatio > 0.35) return true;
      if (this.isRandomLooking(label) && label.length > 12) return true;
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
      'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i',
      // Greek → Latin
      'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p',
      // Other confusables
      'ⅰ': 'i', 'ⅼ': 'l', '０': '0', 'Ο': 'O'
    };

    // Normalize domain by replacing confusable characters
    let normalized = domain.toLowerCase();
    for (const [confusable, normal] of Object.entries(confusables)) {
      normalized = normalized.replace(new RegExp(confusable, 'g'), normal);
    }

    const isSubdomainOf = (d, brand) => d === brand || d.endsWith('.' + brand);

    // Check if normalized version matches known brands (but do NOT flag legitimate subdomains)
    const knownBrands = [
      'paypal.com', 'amazon.com', 'google.com', 'microsoft.com',
      'apple.com', 'facebook.com', 'netflix.com', 'twitter.com',
      'instagram.com', 'linkedin.com', 'ebay.com', 'walmart.com',
      'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'github.com',
      'venmo.com', 'redfin.com'
    ];

    for (const brand of knownBrands) {
      if (normalized.includes(brand)) {
        // If it's the brand itself or a subdomain of the brand, it's fine.
        if (isSubdomainOf(normalized, brand)) continue;

        // Otherwise, it may be using lookalike characters to embed the brand string.
        // Only treat as confusable if the original domain differs from its normalized form.
        if (domain.toLowerCase() !== normalized) {
          return {
            detected: true,
            brand: brand,
            original: domain,
            normalized: normalized,
            reason: 'Contains confusable characters mimicking ' + brand
          };
        }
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
    // Brand mismatch should be conservative.
    // Only treat it as mismatch when the SUBJECT explicitly claims a brand (e.g., "[GitHub] ...", "PayPal: ...")
    // and the sender domain does not align with that claimed brand.
    if (!domain) return false;

    const subject = String(emailData?.subject || '');
    const subj = subject.toLowerCase();

    // Extract a "claimed brand" only from the subject prefix
    // Examples:
    //   "[GitHub] ..."  -> "github"
    //   "PayPal: ..."   -> "paypal"
    //   "Chase - ..."   -> "chase"
    let claimed = null;

    const bracket = subj.match(/^\s*\[\s*([^\]]+?)\s*\]/);
    if (bracket && bracket[1]) {
      claimed = bracket[1].trim();
    } else {
      const lead = subj.match(/^\s*([a-z0-9][a-z0-9 &'.-]{1,30})\s*[:\-–—]\s*/);
      if (lead && lead[1]) claimed = lead[1].trim();
    }

    if (!claimed) return false;

    const claimedText = claimed.toLowerCase();
    const d = String(domain || '').toLowerCase();

    const brands = {
      'github': ['github'],
      'google': ['google', 'google cloud', 'gmail'],
      'microsoft': ['microsoft', 'outlook', 'office 365', 'office365'],
      'apple': ['apple', 'icloud'],
      'paypal': ['paypal'],
      'chase': ['chase', 'jp morgan', 'jpmorgan'],
      'amazon': ['amazon'],
      'netflix': ['netflix'],
      'linkedin': ['linkedin'],
      'facebook': ['facebook', 'meta'],
      'instagram': ['instagram'],
      'twitter': ['twitter', 'x'],
      'venmo': ['venmo'],
      'robinhood': ['robinhood'],
      'redfin': ['redfin']
    };

    // Determine if the claimed prefix matches any known brand
    for (const [brandKey, variations] of Object.entries(brands)) {
      const matched = variations.some(v => {
        const escaped = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return new RegExp(`\\b${escaped}\\b`, 'i').test(claimedText);
      });

      if (matched) {
        // Allow subdomains; check base containment
        if (!d.includes(brandKey)) return true;
        return false;
      }
    }

    // If we couldn't map the claimed prefix to a known brand, do not flag mismatch.
    return false;
  }


  // Content analysis methods
hasCredentialRequest(text) {
  const t = String(text || '').toLowerCase();

  // ✅ Avoid false positives from legitimate security disclaimers:
  // e.g., "We will never ask for your password/OTP."
  const disclaimer =
    /\b(we\s+will\s+never\s+ask|never\s+ask|do\s+not\s+share|never\s+share)\b.{0,90}\b(password|passcode|otp|pin|verification\s*code|security\s*code)\b/i;
  if (disclaimer.test(t)) return false;

  // ✅ Avoid false positives from security notifications that mention 2FA/OTP but are NOT asking you to enter them
  const securityNotice =
    /\b(security\s+alert|new\s+sign\s?-?in|new\s+login|unusual\s+activity|device\s+signed\s+in|if\s+this\s+was\s+you|if\s+you\s+did\s+not|was\s+just\s+linked)\b/i;

  const requestVerb =
    /\b(enter|provide|submit|confirm|verify|reset|update|re-?authenticate|authenticate)\b/i;

  // If it's a notification and there's no "enter/provide/verify" ask, don't treat as credential request
  if (securityNotice.test(t) && !requestVerb.test(t)) return false;

  // ✅ Avoid false positives from security education / best-practices emails that mention "credentials/keys"
  const bestPractices =
    /\b(best\s+practices|security\s+best\s+practices|guidance|recommend|advis(?:e|ed)|tips|hygiene)\b/i;
  const keyMgmt =
    /\b(api\s+key|service\s+account\s+key|access\s+key|credentials?\s+lifecycle|long-?lived\s+credentials?|rotate\s+keys?|key\s+rotation)\b/i;

  if (bestPractices.test(t) && keyMgmt.test(t) && !requestVerb.test(t)) return false;

  // Reduce false positives from legit newsletters/marketing:
  const newsletterContext =
    /\b(unsubscribe|manage\s+preferences|email\s+preferences|subscription\s+preferences|newsletter|privacy\s+policy|terms\s+of\s+service)\b/i.test(t);

  // Strong credential-theft targets (high-confidence)
  const targetStrong =
    /\b(password|passcode|verification\s*code|security\s*code|otp|pin)\b/i;

  // Weaker targets are only suspicious when paired with clear "request" verbs
  const targetWeak =
    /\b(username|user\s?id|credentials?)\b/i;

  const hasAccount = /\baccount\b/.test(t);
  const sensitiveAccountContext =
    hasAccount && /\b(billing|payment|bank|card|identity|ssn|social|security|login|password|verification|code|pin)\b/.test(t);

  // If it looks like a newsletter/preferences email and doesn't mention strong credential targets, don't flag.
  if (newsletterContext && !targetStrong.test(t) && !sensitiveAccountContext) return false;

  // ✅ Core detection logic:
  // Only flag when there's a clear "ask" (verbs) AND a strong target, OR request verb + sensitive context.
  if (requestVerb.test(t) && (targetStrong.test(t) || sensitiveAccountContext)) return true;

  // request verb + weak targets is suspicious only when account/security context exists
  if (requestVerb.test(t) && targetWeak.test(t) && (hasAccount || /\bsecurity\b/.test(t))) return true;

  return false;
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

  // Tighten to avoid flagging legitimate "rewards" marketing (Venmo/Redfin/etc.)
  // High-confidence scam signals: prizes/gift cards/cash + claim language + money hook
  const strongPrize = /\b(won|winner|prize|gift\s?card|cash\s?reward|cash\s?prize|congratulations)\b/i;
  const selectedPlus = /\b(selected|chosen)\b/i;
  const prizeNoun = /\b(prize|gift\s?card|cash)\b/i;

  const claim = /\b(claim|redeem|collect|activate|get\s?your|tap\s?to\s?claim)\b/i;
  const moneyHook = /(\$\s?\d+|\b\d+\s?(usd|dollars)\b|\bfree\b|\bbonus\b|\bcashback\b)/i;

  // "selected/chosen" is common in marketing; only treat it as scam when paired with explicit prize nouns
  const prizeSignal = strongPrize.test(t) || (selectedPlus.test(t) && prizeNoun.test(t));

  return prizeSignal && (claim.test(t) || moneyHook.test(t));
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

        // Unwrap Google redirect URLs: https://www.google.com/url?q=<DEST>&...
        if (/^https?:\/\/www\.google\.com\/url\?/i.test(href)) {
          try {
            const u = new URL(href);
            const q = u.searchParams.get('q');
            if (q && /^https?:\/\//i.test(q)) href = q;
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