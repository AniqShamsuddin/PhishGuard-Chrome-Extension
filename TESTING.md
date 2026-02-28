# PhishGuard Testing Guide

## Overview

This guide explains how to test PhishGuard's phishing detection capabilities using the automated test suite and manual testing methods.

## Prerequisites

Before running tests, ensure you have:
- Node.js installed (v14 or higher)
- npm installed

## Setup

1. **Install Dependencies**

```bash
npm install
```

This will install Webpack and related build tools.

## Running Tests

### Automated Test Suite

The test suite uses `test-emails.json` which contains sample phishing and legitimate emails.

**Run all tests:**

```bash
npm test
```

**Expected output:**

```
🧪 PhishGuard Test Runner

🚨 Testing Phishing Emails:
  ✅ phish_001_buzz_domain: 95/100 (RED)
  ✅ phish_002_account_suspended: 88/100 (RED)
  ✅ phish_003_deletion_threat: 75/100 (RED)

✅ Testing Legitimate Emails:
  ✅ legit_001_amazon: 12/100 (GREEN)
  ✅ legit_002_chase: 8/100 (GREEN)
  ✅ legit_003_google: 10/100 (GREEN)

📊 Results: 6 passed, 0 failed
```

## Adding New Test Emails

### Test Email Format

Edit `test-emails.json` and add new entries:

```json
{
  "phishing": [
    {
      "id": "phish_004_custom",
      "sender": "suspicious@example.tk",
      "subject": "Urgent: Verify Your Account",
      "body": "Click here to verify: http://example.tk/verify",
      "expectedScore": ">= 70",
      "expectedLevel": "RED",
      "reason": "Description of why this should be caught"
    }
  ],
  "legitimate": [
    {
      "id": "legit_004_custom",
      "sender": "noreply@legitimate.com",
      "subject": "Newsletter",
      "body": "This month's updates from our company...",
      "expectedScore": "<= 30",
      "expectedLevel": "GREEN",
      "reason": "Description of why this is legitimate"
    }
  ]
}
```

### Score Expectations

- **Phishing emails:** Use `">= X"` where X is minimum expected risk score (typically 65+ for RED, 30+ for YELLOW)
- **Legitimate emails:** Use `"<= X"` where X is maximum expected risk score (typically <= 30 for GREEN)

### Risk Levels

- `GREEN`: Safe (0-29)
- `YELLOW`: Suspicious (30-64)
- `RED`: High Risk (65+)

## Manual Testing in Chrome

### 1. Build the Extension

**For development (with file watching):**

```bash
npm run dev
```

**For production:**

```bash
npm run build
```

This creates a `dist/` folder with the compiled extension.

### 2. Load Extension in Chrome

1. Open Chrome and go to `chrome://extensions/`
2. Enable "Developer mode" (top right)
3. Click "Load unpacked"
4. Select the `dist/` folder

### 3. Test with Real Emails

1. Navigate to Gmail (`https://mail.google.com`)
2. PhishGuard will automatically scan visible emails
3. Look for colored markers next to email subjects:
   - 🟢 **Green marker** = Safe
   - 🟡 **Yellow marker** = Suspicious
   - 🔴 **Red marker** = High Risk

### 4. View Detailed Analysis

Click any PhishGuard marker to see:
- Overall risk score
- Risk breakdown (Identity, Content, Technical)
- Specific factors detected
- Recommendations

## Debugging with Chrome DevTools

### View Console Logs

1. Right-click on the page and select "Inspect"
2. Go to the "Console" tab
3. PhishGuard logs detailed analysis for each email:

```
🔍 [evaluateEmail] Starting evaluation with evidence: {...}
📧 [evaluateEmail] Email details: {
  sender: 'test@example.com',
  domain: 'example.com',
  subject: 'Test Subject',
  bodyLength: 150,
  urlCount: 2,
  flags: {
    suspiciousDomain: true,
    gibberish: false,
    urgency: true,
    rewardScam: false
  }
}
🔐 [scoreIdentity] +60 for suspicious domain
📝 [scoreContent] +35 for deletion threat
🔧 [scoreTechnical] +40 for link-only email body
📊 [evaluateEmail] Risk scores: {
  identityRisk: 60,
  contentRisk: 35,
  technicalRisk: 40,
  totalRisk: 45
}
```

### Key Log Messages

- `🚨 Gibberish domain detected` - Random character subdomain found
- `🚨 HARD RULE TRIGGERED` - Critical pattern matched, immediate HIGH RISK
- `✅ Trusted sender whitelist match` - Email from known legitimate sender
- `📝 [scoreContent] +X for [reason]` - Content risk penalty applied

## Testing Specific Scenarios

### Test Gibberish Domain Detection

Create a test email with sender: `xkzjhqwlkmnbvcxz@domain.com`

**Expected:**
- Should detect gibberish (low vowel ratio < 15%)
- Should add +70 identity risk
- If combined with urgency, should trigger hard rule

### Test New Risky TLDs

Test with domains ending in: `.buzz`, `.link`, `.click`, `.download`, `.loan`, `.trade`

**Expected:**
- Should be flagged as suspicious domain
- Should add +60 identity risk

### Test Deletion Threats

Include text like:
- "Your photos will be deleted"
- "Videos will be deleted in 24 hours"
- "Files being deleted"

**Expected:**
- Should add +35 content risk for deletion threat
- Combined with gibberish domain triggers hard rule

### Test Link-Only Emails

Create email with:
- Body length < 100 characters
- At least one URL

**Expected:**
- Should add +40 technical risk
- Combined with suspicious domain triggers hard rule

## Interpreting Test Failures

### False Positive

If a legitimate email scores too high:

1. Check if sender is in whitelist (`content.js` line ~369)
2. Review content patterns - may need to adjust penalties
3. Check for legitimate urgency patterns (`hasUrgencyWithContext`)

### False Negative

If a phishing email scores too low:

1. Review console logs to see which detections fired
2. Check if domain should be flagged as suspicious
3. Consider if new patterns need to be added
4. Verify hard rules are checking correctly

## Performance Testing

### Measure Scan Time

Use Chrome DevTools Performance tab:

1. Open DevTools > Performance
2. Click Record
3. Load Gmail page with emails
4. Stop recording
5. Look for `evaluateEmail` function calls
6. Target: < 50ms per email

## Build Process

### Development Build

```bash
npm run dev
```

- Watches for file changes
- Rebuilds automatically
- Unminified for easier debugging

### Production Build

```bash
npm run build
```

- One-time build
- Optimized bundle
- Ready for distribution

### Build Output

Both commands create files in `dist/`:
- `content.js` - Main detection script
- `popup.js` - Popup interface
- `manifest.json` - Extension config
- `*.png` - Icons
- `phishguard.css` - Styles

## Troubleshooting

### Tests Don't Run

- Ensure Node.js is installed: `node --version`
- Install dependencies: `npm install`
- Check test file exists: `test-emails.json`

### Extension Doesn't Load

- Rebuild: `npm run build`
- Check `dist/` folder exists
- Verify all required files are present
- Check Chrome console for errors

### Scores Don't Match Expectations

- Review console logs for detection details
- Verify whitelist includes legitimate senders
- Check if new patterns need adjustment
- Ensure latest code is loaded (reload extension)

## Continuous Improvement

### Add Missed Phishing Emails

When you encounter a phishing email that wasn't caught:

1. Add it to `test-emails.json` as a new phishing test
2. Run `npm test` to confirm it fails
3. Adjust detection patterns in `src/content.js`
4. Re-run tests until it passes
5. Verify no new false positives introduced

### Track Performance Over Time

Maintain a log of test results:

```
Date        | Passed | Failed | False Pos | False Neg
2024-12-10  | 6      | 0      | 0         | 0
```

This helps track improvements and catch regressions.

## Additional Resources

- **Main Code:** `src/content.js` - All detection logic
- **Test Data:** `test-emails.json` - Sample emails
- **Test Runner:** `test-runner.js` - Automated testing
- **Whitelist:** `src/content.js` line ~369 - Trusted senders

## Support

For issues or questions:
1. Check console logs for detailed error messages
2. Review this testing guide
3. Examine failing test details
4. Update detection patterns as needed




