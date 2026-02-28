# PhishGuard Chrome Extension

A simple, effective phishing detection extension for Gmail and other email services.

## Features

- **Real-time Detection**: Automatically scans emails as you browse
- **Smart Scoring**: Uses weighted scoring system (Identity 60%, Content 20%, Technical 20%)
- **Suspicious Domain Floor**: Any suspicious domain = minimum 40/100 (YELLOW - Suspicious)
- **Visual Indicators**: Color-coded markers (Green/Yellow/Red) on emails
- **Detailed Analysis**: Click markers to see detailed risk breakdown
- **Pattern Recognition**: Detects suspicious domains, brand mismatches, reward scams
- **Comprehensive Whitelist**: Trusted sender database with 200+ legitimate email addresses
- **Training Interface**: Test and improve detection with sample emails

## Installation

1. Download or clone this repository
2. Open Chrome and go to `chrome://extensions/`
3. Enable "Developer mode"
4. Click "Load unpacked" and select the extension folder
5. The PhishGuard icon should appear in your browser toolbar

## Usage

### Automatic Detection
- PhishGuard automatically scans emails in Gmail
- Look for colored markers next to email subjects:
  - 🟢 **Green**: Safe (0-29 risk score)
  - 🟡 **Yellow**: Suspicious (30-64 risk score)  
  - 🔴 **Red**: High Risk (65+ risk score)

### Manual Scanning
- Click the PhishGuard icon in your toolbar
- Click "Scan Current Page" to analyze all visible emails

### Detailed Analysis
- Click any colored marker to see detailed analysis
- View risk breakdown (Identity, Content, Technical)
- See specific factors that triggered the detection

### Training Interface
- Open `training-interface.html` in your browser
- Test custom emails or use pre-loaded samples
- Provide feedback to help improve detection

## Detection Features

### Identity Risk (60% weight - Dominant Factor)
- **Suspicious Domains**: Detects 20+ risky TLDs (.my, .tk, .ml, .ga, .buzz, .link, .click, .download, etc.)
- **Gibberish Domain Detection**: Identifies random character subdomains (e.g., bkjbelbkhzbnjrlnkjlu@domain.com)
- **Homoglyph Attack Detection**: Detects mixed-script attacks using Cyrillic, Greek, Arabic, Chinese, or Hebrew characters
- **Confusable Character Detection**: Maps 20+ visually similar Unicode characters (е→e, о→o, а→a, etc.)
- **Punycode/IDN Detection**: Flags internationalized domains (xn-- prefix)
- **Brand Mismatch**: Identifies when brands are mentioned but don't match sender domain
- **Lookalike Domains**: Spots domains that mimic legitimate services
- **Authentication**: Checks DMARC, DKIM, SPF (when available)
- **Trusted Sender Whitelist**: Recognizes 200+ legitimate email addresses from major companies

### Content Risk (20% weight)
- **Reward Scams**: Detects "you won", "congratulations", "claim prize" patterns
- **Urgency Language**: Identifies suspicious urgency ("act now", "expires today")
- **Deletion Threats**: Flags "photos will be deleted", "videos will be deleted" threats
- **Final Notice Threats**: Detects "final notice", "last warning", "final warning" patterns
- **Action Demands**: Identifies "take action", "action required", "immediate action" language
- **Credential Requests**: Spots password/login verification attempts
- **Scam Patterns**: Recognizes common phishing language patterns

### Technical Risk (20% weight)
- **Link-Only Email Detection**: Flags emails with very short bodies containing only links
- **Dangerous Attachments**: Flags executable files (.exe, .bat, .scr)
- **Macro Documents**: Detects macro-enabled documents
- **Link Analysis**: Checks for suspicious or mismatched URLs
- **URL Shorteners**: Identifies potentially dangerous shortened links

## Hard Rules

Certain combinations trigger immediate HIGH RISK classification:
- Brand impersonation + reward scam
- Suspicious domain + reward scam  
- Suspicious domain + brand mismatch + scam patterns
- Very risky TLD domains (.my, .tk, .ml, .ga)
- **Gibberish domain + urgency language** (NEW)
- **Link-only email from suspicious domain** (NEW)

## Whitelist Coverage

PhishGuard includes a comprehensive whitelist of legitimate email addresses from:

- **Retail**: Walmart, Target, Sephora, Amazon, Costco, Home Depot
- **Finance/Banking**: Chase, Wells Fargo, Bank of America, Capital One
- **Tech**: Microsoft, Apple, Google, Netflix
- **Social Media**: Instagram, Facebook, X (Twitter), TikTok
- **Government**: IRS, SSA, FBI, USPS
- **Healthcare**: UnitedHealth, CVS Health, Humana, McKesson
- **Travel**: Expedia, Delta, Southwest, Booking.com
- **Telecom**: Verizon, AT&T, Comcast, T-Mobile
- **Insurance**: Geico, Allstate, State Farm, Progressive
- **Utilities**: Duke Energy, PG&E
- **Education**: Coursera, Khan Academy
- **Entertainment**: Disney+, Spotify
- **Food/Delivery**: McDonald's, Uber Eats

## Files

- `content.js` - Main detection engine with comprehensive whitelist
- `popup.html/js` - Extension popup interface
- `manifest.json` - Extension configuration
- `phishguard.css` - Styling for markers and popup
- `training-interface.html` - Training and testing interface
- `test-whitelist-integration.html` - Whitelist testing tool
- `icons/` - Extension icons

## Privacy

- All analysis happens locally in your browser
- No data is sent to external servers
- Email content is only processed for analysis
- Sender reputation is stored locally

## Support

For issues or questions:
1. Check the browser console for error messages
2. Reload the extension if needed
3. Test with the training interface to verify functionality

## Version History

- **v1.0.0**: Initial release with core detection features
- **v2.1**: Enhanced scoring, hard rules, and training interface