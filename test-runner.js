const fs = require('fs');

// Mock browser environment
global.localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
global.chrome = { runtime: { onMessage: { addListener: () => {} } } };
global.document = { 
  addEventListener: () => {},
  querySelectorAll: () => [],
  body: { appendChild: () => {} }
};
global.window = global;
global.MutationObserver = class { observe() {} disconnect() {} };

// Load content.js
const contentCode = fs.readFileSync('./src/content.js', 'utf8');
eval(contentCode);

// Load test emails
const testEmails = JSON.parse(fs.readFileSync('./test-emails.json', 'utf8'));

console.log('🧪 PhishGuard Test Runner\n');

let passed = 0;
let failed = 0;
const failures = [];

// Test phishing emails
console.log('🚨 Testing Phishing Emails:');
testEmails.phishing.forEach(email => {
  const emailData = { sender: email.sender, subject: email.subject, body: email.body, seen_count: 0 };
  const evidence = detector.gatherEvidence(emailData, null);
  const result = detector.evaluateEmail(evidence);
  
  const expectedHigh = email.expectedScore.includes('>=');
  const threshold = parseInt(email.expectedScore.replace(/[><=\s]/g, ''));
  const passed_test = expectedHigh ? result.totalRisk >= threshold : result.totalRisk <= threshold;
  
  if (passed_test && result.verdict.level === email.expectedLevel) {
    console.log(`  ✅ ${email.id}: ${result.totalRisk}/100 (${result.verdict.level})`);
    passed++;
  } else {
    console.log(`  ❌ ${email.id}: ${result.totalRisk}/100 (${result.verdict.level}) - Expected: ${email.expectedScore} ${email.expectedLevel}`);
    failures.push({ email, result });
    failed++;
  }
});

// Test legitimate emails
console.log('\n✅ Testing Legitimate Emails:');
testEmails.legitimate.forEach(email => {
  const emailData = { sender: email.sender, subject: email.subject, body: email.body, seen_count: 0 };
  const evidence = detector.gatherEvidence(emailData, null);
  const result = detector.evaluateEmail(evidence);
  
  const expectedHigh = email.expectedScore.includes('>=');
  const threshold = parseInt(email.expectedScore.replace(/[><=\s]/g, ''));
  const passed_test = expectedHigh ? result.totalRisk >= threshold : result.totalRisk <= threshold;
  
  if (passed_test && result.verdict.level === email.expectedLevel) {
    console.log(`  ✅ ${email.id}: ${result.totalRisk}/100 (${result.verdict.level})`);
    passed++;
  } else {
    console.log(`  ❌ ${email.id}: ${result.totalRisk}/100 (${result.verdict.level}) - Expected: ${email.expectedScore} ${email.expectedLevel}`);
    failures.push({ email, result });
    failed++;
  }
});

// Summary
console.log(`\n📊 Results: ${passed} passed, ${failed} failed`);
if (failures.length > 0) {
  console.log('\n❌ Failed Tests:');
  failures.forEach(f => {
    console.log(`  ${f.email.id}: ${f.email.reason}`);
  });
}

process.exit(failed > 0 ? 1 : 0);




