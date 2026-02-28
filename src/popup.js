console.log('🛡️ PhishGuard: Popup loaded');

function sendMessageToTab(tabId, message, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    let done = false;
    const t = setTimeout(() => {
      if (done) return;
      done = true;
      reject(new Error('timeout'));
    }, timeoutMs);

    chrome.tabs.sendMessage(tabId, message, (response) => {
      if (done) return;
      done = true;
      clearTimeout(t);

      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message || 'Unknown runtime error'));
      } else {
        resolve(response);
      }
    });
  });
}

async function scanCurrentPage() {
  const statusDiv = document.getElementById('status');
  statusDiv.textContent = 'Scanning current page...';
  statusDiv.className = 'status ready';

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    if (!tab || !tab.id) {
      statusDiv.textContent = '❌ Cannot access current tab';
      statusDiv.className = 'status error';
      return;
    }

    // Ping to confirm content script is loaded and retrieve version
    try {
      const ping = await sendMessageToTab(tab.id, { action: 'ping' }, 1500);
      if (ping && ping.success && ping.version) {
        statusDiv.textContent = `🛡️ Connected (${ping.version}). Scanning...`;
      }
    } catch (e) {
      const msg = (e && e.message) ? e.message : 'Unknown error';

      if (msg === 'timeout' || msg.includes('Could not establish connection') || msg.includes('Receiving end does not exist')) {
        statusDiv.textContent = '❌ Content script not loaded. Please refresh Gmail and reload the extension.';
        statusDiv.className = 'status error';
      } else {
        statusDiv.textContent = '❌ Error: ' + msg;
        statusDiv.className = 'status error';
      }
      return;
    }

    // Run scan
    const response = await sendMessageToTab(tab.id, { action: 'scan' }, 6000);
    if (response && response.success) {
      statusDiv.textContent = '✅ Scan completed successfully';
      statusDiv.className = 'status success';
    } else {
      statusDiv.textContent = '❌ Scan failed: ' + (response?.error || 'Unknown error');
      statusDiv.className = 'status error';
    }

  } catch (error) {
    console.error('Scan error:', error);
    statusDiv.textContent = '❌ Scan failed: ' + (error?.message || 'Unknown error');
    statusDiv.className = 'status error';
  }
}

async function cleanupMarkers() {
  const statusDiv = document.getElementById('status');
  statusDiv.textContent = '🧹 Cleaning up markers...';
  
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      function: () => {
        if (window.detector && window.detector.cleanupAllMarkers) {
          window.detector.cleanupAllMarkers();
          return { success: true };
        } else {
          throw new Error('Detector not available');
        }
      }
    });
    
    const result = results[0]?.result;
    if (result && result.success) {
      statusDiv.textContent = '✅ Markers cleaned up';
      statusDiv.className = 'status success';
    } else {
      statusDiv.textContent = '✅ Markers cleaned up';
      statusDiv.className = 'status success';
    }
  } catch (error) {
    console.error('Cleanup error:', error);
    const errorMessage = error.message || 'Unknown error';
    statusDiv.textContent = '❌ Cleanup failed: ' + errorMessage;
    statusDiv.className = 'status error';
  }
}

// Add event listeners when popup loads
window.addEventListener('load', () => {
  const statusDiv = document.getElementById('status');
  statusDiv.textContent = '🛡️ PhishGuard Ready';
  statusDiv.className = 'status ready';
  
  // Add event listeners for buttons
  document.getElementById('scanPageBtn').addEventListener('click', scanCurrentPage);
  document.getElementById('cleanupMarkersBtn').addEventListener('click', cleanupMarkers);
});