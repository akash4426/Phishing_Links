document.addEventListener('DOMContentLoaded', function() {
  const checkButton = document.getElementById('scanBtn');
  const statusDiv = document.getElementById('status');
  const loadingDiv = document.getElementById('loading');
  const urlDisplay = document.getElementById('url');

  checkButton.addEventListener('click', function() {
    
    // 1. Get the current active tab URL
    chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
      const activeTab = tabs[0];
      const urlToCheck = activeTab.url;
      
      // Display the URL being scanned
      urlDisplay.textContent = urlToCheck;
      loadingDiv.style.display = 'block';
      statusDiv.textContent = '';
      
      // ----------------------------------------------------------
      // ⚠️ IMPORTANT: REPLACE THE URL BELOW WITH YOUR HUGGING FACE URL
      // It should look like: https://yourname-phishing-detector.hf.space/predict
      // ----------------------------------------------------------
      const apiUrl = "https://cokenotfound-phishing-detector.hf.space/predict"; 

      // 2. Send the URL to your API
      fetch(apiUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({url: urlToCheck})
      })
      .then(response => response.json())
      .then(data => {
        loadingDiv.style.display = 'none';
        
        // 3. Display the Result
        if (data.status === "Phishing") {
          statusDiv.textContent = "PHISHING DETECTED!";
          statusDiv.style.color = "red";
          statusDiv.style.fontWeight = "bold";
        } else if (data.status === "Suspicious") {
           statusDiv.textContent = "Caution: Suspicious";
           statusDiv.style.color = "orange";
        } else {
          statusDiv.textContent = "Safe Website";
          statusDiv.style.color = "green";
        }
      })
      .catch(error => {
        loadingDiv.style.display = 'none';
        statusDiv.textContent = "Error: API not reachable.";
        statusDiv.style.color = "red";
        console.error('Error:', error);
      });
    });
  });
});