document.addEventListener('DOMContentLoaded', async () => {
    const scanBtn = document.getElementById('scanBtn');
    const urlDisplay = document.getElementById('urlDisplay');
    const actionArea = document.getElementById('actionArea');
    const progressArea = document.getElementById('progressArea');
    const progressBar = document.getElementById('progressBar');
    const resultArea = document.getElementById('resultArea');
    const resultBadge = document.getElementById('resultBadge');

    // Display current tab URL
    let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    urlDisplay.textContent = tab.url;

    scanBtn.addEventListener('click', async () => {
        // 1. UI Transition: Hide button, show blue progress bar
        actionArea.classList.add('hidden');
        progressArea.classList.remove('hidden');
        progressBar.style.width = '0%';
        progressBar.className = 'progress-fill'; // Ensure it's blue initially

        // Fake progress animation
        let width = 0;
        let interval = setInterval(() => {
            if (width < 90) {
                width += 5;
                progressBar.style.width = width + '%';
            }
        }, 100);

        try {
            // 2. Call your API (Change the URL to your Hugging Face URL)
            const response = await fetch("https://cokenotfound-phishing-detector.hf.space/predict", {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: tab.url })
            });
            const data = await response.json();

            // 3. Complete progress and switch to Result
            clearInterval(interval);
            progressBar.style.width = '100%';

            setTimeout(() => {
                progressArea.classList.add('hidden');
                resultArea.classList.remove('hidden');

                // 4. Apply colors based on status
                if (data.status === "Malicious") {
                    resultBadge.textContent = "⚠️ MALICIOUS";
                    resultBadge.className = "bg-malicious";
                } else if (data.status === "Suspicious") {
                    resultBadge.textContent = "🟡 SUSPICIOUS";
                    resultBadge.className = "bg-sus";
                } else {
                    resultBadge.textContent = "✅ SAFE";
                    resultBadge.className = "bg-safe";
                }
            }, 600);

        } catch (error) {
            clearInterval(interval);
            alert("Connection Error. Is your Hugging Face Space running?");
            location.reload();
        }
    });

    document.getElementById('resetBtn').addEventListener('click', () => location.reload());
});