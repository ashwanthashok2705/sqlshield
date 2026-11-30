const form = document.querySelector('#search-form');
const status = document.querySelector('#outcome');
const results = document.querySelector('#results');
form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const text = document.querySelector('#search').value;
  results.replaceChildren();
  status.textContent = `Search: ${text}\nInspecting…`;
  form.querySelector('button').disabled = true;
  try {
    const response = await fetch('/api/search', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({search: text}), signal: AbortSignal.timeout(35000)});
    const data = await response.json();
    const execution = typeof data.executed === 'boolean' ? String(data.executed) : 'unknown';
    status.textContent = `Search: ${text}\nDecision: ${data.decision ?? 'unavailable'}\nOutcome: ${data.outcome ?? 'REJECTED'}\nExecuted: ${execution}\n${data.explanation ?? data.error ?? 'Request rejected'}`;
    if (response.ok && data.executed === true && Array.isArray(data.results)) {
      for (const product of data.results) {
        const item = document.createElement('li');
        item.textContent = `${product.name} — $${Number(product.price).toFixed(2)}`;
        results.append(item);
      }
    }
  } catch {
    status.textContent = `Search: ${text}\nNo verified response received. Execution status is unknown; do not automatically retry.`;
  } finally {
    form.querySelector('button').disabled = false;
  }
});
