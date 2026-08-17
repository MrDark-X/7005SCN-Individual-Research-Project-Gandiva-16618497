document.addEventListener('DOMContentLoaded', () => {
  const root = document.getElementById('scanProgress');
  if (!root) return;
  const bar = document.getElementById('progressBar');
  const stage = document.getElementById('progressStage');
  const heading = document.getElementById('progressHeading');
  const elapsed = document.getElementById('progressElapsed');
  const failure = document.getElementById('progressFailure');
  const error = document.getElementById('progressError');
  const started = Date.parse(root.dataset.startedAt);
  const updateElapsed = () => {
    const seconds = Math.max(0, Math.floor((Date.now() - started) / 1000));
    elapsed.textContent = `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
  };
  const poll = async () => {
    try {
      const response = await fetch(root.dataset.statusUrl, {headers: {'Accept': 'application/json'}});
      if (!response.ok) throw new Error('Progress status unavailable');
      const data = await response.json();
      const percent = Number(data.progress_percent || 0);
      bar.style.width = `${percent}%`;
      bar.textContent = `${percent}%`;
      bar.parentElement.setAttribute('aria-valuenow', String(percent));
      stage.textContent = data.message || data.current_stage || 'Scanning';
      if (data.status === 'queued') heading.textContent = 'Scan queued';
      if (data.status === 'failed') {
        heading.textContent = 'Scan failed';
        error.textContent = data.error || 'The assessment could not be completed.';
        failure.classList.remove('d-none');
        return;
      }
      if (data.completed && data.result_url) { window.location.assign(data.result_url); return; }
      window.setTimeout(poll, 1000);
    } catch (_failure) {
      stage.textContent = 'Progress temporarily unavailable; retrying…';
      window.setTimeout(poll, 2000);
    }
  };
  updateElapsed();
  window.setInterval(updateElapsed, 1000);
  poll();
});
