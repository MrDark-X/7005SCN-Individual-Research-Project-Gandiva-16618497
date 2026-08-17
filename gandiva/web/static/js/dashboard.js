document.addEventListener('DOMContentLoaded', () => {
  const canvas = document.getElementById('severityChart');
  if (canvas && window.Chart) {
    new Chart(canvas, {type:'doughnut', data:{labels:['Critical','High','Medium','Low','Informational'], datasets:[{data:[canvas.dataset.critical,canvas.dataset.high,canvas.dataset.medium,canvas.dataset.low,canvas.dataset.informational], backgroundColor:['#e5484d','#f56e46','#e5b454','#3e9bff','#26d0a8'], borderWidth:0}]}, options:{responsive:true, plugins:{legend:{labels:{color:'#cbd7e3'}}}}});
  }
  const form = document.getElementById('scanForm');
  if (form) form.addEventListener('submit', () => { document.getElementById('scanSubmit').disabled=true; document.getElementById('scanRunning').classList.remove('d-none'); });
  const severity = document.getElementById('findingSeverity');
  const source = document.getElementById('findingSource');
  const search = document.getElementById('findingSearch');
  const filter = () => document.querySelectorAll('.finding-row').forEach(row => {
    const matchSeverity = !severity.value || row.dataset.severity === severity.value;
    const matchSource = !source.value || row.dataset.source === source.value;
    const matchText = !search.value || row.dataset.search.toLowerCase().includes(search.value.toLowerCase());
    row.classList.toggle('d-none', !(matchSeverity && matchSource && matchText));
  });
  [severity,source,search].filter(Boolean).forEach(element => element.addEventListener(element.tagName === 'INPUT' ? 'input' : 'change', filter));
  const vulnerabilitySeverity = document.getElementById('vulnerabilitySeverity');
  const vulnerabilityConfidence = document.getElementById('vulnerabilityConfidence');
  const vulnerabilityPriority = document.getElementById('vulnerabilityPriority');
  const vulnerabilityKev = document.getElementById('vulnerabilityKev');
  const vulnerabilityExploit = document.getElementById('vulnerabilityExploit');
  const vulnerabilitySearch = document.getElementById('vulnerabilitySearch');
  const filterVulnerabilities = () => document.querySelectorAll('.vulnerability-row').forEach(row => {
    const matchSeverity = !vulnerabilitySeverity.value || row.dataset.severity === vulnerabilitySeverity.value;
    const matchConfidence = !vulnerabilityConfidence.value || row.dataset.confidence === vulnerabilityConfidence.value;
    const matchPriority = !vulnerabilityPriority.value || row.dataset.priority === vulnerabilityPriority.value;
    const matchKev = !vulnerabilityKev.value || row.dataset.kev === vulnerabilityKev.value;
    const matchExploit = !vulnerabilityExploit.value || row.dataset.exploit === vulnerabilityExploit.value;
    const matchText = !vulnerabilitySearch.value || row.dataset.search.toLowerCase().includes(vulnerabilitySearch.value.toLowerCase());
    row.classList.toggle('d-none', !(matchSeverity && matchConfidence && matchPriority && matchKev && matchExploit && matchText));
  });
  [vulnerabilitySeverity,vulnerabilityConfidence,vulnerabilityPriority,vulnerabilityKev,vulnerabilityExploit,vulnerabilitySearch].filter(Boolean).forEach(element => element.addEventListener(element.tagName === 'INPUT' ? 'input' : 'change', filterVulnerabilities));
  const historySearch = document.getElementById('historySearch');
  const historyStorage = document.getElementById('historyStorage');
  const historySort = document.getElementById('historySort');
  const historyBody = document.getElementById('historyRows');
  const updateHistory = () => {
    if (!historyBody) return;
    const rows = [...historyBody.querySelectorAll('.history-row')];
    rows.forEach(row => row.classList.toggle('d-none',
      Boolean((historySearch.value && !row.dataset.target.includes(historySearch.value.toLowerCase())) ||
              (historyStorage.value && row.dataset.storage !== historyStorage.value))));
    const [key, direction] = historySort.value.split('-');
    rows.sort((a,b) => {
      const av = key === 'target' ? a.dataset.target : a.dataset.completed;
      const bv = key === 'target' ? b.dataset.target : b.dataset.completed;
      return av.localeCompare(bv) * (direction === 'desc' ? -1 : 1);
    }).forEach(row => historyBody.appendChild(row));
  };
  [historySearch,historyStorage].filter(Boolean).forEach(element => element.addEventListener(element.tagName === 'INPUT' ? 'input' : 'change', updateHistory));
  if (historySort) historySort.addEventListener('change', updateHistory);
});
