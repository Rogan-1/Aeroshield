function makeDonut(id, labels, values, colors) {
  const el = document.getElementById(id);
  if (!el || typeof Chart === 'undefined') return;
  const total = (values || []).reduce((a,b)=>a+b,0);
  if (total === 0) {
    el.parentElement.innerHTML = '<div class="muted" style="padding:40px 10px;text-align:center;">No data yet.</div>';
    return;
  }
  new Chart(el, {
    type: 'doughnut',
    data: { labels, datasets: [{ data: values, backgroundColor: colors, borderColor: '#121d31', borderWidth: 2 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { position: 'bottom', labels: { color: '#c8d7ee', boxWidth: 12, padding: 12 } } },
      cutout: '68%'
    }
  });
}

function makeBar(id, labels, values, color) {
  const el = document.getElementById(id);
  if (!el || typeof Chart === 'undefined') return;
  if (!values || values.length === 0) {
    el.parentElement.innerHTML = '<div class="muted" style="padding:40px 10px;text-align:center;">No data yet.</div>';
    return;
  }
  new Chart(el, {
    type: 'bar',
    data: { labels, datasets: [{ label: 'Count', data: values, backgroundColor: color || '#58a6ff', borderRadius: 6 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: '#9fb2ce' }, grid: { color: 'rgba(255,255,255,0.04)' } },
        y: { ticks: { color: '#9fb2ce', precision: 0 }, grid: { color: 'rgba(255,255,255,0.06)' }, beginAtZero: true }
      }
    }
  });
}

function makeLine(id, labels, values, color) {
  const el = document.getElementById(id);
  if (!el || typeof Chart === 'undefined') return;
  if (!values || values.length === 0) {
    el.parentElement.innerHTML = '<div class="muted" style="padding:40px 10px;text-align:center;">No data yet.</div>';
    return;
  }
  new Chart(el, {
    type: 'line',
    data: { labels, datasets: [{ label: 'Alerts', data: values, borderColor: color || '#45d7ff', backgroundColor: 'rgba(69,215,255,.12)', fill: true, tension: .3, pointRadius: 3 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { labels: { color: '#c8d7ee' } } },
      scales: {
        x: { ticks: { color: '#9fb2ce' }, grid: { color: 'rgba(255,255,255,0.04)' } },
        y: { ticks: { color: '#9fb2ce', precision: 0 }, grid: { color: 'rgba(255,255,255,0.06)' }, beginAtZero: true }
      }
    }
  });
}

function initMap(containerId, points) {
  const el = document.getElementById(containerId);
  if (!el || typeof L === 'undefined') return;
  const map = L.map(containerId, { zoomControl: true }).setView([20, 0], 2);
  L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 18,
    attribution: '&copy; OpenStreetMap contributors'
  }).addTo(map);
  if (!points || points.length === 0) return;
  const bounds = [];
  points.forEach(p => {
    if (p.lat == null || p.lon == null) return;
    const color = (p.alerts && p.alerts > 0) ? '#ff5d73' : '#45d7ff';
    const marker = L.circleMarker([p.lat, p.lon], {
      radius: 6, color: color, fillColor: color, fillOpacity: 0.85, weight: 2
    }).addTo(map);
    const label = (p.callsign || p.icao24 || '').toString();
    marker.bindPopup(`<strong>${label}</strong><br>ICAO24: ${p.icao24}<br>Alt: ${p.alt ?? '-'}<br>Vel: ${p.velocity ?? '-'}<br>Alerts: ${p.alerts ?? 0}`);
    bounds.push([p.lat, p.lon]);
  });
  if (bounds.length) map.fitBounds(bounds, { padding: [30,30], maxZoom: 7 });
}

function initTrackMap(containerId, track, anomalies) {
  const el = document.getElementById(containerId);
  if (!el || typeof L === 'undefined') return;
  const map = L.map(containerId).setView([20, 0], 2);
  L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 18,
    attribution: '&copy; OpenStreetMap contributors'
  }).addTo(map);
  const latlngs = [];
  (track || []).forEach(p => {
    if (p.latitude == null || p.longitude == null) return;
    latlngs.push([p.latitude, p.longitude]);
  });
  if (latlngs.length) {
    L.polyline(latlngs, { color: '#45d7ff', weight: 3, opacity: 0.9 }).addTo(map);
    L.circleMarker(latlngs[0], { radius: 5, color: '#2ee6a6', fillColor: '#2ee6a6', fillOpacity: 1 }).addTo(map).bindPopup('Start');
    L.circleMarker(latlngs[latlngs.length-1], { radius: 6, color: '#58a6ff', fillColor: '#58a6ff', fillOpacity: 1 }).addTo(map).bindPopup('Latest');
    map.fitBounds(latlngs, { padding: [30,30] });
  }
  (anomalies || []).forEach(a => {
    if (a.lat == null || a.lon == null) return;
    L.circleMarker([a.lat, a.lon], { radius: 7, color: '#ff5d73', fillColor: '#ff5d73', fillOpacity: 0.9, weight: 2 })
      .addTo(map)
      .bindPopup(`<strong>Anomaly</strong><br>${a.title || ''}<br>${a.classification || ''}<br>${a.timestamp || ''}`);
  });
}
