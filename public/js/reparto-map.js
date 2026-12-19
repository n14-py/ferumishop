(function () {
    'use strict';

    var cfg = window.REPARTO || {};
    var mapEl = document.getElementById('rpMap');
    var listEl = document.getElementById('rpList');
    var popEl = document.getElementById('rpPop');
    var summaryEl = document.getElementById('rpSummary');
    var locateBtn = document.getElementById('rpLocate');
    var viewButtons = document.querySelectorAll('.rp-seg button');
    var map = null;
    var markers = [];
    var storeMarker = null;
    var position = null;
    var lastData = null;

    function gs(value) { return Number(value || 0).toLocaleString('es-PY') + ' Gs.'; }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function link(className, href, html, external) {
        var a = el('a', className);
        a.href = href;
        if (external) { a.target = '_blank'; a.rel = 'noopener'; }
        a.innerHTML = html;
        return a;
    }

    function formatDuration(seconds) {
        var minutes = Math.max(1, Math.round(seconds / 60));
        if (minutes < 60) return minutes + ' min';
        return Math.floor(minutes / 60) + ' h ' + (minutes % 60) + ' min';
    }

    function setView(view) {
        viewButtons.forEach(function (b) { b.classList.toggle('on', b.dataset.view === view); });
        listEl.classList.toggle('on', view === 'list');
        if (view === 'map' && map) setTimeout(function () { map.resize(); }, 50);
    }
    viewButtons.forEach(function (b) { b.addEventListener('click', function () { setView(b.dataset.view); }); });

    function closePop() { popEl.classList.remove('open'); popEl.innerHTML = ''; }

    function showPop(stop, leg) {
        popEl.innerHTML = '';
        var close = el('button', 'x', '×');
        close.type = 'button';
        close.setAttribute('aria-label', 'Cerrar');
        close.addEventListener('click', closePop);
        popEl.appendChild(close);

        var head = el('div');
        head.style.cssText = 'display:flex;gap:10px;align-items:center;padding-right:36px';
        var seq = el('div', 'rp-seq', stop.seq ? String(stop.seq) : '?');
        var title = el('div');
        title.appendChild(el('div', '', stop.customer)).style.fontWeight = '800';
        var chip = el('span', 'rp-chip ' + stop.status, stop.statusLabel);
        title.appendChild(chip);
        head.appendChild(seq);
        head.appendChild(title);
        popEl.appendChild(head);

        var kv = el('dl', 'rp-kv');
        kv.style.marginTop = '10px';
        [
            ['WhatsApp', stop.phone],
            ['Dirección', [stop.address, stop.city].filter(Boolean).join(', ') || '—'],
            ['Total', gs(stop.total)],
            ['Saldo pendiente', stop.pending > 0 ? gs(stop.pending) : 'Pagado'],
            ['Obs.', stop.notes || '—']
        ].forEach(function (row) {
            kv.appendChild(el('dt', '', row[0]));
            kv.appendChild(el('dd', '', row[1]));
        });
        popEl.appendChild(kv);

        if (leg && leg.ok) {
            var note = el('div', 'rp-note ok', 'Desde tu ubicación: ' + formatDuration(leg.durationS) + ' · '
                + (leg.distanceM / 1000).toLocaleString('es-PY', { maximumFractionDigits: 1 }) + ' km'
                + (leg.profile === 'driving-traffic' ? ' (con tráfico)' : ''));
            note.style.marginTop = '10px';
            popEl.appendChild(note);
        }

        var row = el('div', 'rp-row2');
        if (stop.waChat) row.appendChild(link('rp-btn wa sm', stop.waChat, '<i class="fa-brands fa-whatsapp"></i> WhatsApp', true));
        if (stop.tel) row.appendChild(link('rp-btn ghost sm', 'tel:' + stop.tel, '<i class="fa-solid fa-phone"></i> Llamar'));
        row.appendChild(link('rp-btn ghost sm', '/reparto/pedidos/' + stop.id, '<i class="fa-solid fa-circle-info"></i> Ver detalles'));
        if (stop.navUrl) row.appendChild(link('rp-btn sm', stop.navUrl, '<i class="fa-solid fa-diamond-turn-right"></i> Navegar', true));
        popEl.appendChild(row);
        popEl.classList.add('open');
    }

    function renderList(data) {
        listEl.innerHTML = '';
        if (!data.stops.length && !data.geoPending.length) {
            var empty = el('div', 'rp-card', 'No tenés entregas pendientes.');
            empty.style.textAlign = 'center';
            listEl.appendChild(empty);
            return;
        }
        var start = el('div', 'rp-stop');
        start.style.cssText = 'grid-template-columns:38px 1fr';
        var crown = el('div', 'rp-seq');
        crown.style.background = '#2b1f27';
        crown.innerHTML = '<i class="fa-solid fa-store"></i>';
        start.appendChild(crown);
        var startText = el('div');
        startText.appendChild(el('div', 'who', 'Ferumi · salida'));
        startText.appendChild(el('div', 'meta', data.store.address || 'Local'));
        start.appendChild(startText);
        listEl.appendChild(start);

        data.stops.concat(data.geoPending).forEach(function (stop) {
            var a = el('a', 'rp-stop');
            a.href = '/reparto/pedidos/' + stop.id;
            a.appendChild(el('div', 'rp-seq' + (stop.seq ? '' : ' off'), stop.seq ? String(stop.seq) : '?'));
            var mid = el('div');
            mid.appendChild(el('div', 'who', stop.customer));
            mid.appendChild(el('div', 'meta', [stop.city, stop.address].filter(Boolean).join(' · ')));
            var chips = el('div');
            chips.style.marginTop = '5px';
            chips.appendChild(el('span', 'rp-chip ' + stop.status, stop.statusLabel));
            if (!stop.geoOk) { chips.appendChild(document.createTextNode(' ')); chips.appendChild(el('span', 'rp-chip pendiente', 'Sin ubicación')); }
            mid.appendChild(chips);
            a.appendChild(mid);
            var amt = el('div', 'amt', gs(stop.total));
            if (stop.pending > 0) amt.appendChild(el('small', '', 'Cobrar ' + gs(stop.pending)));
            a.appendChild(amt);
            listEl.appendChild(a);
        });
        var back = el('div', 'rp-stop');
        back.style.cssText = 'grid-template-columns:38px 1fr';
        var flag = el('div', 'rp-seq');
        flag.style.background = '#2b1f27';
        flag.innerHTML = '<i class="fa-solid fa-flag-checkered"></i>';
        back.appendChild(flag);
        var backText = el('div');
        backText.appendChild(el('div', 'who', 'Regreso a Ferumi'));
        backText.appendChild(el('div', 'meta', 'Al terminar, confirmá tu regreso desde Inicio.'));
        back.appendChild(backText);
        listEl.appendChild(back);
    }

    function renderSummary(data) {
        var parts = [];
        if (data.stops.length) parts.push(data.stops.length + ' parada(s)');
        if (data.provider === 'mapbox') {
            parts.push((data.distanceM / 1000).toLocaleString('es-PY', { maximumFractionDigits: 1 }) + ' km');
            parts.push(formatDuration(data.durationS));
            if (data.profile === 'driving-traffic') parts.push('con tráfico');
        } else if (data.stops.length) {
            parts.push('orden estimado');
        }
        summaryEl.textContent = parts.join(' · ');
        summaryEl.title = data.note || '';
        summaryEl.classList.toggle('rp-hide', !parts.length);
    }

    function markerEl(stop) {
        var pin = el('div', 'rp-pin ' + stop.status);
        pin.appendChild(el('b', '', String(stop.seq)));
        pin.setAttribute('role', 'button');
        pin.setAttribute('aria-label', 'Entrega ' + stop.seq + ': ' + stop.customer);
        return pin;
    }

    function clearMarkers() {
        markers.forEach(function (m) { m.remove(); });
        markers = [];
    }

    function drawRoute(geometry) {
        if (!map.isStyleLoaded()) { map.once('idle', function () { drawRoute(geometry); }); return; }
        var data = { type: 'Feature', geometry: geometry || { type: 'LineString', coordinates: [] } };
        if (map.getSource('route')) {
            map.getSource('route').setData(data);
            return;
        }
        map.addSource('route', { type: 'geojson', data: data });
        map.addLayer({ id: 'route-casing', type: 'line', source: 'route', layout: { 'line-join': 'round', 'line-cap': 'round' }, paint: { 'line-color': '#ffffff', 'line-width': 9 } });
        map.addLayer({ id: 'route-line', type: 'line', source: 'route', layout: { 'line-join': 'round', 'line-cap': 'round' }, paint: { 'line-color': '#f25aa4', 'line-width': 5 } });
    }

    function drawLeg(geometry) {
        if (!geometry || !map.isStyleLoaded()) return;
        var data = { type: 'Feature', geometry: geometry };
        if (map.getSource('leg')) { map.getSource('leg').setData(data); return; }
        map.addSource('leg', { type: 'geojson', data: data });
        map.addLayer({ id: 'leg-line', type: 'line', source: 'leg', layout: { 'line-join': 'round', 'line-cap': 'round' }, paint: { 'line-color': '#2563eb', 'line-width': 5 } });
    }

    function renderMap(data, fit) {
        if (!map) return;
        clearMarkers();
        if (storeMarker) storeMarker.remove();
        var storeEl = el('div', 'rp-pin store');
        var crown = el('b');
        crown.innerHTML = '<i class="fa-solid fa-store"></i>';
        storeEl.appendChild(crown);
        storeMarker = new mapboxgl.Marker({ element: storeEl }).setLngLat([data.store.lng, data.store.lat]).addTo(map);
        var bounds = new mapboxgl.LngLatBounds([data.store.lng, data.store.lat], [data.store.lng, data.store.lat]);
        data.stops.forEach(function (stop) {
            if (!stop.geoOk) return;
            var marker = new mapboxgl.Marker({ element: markerEl(stop) }).setLngLat([stop.lng, stop.lat]).addTo(map);
            marker.getElement().addEventListener('click', function (event) { event.stopPropagation(); selectStop(stop); });
            markers.push(marker);
            bounds.extend([stop.lng, stop.lat]);
        });
        drawRoute(data.geometry);
        if (data.geometry && data.geometry.coordinates) data.geometry.coordinates.forEach(function (c) { bounds.extend(c); });
        if (fit) map.fitBounds(bounds, { padding: { top: 90, bottom: 90, left: 40, right: 40 }, maxZoom: 16, duration: 600 });
    }

    function selectStop(stop) {
        var isNext = lastData && lastData.stops[0] && lastData.stops[0].id === stop.id && position;
        showPop(stop, null);
        if (!isNext) return;
        fetch('/reparto/api/tramo?id=' + encodeURIComponent(stop.id) + '&lat=' + position.lat + '&lng=' + position.lng, { credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (leg) {
                if (!leg || !leg.ok) return;
                drawLeg(leg.geometry);
                if (popEl.classList.contains('open')) showPop(stop, leg);
            })
            .catch(function () { /* el tramo en vivo es opcional */ });
    }

    function load(fit) {
        var url = '/reparto/api/ruta' + (position ? '?lat=' + position.lat + '&lng=' + position.lng : '');
        return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
            .then(function (r) {
                if (r.status === 401) { window.location.href = '/reparto/login'; return null; }
                return r.json();
            })
            .then(function (data) {
                if (!data) return;
                if (!data.ok) throw new Error(data.message || 'Error');
                lastData = data;
                renderList(data);
                renderSummary(data);
                renderMap(data, fit);
                if (data.note) {
                    var existing = document.getElementById('rpNote');
                    if (!existing) {
                        existing = el('div', 'rp-note info');
                        existing.id = 'rpNote';
                        existing.style.cssText = 'position:absolute;left:10px;right:10px;top:104px;z-index:5;margin:0;box-shadow:0 8px 20px -12px rgba(0,0,0,.4)';
                        document.getElementById('rpMapWrap').appendChild(existing);
                    }
                    existing.textContent = data.note;
                }
            });
    }

    function locate(recalc) {
        if (!navigator.geolocation) return Promise.resolve(null);
        return new Promise(function (resolve) {
            navigator.geolocation.getCurrentPosition(function (pos) {
                position = { lat: pos.coords.latitude, lng: pos.coords.longitude };
                resolve(position);
            }, function () { resolve(null); }, { enableHighAccuracy: true, timeout: 6000, maximumAge: 60000 });
        }).then(function (p) { if (p && recalc) return load(false); return p; });
    }

    if (locateBtn) {
        locateBtn.addEventListener('click', function () {
            locateBtn.disabled = true;
            locate(true).then(function (p) {
                locateBtn.disabled = false;
                if (p && map) map.easeTo({ center: [p.lng, p.lat], zoom: 14 });
            });
        });
    }

    function showNoMap(message) {
        mapEl.innerHTML = '';
        var box = el('div', 'rp-nomap');
        box.style.cssText = 'position:absolute;inset:0;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:10px;background:#fbf3fb;padding:80px 22px 20px';
        box.appendChild(el('strong', '', 'Mapa no disponible'));
        box.appendChild(el('span', '', message));
        var btn = el('button', 'rp-btn ghost sm', 'Ver la lista de entregas');
        btn.type = 'button';
        btn.style.maxWidth = '280px';
        btn.addEventListener('click', function () { setView('list'); });
        box.appendChild(btn);
        mapEl.appendChild(box);
    }

    function init() {
        if (!window.mapboxgl || !cfg.token) {
            showNoMap(cfg.configured
                ? 'El token de Mapbox del servidor no es público (debe empezar con pk.).'
                : 'El administrador todavía no configuró Mapbox. Podés usar la lista, ordenada de forma estimada.');
            return load(false).then(function () { setView('list'); }).catch(function () {});
        }
        mapboxgl.accessToken = cfg.token;
        map = new mapboxgl.Map({ container: 'rpMap', style: 'mapbox://styles/mapbox/streets-v12', center: [-57.55, -25.3], zoom: 10, attributionControl: true });
        map.addControl(new mapboxgl.NavigationControl({ showCompass: false }), 'top-right');
        map.on('click', closePop);
        map.on('error', function (event) {
            if (event && event.error && (event.error.status === 401 || event.error.status === 403)) showNoMap('Mapbox rechazó el token configurado. Avisale al administrador.');
        });
        return load(true).then(function () { return locate(true); }).catch(function () {
            summaryEl.textContent = 'No se pudo cargar la ruta';
            summaryEl.classList.remove('rp-hide');
        });
    }

    init();
})();
