'use strict';

const API = 'https://api.mapbox.com';
const OPTIMIZATION_MAX_COORDS = 12;
const TOKEN_VARS = ['MAPBOX_ACCESS_TOKEN', 'MAPBOX_PUBLIC_TOKEN', 'MAPBOX_TOKEN'];
const CACHE_MS = 45 * 1000;
const TIMEOUT_MS = 9000;

function readToken(env = process.env) {
    for (const name of TOKEN_VARS) {
        const value = String(env[name] || '').trim();
        if (value) return value;
    }
    return '';
}

function publicToken(env = process.env) {
    const token = readToken(env);
    return token.startsWith('pk.') ? token : '';
}

function haversineKm(a, b) {
    const rad = (d) => (d * Math.PI) / 180;
    const dLat = rad(b.lat - a.lat);
    const dLng = rad(b.lng - a.lng);
    const h = Math.sin(dLat / 2) ** 2 + Math.cos(rad(a.lat)) * Math.cos(rad(b.lat)) * Math.sin(dLng / 2) ** 2;
    return 6371 * 2 * Math.asin(Math.min(1, Math.sqrt(h)));
}

function pathLength(points) {
    let total = 0;
    for (let i = 0; i < points.length - 1; i += 1) total += haversineKm(points[i], points[i + 1]);
    return total;
}

function localOrder(start, stops, end) {
    const remaining = stops.slice();
    const order = [];
    let current = start;
    while (remaining.length) {
        let best = 0;
        for (let i = 1; i < remaining.length; i += 1) {
            if (haversineKm(current, remaining[i]) < haversineKm(current, remaining[best])) best = i;
        }
        const [next] = remaining.splice(best, 1);
        order.push(next);
        current = next;
    }
    let improved = true;
    let guard = 0;
    while (improved && guard < 50) {
        improved = false;
        guard += 1;
        for (let i = 0; i < order.length - 1; i += 1) {
            for (let j = i + 1; j < order.length; j += 1) {
                const candidate = order.slice(0, i).concat(order.slice(i, j + 1).reverse(), order.slice(j + 1));
                if (pathLength([start, ...candidate, end]) + 1e-9 < pathLength([start, ...order, end])) {
                    order.splice(0, order.length, ...candidate);
                    improved = true;
                }
            }
        }
    }
    return order;
}

function createRouteService({ fetchImpl, env = process.env } = {}) {
    const cache = new Map();

    function doFetch() {
        const impl = fetchImpl || globalThis.fetch;
        if (typeof impl !== 'function') throw new Error('fetch no disponible');
        return impl;
    }

    async function getJson(url) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
        try {
            const res = await doFetch()(url, { signal: controller.signal, headers: { accept: 'application/json' } });
            const data = await res.json().catch(() => null);
            if (!res.ok) {
                const error = new Error((data && data.message) || `Mapbox respondió ${res.status}`);
                error.status = res.status;
                throw error;
            }
            return data;
        } finally {
            clearTimeout(timer);
        }
    }

    function remember(key, value) {
        cache.set(key, { value, at: Date.now() });
        if (cache.size > 200) {
            const now = Date.now();
            for (const [k, v] of cache) if (now - v.at > CACHE_MS) cache.delete(k);
        }
        return value;
    }

    function recall(key) {
        const hit = cache.get(key);
        return hit && Date.now() - hit.at < CACHE_MS ? hit.value : null;
    }

    function coordString(points) {
        return points.map((p) => `${p.lng.toFixed(6)},${p.lat.toFixed(6)}`).join(';');
    }

    async function optimize(token, start, stops, end, roundtrip) {
        const points = roundtrip ? [start, ...stops] : [start, ...stops, end];
        const params = new URLSearchParams({
            access_token: token,
            geometries: 'geojson',
            overview: 'full',
            steps: 'false',
            source: 'first',
            roundtrip: roundtrip ? 'true' : 'false'
        });
        if (!roundtrip) params.set('destination', 'last');
        let lastError = null;
        for (const profile of ['driving-traffic', 'driving']) {
            try {
                const data = await getJson(`${API}/optimized-trips/v1/mapbox/${profile}/${coordString(points)}?${params}`);
                if (data.code !== 'Ok' || !data.trips || !data.trips[0] || !Array.isArray(data.waypoints)) throw new Error(data.message || data.code || 'Respuesta inválida');
                return { data, profile, points };
            } catch (err) {
                lastError = err;
                if (err.status === 401 || err.status === 403) break;
            }
        }
        throw lastError || new Error('No se pudo optimizar la ruta');
    }

    /**
     * Calcula el orden recomendado de visitas. start/end son { lat, lng }.
     * stops es una lista de { id, lat, lng }. Si el recorrido empieza en el local,
     * es un circuito cerrado (local -> clientes -> local).
     */
    async function plan({ start, end, stops }) {
        const roundtrip = Math.abs(start.lat - end.lat) < 1e-6 && Math.abs(start.lng - end.lng) < 1e-6;
        if (!stops.length) {
            return { provider: 'none', estimated: false, order: [], legs: [], geometry: null, distanceM: 0, durationS: 0, profile: null };
        }
        const token = readToken(env);
        const needed = stops.length + (roundtrip ? 1 : 2);
        const cacheKey = `${coordString([start, ...stops, end])}|${roundtrip}`;
        const cached = recall(cacheKey);
        if (cached) return cached;

        let note = '';
        if (!token) {
            note = 'Mapbox no está configurado (MAPBOX_ACCESS_TOKEN). El orden se calcula por distancia en línea recta.';
        } else if (needed > OPTIMIZATION_MAX_COORDS) {
            note = `Mapbox optimiza hasta ${OPTIMIZATION_MAX_COORDS} puntos por recorrido. El orden se calcula por distancia en línea recta.`;
        } else {
            try {
                const { data, profile, points } = await optimize(token, start, stops, end, roundtrip);
                const trip = data.trips[0];
                const indexed = data.waypoints.map((w, i) => ({ i, pos: w.waypoint_index }));
                const sorted = indexed.slice().sort((a, b) => a.pos - b.pos).map((w) => w.i);
                const stopIndexes = sorted.filter((i) => i !== 0 && (roundtrip || i !== points.length - 1));
                const order = stopIndexes.map((i) => stops[i - 1].id);
                const legs = (trip.legs || []).map((leg, k) => ({
                    fromId: k === 0 ? null : order[k - 1],
                    toId: k < order.length ? order[k] : null,
                    distanceM: Math.round(leg.distance || 0),
                    durationS: Math.round(leg.duration || 0)
                }));
                return remember(cacheKey, {
                    provider: 'mapbox',
                    estimated: false,
                    profile,
                    order,
                    legs,
                    geometry: trip.geometry || null,
                    distanceM: Math.round(trip.distance || 0),
                    durationS: Math.round(trip.duration || 0),
                    note: profile === 'driving' ? 'Sin datos de tráfico disponibles para esta zona: tiempos sin tráfico.' : ''
                });
            } catch (err) {
                console.error('[delivery] Mapbox Optimization', err.message);
                note = 'No se pudo consultar Mapbox en este momento. El orden se calcula por distancia en línea recta.';
            }
        }

        const ordered = localOrder(start, stops, end);
        const chain = [start, ...ordered, end];
        const legs = [];
        for (let i = 0; i < chain.length - 1; i += 1) {
            legs.push({
                fromId: i === 0 ? null : ordered[i - 1].id,
                toId: i < ordered.length ? ordered[i].id : null,
                distanceM: Math.round(haversineKm(chain[i], chain[i + 1]) * 1000),
                durationS: null
            });
        }
        return remember(cacheKey, {
            provider: 'local',
            estimated: true,
            profile: null,
            order: ordered.map((s) => s.id),
            legs,
            geometry: null,
            distanceM: legs.reduce((sum, l) => sum + l.distanceM, 0),
            durationS: null,
            note
        });
    }

    /** Tramo real desde la posición actual hasta el siguiente cliente, con tráfico cuando hay cobertura. */
    async function leg({ from, to }) {
        const token = readToken(env);
        if (!token) return { ok: false, message: 'Mapbox no está configurado.' };
        const cacheKey = `leg|${coordString([from, to])}`;
        const cached = recall(cacheKey);
        if (cached) return cached;
        let lastError = null;
        for (const profile of ['driving-traffic', 'driving']) {
            try {
                const params = new URLSearchParams({ access_token: token, geometries: 'geojson', overview: 'full', steps: 'false' });
                const data = await getJson(`${API}/directions/v5/mapbox/${profile}/${coordString([from, to])}?${params}`);
                const route = data.routes && data.routes[0];
                if (!route) throw new Error(data.message || data.code || 'Sin ruta');
                return remember(cacheKey, {
                    ok: true,
                    profile,
                    distanceM: Math.round(route.distance || 0),
                    durationS: Math.round(route.duration || 0),
                    geometry: route.geometry || null
                });
            } catch (err) {
                lastError = err;
                if (err.status === 401 || err.status === 403) break;
            }
        }
        console.error('[delivery] Mapbox Directions', lastError && lastError.message);
        return { ok: false, message: 'No se pudo calcular el tramo en este momento.' };
    }

    return { plan, leg, tokenConfigured: () => !!readToken(env), publicToken: () => publicToken(env) };
}

module.exports = { createRouteService, haversineKm, localOrder, publicToken, readToken, OPTIMIZATION_MAX_COORDS };
