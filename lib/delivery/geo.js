'use strict';

const PARAGUAY_BOUNDS = { minLat: -27.7, maxLat: -19.2, minLng: -62.7, maxLng: -54.2 };

function inParaguay(lat, lng) {
    return lat >= PARAGUAY_BOUNDS.minLat && lat <= PARAGUAY_BOUNDS.maxLat
        && lng >= PARAGUAY_BOUNDS.minLng && lng <= PARAGUAY_BOUNDS.maxLng;
}

function candidate(latText, lngText) {
    const lat = Number(String(latText).replace(',', '.'));
    const lng = Number(String(lngText).replace(',', '.'));
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) return null;
    if (Math.abs(lat) > 90 || Math.abs(lng) > 180) return null;
    if (!inParaguay(lat, lng)) return null;
    return { lat, lng };
}

const NUM = '(-?\\d{1,3}(?:\\.\\d+)?)';
const PATTERNS = [
    new RegExp(`^\\s*${NUM}\\s*[,;\\s]\\s*${NUM}\\s*$`),
    new RegExp(`@${NUM},${NUM}`),
    new RegExp(`!3d${NUM}!4d${NUM}`),
    new RegExp(`[?&](?:q|ll|query|destination|center|daddr)=${NUM}(?:,|%2C|\\+)${NUM}`, 'i')
];

function parseLocation(raw) {
    const text = String(raw || '').trim();
    if (!text || text.length > 600) return null;
    let decoded = text;
    try { decoded = decodeURIComponent(text); } catch { /* usar el texto crudo */ }
    for (const pattern of PATTERNS) {
        const match = decoded.match(pattern);
        if (match) {
            const point = candidate(match[1], match[2]);
            if (point) return point;
        }
    }
    return null;
}

function mapsUrl(coords) {
    if (!coords || coords.lat == null || coords.lng == null) return '';
    return `https://www.google.com/maps?q=${coords.lat},${coords.lng}`;
}

module.exports = { parseLocation, inParaguay, mapsUrl };
