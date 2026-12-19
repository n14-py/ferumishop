'use strict';

const crypto = require('crypto');

const COOKIE_NAME = 'fd_session';
const SESSION_MS = 14 * 24 * 60 * 60 * 1000;

function secret() {
    const base = process.env.SESSION_SECRET || '';
    if (!base) throw new Error('SESSION_SECRET no está configurado.');
    return crypto.createHash('sha256').update(`ferumi-delivery-driver:${base}`).digest();
}

function sign(payload) {
    return crypto.createHmac('sha256', secret()).update(payload).digest('base64url');
}

function createToken(driver, now = Date.now()) {
    const body = Buffer.from(JSON.stringify({
        d: String(driver._id),
        v: driver.sessionVersion || 1,
        e: now + SESSION_MS
    })).toString('base64url');
    return `${body}.${sign(body)}`;
}

function parseToken(token, now = Date.now()) {
    if (typeof token !== 'string' || token.length > 400) return null;
    const [body, mac, extra] = token.split('.');
    if (!body || !mac || extra !== undefined) return null;
    const expected = sign(body);
    const a = Buffer.from(mac);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    try {
        const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
        if (!data || typeof data.d !== 'string' || !Number.isFinite(data.e) || data.e < now) return null;
        return { driverId: data.d, version: data.v };
    } catch {
        return null;
    }
}

function readCookie(req, name = COOKIE_NAME) {
    const header = String(req.headers?.cookie || '');
    for (const part of header.split(';')) {
        const index = part.indexOf('=');
        if (index < 0) continue;
        if (part.slice(0, index).trim() === name) {
            try {
                return decodeURIComponent(part.slice(index + 1).trim());
            } catch {
                return '';
            }
        }
    }
    return '';
}

function cookieOptions() {
    return {
        httpOnly: true,
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production',
        path: '/',
        maxAge: SESSION_MS
    };
}

function setSession(res, driver) {
    res.cookie(COOKIE_NAME, createToken(driver), cookieOptions());
}

function clearSession(res) {
    res.clearCookie(COOKIE_NAME, { ...cookieOptions(), maxAge: undefined });
}

module.exports = { COOKIE_NAME, createToken, parseToken, readCookie, setSession, clearSession };
