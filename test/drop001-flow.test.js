'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const ejs = require('ejs');
const mongoose = require('mongoose');
const { MongoMemoryServer } = require('mongodb-memory-server');
const drop = require('../lib/drop001');
const registerDrop = require('../routes/drop001');

const PHONE = '0991555666';
const TIKTOK = 'https://www.tiktok.com/@lara/video/1234567890123';
const INSTAGRAM = 'https://www.instagram.com/reel/AbCdEfGhIjK/';
const YOUTUBE = 'https://youtu.be/abcdefghijk';
const FACEBOOK = 'https://www.facebook.com/reel/9988776655';

function createApp() {
    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: true }));
    app.use(cookieParser());
    app.use(session({ secret: 'drop001-test', resave: false, saveUninitialized: false }));
    app.use((req, res, next) => {
        res.locals.siteConfig = {
            logoUrl: '',
            whatsappNumber: '595987301591',
            storeAddress: 'Ferumishop',
            instagramUrl: 'https://instagram.com/ferumishop',
            tiktokUrl: 'https://tiktok.com/@ferumishop',
            facebookUrl: '',
            aboutUsText: ''
        };
        res.locals.brand = {
            whatsapp: '595987301591',
            instagram: 'https://instagram.com/ferumishop',
            tiktok: 'https://tiktok.com/@ferumishop',
            facebook: ''
        };
        res.locals.path = req.path;
        res.locals.query = req.query;
        res.locals.formatPrice = (value) => String(value || 0);
        res.locals.baseUrl = 'http://127.0.0.1';
        next();
    });
    app.set('views', path.join(__dirname, '..', 'views'));
    app.set('view engine', 'html');
    app.engine('html', ejs.renderFile);
    app.post('/__test/admin', (req, res) => {
        req.session.isAdmin = true;
        res.json({ ok: true });
    });
    registerDrop(app, {
        requireAdmin(req, res, next) {
            if (req.session && req.session.isAdmin) return next();
            return res.redirect('/admin/login');
        },
        upload: { single: () => (req, res, next) => next() }
    });
    return app;
}

function client(base) {
    const jar = new Map();
    function store(response) {
        const cookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
        cookies.forEach((line) => {
            const pair = line.split(';')[0];
            const eq = pair.indexOf('=');
            if (eq > 0) jar.set(pair.slice(0, eq), pair.slice(eq + 1));
        });
    }
    async function send(method, pathname, { json, form, origin } = {}) {
        const headers = {};
        if (origin !== null) headers.origin = origin || base;
        if (jar.size) headers.cookie = [...jar].map(([key, value]) => `${key}=${value}`).join('; ');
        let body;
        if (json) {
            headers['content-type'] = 'application/json';
            headers.accept = 'application/json';
            body = JSON.stringify(json);
        } else if (form) {
            headers['content-type'] = 'application/x-www-form-urlencoded';
            body = new URLSearchParams(form);
        }
        const response = await fetch(base + pathname, { method, headers, body, redirect: 'manual' });
        store(response);
        const type = response.headers.get('content-type') || '';
        const parsed = type.includes('application/json') ? await response.json() : await response.text();
        return { status: response.status, headers: response.headers, body: parsed };
    }
    return { send };
}

function privateKeys(value, found = []) {
    if (!value || typeof value !== 'object') return found;
    Object.entries(value).forEach(([key, item]) => {
        if (['phone', 'telefono', 'phoneKey', 'claim', 'claimHash', 'claimEnc', 'formKey', 'ipHash'].includes(key)) found.push(key);
        privateKeys(item, found);
    });
    return found;
}

test('DROP 001 registration, privacy and admin', { timeout: 180000 }, async (t) => {
    const mongod = await MongoMemoryServer.create();
    const baseUrl = mongod.getUri();
    await mongoose.connect(baseUrl);
    const server = createApp().listen(0);
    const base = `http://127.0.0.1:${server.address().port}`;
    const api = client(base);
    const anon = client(base);
    t.after(async () => {
        await new Promise((resolve) => server.close(resolve));
        await mongoose.disconnect();
        await mongod.stop();
    });

    const blocked = await fetch(`${base}/participardrop-001/registro`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json', origin: 'https://evil.example' },
        body: JSON.stringify({ nombre: 'Lara Benitez', telefono: PHONE, acepto: '1', enlaces: [TIKTOK] })
    });
    assert.equal(blocked.status, 403);
    const bare = await fetch(`${base}/participardrop-001/registro`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: '{}'
    });
    assert.equal(bare.status, 403);
    assert.equal(await drop.Entry.countDocuments(), 0);

    const tooFast = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Lara Benitez',
            telefono: PHONE,
            acepto: '1',
            formToken: drop.issueForm(Date.now()),
            enlaces: [TIKTOK]
        }
    });
    assert.equal(tooFast.status, 400);
    assert.match(tooFast.body.message, /Esperá un segundo/);

    const missingTerms = await api.send('POST', '/participardrop-001/registro', {
        form: {
            nombre: 'Lara Benitez',
            telefono: '0981000111',
            formToken: drop.issueForm(Date.now() - 4000),
            enlaces: YOUTUBE
        }
    });
    assert.equal(missingTerms.status, 302);
    assert.match(missingTerms.headers.get('location'), /#participar$/);
    const withError = await api.send('GET', '/participardrop-001');
    assert.match(withError.body, /Tenés que confirmar/);
    const errorOnce = await api.send('GET', '/participardrop-001');
    assert.doesNotMatch(errorOnce.body, /Tenés que confirmar/);
    assert.equal(await drop.Entry.countDocuments(), 0);

    const honeypot = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Lara Benitez',
            telefono: PHONE,
            acepto: '1',
            company_website: 'https://spam.example',
            formToken: drop.issueForm(Date.now() - 4000),
            enlaces: [TIKTOK]
        }
    });
    assert.equal(honeypot.status, 400);
    assert.equal(await drop.Entry.countDocuments(), 0);

    const token = drop.issueForm(Date.now() - 5000);
    const created = await api.send('POST', '/participardrop-001/registro', {
        form: {
            nombre: 'Lara Benitez',
            telefono: PHONE,
            acepto: '1',
            formToken: token,
            enlaces: TIKTOK
        }
    });
    assert.equal(created.status, 302);
    assert.match(created.headers.get('location'), /#drop-ticket$/);
    assert.equal(created.headers.get('cache-control'), 'private, no-store');

    const ticketPage = await api.send('GET', '/participardrop-001');
    assert.equal(ticketPage.status, 200);
    assert.match(ticketPage.body, /Lara Benitez/);
    assert.match(ticketPage.body, /FERUMI-DROP001-0001/);
    assert.match(ticketPage.body, /target="_blank"/);
    assert.match(ticketPage.body, /rel="noopener noreferrer"/);
    assert.doesNotMatch(ticketPage.body, new RegExp(PHONE));
    assert.doesNotMatch(ticketPage.body, /595991555666/);
    const claim = ticketPage.body.match(/id="ticket-claim">([^<]+)/)[1].trim();
    assert.ok(claim.length >= 8);

    const replay = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Otra Persona Distinta',
            telefono: '0981222333',
            acepto: '1',
            formToken: token,
            enlaces: [INSTAGRAM]
        }
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.body.ticket.code, 'FERUMI-DROP001-0001');
    assert.equal(replay.body.replay, true);
    assert.equal(await drop.Entry.countDocuments(), 1);
    assert.equal(await drop.Video.countDocuments(), 1);

    const duplicatePhone = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Lara Benitez',
            telefono: '+595 991 555666',
            acepto: '1',
            formToken: drop.issueForm(Date.now() - 4000),
            enlaces: [INSTAGRAM]
        }
    });
    assert.equal(duplicatePhone.status, 409);
    assert.match(duplicatePhone.body.message, /No se genera otro ticket/);
    assert.equal(await drop.Entry.countDocuments(), 1);

    const badLink = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Sofia Acosta',
            telefono: '0981777888',
            acepto: '1',
            formToken: drop.issueForm(Date.now() - 4000),
            enlaces: ['https://www.instagram.com/ferumishop']
        }
    });
    assert.equal(badLink.status, 400);
    assert.equal(await drop.Entry.countDocuments(), 1);

    const added = await api.send('POST', '/participardrop-001/videos', {
        json: { codigo: '0001', clave: claim, enlaces: [INSTAGRAM, TIKTOK] }
    });
    assert.equal(added.status, 200);
    assert.equal(added.body.ticket.code, 'FERUMI-DROP001-0001');
    assert.equal(added.body.added, 1);
    assert.equal(added.body.ticket.videos.length, 2);
    assert.equal(await drop.Entry.countDocuments(), 1);

    const wrongClaim = await api.send('POST', '/participardrop-001/videos', {
        json: { codigo: 'FERUMI-DROP001-0001', clave: 'ZZZZZZZZZZ', enlaces: ['https://vimeo.com/123456789'] }
    });
    assert.equal(wrongClaim.status, 403);
    assert.equal(await drop.Video.countDocuments({ url: /vimeo/ }), 0);

    const fromCookie = await api.send('POST', '/participardrop-001/videos', {
        json: { enlaces: [YOUTUBE, FACEBOOK] }
    });
    assert.equal(fromCookie.status, 200);
    assert.equal(fromCookie.body.ticket.videos.length, 4);
    assert.equal(Object.hasOwn(fromCookie.body.ticket, 'phone'), false);

    const board = await anon.send('GET', '/participardrop-001/participantes');
    assert.equal(board.status, 200);
    assert.equal(board.body.total, 1);
    assert.equal(board.body.participants[0].name, 'Lara Benitez');
    assert.equal(board.body.participants[0].code, 'FERUMI-DROP001-0001');
    assert.equal(board.body.participants[0].videos.length, 4);
    assert.deepEqual(privateKeys(board.body), []);
    assert.equal(JSON.stringify(board.body).includes(PHONE), false);
    assert.equal(JSON.stringify(board.body).includes(claim), false);

    const publicPage = await anon.send('GET', '/participardrop-001');
    assert.match(publicPage.body, /Lara Benitez/);
    assert.match(publicPage.body, /FERUMI-DROP001-0001/);
    assert.doesNotMatch(publicPage.body, new RegExp(PHONE));
    assert.doesNotMatch(publicPage.body, new RegExp(claim));
    assert.match(publicPage.headers.get('cache-control'), /no-store/);

    const locked = await anon.send('GET', '/admin/drop-001');
    assert.equal(locked.status, 302);
    assert.equal(locked.headers.get('location'), '/admin/login');
    assert.doesNotMatch(String(locked.body), new RegExp(PHONE));
    const lockedCsv = await anon.send('GET', '/admin/drop-001/export.csv');
    assert.equal(lockedCsv.status, 302);

    await api.send('POST', '/__test/admin');
    const admin = await api.send('GET', '/admin/drop-001?q=991555666');
    assert.equal(admin.status, 200);
    assert.match(admin.body, /Lara Benitez/);
    assert.match(admin.body, new RegExp(PHONE));
    assert.match(admin.body, /FERUMI-DROP001-0001/);
    assert.doesNotMatch(admin.body, new RegExp(claim));
    const byVideo = await api.send('GET', '/admin/drop-001?plataforma=youtube');
    assert.match(byVideo.body, /Lara Benitez/);
    const csv = await api.send('GET', '/admin/drop-001/export.csv');
    assert.match(String(csv.headers.get('content-type')), /text\/csv/);
    assert.match(csv.body, /0991555666/);
    assert.match(csv.body, /tiktok.com\/@lara\/video\/1234567890123/);
    assert.doesNotMatch(csv.body, new RegExp(claim));

    const prize = await api.send('POST', '/admin/drop-001/premios/1', {
        form: { imagenUrl: 'https://cdn.example.com/caja-drop.jpg' }
    });
    assert.equal(prize.status, 302);
    const withPhoto = await anon.send('GET', '/participardrop-001');
    assert.match(withPhoto.body, /https:\/\/cdn\.example\.com\/caja-drop\.jpg/);
    await api.send('POST', '/admin/drop-001/premios/1', { form: { quitar: '1' } });
    const withoutPhoto = await anon.send('GET', '/participardrop-001');
    assert.doesNotMatch(withoutPhoto.body, /cdn\.example\.com\/caja-drop\.jpg/);

    const second = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Sofia Acosta',
            telefono: '0981777888',
            acepto: '1',
            formToken: drop.issueForm(Date.now() - 4000),
            enlaces: ['https://www.tiktok.com/@sofia/video/5556667778889', 'https://vimeo.com/555666777']
        }
    });
    assert.equal(second.status, 201);
    assert.equal(second.body.ticket.code, 'FERUMI-DROP001-0002');
    assert.equal(second.body.ticket.videos.length, 2);
    const paged = await anon.send('GET', '/participardrop-001/participantes?limit=1');
    assert.equal(paged.body.participants.length, 1);
    assert.equal(paged.body.total, 2);
    assert.equal(paged.body.pages, 2);
    const pageTwo = await anon.send('GET', '/participardrop-001/participantes?page=2&limit=1');
    assert.equal(pageTwo.body.participants.length, 1);
    assert.notEqual(pageTwo.body.participants[0].code, paged.body.participants[0].code);

    const lara = await drop.Entry.findOne({ code: 'FERUMI-DROP001-0001' }).select('_id');
    const removed = await api.send('POST', `/admin/drop-001/${lara._id}/eliminar`);
    assert.equal(removed.status, 302);
    const afterDelete = await anon.send('GET', '/participardrop-001/participantes');
    assert.equal(afterDelete.body.participants.some((person) => person.code === 'FERUMI-DROP001-0001'), false);
    assert.equal(JSON.stringify(afterDelete.body).includes(PHONE), false);
    assert.equal(await drop.Video.countDocuments({ entry: lara._id }), 0);

    const sofia = await drop.Entry.findOne({ code: 'FERUMI-DROP001-0002' }).select('_id');
    const rotated = await api.send('POST', `/admin/drop-001/${sofia._id}/clave`);
    assert.equal(rotated.status, 302);
    const shownClaim = await api.send('GET', '/admin/drop-001');
    const newClaim = shownClaim.body.match(/id="issued-claim"[^>]*>([^<]+)/)[1].trim();
    assert.notEqual(newClaim, second.body.ticket.claim);
    const oldKey = await api.send('POST', '/participardrop-001/videos', {
        json: { codigo: 'FERUMI-DROP001-0002', clave: second.body.ticket.claim, enlaces: ['https://vimeo.com/333444555'] }
    });
    assert.equal(oldKey.status, 403);
    const newKey = await anon.send('POST', '/participardrop-001/videos', {
        json: { codigo: 'FERUMI-DROP001-0002', clave: newClaim, enlaces: ['https://vimeo.com/333444555'] }
    });
    assert.equal(newKey.status, 200);
    assert.equal(newKey.body.ticket.code, 'FERUMI-DROP001-0002');
    assert.equal(await drop.Entry.countDocuments({ code: 'FERUMI-DROP001-0002' }), 1);

    const reregistered = await api.send('POST', '/participardrop-001/registro', {
        json: {
            nombre: 'Lara Benitez',
            telefono: PHONE,
            acepto: '1',
            formToken: drop.issueForm(Date.now() - 4000),
            enlaces: [TIKTOK]
        }
    });
    assert.equal(reregistered.status, 201);
    assert.equal(reregistered.body.ticket.code, 'FERUMI-DROP001-0003');
});
