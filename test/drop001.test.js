'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const ejs = require('ejs');
const drop = require('../lib/drop001');

const root = path.join(__dirname, '..');

test('participation code is sequential and unique in shape', () => {
    assert.equal(drop.formatCode(1), 'FERUMI-DROP001-0001');
    assert.equal(drop.formatCode(42), 'FERUMI-DROP001-0042');
    assert.equal(drop.formatCode(10000), 'FERUMI-DROP001-10000');
    assert.equal(drop.normalizeCode(' ferumi-drop001-7 '), 'FERUMI-DROP001-0007');
    assert.equal(drop.normalizeCode('12'), 'FERUMI-DROP001-0012');
});

test('name and phone validation', () => {
    assert.equal(drop.normalizeName('  Lara   Benitez ').value, 'Lara Benitez');
    assert.equal(drop.normalizeName('María José').value, 'María José');
    assert.ok(drop.normalizeName('Ana').error);
    assert.ok(drop.normalizeName('Ana P').error);
    assert.ok(drop.normalizeName('http://no').error);

    const local = drop.normalizePhone('0991 555 666');
    const intl = drop.normalizePhone('+595 991 555666');
    assert.equal(local.phoneKey, intl.phoneKey);
    assert.equal(local.phoneKey, '595991555666');
    assert.ok(drop.normalizePhone('11111111').error);
    assert.ok(drop.normalizePhone('123').error);
    assert.ok(drop.normalizePhone('no-es-un-numero').error);
});

test('links are classified, canonicalized and deduped', () => {
    const tiktok = drop.classifyUrl('https://www.tiktok.com/@lara/video/1234567890123?utm_source=ig&fbclid=abc');
    assert.equal(tiktok.platform, 'tiktok');
    assert.equal(tiktok.url, 'https://tiktok.com/@lara/video/1234567890123');
    assert.equal(drop.classifyUrl('https://vm.tiktok.com/ZMabc123/').platform, 'tiktok');
    assert.equal(drop.classifyUrl('https://www.instagram.com/reel/AbCdEfGhIjK/').platform, 'instagram');
    assert.equal(drop.classifyUrl('https://youtu.be/abcdefghijk').platform, 'youtube');
    assert.equal(drop.classifyUrl('https://www.youtube.com/watch?v=abcdefghijk').platform, 'youtube');
    assert.equal(drop.classifyUrl('https://www.facebook.com/reel/1234567890').platform, 'facebook');
    assert.equal(drop.classifyUrl('https://fb.watch/abc123XYZ/').platform, 'facebook');
    assert.equal(drop.classifyUrl('https://vimeo.com/123456789').platform, 'other');

    assert.ok(drop.classifyUrl('https://www.instagram.com/ferumishop').error);
    assert.ok(drop.classifyUrl('https://www.tiktok.com/@lara').error);
    assert.ok(drop.classifyUrl('javascript:alert(1)').error);
    assert.ok(drop.classifyUrl('http://127.0.0.1/video/1').error);
    assert.ok(drop.classifyUrl('http://localhost/video/1').error);

    const again = drop.classifyUrl('https://tiktok.com/@lara/video/1234567890123/');
    const packed = drop.collectLinks({
        enlaces: [
            'https://www.tiktok.com/@lara/video/1234567890123?utm_source=x',
            again.url,
            '   '
        ]
    });
    assert.equal(packed.links.length, 1);
    assert.equal(packed.links[0].url, tiktok.url);
    assert.ok(drop.collectLinks({ enlaces: ['', '   '] }).error);
});

test('form token rejects replays that are too fast or altered', () => {
    const fresh = drop.issueForm(Date.now());
    assert.ok(drop.readForm(fresh, Date.now()).error);
    const ready = drop.issueForm(Date.now() - 4000);
    const parsed = drop.readForm(ready, Date.now());
    assert.ok(parsed.formKey);
    assert.ok(drop.readForm(`${ready}x`, Date.now()).error);
    assert.ok(drop.readForm(drop.issueForm(Date.now() - 7 * 60 * 60 * 1000), Date.now()).error);
});

test('public projection never includes the phone or the claim secret', () => {
    const entry = {
        name: 'Lara Benitez',
        code: 'FERUMI-DROP001-0001',
        phone: '0991555666',
        phoneKey: '595991555666',
        claimHash: 'secret-hash',
        claimEnc: 'secret-enc'
    };
    const videos = [
        { url: 'https://tiktok.com/@lara/video/1234567890123', platform: 'tiktok' },
        { url: 'https://tiktok.com/@lara/video/9876543210987', platform: 'tiktok' }
    ];
    const pub = drop.presentPublic(entry, videos);
    assert.deepEqual(Object.keys(pub).sort(), ['code', 'name', 'videos']);
    assert.equal(pub.videos[0].label, 'TikTok');
    assert.equal(pub.videos[1].label, 'TikTok 2');
    assert.equal(JSON.stringify(pub).includes('0991555666'), false);
    assert.equal(JSON.stringify(pub).includes('secret'), false);
    const ticket = drop.presentTicket(entry, videos, 'AB12CD34EF');
    assert.equal(ticket.claim, 'AB12CD34EF');
    assert.equal(Object.hasOwn(ticket, 'phone'), false);
});

test('csv cells stay inside the spreadsheet', () => {
    assert.equal(drop.csvCell('hola, "vos"'), '"hola, ""vos"""');
    const formula = drop.csvCell('=HYPERLINK("http://evil")');
    assert.match(formula, /^"'=/);
    assert.doesNotMatch(formula, /^=/);
});

test('public page renders the contest without private data or invented participants', async () => {
    const html = await ejs.renderFile(path.join(root, 'views/public/drop001.html'), {
        path: '/participardrop-001',
        query: {},
        pageTitle: 'DROP 001',
        seoDescription: 'Participá del DROP 001 de FERUMI.',
        formToken: 'token',
        formError: '',
        ticket: {
            name: 'Lara Benitez',
            code: 'FERUMI-DROP001-0001',
            claim: 'AB12CD34EF',
            phone: '0991555666',
            videos: [{ url: 'https://tiktok.com/@lara/video/1234567890123', platform: 'tiktok', label: 'TikTok' }]
        },
        prizes: drop.PRIZES.map((prize) => ({ ...prize, imageUrl: '' })),
        board: {
            page: 1,
            pages: 1,
            total: 1,
            participants: [{
                name: 'Lara Benitez',
                code: 'FERUMI-DROP001-0001',
                phone: '0991555666',
                videos: [{ url: 'https://instagram.com/reel/AbCdEfGhIjK', platform: 'instagram', label: 'Instagram' }]
            }]
        },
        siteConfig: {
            logoUrl: '',
            whatsappNumber: '595987301591',
            storeAddress: 'Ferumishop',
            instagramUrl: 'https://instagram.com/ferumishop',
            tiktokUrl: 'https://tiktok.com/@ferumishop',
            facebookUrl: '',
            aboutUsText: ''
        },
        brand: {
            whatsapp: '595987301591',
            instagram: 'https://instagram.com/ferumishop',
            tiktok: 'https://tiktok.com/@ferumishop',
            facebook: ''
        },
        formatPrice: (value) => String(value || 0),
        baseUrl: 'https://www.ferumi.shop'
    });

    assert.match(html, /FERUMI/);
    assert.match(html, /DROP 001/);
    assert.match(html, /Todo gran comienzo tiene una primera historia/);
    assert.match(html, /Queremos celebrar este comienzo con vos/);
    assert.match(html, /Gracias por ser parte del DROP 001/);
    assert.match(html, /Tu cajita tiene una historia/);
    assert.match(html, /#FerumiDrop001/);
    assert.match(html, /Participar ahora/);
    assert.match(html, /Cinco premios/);
    assert.match(html, /Video más viral/);
    assert.match(html, /Una caja completa del DROP 001/);
    assert.match(html, /Video más creativo/);
    assert.match(html, /pegamento \+ pinza/);
    assert.match(html, /Sorteo entre participantes/);
    assert.match(html, /Una bandeja de pestañas FERUMI/);
    assert.match(html, /Mejor presentación/);
    assert.match(html, /Participación destacada/);
    assert.match(html, /Una mini pestaña FERUMI/);
    assert.match(html, /Confirmo que soy compradora del DROP 001 de FERUMI/);
    assert.match(html, /Enviar mi participación/);
    assert.match(html, /\+ Agregar otro video/);
    assert.match(html, /Ellas ya son parte de nuestra historia/);
    assert.match(html, /Conocé a las clientas que ya compartieron su experiencia con FERUMI/);
    assert.match(html, /Paraguaya como vos/);
    assert.match(html, /action="\/participardrop-001\/registro"/);
    assert.match(html, /src="\/img\/ferumi-logo.png"/);
    assert.doesNotMatch(html, /0991555666/);
    assert.doesNotMatch(html, /595991555666/);
    assert.match(html, /AB12CD34EF/);
    assert.match(html, /href="https:\/\/instagram.com\/reel\/AbCdEfGhIjK"/);
});

test('empty public page does not invent participants', async () => {
    const html = await ejs.renderFile(path.join(root, 'views/public/drop001.html'), {
        path: '/participardrop-001',
        query: {},
        pageTitle: 'DROP 001',
        formToken: 'token',
        formError: '',
        ticket: null,
        prizes: drop.PRIZES.map((prize) => ({ ...prize, imageUrl: '' })),
        board: { page: 1, pages: 0, total: 0, participants: [] },
        siteConfig: {
            logoUrl: '',
            whatsappNumber: '595987301591',
            storeAddress: 'Ferumishop',
            instagramUrl: '',
            tiktokUrl: '',
            facebookUrl: '',
            aboutUsText: ''
        },
        formatPrice: (value) => String(value || 0)
    });
    assert.match(html, /Cuando se registren las primeras compradoras/);
    assert.doesNotMatch(html, /class="drop-card"/);
    assert.doesNotMatch(html, /0991555666/);
});

test('the route is mounted and the admin link points at the protected panel', () => {
    const server = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
    const sidebar = fs.readFileSync(path.join(root, 'views/admin/partials/sidebar.html'), 'utf8');
    assert.match(server, /require\('\.\/routes\/drop001'\)\(app, \{ requireAdmin, upload \}\)/);
    assert.match(sidebar, /href="\/admin\/drop-001"/);
});
