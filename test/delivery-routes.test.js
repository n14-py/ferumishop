'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const http = require('http');
const express = require('express');
const session = require('express-session');
const ejs = require('ejs');
const mongoose = require('mongoose');
const { MongoMemoryServer } = require('mongodb-memory-server');

const Product = mongoose.model('Product', new mongoose.Schema({
    name: String,
    costPrice: { type: Number, default: 0 },
    price: { type: Number, default: 0 },
    stock: { type: Number, default: 0 },
    hasVariants: { type: Boolean, default: false },
    variants: [{ name: String, stock: Number }]
}));
const Transaction = mongoose.model('Transaction', new mongoose.Schema({
    type: String,
    description: String,
    amount: Number,
    cost: { type: Number, default: 0 },
    reinvestment: { type: Number, default: 0 },
    profitNando: { type: Number, default: 0 },
    profitMayu: { type: Number, default: 0 },
    date: { type: Date, default: Date.now },
    customerName: String,
    customerPhone: String,
    locationCoords: String,
    isPrinted: { type: Boolean, default: false }
}));

const registerDelivery = require('../routes/delivery');

let mongod;
let server;
let base;
let svc;

function roleHeader(role) {
    return role ? { 'x-test-role': role } : {};
}

function request(method, url, { body, headers = {}, role = 'owner', sameOrigin = true } = {}) {
    return new Promise((resolve, reject) => {
        const data = body ? new URLSearchParams(body).toString() : null;
        const req = http.request(base + url, {
            method,
            headers: {
                ...(data ? { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(data) } : {}),
                ...(sameOrigin && method === 'POST' ? { origin: base } : {}),
                ...roleHeader(role),
                ...headers
            }
        }, (res) => {
            let text = '';
            res.on('data', (chunk) => { text += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
        });
        req.on('error', reject);
        if (data) req.write(data);
        req.end();
    });
}

test.before(async () => {
    mongod = await MongoMemoryServer.create();
    await mongoose.connect(mongod.getUri());
    const app = express();
    app.set('views', path.join(__dirname, '..', 'views'));
    app.set('view engine', 'html');
    app.engine('html', ejs.renderFile);
    app.use(express.urlencoded({ extended: true }));
    app.use(session({ secret: 'test', resave: false, saveUninitialized: false }));
    app.use((req, res, next) => {
        const role = req.get('x-test-role');
        if (role) {
            req.user = { _id: new mongoose.Types.ObjectId(), username: `Test ${role}`, role };
            req.isAuthenticated = () => true;
        } else {
            req.isAuthenticated = () => false;
        }
        next();
    });
    const registered = registerDelivery(app, { Product, Transaction });
    svc = registered.svc;
    await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
    for (const model of Object.values(svc.models)) await model.init();
});

test.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await mongoose.disconnect();
    await mongod.stop();
});

async function createViaForm(overrides = {}) {
    const prod = await Product.create({ name: 'Rímel Ferumi', costPrice: 20000, price: 60000, stock: 6 });
    const res = await request('POST', '/admin/delivery/ventas', {
        body: {
            itemsJson: JSON.stringify([{ productId: String(prod._id), quantity: 2, sellPrice: 50000, variantName: '' }]),
            customerName: 'Marta López',
            customerPhone: '0991222333',
            locationCoords: '-25.30,-57.50',
            deliveryCity: 'San Lorenzo',
            deliveryAddress: 'Ruta 2 km 12',
            deliveryFee: '20000',
            deliveryPaymentMode: 'productos_pagados',
            paymentMethod: 'transferencia',
            deliveryNotes: 'Timbre roto',
            deliveryIdempotencyKey: `form-${Date.now()}-${Math.random()}`,
            ...overrides
        }
    });
    return { res, prod };
}

test('el formulario crea el pedido, registra solo lo recibido y no toca el stock', async () => {
    const { res, prod } = await createViaForm();
    assert.equal(res.status, 302);
    assert.match(res.headers.location, /^\/admin\/delivery\/pedidos\/[a-f0-9]{24}$/);
    const order = await mongoose.model('DeliveryOrder').findById(res.headers.location.split('/').pop());
    assert.equal(order.productsAmount, 100000);
    assert.equal(order.deliveryFee, 20000);
    assert.equal(order.productsReceived, 100000);
    assert.equal(order.deliveryReceived, 0);
    assert.equal(order.customerPhone, '595991222333');
    assert.equal((await Product.findById(prod._id)).stock, 6);
    const txs = await Transaction.find({ description: new RegExp(order.number) });
    assert.equal(txs.length, 1);
    assert.equal(txs[0].amount, 100000);
});

test('los POST sin origen propio se rechazan y no crean nada', async () => {
    const before = await mongoose.model('DeliveryOrder').countDocuments();
    const { res } = await createViaForm();
    assert.equal(res.status, 302);
    const prod = await Product.create({ name: 'X', price: 1000, stock: 1 });
    const blocked = await request('POST', '/admin/delivery/ventas', {
        sameOrigin: false,
        body: { itemsJson: JSON.stringify([{ productId: String(prod._id), quantity: 1, sellPrice: 1000 }]), customerName: 'A', customerPhone: '0991222333' }
    });
    assert.equal(blocked.status, 403);
    assert.equal(await mongoose.model('DeliveryOrder').countDocuments(), before + 1);
});

test('permisos: sin sesión redirige, el viewer no puede escribir ni confirmar', async () => {
    const anon = await request('GET', '/admin/delivery', { role: null });
    assert.equal(anon.status, 302);
    assert.equal(anon.headers.location, '/admin/login');
    const viewerRead = await request('GET', '/admin/delivery', { role: 'viewer' });
    assert.equal(viewerRead.status, 200);
    const viewerWrite = await request('POST', '/admin/delivery/ventas', { role: 'viewer', body: {} });
    assert.equal(viewerWrite.status, 403);
    const operatorConfirm = await request('POST', `/admin/delivery/pedidos/${new mongoose.Types.ObjectId()}/confirmar-entrega`, { role: 'operator', body: {} });
    assert.equal(operatorConfirm.status, 403);
    const operatorSettle = await request('POST', `/admin/delivery/liquidaciones/${new mongoose.Types.ObjectId()}/aprobar`, { role: 'operator', body: {} });
    assert.equal(operatorSettle.status, 403);
});

test('el detalle muestra el botón, la confirmación con productos y cantidades, y el estado del stock', async () => {
    const { res } = await createViaForm();
    const detailUrl = res.headers.location;
    const detail = await request('GET', detailUrl);
    assert.equal(detail.status, 200);
    assert.match(detail.text, /Confirmar entrega y descontar stock/);
    assert.match(detail.text, /Rímel Ferumi/);
    assert.match(detail.text, /todavía no se descontó/);
    assert.match(detail.text, /Pendiente de geolocalización|Google Maps/);

    const confirm = await request('POST', `${detailUrl}/confirmar-entrega`, { body: { note: 'Entregado en mano' } });
    assert.equal(confirm.status, 302);
    const after = await request('GET', detailUrl);
    assert.match(after.text, /Stock ya descontado/);
    assert.match(after.text, /Test owner/);
    assert.match(after.text, /administrador/);
    assert.doesNotMatch(after.text, /id="btnOpenConfirm"/);

    const id = detailUrl.split('/').pop();
    const order = await mongoose.model('DeliveryOrder').findById(id);
    const prod = await Product.findById(order.items[0].productId);
    assert.equal(prod.stock, 4);

    const again = await request('POST', `${detailUrl}/confirmar-entrega`, { body: {} });
    assert.equal(again.status, 302);
    assert.equal((await Product.findById(prod._id)).stock, 4);
});

test('sin stock suficiente la confirmación se informa y no descuenta', async () => {
    const { res, prod } = await createViaForm();
    await Product.updateOne({ _id: prod._id }, { $set: { stock: 1 } });
    const detail = await request('GET', res.headers.location);
    assert.match(detail.text, /No hay stock suficiente para confirmar/);
    const confirm = await request('POST', `${res.headers.location}/confirmar-entrega`, { body: {} });
    assert.equal(confirm.status, 302);
    assert.equal((await Product.findById(prod._id)).stock, 1);
    const after = await request('GET', res.headers.location);
    assert.match(after.text, /No hay stock suficiente/);
});

test('el panel, las liquidaciones y la configuración renderizan', async () => {
    for (const url of ['/admin/delivery', '/admin/delivery/liquidaciones', '/admin/delivery/configuracion']) {
        const page = await request('GET', url);
        assert.equal(page.status, 200, url);
        assert.match(page.text, /class="dl-tabs"/);
        assert.match(page.text, /admin-sidebar/);
        assert.match(page.text, /width=device-width/);
    }
    const filtered = await request('GET', '/admin/delivery?estado=pendiente&pago=parcial&ciudad=San%20Lorenzo');
    assert.equal(filtered.status, 200);
    const config = await request('GET', '/admin/delivery/configuracion', { role: 'operator' });
    assert.equal(config.status, 403);
});

test('las tarifas se configuran y se sugieren por la API de zonas', async () => {
    const created = await request('POST', '/admin/delivery/configuracion/zonas', { body: { city: 'Capiatá', area: '', price: '15000', driverPay: '12000' } });
    assert.equal(created.status, 302);
    const api = await request('GET', '/admin/delivery/api/zonas');
    const data = JSON.parse(api.text);
    assert.ok(data.zones.some((z) => z.city === 'Capiatá' && z.price === 15000));
    const tooHigh = await request('POST', '/admin/delivery/configuracion/zonas', { body: { city: 'X', price: '1000', driverPay: '2000' } });
    assert.equal(tooHigh.status, 302);
    assert.equal(await mongoose.model('DeliveryZone').countDocuments({ city: 'X' }), 0);
});

test('la pantalla térmica de delivery lista, imprime en lote y evita duplicados', async () => {
    await mongoose.model('DeliveryOrder').deleteMany({});
    await createViaForm();
    await createViaForm({ deliveryPaymentMode: 'todo_pagado', deliveryNotes: 'Dejar con el portero' });

    const list = await request('GET', '/logistica/delivery/termica/pendientes');
    assert.equal(list.status, 200);
    assert.match(list.text, /IMPRIMIR TODOS \(2\)/);
    assert.match(list.text, /FERUMI DELIVERY/);
    assert.match(list.text, /TODO PAGADO - NO COBRAR/);
    assert.match(list.text, /COBRAR AL ENTREGAR: 20\.000 Gs\./);
    assert.match(list.text, /OBS:<\/b> Dejar con el portero/);
    assert.equal(list.headers['cache-control'], 'private, no-store');

    const noOrigin = await request('POST', '/logistica/delivery/termica/imprimir', { sameOrigin: false, body: { all: '1' } });
    assert.equal(noOrigin.status, 403);

    const printed = await request('POST', '/logistica/delivery/termica/imprimir', { body: { all: '1' } });
    assert.equal(printed.status, 200);
    assert.equal((printed.text.match(/class="tk-title"/g) || []).length, 2);
    assert.equal((printed.text.match(/class="sep"/g) || []).length, 2);
    const batch = printed.text.match(/lote\/([A-Za-z0-9_-]+)\/confirmar/)[1];
    assert.match(printed.text, /https?:\/\/[^"]+\/d\/[A-Za-z0-9_-]{22}/);

    const second = await request('POST', '/logistica/delivery/termica/imprimir', { body: { all: '1' } });
    assert.equal(second.status, 302);
    assert.match(decodeURIComponent(second.headers.location), /Elegí|ya se estaban imprimiendo/);

    const confirm = await request('POST', `/logistica/delivery/termica/lote/${batch}/confirmar`, { body: {} });
    assert.equal(confirm.status, 302);
    const empty = await request('GET', '/logistica/delivery/termica/pendientes');
    assert.match(empty.text, /No hay tickets de delivery pendientes/);

    const reprintFromPanel = await mongoose.model('DeliveryOrder').findOne();
    const denied = await request('POST', `/admin/delivery/pedidos/${reprintFromPanel._id}/reimprimir`, { role: 'viewer', body: { reason: 'x' } });
    assert.equal(denied.status, 403);
    const reprint = await request('POST', `/admin/delivery/pedidos/${reprintFromPanel._id}/reimprimir`, { body: { reason: 'Papel arrugado' } });
    assert.equal(reprint.status, 302);
    const again = await request('GET', '/logistica/delivery/termica/pendientes');
    assert.match(again.text, /REIMPRESION/);
});

test('la pantalla térmica es pública (sin contraseña), blanca y sin enlaces al admin', async () => {
    const anon = await request('GET', '/logistica/delivery/termica/pendientes', { role: null });
    assert.equal(anon.status, 200);
    assert.match(anon.text, /background: #ffffff/);
    assert.doesNotMatch(anon.text, /\/admin\//);
    assert.match(anon.headers['x-robots-tag'], /noindex/);
    await createViaForm({ deliveryNotes: 'Pública' });
    const anonPrint = await request('POST', '/logistica/delivery/termica/imprimir', { role: null, body: { all: '1' } });
    assert.equal(anonPrint.status, 200);
    assert.match(anonPrint.text, /FERUMI DELIVERY/);
    const batch = anonPrint.text.match(/lote\/([A-Za-z0-9_-]+)\/confirmar/)[1];
    const noOrigin = await request('POST', `/logistica/delivery/termica/lote/${batch}/confirmar`, { role: null, sameOrigin: false, body: {} });
    assert.equal(noOrigin.status, 403);
    const confirm = await request('POST', `/logistica/delivery/termica/lote/${batch}/confirmar`, { role: null, body: {} });
    assert.equal(confirm.status, 302);
    const events = await mongoose.model('DeliveryEvent').find({ type: 'impresion_confirmada' }).sort({ at: -1 }).limit(1);
    assert.equal(events[0].actor.kind, 'sistema');
});

test('la página del QR solo abre con el token y muestra los datos del pedido', async () => {
    const order = await mongoose.model('DeliveryOrder').findOne({ notes: 'Timbre roto' });
    const ok = await request('GET', `/d/${order.publicToken}`, { role: null });
    assert.equal(ok.status, 200);
    assert.match(ok.text, /Marta López/);
    assert.match(ok.text, /Abrir en Google Maps/);
    assert.match(ok.text, /Contactar por WhatsApp/);
    assert.match(ok.text, /COBRAR 20\.000 Gs\./);
    assert.match(ok.text, /noindex/);
    assert.equal(ok.headers['cache-control'], 'private, no-store');

    const byId = await request('GET', `/d/${order._id}`, { role: null });
    assert.equal(byId.status, 404);
    const byNumber = await request('GET', `/d/${order.number}`, { role: null });
    assert.equal(byNumber.status, 404);
    const guess = await request('GET', `/d/${'A'.repeat(22)}`, { role: null });
    assert.equal(guess.status, 404);
});
