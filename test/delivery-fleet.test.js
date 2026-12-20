'use strict';

process.env.SESSION_SECRET = 'test-secret';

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
mongoose.model('SiteConfig', new mongoose.Schema({ configKey: String, storeLat: Number, storeLng: Number }));

const registerDelivery = require('../routes/delivery');
const { createRouteService, localOrder, haversineKm } = require('../lib/delivery/route');
const sessionLib = require('../lib/delivery/driver-session');

let mongod;
let server;
let base;
let svc;
let fleet;
let seq = 0;
const admin = { kind: 'administrador', id: 'a1', name: 'Admin' };

function rawRequest(method, url, { body, headers = {} } = {}) {
    return new Promise((resolve, reject) => {
        const data = body ? new URLSearchParams(body).toString() : null;
        const req = http.request(base + url, {
            method,
            headers: {
                ...(data ? { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(data) } : {}),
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

function adminRequest(method, url, { body, role = 'owner', sameOrigin = true } = {}) {
    return rawRequest(method, url, {
        body,
        headers: { ...(role ? { 'x-test-role': role } : {}), ...(sameOrigin && method === 'POST' ? { origin: base } : {}) }
    });
}

function cookieFrom(res) {
    const header = (res.headers['set-cookie'] || []).find((c) => c.startsWith('fd_session='));
    return header ? header.split(';')[0] : '';
}

function driverRequest(method, url, { body, cookie, sameOrigin = true } = {}) {
    return rawRequest(method, url, {
        body,
        headers: { ...(cookie ? { cookie } : {}), ...(sameOrigin && method === 'POST' ? { origin: base } : {}) }
    });
}

async function driverLogin(username, password) {
    const res = await driverRequest('POST', '/reparto/login', { body: { username, password } });
    return { res, cookie: cookieFrom(res) };
}

test.before(async () => {
    mongod = await MongoMemoryServer.create();
    await mongoose.connect(mongod.getUri());
    await mongoose.model('SiteConfig').create({ configKey: 'main_config', storeLat: -25.3, storeLng: -57.55 });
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
    const registered = registerDelivery(app, {
        Product,
        Transaction,
        SiteConfig: mongoose.model('SiteConfig'),
        routing: { fetchImpl: async () => { throw new Error('sin red'); }, env: {} }
    });
    svc = registered.svc;
    fleet = registered.fleet;
    await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
    for (const model of Object.values(svc.models)) await model.init();
});

test.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await mongoose.disconnect();
    await mongod.stop();
});

async function makeDriver(name = 'Juan Pérez') {
    seq += 1;
    return fleet.createDriver({ username: `juan${seq}`, name, phone: '0981000000', password: 'clave-segura-1' }, admin);
}

async function makeOrder(extra = {}) {
    seq += 1;
    const prod = await Product.create({ name: `Rímel ${seq}`, costPrice: 20000, price: 60000, stock: 10 });
    const { order } = await svc.createOrder({
        customerName: 'Marta López',
        customerPhone: '0991222333',
        city: 'Capiatá',
        address: 'Ruta 1 km 21',
        location: '-25.35,-57.45',
        items: [{ productId: String(prod._id), quantity: 2, sellPrice: 50000, variantName: '' }],
        deliveryFee: 20000,
        paymentMode: 'todo_pendiente',
        idempotencyKey: `fleet-${seq}`,
        ...extra
    }, admin);
    return { order, prod };
}

async function income() {
    const rows = await Transaction.aggregate([{ $match: { type: 'ingreso' } }, { $group: { _id: null, t: { $sum: '$amount' } } }]);
    return rows[0]?.t || 0;
}

test('cuentas: validación, claves con hash, bloqueo por intentos y cierre de sesión al restablecer', async () => {
    const driver = await makeDriver();
    assert.notEqual(driver.passwordHash, 'clave-segura-1');
    assert.match(driver.passwordHash, /^\$2[aby]\$/);
    await assert.rejects(() => fleet.createDriver({ username: driver.username, name: 'Otro', password: 'clave-segura-1' }, admin), /Ya existe/);
    await assert.rejects(() => fleet.createDriver({ username: 'x y', name: 'Otro', password: 'clave-segura-1' }, admin), /usuario/);
    await assert.rejects(() => fleet.createDriver({ username: 'corto01', name: 'Otro', password: '1234' }, admin), /al menos 8/);

    const ok = await fleet.authenticate(driver.username.toUpperCase(), 'clave-segura-1');
    assert.equal(String(ok._id), String(driver._id));
    const token = sessionLib.createToken(ok);
    assert.ok(await fleet.driverFromSession(sessionLib.parseToken(token)));

    for (let i = 0; i < 5; i += 1) await assert.rejects(() => fleet.authenticate(driver.username, 'mala-clave'), /incorrectos/);
    await assert.rejects(() => fleet.authenticate(driver.username, 'clave-segura-1'), /Demasiados intentos/);
    await assert.rejects(() => fleet.authenticate('no-existe', 'clave-segura-1'), /incorrectos/);

    await fleet.resetPassword(driver._id, 'otra-clave-123', admin);
    assert.equal(await fleet.driverFromSession(sessionLib.parseToken(token)), null);
    const again = await fleet.authenticate(driver.username, 'otra-clave-123');
    assert.ok(again);

    const fresh = sessionLib.createToken(again);
    await fleet.setActive(driver._id, false, admin);
    assert.equal(await fleet.driverFromSession(sessionLib.parseToken(fresh)), null);
    await assert.rejects(() => fleet.authenticate(driver.username, 'otra-clave-123'), /desactivada/);
});

test('la sesión firmada rechaza tokens alterados o vencidos', async () => {
    const driver = await makeDriver();
    const token = sessionLib.createToken(driver);
    assert.ok(sessionLib.parseToken(token));
    const [body, mac] = token.split('.');
    assert.equal(sessionLib.parseToken(`${body}x.${mac}`), null);
    assert.equal(sessionLib.parseToken(`${body}.${mac.slice(1)}a`), null);
    assert.equal(sessionLib.parseToken(token, Date.now() + 15 * 24 * 60 * 60 * 1000), null);
    assert.equal(sessionLib.parseToken('basura'), null);
});

test('asignación, reasignación y desasignación respetan el estado del pedido', async () => {
    const a = await makeDriver('Ana');
    const b = await makeDriver('Beto');
    const { order } = await makeOrder();
    const first = await fleet.assignOrders([order._id], a._id, admin);
    assert.equal(first.assigned, 1);
    let fresh = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(fresh.logisticsStatus, 'asignado');
    assert.equal(String(fresh.driverId), String(a._id));

    await fleet.driverSetStatus(a, order._id, 'en_camino');
    const re = await fleet.assignOrders([order._id], b._id, admin);
    assert.equal(re.assigned, 1);
    fresh = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(fresh.logisticsStatus, 'asignado');
    assert.equal(String(fresh.driverId), String(b._id));

    await fleet.unassignOrder(order._id, admin);
    fresh = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(fresh.logisticsStatus, 'pendiente');
    assert.equal(fresh.driverId, null);
    await assert.rejects(() => fleet.unassignOrder(order._id, admin), /no tiene repartidor/);

    await fleet.setActive(b._id, false, admin);
    await assert.rejects(() => fleet.assignOrders([order._id], b._id, admin), /desactivado/);

    await svc.closeOrder(order._id, 'cancelado', { actor: admin, reason: 'Prueba' });
    const blocked = await fleet.assignOrders([order._id], a._id, admin);
    assert.equal(blocked.assigned, 0);
    assert.equal(blocked.skipped.length, 1);
});

test('el repartidor solo opera sus pedidos y el flujo de estados es consistente', async () => {
    const a = await makeDriver('Ana');
    const other = await makeDriver('Otro');
    const { order, prod } = await makeOrder();
    await fleet.assignOrders([order._id], a._id, admin);

    await assert.rejects(() => fleet.driverSetStatus(other, order._id, 'en_camino'), /no encontrado/);
    await assert.rejects(() => fleet.driverSetStatus(a, order._id, 'volar'), /inválida/);
    await fleet.driverSetStatus(a, order._id, 'en_camino');
    await assert.rejects(() => fleet.driverSetStatus(a, order._id, 'en_camino'), /ya cambió/);
    await fleet.driverSetStatus(a, order._id, 'llego');
    await assert.rejects(() => fleet.driverSetStatus(a, order._id, 'no_entregado', { reason: '' }), /por qué/);
    await fleet.driverSetStatus(a, order._id, 'no_entregado', { reason: 'No contestó' });
    const failed = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(failed.logisticsStatus, 'no_entregado');
    assert.equal(failed.stockState, 'none');
    assert.equal((await Product.findById(prod._id)).stock, 10);
    assert.ok(failed.closedAt);

    await fleet.assignOrders([order._id], a._id, admin);
    const retry = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(retry.logisticsStatus, 'asignado');
    assert.equal(retry.closedAt, null);
});

test('confirmar entrega como repartidor descuenta stock una vez y registra el cobro sin duplicar', async () => {
    const a = await makeDriver('Ana');
    const other = await makeDriver('Otro');
    const { order, prod } = await makeOrder({ paymentMode: 'productos_pagados', method: 'transferencia' });
    await fleet.assignOrders([order._id], a._id, admin);
    await fleet.driverSetStatus(a, order._id, 'llego');
    const before = await income();

    await assert.rejects(() => fleet.driverConfirmDelivery(other, order._id, { key: 'k1', delivery: { amount: 20000, method: 'efectivo' } }), /no encontrado/);
    await assert.rejects(() => fleet.driverConfirmDelivery(a, order._id, { key: 'k1', delivery: { amount: 25000, method: 'efectivo' } }), /supera lo pendiente/);
    await assert.rejects(() => fleet.driverConfirmDelivery(a, order._id, { key: 'k1', delivery: { amount: 20000, method: 'cheque' } }), /Elegí cómo/);
    assert.equal((await Product.findById(prod._id)).stock, 10);

    const done = await fleet.driverConfirmDelivery(a, order._id, { key: 'k1', delivery: { amount: 20000, method: 'efectivo' }, note: 'Todo bien' });
    assert.equal(done.alreadyDone, false);
    assert.equal((await Product.findById(prod._id)).stock, 8);
    assert.equal(await income() - before, 20000);

    const twice = await fleet.driverConfirmDelivery(a, order._id, { key: 'k1', delivery: { amount: 20000, method: 'efectivo' } });
    assert.equal(twice.alreadyDone, true);
    assert.equal((await Product.findById(prod._id)).stock, 8);
    assert.equal(await income() - before, 20000);

    const final = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(final.logisticsStatus, 'entregado');
    assert.equal(final.stockConfirmedBy.kind, 'repartidor');
    assert.equal(final.deliveryReceived, 20000);
    assert.ok(final.driverEarning > 0);
    const payment = await svc.models.DeliveryPayment.findOne({ orderId: order._id, concept: 'delivery' });
    assert.equal(payment.collectedBy.kind, 'repartidor');
    assert.equal(payment.method, 'efectivo');
});

test('finanzas, liquidación pendiente sin efecto en caja, aprobación con un solo egreso y regreso a Ferumi', async () => {
    const a = await makeDriver('Ana');
    const { order } = await makeOrder();
    await fleet.assignOrders([order._id], a._id, admin);
    assert.equal((await fleet.returnState(a._id)).needsReturn, false);
    await fleet.driverConfirmDelivery(a, order._id, {
        key: 'k-fin',
        productos: { amount: 100000, method: 'efectivo' },
        delivery: { amount: 20000, method: 'efectivo' }
    });

    let fin = await fleet.finance(a._id);
    assert.equal(fin.delivered, 1);
    assert.equal(fin.cashCollected, 120000);
    assert.equal(fin.cashHeld, 120000);
    assert.equal(fin.earningsPending, 15000);
    assert.equal(fin.toHandOver, 105000);

    let state = await fleet.returnState(a._id);
    assert.equal(state.needsReturn, true);
    assert.equal(state.completed, false);

    const incomeBefore = await income();
    const expensesBefore = await Transaction.countDocuments({ type: 'egreso' });
    const settlement = await svc.requestSettlement(a._id, { transferAmount: 105000, method: 'Transferencia bancaria' });
    assert.equal(settlement.status, 'pendiente');
    assert.equal(await Transaction.countDocuments({ type: 'egreso' }), expensesBefore);
    assert.equal(await income(), incomeBefore);
    fin = await fleet.finance(a._id);
    assert.equal(fin.pendingRequests, 1);

    await svc.approveSettlement(settlement._id, { actor: admin, note: 'ok' });
    await svc.approveSettlement(settlement._id, { actor: admin, note: 'otra vez' });
    assert.equal(await Transaction.countDocuments({ type: 'egreso' }) - expensesBefore, 1);
    fin = await fleet.finance(a._id);
    assert.equal(fin.earningsSettled, 15000);
    assert.equal(fin.cashHeld, 0);

    const back = await fleet.confirmReturn(a);
    assert.equal(back.alreadyDone, false);
    assert.equal((await fleet.confirmReturn(a)).alreadyDone, true);
    state = await fleet.returnState(a._id);
    assert.equal(state.completed, true);
    assert.equal(state.needsReturn, false);
});

test('no se puede confirmar el regreso con entregas en curso', async () => {
    const a = await makeDriver('Ana');
    const { order } = await makeOrder();
    await fleet.assignOrders([order._id], a._id, admin);
    await assert.rejects(() => fleet.confirmReturn(a), /pendientes/);
});

test('corrección de ubicación valida las coordenadas y respeta la propiedad del pedido', async () => {
    const a = await makeDriver('Ana');
    const other = await makeDriver('Otro');
    const { order } = await makeOrder({ location: 'frente a la plaza' });
    assert.equal(order.geoStatus, 'pendiente_geo');
    await fleet.assignOrders([order._id], a._id, admin);
    await assert.rejects(() => fleet.updateLocation(order._id, 'cualquier cosa', admin), /No pude leer/);
    await assert.rejects(() => fleet.updateLocation(order._id, '-25.3,-57.5', fleet.repartidorActor(other), other._id), /no encontrado/);
    await fleet.updateLocation(order._id, 'https://www.google.com/maps/@-25.3552,-57.4454,17z', fleet.repartidorActor(a), a._id);
    const fixed = await svc.models.DeliveryOrder.findById(order._id);
    assert.equal(fixed.geoStatus, 'valid');
    assert.equal(fixed.coords.lat, -25.3552);
});

test('ruta: Mapbox Optimization define el orden de visitas con circuito local-clientes-local', async () => {
    const calls = [];
    const service = createRouteService({
        env: { MAPBOX_ACCESS_TOKEN: 'pk.test' },
        fetchImpl: async (url) => {
            calls.push(String(url));
            return {
                ok: true,
                status: 200,
                json: async () => ({
                    code: 'Ok',
                    waypoints: [{ waypoint_index: 0 }, { waypoint_index: 2 }, { waypoint_index: 3 }, { waypoint_index: 1 }],
                    trips: [{
                        distance: 18400,
                        duration: 3100,
                        geometry: { type: 'LineString', coordinates: [[-57.55, -25.3], [-57.5, -25.32]] },
                        legs: [{ distance: 4000, duration: 600 }, { distance: 5000, duration: 800 }, { distance: 5400, duration: 900 }, { distance: 4000, duration: 800 }]
                    }]
                })
            };
        }
    });
    const store = { lat: -25.3, lng: -57.55 };
    const plan = await service.plan({
        start: store,
        end: store,
        stops: [{ id: 'A', lat: -25.31, lng: -57.5 }, { id: 'B', lat: -25.32, lng: -57.4 }, { id: 'C', lat: -25.305, lng: -57.53 }]
    });
    assert.equal(plan.provider, 'mapbox');
    assert.deepEqual(plan.order, ['C', 'A', 'B']);
    assert.equal(plan.legs.length, 4);
    assert.equal(plan.legs[0].toId, 'C');
    assert.equal(plan.durationS, 3100);
    assert.ok(plan.geometry);
    assert.match(calls[0], /optimized-trips\/v1\/mapbox\/driving-traffic\//);
    assert.match(calls[0], /roundtrip=true/);
    assert.match(calls[0], /source=first/);
    assert.match(calls[0], /access_token=pk\.test/);
});

test('ruta: sin token, con demasiados puntos o si Mapbox falla se ordena localmente y se avisa', async () => {
    const store = { lat: -25.3, lng: -57.55 };
    const stops = [
        { id: 'lejos', lat: -25.6, lng: -57.0 },
        { id: 'cerca', lat: -25.301, lng: -57.549 },
        { id: 'medio', lat: -25.4, lng: -57.3 }
    ];
    const noToken = await createRouteService({ env: {}, fetchImpl: async () => { throw new Error('no debe llamarse'); } }).plan({ start: store, end: store, stops });
    assert.equal(noToken.provider, 'local');
    assert.equal(noToken.estimated, true);
    assert.equal(noToken.order[0], 'cerca');
    assert.deepEqual([...noToken.order].sort(), ['cerca', 'lejos', 'medio']);
    assert.equal(noToken.durationS, null);
    assert.equal(noToken.geometry, null);
    assert.match(noToken.note, /MAPBOX_ACCESS_TOKEN/);

    const many = Array.from({ length: 12 }, (_, i) => ({ id: `s${i}`, lat: -25.3 - i * 0.01, lng: -57.5 }));
    let called = false;
    const tooMany = await createRouteService({ env: { MAPBOX_ACCESS_TOKEN: 'pk.x' }, fetchImpl: async () => { called = true; return { ok: true, json: async () => ({}) }; } }).plan({ start: store, end: store, stops: many });
    assert.equal(tooMany.provider, 'local');
    assert.equal(called, false);
    assert.match(tooMany.note, /hasta 12/);

    const failing = await createRouteService({ env: { MAPBOX_ACCESS_TOKEN: 'pk.x' }, fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({ message: 'boom' }) }) }).plan({ start: store, end: store, stops });
    assert.equal(failing.provider, 'local');
    assert.match(failing.note, /No se pudo consultar Mapbox/);

    const none = await createRouteService({ env: {} }).plan({ start: store, end: store, stops: [] });
    assert.deepEqual(none.order, []);
});

test('ruta: Directions pide tráfico y cae a driving; el token secreto nunca se expone al cliente', async () => {
    const urls = [];
    const service = createRouteService({
        env: { MAPBOX_ACCESS_TOKEN: 'sk.secreto' },
        fetchImpl: async (url) => {
            urls.push(String(url));
            if (String(url).includes('driving-traffic')) return { ok: false, status: 422, json: async () => ({ message: 'sin cobertura' }) };
            return { ok: true, status: 200, json: async () => ({ routes: [{ distance: 2000, duration: 300, geometry: { type: 'LineString', coordinates: [] } }] }) };
        }
    });
    assert.equal(service.publicToken(), '');
    assert.equal(service.tokenConfigured(), true);
    const leg = await service.leg({ from: { lat: -25.3, lng: -57.5 }, to: { lat: -25.31, lng: -57.51 } });
    assert.equal(leg.ok, true);
    assert.equal(leg.profile, 'driving');
    assert.match(urls[0], /directions\/v5\/mapbox\/driving-traffic\//);
    assert.match(urls[1], /directions\/v5\/mapbox\/driving\//);
    assert.equal(createRouteService({ env: { MAPBOX_PUBLIC_TOKEN: 'pk.abc' } }).publicToken(), 'pk.abc');
    assert.ok(localOrder({ lat: 0, lng: 0 }, [], { lat: 0, lng: 0 }).length === 0);
    assert.ok(haversineKm({ lat: -25.3, lng: -57.5 }, { lat: -25.3, lng: -57.5 }) < 1e-9);
});

test('app del repartidor: login, aislamiento de pedidos, entrega, origen cruzado y cierre de sesión', async () => {
    const driver = await makeDriver('Ana Repartidora');
    const rival = await makeDriver('Rival');
    const mine = (await makeOrder()).order;
    const theirs = (await makeOrder()).order;
    await fleet.assignOrders([mine._id], driver._id, admin);
    await fleet.assignOrders([theirs._id], rival._id, admin);

    const anon = await driverRequest('GET', '/reparto');
    assert.equal(anon.status, 302);
    assert.equal(anon.headers.location, '/reparto/login');
    const anonApi = await driverRequest('GET', '/reparto/api/ruta');
    assert.equal(anonApi.status, 401);
    assert.equal((await driverRequest('GET', '/reparto/entregas/delivery')).headers.location, '/reparto');

    const loginPage = await driverRequest('GET', '/reparto/login');
    assert.equal(loginPage.status, 200);
    assert.match(loginPage.text, /Panel del repartidor/);
    assert.match(loginPage.text, /viewport-fit=cover/);

    const bad = await driverLogin(driver.username, 'incorrecta');
    assert.equal(bad.res.status, 401);
    assert.match(bad.res.text, /incorrectos/);
    assert.equal(bad.cookie, '');
    const cross = await driverRequest('POST', '/reparto/login', { body: { username: driver.username, password: 'clave-segura-1' }, sameOrigin: false });
    assert.equal(cross.status, 403);

    const { res: ok, cookie } = await driverLogin(driver.username, 'clave-segura-1');
    assert.equal(ok.status, 302);
    assert.ok(cookie);
    assert.match(ok.headers['set-cookie'].join(';'), /HttpOnly/i);
    assert.match(ok.headers['set-cookie'].join(';'), /SameSite=Lax/i);

    const home = await driverRequest('GET', '/reparto', { cookie });
    assert.equal(home.status, 200);
    assert.match(home.text, /Siguiente entrega/);
    assert.match(home.text, /Marta López/);
    assert.match(home.text, /rp-nav/);
    assert.doesNotMatch(home.text, /\/admin\//);

    const tampered = await driverRequest('GET', '/reparto', { cookie: cookie.slice(0, -3) + 'abc' });
    assert.equal(tampered.status, 302);

    const own = await driverRequest('GET', `/reparto/pedidos/${mine._id}`, { cookie });
    assert.equal(own.status, 200);
    assert.match(own.text, /SALIR HACIA EL CLIENTE/);
    assert.match(own.text, /AVISAR AL CLIENTE/);
    assert.match(own.text, /wa\.me\/595991222333\?text=Hola%2C%20soy%20el%20delivery%20de%20Ferumi%20Shop/);
    const foreign = await driverRequest('GET', `/reparto/pedidos/${theirs._id}`, { cookie });
    assert.equal(foreign.status, 404);
    const foreignAction = await driverRequest('POST', `/reparto/pedidos/${theirs._id}/estado`, { cookie, body: { action: 'en_camino' } });
    assert.equal(foreignAction.status, 302);
    assert.equal((await svc.models.DeliveryOrder.findById(theirs._id)).logisticsStatus, 'asignado');

    const noOrigin = await driverRequest('POST', `/reparto/pedidos/${mine._id}/estado`, { cookie, body: { action: 'en_camino' }, sameOrigin: false });
    assert.equal(noOrigin.status, 403);
    await driverRequest('POST', `/reparto/pedidos/${mine._id}/estado`, { cookie, body: { action: 'en_camino' } });
    const onWay = await driverRequest('GET', `/reparto/pedidos/${mine._id}`, { cookie });
    assert.match(onWay.text, /YA LLEGUÉ/);
    assert.match(onWay.text, /CONFIRMAR QUE LLEGUÉ/);
    await driverRequest('POST', `/reparto/pedidos/${mine._id}/estado`, { cookie, body: { action: 'llego' } });

    const sheet = await driverRequest('GET', `/reparto/pedidos/${mine._id}`, { cookie });
    assert.match(sheet.text, /CONFIRMAR ENTREGA/);
    const key = sheet.text.match(/name="key" value="([a-f0-9]+)"/)[1];
    const deliver = await driverRequest('POST', `/reparto/pedidos/${mine._id}/entregar`, {
        cookie,
        body: { key, amountProductos: '100000', methodProductos: 'efectivo', amountDelivery: '20000', methodDelivery: 'transferencia' }
    });
    assert.equal(deliver.status, 302);
    assert.equal(deliver.headers.location, '/reparto');
    const replay = await driverRequest('POST', `/reparto/pedidos/${mine._id}/entregar`, {
        cookie,
        body: { key, amountProductos: '100000', methodProductos: 'efectivo', amountDelivery: '20000', methodDelivery: 'transferencia' }
    });
    assert.equal(replay.status, 302);
    const finalOrder = await svc.models.DeliveryOrder.findById(mine._id);
    assert.equal(finalOrder.productsReceived, 100000);
    assert.equal(finalOrder.deliveryReceived, 20000);
    assert.equal(await svc.models.DeliveryPayment.countDocuments({ orderId: mine._id }), 2);
    assert.equal((await Product.findById(finalOrder.items[0].productId)).stock, 8);

    const finished = await driverRequest('GET', '/reparto', { cookie });
    assert.match(finished.text, /REGRESAR A FERUMI/);
    const ret = await driverRequest('POST', '/reparto/regreso', { cookie, body: {} });
    assert.equal(ret.status, 302);
    const complete = await driverRequest('GET', '/reparto', { cookie });
    assert.match(complete.text, /JORNADA COMPLETADA/);

    const earnings = await driverRequest('GET', '/reparto/ganancias', { cookie });
    assert.equal(earnings.status, 200);
    assert.match(earnings.text, /TRANSFERIR A FERUMI/);
    const liquidar = await driverRequest('POST', '/reparto/liquidar', { cookie, body: { amount: '105000', date: new Date().toISOString().slice(0, 10), method: 'Transferencia bancaria', note: 'Listo' } });
    assert.equal(liquidar.status, 302);
    const settlement = await svc.models.DeliverySettlement.findOne({ driverId: driver._id });
    assert.equal(settlement.status, 'pendiente');
    assert.equal(settlement.declaredTransferAmount, 105000);

    const history = await driverRequest('GET', '/reparto/pedidos?v=historial', { cookie });
    assert.match(history.text, /Marta López/);

    const manifest = await driverRequest('GET', '/reparto-manifest.webmanifest');
    assert.equal(JSON.parse(manifest.text).start_url, '/reparto');

    await driverRequest('POST', '/reparto/salir', { cookie, body: {} });
    await fleet.setActive(driver._id, false, admin);
    const revoked = await driverRequest('GET', '/reparto', { cookie });
    assert.equal(revoked.status, 302);
});

test('app del repartidor: la API de ruta devuelve solo sus paradas, con aviso si Mapbox no está configurado', async () => {
    const driver = await makeDriver('Ruta');
    const first = (await makeOrder({ location: '-25.40,-57.30' })).order;
    const second = (await makeOrder({ location: '-25.305,-57.54' })).order;
    const nogeo = (await makeOrder({ location: 'sin ubicación' })).order;
    await fleet.assignOrders([first._id, second._id, nogeo._id], driver._id, admin);
    const { cookie } = await driverLogin(driver.username, 'clave-segura-1');
    const api = await driverRequest('GET', '/reparto/api/ruta?lat=-25.3&lng=-57.55', { cookie });
    assert.equal(api.status, 200);
    const data = JSON.parse(api.text);
    assert.equal(data.ok, true);
    assert.equal(data.provider, 'local');
    assert.equal(data.estimated, true);
    assert.match(data.note, /Mapbox/);
    assert.equal(data.stops.length, 2);
    assert.equal(data.stops[0].id, String(second._id));
    assert.equal(data.geoPending.length, 1);
    assert.equal(data.geoPending[0].id, String(nogeo._id));
    assert.equal(data.store.lat, -25.3);
    assert.ok(!('token' in data));

    const map = await driverRequest('GET', '/reparto/mapa', { cookie });
    assert.equal(map.status, 200);
    assert.match(map.text, /mapbox-gl\.js/);
    assert.match(map.text, /token: ""/);

    await driverRequest('POST', `/reparto/pedidos/${first._id}/estado`, { cookie, body: { action: 'en_camino' } });
    const current = JSON.parse((await driverRequest('GET', '/reparto/api/ruta', { cookie })).text);
    assert.equal(current.current, String(first._id));
    assert.equal(current.stops[0].id, String(first._id));

    const invalidLeg = await driverRequest('GET', '/reparto/api/tramo?id=xx&lat=1&lng=2', { cookie });
    assert.equal(invalidLeg.status, 400);
});

test('administración: crear repartidores y asignar requiere permisos; el operador asigna pero no administra cuentas', async () => {
    const created = await adminRequest('POST', '/admin/delivery/repartidores', { body: { name: 'Pedro Admin', username: 'pedro.admin', password: 'una-clave-larga', phone: '0981' } });
    assert.equal(created.status, 302);
    const driver = await svc.models.DeliveryDriver.findOne({ username: 'pedro.admin' });
    assert.ok(driver);
    const denied = await adminRequest('POST', '/admin/delivery/repartidores', { role: 'operator', body: { name: 'X', username: 'xxx.xx', password: 'una-clave-larga' } });
    assert.equal(denied.status, 403);
    assert.equal((await adminRequest('GET', '/admin/delivery/repartidores', { role: 'operator' })).status, 403);

    for (const url of ['/admin/delivery/repartidores', `/admin/delivery/repartidores/${driver._id}`]) {
        const page = await adminRequest('GET', url);
        assert.equal(page.status, 200, url);
        assert.match(page.text, /admin-sidebar/);
    }

    const { order } = await makeOrder();
    const assign = await adminRequest('POST', `/admin/delivery/pedidos/${order._id}/asignar`, { role: 'operator', body: { driverId: String(driver._id) } });
    assert.equal(assign.status, 302);
    assert.equal(String((await svc.models.DeliveryOrder.findById(order._id)).driverId), String(driver._id));
    const viewer = await adminRequest('POST', `/admin/delivery/pedidos/${order._id}/desasignar`, { role: 'viewer', body: {} });
    assert.equal(viewer.status, 403);

    const second = (await makeOrder()).order;
    const bulk = await adminRequest('POST', '/admin/delivery/asignar', { body: { driverId: String(driver._id), ids: [String(second._id)] } });
    assert.equal(bulk.status, 302);
    assert.equal((await svc.models.DeliveryOrder.findById(second._id)).logisticsStatus, 'asignado');

    const detail = await adminRequest('GET', `/admin/delivery/pedidos/${order._id}`);
    assert.match(detail.text, /Reasignar/);
    const fixLoc = await adminRequest('POST', `/admin/delivery/pedidos/${order._id}/ubicacion`, { body: { location: '-25.28,-57.60' } });
    assert.equal(fixLoc.status, 302);
    assert.equal((await svc.models.DeliveryOrder.findById(order._id)).coords.lng, -57.6);

    const reset = await adminRequest('POST', `/admin/delivery/repartidores/${driver._id}/clave`, { body: { password: 'nueva-clave-123' } });
    assert.equal(reset.status, 302);
    const login = await driverLogin('pedro.admin', 'nueva-clave-123');
    assert.equal(login.res.status, 302);

    const config = await adminRequest('GET', '/admin/delivery/configuracion');
    assert.match(config.text, /logistica\/delivery\/termica\/pendientes/);
    assert.match(config.text, /MAPBOX_ACCESS_TOKEN/);
});

test('copiar mapeo: texto plano por repartidor con todas las entregas en curso y sin inventar datos', async () => {
    const driver = await makeDriver('Mapeo Rep');
    const empty = await makeDriver('Sin Pedidos');
    const first = (await makeOrder({ customerName: 'Damaris Oregg', customerPhone: '0985998684', city: 'Capiatá', address: 'Ruta 1 km 21', location: '-25.3552,-57.4454', notes: 'Portón negro', paymentMode: 'productos_pagados', method: 'transferencia' })).order;
    const second = (await makeOrder({ customerName: 'Sin Mapa', location: 'frente a la plaza', address: 'Barrio Nuevo', notes: '' })).order;
    const delivered = (await makeOrder({ customerName: 'Ya Entregado' })).order;
    const other = await makeDriver('Otro Rep');
    const foreign = (await makeOrder({ customerName: 'De Otro' })).order;
    await fleet.assignOrders([first._id, second._id, delivered._id], driver._id, admin);
    await fleet.assignOrders([foreign._id], other._id, admin);
    await fleet.driverSetStatus(driver, delivered._id, 'llego');
    await fleet.driverConfirmDelivery(driver, delivered._id, { key: 'mapeo-1', productos: { amount: 100000, method: 'efectivo' }, delivery: { amount: 20000, method: 'efectivo' } });

    const page = await adminRequest('GET', `/admin/delivery/repartidores/${driver._id}`);
    assert.equal(page.status, 200);
    assert.equal((page.text.match(/data-copy-mapeo=/g) || []).length, 1);
    assert.match(page.text, /Copiar mapeo de Mapeo Rep/);
    const list = await adminRequest('GET', '/admin/delivery/repartidores');
    assert.match(list.text, new RegExp(`data-copy-mapeo="${driver._id}"`));

    const res = await adminRequest('GET', `/admin/delivery/repartidores/${driver._id}/mapeo`);
    assert.equal(res.status, 200);
    const data = JSON.parse(res.text);
    assert.equal(data.count, 2);
    const text = data.text;
    assert.match(text, /^🚚 MAPEO DE DELIVERY - FERUMI SHOP\n👤 Repartidor: Mapeo Rep\n📦 Total de entregas: 2\n📅 Fecha: \d{2}\/\d{2}\/\d{4}\n\n━━━━━━━━━━━━━━━━━━\n\n📍 ENTREGA 1\n/);
    assert.match(text, /👤 Cliente: Damaris Oregg\n📱 WhatsApp: \+595985998684\n🏙️ Ciudad: Capiatá\n🏠 Dirección: Ruta 1 km 21/);
    assert.match(text, /🛍️ PEDIDO:\n- 2 x Rímel \d+ - 100\.000 Gs/);
    assert.match(text, /- Productos: 100\.000 Gs\n- Delivery: 20\.000 Gs\n- TOTAL: 120\.000 Gs\n- Pagado: 100\.000 Gs\n- Pendiente: 20\.000 Gs/);
    assert.match(text, /📌 UBICACIÓN:\nhttps:\/\/www\.google\.com\/maps\?q=-25\.3552,-57\.4454/);
    assert.match(text, /📝 Observación: Portón negro/);
    assert.match(text, /📍 ENTREGA 2\n\n👤 Cliente: Sin Mapa/);
    assert.match(text, /Sin ubicación GPS registrada \(usar la dirección: Barrio Nuevo\)/);
    assert.equal((text.match(/📝 Observación/g) || []).length, 1);
    assert.equal((text.match(/━━━━━━━━━━━━━━━━━━/g) || []).length, 3);
    assert.doesNotMatch(text, /Ya Entregado|De Otro/);
    assert.match(text, /📊 RESUMEN FINAL\n- Total de entregas: 2\n- Total de productos: 200\.000 Gs\n- Total de delivery: 40\.000 Gs\n- Total a cobrar: 240\.000 Gs\n- Total pendiente: 140\.000 Gs$/);

    const none = JSON.parse((await adminRequest('GET', `/admin/delivery/repartidores/${empty._id}/mapeo`)).text);
    assert.equal(none.count, 0);
    assert.equal(none.text, '');
    assert.equal((await adminRequest('GET', `/admin/delivery/repartidores/${driver._id}/mapeo`, { role: 'operator' })).status, 403);
    assert.equal((await adminRequest('GET', `/admin/delivery/repartidores/${driver._id}/mapeo`, { role: null })).status, 302);
    assert.equal((await adminRequest('GET', '/admin/delivery/repartidores/zzz/mapeo')).status, 404);
});
