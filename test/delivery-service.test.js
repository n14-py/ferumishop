'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { MongoMemoryServer } = require('mongodb-memory-server');

const variantSchema = new mongoose.Schema({ name: String, stock: { type: Number, default: 0 } });
const Product = mongoose.model('Product', new mongoose.Schema({
    name: String,
    costPrice: { type: Number, default: 0 },
    price: { type: Number, default: 0 },
    stock: { type: Number, default: 0 },
    hasVariants: { type: Boolean, default: false },
    variants: [variantSchema]
}));
const Transaction = mongoose.model('Transaction', new mongoose.Schema({
    type: { type: String, enum: ['ingreso', 'egreso', 'capital'], required: true },
    description: { type: String, required: true },
    amount: { type: Number, required: true },
    cost: { type: Number, default: 0 },
    reinvestment: { type: Number, default: 0 },
    profitNando: { type: Number, default: 0 },
    profitMayu: { type: Number, default: 0 },
    date: { type: Date, default: Date.now },
    customerName: { type: String, default: 'Cliente Local' },
    customerPhone: { type: String, default: '' },
    locationCoords: { type: String, default: '' },
    isPrinted: { type: Boolean, default: false }
}));

const { createDeliveryService } = require('../lib/delivery/service');
const guard = require('../lib/delivery/guard');
const money = require('../lib/delivery/money');
const geo = require('../lib/delivery/geo');

const admin = { kind: 'administrador', id: 'a1', name: 'Admin' };
const driverActor = (id) => ({ kind: 'repartidor', id: String(id), name: 'Rep' });

let mongod;
let svc;
let seq = 0;

test.before(async () => {
    mongod = await MongoMemoryServer.create();
    await mongoose.connect(mongod.getUri());
    svc = createDeliveryService({ Product, Transaction });
    for (const model of Object.values(svc.models)) await model.init();
    await Transaction.init();
});

test.after(async () => {
    await mongoose.disconnect();
    await mongod.stop();
});

async function product(overrides = {}) {
    seq += 1;
    return Product.create({ name: `Pestañas ${seq}`, costPrice: 40000, price: 100000, stock: 10, ...overrides });
}

function saleInput(prod, extra = {}) {
    seq += 1;
    return {
        customerName: 'Ana Gómez',
        customerPhone: '0981123456',
        city: 'Capiatá',
        address: 'Calle 1 casa 2',
        location: '-25.3552,-57.4454',
        items: [{ productId: String(prod._id), quantity: 1, sellPrice: 100000, variantName: '' }],
        deliveryFee: 15000,
        paymentMode: 'todo_pendiente',
        idempotencyKey: `k-${seq}`,
        ...extra
    };
}

async function incomeTotal() {
    const rows = await Transaction.aggregate([{ $match: { type: 'ingreso' } }, { $group: { _id: null, t: { $sum: '$amount' } } }]);
    return rows[0]?.t || 0;
}

test('caso A: todo pagado registra 115.000 de ingreso y no deja saldo', async () => {
    const p = await product();
    const before = await incomeTotal();
    const { order } = await svc.createOrder(saleInput(p, { paymentMode: 'todo_pagado', method: 'transferencia' }), admin);
    assert.equal(order.productsReceived, 100000);
    assert.equal(order.deliveryReceived, 15000);
    assert.equal(money.pendingOf(order).total, 0);
    assert.equal(await incomeTotal() - before, 115000);
    const txs = await Transaction.find({ description: new RegExp(order.number) });
    assert.equal(txs.length, 2);
    assert.ok(txs.every((t) => t.isPrinted === true && t.type === 'ingreso'));
    assert.ok(txs.some((t) => /Venta de productos \(transferencia\)/.test(t.description) && t.amount === 100000));
    assert.ok(txs.some((t) => /Cobro de delivery \(transferencia\)/.test(t.description) && t.amount === 15000));
});

test('caso B: productos pagados, el delivery queda pendiente y no suma ingresos', async () => {
    const p = await product();
    const before = await incomeTotal();
    const { order } = await svc.createOrder(saleInput(p, { paymentMode: 'productos_pagados', method: 'transferencia' }), admin);
    assert.equal(await incomeTotal() - before, 100000);
    assert.deepEqual(money.pendingOf(order), { products: 0, delivery: 15000, total: 15000 });
});

test('caso C: todo pendiente no crea ingresos ni toca el stock', async () => {
    const p = await product();
    const before = await incomeTotal();
    const { order } = await svc.createOrder(saleInput(p), admin);
    assert.equal(await incomeTotal() - before, 0);
    assert.equal(money.pendingOf(order).total, 115000);
    assert.equal((await Product.findById(p._id)).stock, 10);
    assert.equal(order.stockState, 'none');
    assert.equal(order.geoStatus, 'valid');
});

test('enviar dos veces el mismo formulario no duplica pedido ni ingreso', async () => {
    const p = await product();
    const input = saleInput(p, { paymentMode: 'todo_pagado', method: 'efectivo' });
    const before = await incomeTotal();
    const [a, b] = await Promise.all([svc.createOrder(input, admin), svc.createOrder(input, admin)]);
    assert.equal(String(a.order._id), String(b.order._id));
    assert.equal(await incomeTotal() - before, 115000);
});

test('un cobro con la misma clave se contabiliza una sola vez y no se puede cobrar de más', async () => {
    const p = await product();
    const { order } = await svc.createOrder(saleInput(p), admin);
    const before = await incomeTotal();
    const input = { concept: 'delivery', amount: 15000, method: 'efectivo', key: 'cobro-1', actor: driverActor('d1') };
    const results = await Promise.all([svc.recordPayment(order._id, input), svc.recordPayment(order._id, input)]);
    assert.equal(results.filter((r) => !r.duplicate).length >= 1, true);
    assert.equal(await incomeTotal() - before, 15000);
    await assert.rejects(
        svc.recordPayment(order._id, { ...input, key: 'cobro-2' }),
        /supera lo pendiente/
    );
    assert.equal(await incomeTotal() - before, 15000);
    const fresh = await mongoose.model('DeliveryOrder').findById(order._id);
    assert.equal(fresh.deliveryReceived, 15000);
});

test('un cobro interrumpido antes de la caja se concilia sin duplicar', async () => {
    const p = await product();
    const { order } = await svc.createOrder(saleInput(p), admin);
    const Payment = mongoose.model('DeliveryPayment');
    const payment = await Payment.create({
        orderId: order._id, concept: 'productos', method: 'efectivo', amount: 100000,
        idempotencyKey: 'crash-1', transactionId: new mongoose.Types.ObjectId(), collectedBy: admin
    });
    const before = await incomeTotal();
    await svc.reconcileOrder(order._id);
    await svc.reconcileOrder(order._id);
    assert.equal(await incomeTotal() - before, 100000);
    assert.equal(await Transaction.countDocuments({ _id: payment.transactionId }), 1);
    const fresh = await mongoose.model('DeliveryOrder').findById(order._id);
    assert.equal(fresh.productsReceived, 100000);
});

test('el costo de reposición se reparte en proporción a lo cobrado', async () => {
    const p = await product({ costPrice: 30000 });
    const { order } = await svc.createOrder(saleInput(p, { paymentMode: 'todo_pendiente' }), admin);
    for (const [i, amount] of [30000, 30000, 40000].entries()) {
        await svc.recordPayment(order._id, { concept: 'productos', amount, method: 'efectivo', key: `part-${order.number}-${i}`, actor: admin });
    }
    const txs = await Transaction.find({ description: new RegExp(`${order.number}.*productos`) });
    assert.equal(txs.reduce((s, t) => s + t.cost, 0), 30000);
    assert.equal(txs.reduce((s, t) => s + t.amount, 0), 100000);
});

test('confirmar la entrega descuenta el stock una sola vez aunque confirmen repartidor y administrador a la vez', async () => {
    const p = await product({ stock: 5 });
    const { order } = await svc.createOrder(saleInput(p, { items: [{ productId: String(p._id), quantity: 2, sellPrice: 50000 }] }), admin);
    assert.equal((await Product.findById(p._id)).stock, 5);
    const results = await Promise.all([
        svc.confirmDelivery(order._id, { actor: driverActor('d1') }),
        svc.confirmDelivery(order._id, { actor: admin })
    ]);
    const stock = (await Product.findById(p._id)).stock;
    assert.equal(stock, 3);
    assert.equal(results.filter((r) => r.alreadyDone === false).length, 1);
    assert.equal(results.filter((r) => r.alreadyDone === true).length, 1);
    const again = await svc.confirmDelivery(order._id, { actor: admin });
    assert.equal(again.alreadyDone, true);
    assert.equal((await Product.findById(p._id)).stock, 3);
    const fresh = await mongoose.model('DeliveryOrder').findById(order._id);
    assert.equal(fresh.logisticsStatus, 'entregado');
    assert.equal(fresh.stockState, 'deducted');
    assert.ok(fresh.stockConfirmedBy.kind);
    assert.ok(fresh.stockDeductedAt);
});

test('sin stock suficiente no se descuenta nada, ni parcialmente', async () => {
    const a = await product({ stock: 5 });
    const b = await product({ stock: 1 });
    const { order } = await svc.createOrder(saleInput(a, {
        items: [
            { productId: String(a._id), quantity: 2, sellPrice: 50000 },
            { productId: String(b._id), quantity: 3, sellPrice: 50000 }
        ]
    }), admin);
    await assert.rejects(svc.confirmDelivery(order._id, { actor: admin }), (err) => {
        assert.equal(err.code, 'insufficient_stock');
        assert.equal(err.shortages.length, 1);
        return true;
    });
    assert.equal((await Product.findById(a._id)).stock, 5);
    assert.equal((await Product.findById(b._id)).stock, 1);
    const fresh = await mongoose.model('DeliveryOrder').findById(order._id);
    assert.equal(fresh.stockState, 'none');
    assert.equal(fresh.logisticsStatus, 'pendiente');
});

test('si el stock cambia entre la validación y el descuento se revierte lo ya descontado', async () => {
    const a = await product({ stock: 5 });
    const b = await product({ stock: 5 });
    const { order } = await svc.createOrder(saleInput(a, {
        items: [
            { productId: String(a._id), quantity: 2, sellPrice: 50000 },
            { productId: String(b._id), quantity: 2, sellPrice: 50000 }
        ]
    }), admin);
    const original = Product.updateOne.bind(Product);
    let calls = 0;
    Product.updateOne = (...args) => {
        calls += 1;
        if (calls === 2) return Promise.resolve({ modifiedCount: 0 });
        return original(...args);
    };
    try {
        await assert.rejects(svc.confirmDelivery(order._id, { actor: admin }), /Sin stock suficiente/);
    } finally {
        Product.updateOne = original;
    }
    assert.equal((await Product.findById(a._id)).stock, 5);
    assert.equal((await Product.findById(b._id)).stock, 5);
    assert.equal((await mongoose.model('DeliveryOrder').findById(order._id)).stockState, 'none');
});

test('las variantes descuentan de la variante y recalculan el stock general', async () => {
    const p = await product({ hasVariants: true, stock: 7, variants: [{ name: '30D', stock: 3 }, { name: '40D', stock: 4 }] });
    const { order } = await svc.createOrder(saleInput(p, { items: [{ productId: String(p._id), quantity: 2, sellPrice: 50000, variantName: '30D' }] }), admin);
    await svc.confirmDelivery(order._id, { actor: admin });
    const fresh = await Product.findById(p._id);
    assert.equal(fresh.variants.find((v) => v.name === '30D').stock, 1);
    assert.equal(fresh.stock, 5);
});

test('el repartidor cobra lo pendiente al entregar y el ingreso se registra al confirmar', async () => {
    const p = await product();
    const { order } = await svc.createOrder(saleInput(p, { paymentMode: 'productos_pagados', method: 'transferencia' }), admin);
    const before = await incomeTotal();
    const result = await svc.confirmDelivery(order._id, {
        actor: driverActor('d9'),
        collections: [{ concept: 'delivery', amount: 15000, method: 'efectivo', key: `entrega-${order.number}-delivery` }]
    });
    assert.equal(money.pendingOf(result.order).total, 0);
    assert.equal(await incomeTotal() - before, 15000);
    await svc.confirmDelivery(order._id, {
        actor: driverActor('d9'),
        collections: [{ concept: 'delivery', amount: 15000, method: 'efectivo', key: `entrega-${order.number}-delivery` }]
    });
    assert.equal(await incomeTotal() - before, 15000);
});

test('cancelar o dejar no entregado no descuenta stock; no se puede cancelar un pedido con dinero recibido', async () => {
    const p = await product({ stock: 4 });
    const { order: a } = await svc.createOrder(saleInput(p), admin);
    await svc.closeOrder(a._id, 'cancelado', { actor: admin, reason: 'Cliente desistió' });
    const { order: b } = await svc.createOrder(saleInput(p), admin);
    await svc.closeOrder(b._id, 'no_entregado', { actor: admin, reason: 'No respondió' });
    assert.equal((await Product.findById(p._id)).stock, 4);
    await assert.rejects(svc.confirmDelivery(a._id, { actor: admin }), /cancelado/);

    const { order: paid } = await svc.createOrder(saleInput(p, { paymentMode: 'todo_pagado', method: 'efectivo' }), admin);
    await assert.rejects(svc.closeOrder(paid._id, 'cancelado', { actor: admin, reason: 'x' }), /devolución manual/);
});

async function deliveredByDriver(driver, { collect = true } = {}) {
    const p = await product({ stock: 20 });
    const { order } = await svc.createOrder(saleInput(p, { paymentMode: 'productos_pagados', method: 'transferencia' }), admin);
    await mongoose.model('DeliveryOrder').updateOne({ _id: order._id }, { $set: { driverId: driver._id } });
    await svc.confirmDelivery(order._id, {
        actor: driverActor(driver._id),
        collections: collect ? [{ concept: 'delivery', amount: 15000, method: 'efectivo', key: `e-${order.number}` }] : []
    });
    return order;
}

test('una liquidación pendiente no afecta la caja; al aprobarla se registra un único egreso', async () => {
    const Driver = mongoose.model('DeliveryDriver');
    const driver = await Driver.create({ username: `rep${seq += 1}`, name: 'Pedro Repartidor', passwordHash: 'x' });
    await deliveredByDriver(driver);
    await deliveredByDriver(driver);

    const expensesBefore = await Transaction.countDocuments({ type: 'egreso' });
    const incomeBefore = await incomeTotal();
    const settlement = await svc.requestSettlement(driver._id, { transferAmount: 0, method: 'efectivo' });
    assert.equal(settlement.status, 'pendiente');
    assert.equal(settlement.earningsAmount, 2 * 11250);
    assert.equal(settlement.cashHeldAmount, 30000);
    assert.equal(await Transaction.countDocuments({ type: 'egreso' }), expensesBefore);
    assert.equal(await incomeTotal(), incomeBefore);

    await assert.rejects(svc.requestSettlement(driver._id, {}), /No hay entregas/);

    const results = await Promise.all([
        svc.approveSettlement(settlement._id, { actor: admin, note: 'ok' }),
        svc.approveSettlement(settlement._id, { actor: admin, note: 'ok' })
    ]);
    assert.ok(results.every((r) => r.settlement.status === 'aprobada' || r.settlement.status === 'procesando'));
    await svc.approveSettlement(settlement._id, { actor: admin });
    const expenses = await Transaction.find({ type: 'egreso' });
    assert.equal(expenses.length - expensesBefore, 1);
    const expense = expenses.find((t) => /Liquidación/.test(t.description) && t.description.includes(settlement.number));
    assert.equal(expense.amount, 22500);
    assert.match(expense.description, /Pago a repartidor Pedro Repartidor/);
    const fresh = await mongoose.model('DeliverySettlement').findById(settlement._id);
    assert.equal(fresh.status, 'aprobada');
    assert.equal(String(fresh.expenseTransactionId), String(expense._id));
    assert.equal(await incomeTotal(), incomeBefore);
    await assert.rejects(svc.rejectSettlement(settlement._id, { actor: admin, note: 'tarde' }), /pendiente/);
});

test('rechazar una liquidación libera las entregas y no crea egresos', async () => {
    const Driver = mongoose.model('DeliveryDriver');
    const driver = await Driver.create({ username: `rep${seq += 1}`, name: 'Luis', passwordHash: 'x' });
    await deliveredByDriver(driver);
    const expensesBefore = await Transaction.countDocuments({ type: 'egreso' });
    const s = await svc.requestSettlement(driver._id, {});
    await svc.rejectSettlement(s._id, { actor: admin, note: 'Falta comprobante' });
    assert.equal(await Transaction.countDocuments({ type: 'egreso' }), expensesBefore);
    const again = await svc.requestSettlement(driver._id, {});
    assert.equal(again.earningsAmount, 11250);
});

test('un movimiento de caja ligado a un cobro o a una liquidación queda protegido', async () => {
    const p = await product();
    const { order } = await svc.createOrder(saleInput(p, { paymentMode: 'productos_pagados', method: 'efectivo' }), admin);
    const payment = await mongoose.model('DeliveryPayment').findOne({ orderId: order._id });
    const link = await guard.transactionLink(payment.transactionId);
    assert.equal(link.kind, 'cobro');
    assert.match(link.message, new RegExp(order.number));

    const classic = await Transaction.create({ type: 'ingreso', description: 'Venta: algo (x1)', amount: 5000 });
    assert.equal(await guard.transactionLink(classic._id), null);
    assert.equal(await guard.transactionLink('no-es-un-id'), null);

    const settlement = await mongoose.model('DeliverySettlement').findOne({ status: 'aprobada' });
    const settlementLink = await guard.transactionLink(settlement.expenseTransactionId);
    assert.equal(settlementLink.kind, 'liquidacion');
});

test('la cola de impresión de delivery entrega cada pedido una sola vez', async () => {
    const Order = mongoose.model('DeliveryOrder');
    await Order.deleteMany({});
    const p = await product();
    const a = (await svc.createOrder(saleInput(p), admin)).order;
    const b = (await svc.createOrder(saleInput(p), admin)).order;
    const c = (await svc.createOrder(saleInput(p), admin)).order;
    await svc.closeOrder(c._id, 'cancelado', { actor: admin, reason: 'x' });

    const pending = await svc.pendingPrint();
    assert.deepEqual(pending.map((o) => o.number), [a.number, b.number]);

    const [one, two] = await Promise.all([svc.leasePrint({ all: true }, admin), svc.leasePrint({ all: true }, admin)]);
    assert.equal(one.orders.length + two.orders.length, 2);
    assert.equal((await svc.leasePrint({ ids: [String(a._id)] }, admin)).orders.length, 0);

    const batch = one.orders.length ? one : two;
    assert.equal(await svc.confirmPrint(batch.batchId, admin), 2);
    assert.equal(await svc.confirmPrint(batch.batchId, admin), 0);
    assert.equal((await svc.pendingPrint()).length, 0);
    assert.equal((await Order.findById(a._id)).printCount, 1);

    await assert.rejects(svc.requestReprint(a._id, { actor: admin, reason: '' }), /motivo/);
    await svc.requestReprint(a._id, { actor: admin, reason: 'Se arrugó el papel' });
    assert.equal((await svc.pendingPrint()).length, 1);
    const single = await svc.leasePrint({ ids: [String(a._id)] }, admin);
    assert.equal(single.orders.length, 1);
    assert.equal(await svc.releasePrint(single.batchId, admin), 1);
    assert.equal((await svc.pendingPrint()).length, 1);
});

test('la ubicación se interpreta desde coordenadas o enlaces de Google Maps y descarta lo inválido', () => {
    assert.deepEqual(geo.parseLocation('-25.3552, -57.4454'), { lat: -25.3552, lng: -57.4454 });
    assert.deepEqual(geo.parseLocation('https://www.google.com/maps/place/X/@-25.30,-57.50,17z'), { lat: -25.3, lng: -57.5 });
    assert.deepEqual(geo.parseLocation('https://maps.google.com/?q=-25.28,-57.60'), { lat: -25.28, lng: -57.6 });
    assert.equal(geo.parseLocation('https://maps.app.goo.gl/abc123'), null);
    assert.equal(geo.parseLocation('40.7,-74.0'), null);
    assert.equal(geo.parseLocation(''), null);
});

test('el pedido sin coordenadas válidas queda pendiente de geolocalización', async () => {
    const p = await product();
    const { order } = await svc.createOrder(saleInput(p, { location: 'https://maps.app.goo.gl/abc123' }), admin);
    assert.equal(order.geoStatus, 'pendiente_geo');
    assert.equal(order.coords.lat, null);
});
