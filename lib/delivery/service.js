'use strict';

const crypto = require('crypto');
const mongoose = require('mongoose');
const shop = require('../orders');
const money = require('./money');
const geo = require('./geo');
const { deliveryModels, METHODS, PAYMENT_MODES } = require('./models');

const PRINT_LEASE_MS = 5 * 60 * 1000;
const OID = mongoose.Types.ObjectId;

class DeliveryError extends Error {
    constructor(message, code = 'invalid', extra = {}) {
        super(message);
        this.name = 'DeliveryError';
        this.code = code;
        Object.assign(this, extra);
    }
}

function isObjectId(value) {
    return mongoose.Types.ObjectId.isValid(value) && String(new OID(String(value))) === String(value);
}

function clean(value, max = 300) {
    return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/[<>]/g, '').trim().slice(0, max);
}

function makeNumber() {
    const d = new Date();
    const stamp = `${String(d.getFullYear()).slice(-2)}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
    return `FD-${stamp}-${shop.randomCode(3)}`;
}

function makeSettlementNumber() {
    const d = new Date();
    const stamp = `${String(d.getFullYear()).slice(-2)}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
    return `LQ-${stamp}-${shop.randomCode(3)}`;
}

function makeToken() {
    return crypto.randomBytes(16).toString('base64url');
}

function isDuplicateKey(err) {
    return err && (err.code === 11000 || err.code === 11001);
}

function createDeliveryService(deps) {
    const { Product, Transaction } = deps;
    const M = deliveryModels();
    const { DeliveryOrder, DeliveryPayment, DeliverySettlement, DeliveryEvent, DeliveryZone, DeliverySettings, DeliveryDriver } = M;

    async function log(type, { orderId, settlementId, actor, data } = {}) {
        try {
            await DeliveryEvent.create({ type, orderId, settlementId, actor, data });
        } catch (err) {
            console.error('[delivery] no se pudo registrar el evento', type, err.message);
        }
    }

    async function getSettings() {
        return DeliverySettings.findOneAndUpdate(
            { key: 'main' },
            { $setOnInsert: { key: 'main' } },
            { upsert: true, new: true, setDefaultsOnInsert: true }
        );
    }

    // ---------- Stock ----------

    function requiredStock(order) {
        const map = new Map();
        for (const item of order.items || []) {
            if (!item.productId) throw new DeliveryError(`El producto "${item.name}" no tiene referencia al inventario.`, 'stock_ref');
            const variantName = item.variantName || '';
            const key = `${item.productId}|${variantName}`;
            const current = map.get(key) || { productId: item.productId, name: item.name, variantName, quantity: 0 };
            current.quantity += item.quantity || 0;
            map.set(key, current);
        }
        return [...map.values()];
    }

    async function planStock(order) {
        const lines = requiredStock(order);
        const shortages = [];
        const plan = [];
        for (const line of lines) {
            const product = await Product.findById(line.productId).select('name hasVariants stock variants');
            if (!product) {
                shortages.push({ name: line.name, variantName: line.variantName, needed: line.quantity, available: 0, reason: 'Producto no encontrado' });
                continue;
            }
            let available;
            if (line.variantName) {
                const variant = (product.variants || []).find((v) => v.name === line.variantName);
                if (!product.hasVariants || !variant) {
                    shortages.push({ name: product.name, variantName: line.variantName, needed: line.quantity, available: 0, reason: 'Variante no encontrada' });
                    continue;
                }
                available = variant.stock || 0;
            } else {
                available = product.stock || 0;
            }
            if (available < line.quantity) {
                shortages.push({ name: product.name, variantName: line.variantName, needed: line.quantity, available, reason: 'Stock insuficiente' });
            }
            plan.push({ productId: product._id, name: product.name, variantName: line.variantName, quantity: line.quantity, available });
        }
        return { plan, shortages, ok: shortages.length === 0 };
    }

    async function resyncVariantStock(productId) {
        const fresh = await Product.findById(productId).select('variants');
        if (!fresh) return;
        const total = (fresh.variants || []).reduce((sum, v) => sum + (v.stock || 0), 0);
        await Product.updateOne({ _id: productId }, { $set: { stock: total } });
    }

    async function applyLine(line) {
        if (line.variantName) {
            const res = await Product.updateOne(
                { _id: line.productId, variants: { $elemMatch: { name: line.variantName, stock: { $gte: line.quantity } } } },
                { $inc: { 'variants.$.stock': -line.quantity } }
            );
            if (!res.modifiedCount) return false;
            await resyncVariantStock(line.productId);
            return true;
        }
        const res = await Product.updateOne(
            { _id: line.productId, stock: { $gte: line.quantity } },
            { $inc: { stock: -line.quantity } }
        );
        return Boolean(res.modifiedCount);
    }

    async function revertLine(line) {
        if (line.variantName) {
            await Product.updateOne(
                { _id: line.productId, 'variants.name': line.variantName },
                { $inc: { 'variants.$.stock': line.quantity } }
            );
            await resyncVariantStock(line.productId);
            return;
        }
        await Product.updateOne({ _id: line.productId }, { $inc: { stock: line.quantity } });
    }

    // ---------- Pagos y caja ----------

    async function postLedger(payment) {
        if (payment.ledgerStatus === 'registrado') return payment;
        const order = await DeliveryOrder.findById(payment.orderId);
        if (!order) throw new DeliveryError('Pedido del cobro no encontrado.', 'not_found');
        const methodLabel = payment.method === 'transferencia' ? 'transferencia' : 'efectivo';
        const coordsText = order.coords?.lat != null ? `${order.coords.lat},${order.coords.lng}` : '';
        let doc;
        if (payment.concept === 'productos') {
            const earlier = await DeliveryPayment.aggregate([
                { $match: { orderId: order._id, concept: 'productos', _id: { $lt: payment._id } } },
                { $group: { _id: null, total: { $sum: '$amount' } } }
            ]);
            const previously = earlier[0]?.total || 0;
            const cost = money.costShareForPayment(order, previously, payment.amount);
            const split = shop.cajaSplit(payment.amount, cost);
            doc = {
                type: 'ingreso',
                description: `Delivery ${order.number} · Venta de productos (${methodLabel})`,
                amount: payment.amount,
                cost: split.cost,
                reinvestment: split.reinvestment,
                profitNando: split.profitNando,
                profitMayu: split.profitMayu
            };
        } else {
            doc = {
                type: 'ingreso',
                description: `Delivery ${order.number} · Cobro de delivery (${methodLabel})`,
                amount: payment.amount,
                cost: 0,
                reinvestment: 0,
                profitNando: 0,
                profitMayu: 0
            };
        }
        await Transaction.updateOne(
            { _id: payment.transactionId },
            {
                $setOnInsert: {
                    ...doc,
                    date: new Date(),
                    customerName: order.customerName,
                    customerPhone: order.customerPhone,
                    locationCoords: coordsText,
                    isPrinted: true
                }
            },
            { upsert: true }
        );
        payment.ledgerStatus = 'registrado';
        await DeliveryPayment.updateOne({ _id: payment._id }, { $set: { ledgerStatus: 'registrado' } });
        return payment;
    }

    async function applyPaymentToOrder(payment) {
        const field = payment.concept === 'productos' ? 'productsReceived' : 'deliveryReceived';
        const totalField = payment.concept === 'productos' ? '$productsAmount' : '$deliveryFee';
        const claimed = await DeliveryOrder.findOneAndUpdate(
            {
                _id: payment.orderId,
                paymentKeys: { $ne: payment.idempotencyKey },
                logisticsStatus: { $ne: 'cancelado' },
                $expr: { $lte: [{ $add: [`$${field}`, payment.amount] }, totalField] }
            },
            { $inc: { [field]: payment.amount }, $push: { paymentKeys: payment.idempotencyKey } },
            { new: true }
        );
        return Boolean(claimed);
    }

    async function recordPayment(orderId, input) {
        const concept = input.concept;
        if (!['productos', 'delivery'].includes(concept)) throw new DeliveryError('Concepto de cobro inválido.');
        if (!METHODS.includes(input.method)) throw new DeliveryError('Elegí efectivo o transferencia.');
        const amount = money.toGs(input.amount);
        if (amount < 1) throw new DeliveryError('El importe cobrado debe ser mayor a cero.');
        const key = clean(input.key, 160);
        if (!key) throw new DeliveryError('Falta la clave de idempotencia del cobro.');

        const existing = await DeliveryPayment.findOne({ idempotencyKey: key });
        if (existing) {
            if (String(existing.orderId) !== String(orderId)) throw new DeliveryError('La clave del cobro pertenece a otro pedido.', 'conflict');
            const settled = await reconcilePayment(existing);
            return { payment: settled, duplicate: true };
        }

        const order = await DeliveryOrder.findById(orderId);
        if (!order) throw new DeliveryError('Pedido no encontrado.', 'not_found');
        if (order.logisticsStatus === 'cancelado') throw new DeliveryError('El pedido está cancelado: no se pueden registrar cobros.');
        const pending = money.pendingOf(order);
        if (amount > (concept === 'productos' ? pending.products : pending.delivery)) {
            throw new DeliveryError(`El importe supera lo pendiente de ${concept === 'productos' ? 'productos' : 'delivery'} (${money.gs(concept === 'productos' ? pending.products : pending.delivery)}).`, 'over_collect');
        }

        let payment;
        try {
            payment = await DeliveryPayment.create({
                orderId: order._id,
                concept,
                method: input.method,
                amount,
                idempotencyKey: key,
                transactionId: new OID(),
                collectedBy: input.actor,
                source: input.source || 'registro',
                note: clean(input.note, 300)
            });
        } catch (err) {
            if (isDuplicateKey(err)) {
                const again = await DeliveryPayment.findOne({ idempotencyKey: key });
                if (again) return { payment: await reconcilePayment(again), duplicate: true };
            }
            throw err;
        }

        const applied = await applyPaymentToOrder(payment);
        if (!applied) {
            await DeliveryPayment.deleteOne({ _id: payment._id, ledgerStatus: 'pendiente' });
            throw new DeliveryError('El cobro no se pudo aplicar: el pedido cambió o el importe supera lo pendiente.', 'over_collect');
        }
        await postLedger(payment);
        await log('cobro_registrado', {
            orderId: order._id,
            actor: input.actor,
            data: { concept, method: input.method, amount, paymentId: String(payment._id), transactionId: String(payment.transactionId) }
        });
        return { payment, duplicate: false };
    }

    async function reconcilePayment(payment) {
        if (payment.ledgerStatus === 'registrado') return payment;
        const order = await DeliveryOrder.findById(payment.orderId).select('paymentKeys');
        if (!order) return payment;
        if (!order.paymentKeys.includes(payment.idempotencyKey)) {
            const applied = await applyPaymentToOrder(payment);
            if (!applied) {
                await DeliveryPayment.deleteOne({ _id: payment._id, ledgerStatus: 'pendiente' });
                throw new DeliveryError('Un cobro incompleto no se pudo aplicar y fue descartado.', 'over_collect');
            }
        }
        return postLedger(payment);
    }

    async function reconcileOrder(orderId) {
        const pendings = await DeliveryPayment.find({ orderId, ledgerStatus: 'pendiente' });
        for (const payment of pendings) {
            try { await reconcilePayment(payment); } catch (err) { console.error('[delivery] conciliación', err.message); }
        }
        return pendings.length;
    }

    // ---------- Pedidos ----------

    async function createOrder(input, actor) {
        const name = clean(input.customerName, 120);
        if (!name) throw new DeliveryError('Ingresá el nombre del cliente.');
        const phone = shop.normalizePhone(input.customerPhone);
        if (phone.length < 9) throw new DeliveryError('Ingresá un número de WhatsApp válido.');
        const city = clean(input.city, 80);
        if (!city) throw new DeliveryError('Elegí o escribí la ciudad.');
        const address = clean(input.address, 300);
        const locationRaw = clean(input.location, 600);
        if (!address && !locationRaw) throw new DeliveryError('Ingresá la dirección o la ubicación del cliente.');

        const idem = clean(input.idempotencyKey, 120);
        if (idem) {
            const dup = await DeliveryOrder.findOne({ idempotencyKey: idem });
            if (dup) return { order: dup, duplicate: true };
        }

        const rawItems = input.items || [];
        if (!rawItems.length) throw new DeliveryError('Seleccioná al menos un producto.');
        const ids = [...new Set(rawItems.map((i) => i.productId))];
        if (ids.some((id) => !isObjectId(id))) throw new DeliveryError('Producto inválido.');
        const products = await Product.find({ _id: { $in: ids } }).select('name costPrice hasVariants variants');
        const byId = new Map(products.map((p) => [String(p._id), p]));
        const items = rawItems.map((raw) => {
            const product = byId.get(String(raw.productId));
            if (!product) throw new DeliveryError('Producto no encontrado.', 'not_found');
            return {
                productId: product._id,
                name: product.name,
                variantName: clean(raw.variantName, 80),
                quantity: raw.quantity,
                unitPrice: raw.sellPrice,
                unitCost: product.costPrice || 0
            };
        });
        const productsAmount = items.reduce((sum, i) => sum + (i.unitPrice * i.quantity), 0);
        if (productsAmount <= 0) throw new DeliveryError('El monto de los productos debe ser mayor a cero.');

        const deliveryFee = money.toGs(input.deliveryFee);
        let zone = null;
        if (input.zoneId && isObjectId(input.zoneId)) zone = await DeliveryZone.findById(input.zoneId);

        if (!PAYMENT_MODES.includes(input.paymentMode)) throw new DeliveryError('Elegí la modalidad de pago.');
        const paid = money.resolveInitialPayment({
            mode: input.paymentMode,
            productsAmount,
            deliveryFee,
            paidProducts: input.paidProducts,
            paidDelivery: input.paidDelivery
        });
        if (paid.products + paid.delivery > 0 && !METHODS.includes(input.method)) {
            throw new DeliveryError('Indicá si lo recibido fue en efectivo o por transferencia.');
        }

        const point = geo.parseLocation(locationRaw);
        const base = {
            idempotencyKey: idem || undefined,
            customerName: name,
            customerPhone: phone,
            city,
            address,
            locationRaw,
            coords: point || { lat: null, lng: null },
            geoStatus: point ? 'valid' : 'pendiente_geo',
            items,
            productsAmount,
            deliveryFee,
            totalAmount: productsAmount + deliveryFee,
            zoneId: zone ? zone._id : null,
            zoneName: zone ? [zone.city, zone.area].filter(Boolean).join(' · ') : '',
            feeManual: Boolean(zone && zone.price !== deliveryFee) || !zone,
            notes: clean(input.notes, 500),
            paymentMode: input.paymentMode,
            createdBy: actor
        };

        let order;
        for (let attempt = 0; attempt < 5 && !order; attempt += 1) {
            try {
                order = await DeliveryOrder.create({ ...base, number: makeNumber(), publicToken: makeToken() });
            } catch (err) {
                if (isDuplicateKey(err) && idem && /idempotencyKey/.test(err.message || '')) {
                    const dup = await DeliveryOrder.findOne({ idempotencyKey: idem });
                    if (dup) return { order: dup, duplicate: true };
                }
                if (!isDuplicateKey(err)) throw err;
            }
        }
        if (!order) throw new DeliveryError('No se pudo generar el número del pedido. Intentá de nuevo.', 'conflict');
        await log('pedido_creado', { orderId: order._id, actor, data: { number: order.number, total: order.totalAmount, mode: order.paymentMode } });

        const initial = [['productos', paid.products], ['delivery', paid.delivery]];
        for (const [concept, amount] of initial) {
            if (amount > 0) {
                await recordPayment(order._id, {
                    concept,
                    amount,
                    method: input.method,
                    key: `${order.number}:registro:${concept}`,
                    actor,
                    source: 'registro'
                });
            }
        }
        return { order: await DeliveryOrder.findById(order._id), duplicate: false };
    }

    async function confirmDelivery(orderId, { actor, collections = [], note = '' }) {
        const order = await DeliveryOrder.findById(orderId);
        if (!order) throw new DeliveryError('Pedido no encontrado.', 'not_found');
        if (order.logisticsStatus === 'cancelado') throw new DeliveryError('El pedido está cancelado: no se puede confirmar la entrega.');

        const processCollections = async () => {
            const results = [];
            for (const collection of collections) {
                results.push(await recordPayment(order._id, {
                    ...collection,
                    actor,
                    source: actor.kind === 'repartidor' ? 'entrega' : 'administrador'
                }));
            }
            return results;
        };

        if (order.stockState === 'deducted') {
            await processCollections();
            return { alreadyDone: true, order: await DeliveryOrder.findById(orderId) };
        }
        if (order.stockState === 'processing') {
            throw new DeliveryError('Hay otra confirmación de entrega en curso para este pedido. Verificá el estado antes de reintentar.', 'in_progress');
        }

        const pending = money.pendingOf(order);
        for (const collection of collections) {
            const available = collection.concept === 'productos' ? pending.products : pending.delivery;
            if (money.toGs(collection.amount) > available) {
                throw new DeliveryError('El monto cobrado supera lo pendiente del pedido.', 'over_collect');
            }
        }

        const stock = await planStock(order);
        if (!stock.ok) {
            throw new DeliveryError('No hay stock suficiente para confirmar la entrega. No se descontó nada.', 'insufficient_stock', { shortages: stock.shortages });
        }

        const claimed = await DeliveryOrder.findOneAndUpdate(
            { _id: order._id, stockState: 'none', logisticsStatus: { $ne: 'cancelado' } },
            { $set: { stockState: 'processing' } },
            { new: false }
        );
        if (!claimed) {
            let fresh = await DeliveryOrder.findById(orderId);
            for (let i = 0; i < 40 && fresh && fresh.stockState === 'processing'; i += 1) {
                await new Promise((resolve) => setTimeout(resolve, 100));
                fresh = await DeliveryOrder.findById(orderId);
            }
            if (fresh && fresh.stockState === 'deducted') {
                await processCollections();
                return { alreadyDone: true, order: fresh };
            }
            throw new DeliveryError('El pedido cambió mientras se confirmaba. Actualizá la página.', 'conflict');
        }

        const done = [];
        try {
            for (const line of stock.plan) {
                const ok = await applyLine(line);
                if (!ok) throw new DeliveryError(`Sin stock suficiente: ${line.name}${line.variantName ? ` (${line.variantName})` : ''}.`, 'insufficient_stock', {
                    shortages: [{ name: line.name, variantName: line.variantName, needed: line.quantity, available: 0, reason: 'Stock insuficiente' }]
                });
                done.push(line);
            }
        } catch (err) {
            for (const line of done) {
                try { await revertLine(line); } catch (revertErr) { console.error('[delivery] reversión de stock', revertErr.message); }
            }
            await DeliveryOrder.updateOne({ _id: order._id, stockState: 'processing' }, { $set: { stockState: 'none' } });
            throw err;
        }

        const settings = await getSettings();
        const zone = order.zoneId ? await DeliveryZone.findById(order.zoneId) : null;
        const set = {
            stockState: 'deducted',
            stockDeductedAt: new Date(),
            stockConfirmedBy: actor,
            stockLines: stock.plan.map((l) => ({ productId: l.productId, variantName: l.variantName, quantity: l.quantity })),
            logisticsStatus: 'entregado',
            deliveredAt: new Date(),
            closedAt: new Date()
        };
        if (order.driverId) {
            set.driverEarning = money.driverEarning({ settings, zone, deliveryFee: order.deliveryFee });
        }
        await DeliveryOrder.updateOne({ _id: order._id }, { $set: set });
        await log('entrega_confirmada', {
            orderId: order._id,
            actor,
            data: {
                origen: actor.kind,
                nota: clean(note, 300),
                stock: stock.plan.map((l) => ({ producto: l.name, variante: l.variantName, cantidad: l.quantity }))
            }
        });
        await processCollections();
        return { alreadyDone: false, order: await DeliveryOrder.findById(orderId) };
    }

    async function closeOrder(orderId, status, { actor, reason }) {
        if (!['cancelado', 'no_entregado'].includes(status)) throw new DeliveryError('Estado inválido.');
        const why = clean(reason, 300);
        if (!why) throw new DeliveryError('Indicá el motivo.');
        const filter = { _id: orderId, stockState: 'none', logisticsStatus: { $nin: ['entregado', 'cancelado'] } };
        if (status === 'cancelado') {
            filter.productsReceived = 0;
            filter.deliveryReceived = 0;
        }
        const updated = await DeliveryOrder.findOneAndUpdate(filter, { $set: { logisticsStatus: status, closedAt: new Date() } }, { new: true });
        if (!updated) {
            throw new DeliveryError(status === 'cancelado'
                ? 'No se puede cancelar: el pedido ya fue entregado, cancelado o tiene dinero recibido que requiere una devolución manual.'
                : 'No se puede marcar como no entregado: el pedido ya fue entregado o cerrado.', 'conflict');
        }
        await log(status === 'cancelado' ? 'pedido_cancelado' : 'pedido_no_entregado', { orderId, actor, data: { motivo: why } });
        return updated;
    }

    // ---------- Liquidaciones ----------

    async function requestSettlement(driverId, input) {
        const driver = await DeliveryDriver.findById(driverId);
        if (!driver) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
        const orders = await DeliveryOrder.find({
            driverId: driver._id,
            logisticsStatus: 'entregado',
            earningSettlementId: null,
            driverEarning: { $ne: null }
        }).select('_id');
        const payments = await DeliveryPayment.find({
            'collectedBy.kind': 'repartidor',
            'collectedBy.id': String(driver._id),
            method: 'efectivo',
            settlementId: null,
            ledgerStatus: 'registrado'
        }).select('_id');
        if (!orders.length && !payments.length) throw new DeliveryError('No hay entregas ni cobros pendientes de liquidar.', 'nothing');

        const settlement = await DeliverySettlement.create({
            number: makeSettlementNumber(),
            driverId: driver._id,
            status: 'pendiente',
            declaredTransferAmount: money.toGs(input.transferAmount),
            transferMethod: clean(input.method, 60),
            transferDate: input.transferDate ? new Date(input.transferDate) : new Date(),
            receiptUrl: clean(input.receiptUrl, 500),
            note: clean(input.note, 500)
        });

        const orderIds = orders.map((o) => o._id);
        const paymentIds = payments.map((p) => p._id);
        const claimedOrders = await DeliveryOrder.updateMany(
            { _id: { $in: orderIds }, earningSettlementId: null },
            { $set: { earningSettlementId: settlement._id } }
        );
        const claimedPayments = await DeliveryPayment.updateMany(
            { _id: { $in: paymentIds }, settlementId: null },
            { $set: { settlementId: settlement._id } }
        );
        if (claimedOrders.modifiedCount !== orderIds.length || claimedPayments.modifiedCount !== paymentIds.length) {
            await DeliveryOrder.updateMany({ earningSettlementId: settlement._id }, { $set: { earningSettlementId: null } });
            await DeliveryPayment.updateMany({ settlementId: settlement._id }, { $set: { settlementId: null } });
            await DeliverySettlement.deleteOne({ _id: settlement._id });
            throw new DeliveryError('Los datos cambiaron mientras se creaba la liquidación. Intentá de nuevo.', 'conflict');
        }

        const earnings = await DeliveryOrder.aggregate([
            { $match: { _id: { $in: orderIds } } },
            { $group: { _id: null, total: { $sum: '$driverEarning' } } }
        ]);
        const cash = await DeliveryPayment.aggregate([
            { $match: { _id: { $in: paymentIds } } },
            { $group: { _id: null, total: { $sum: '$amount' } } }
        ]);
        settlement.orderIds = orderIds;
        settlement.paymentIds = paymentIds;
        settlement.earningsAmount = earnings[0]?.total || 0;
        settlement.cashHeldAmount = cash[0]?.total || 0;
        await settlement.save();
        await log('liquidacion_solicitada', {
            settlementId: settlement._id,
            actor: { kind: 'repartidor', id: String(driver._id), name: driver.name },
            data: { number: settlement.number, ganancias: settlement.earningsAmount, efectivo: settlement.cashHeldAmount, declarado: settlement.declaredTransferAmount }
        });
        return settlement;
    }

    async function postSettlementExpense(settlement) {
        if (!settlement.expenseTransactionId) return;
        const driver = await DeliveryDriver.findById(settlement.driverId).select('name');
        await Transaction.updateOne(
            { _id: settlement.expenseTransactionId },
            {
                $setOnInsert: {
                    type: 'egreso',
                    description: `Delivery · Pago a repartidor ${driver?.name || ''} · Liquidación ${settlement.number}`.replace(/\s+·\s+·/g, ' ·'),
                    amount: settlement.earningsAmount,
                    cost: 0,
                    reinvestment: 0,
                    profitNando: 0,
                    profitMayu: 0,
                    date: new Date(),
                    customerName: driver?.name || 'Repartidor',
                    customerPhone: '',
                    locationCoords: '',
                    isPrinted: true
                }
            },
            { upsert: true }
        );
    }

    async function approveSettlement(settlementId, { actor, note }) {
        const current = await DeliverySettlement.findById(settlementId);
        if (!current) throw new DeliveryError('Liquidación no encontrada.', 'not_found');
        if (current.status === 'aprobada') return { alreadyDone: true, settlement: current };
        if (current.status === 'rechazada') throw new DeliveryError('La liquidación ya fue rechazada.', 'conflict');

        let settlement = current;
        if (current.status === 'pendiente') {
            const set = { status: 'procesando', decidedBy: actor, decidedAt: new Date(), decisionNote: clean(note, 300) };
            if (current.earningsAmount > 0) set.expenseTransactionId = new OID();
            const claimed = await DeliverySettlement.findOneAndUpdate(
                { _id: current._id, status: 'pendiente' },
                { $set: set },
                { new: true }
            );
            if (!claimed) {
                const fresh = await DeliverySettlement.findById(settlementId);
                if (fresh.status === 'aprobada') return { alreadyDone: true, settlement: fresh };
                if (fresh.status !== 'procesando') throw new DeliveryError('La liquidación ya fue resuelta.', 'conflict');
                settlement = fresh;
            } else {
                settlement = claimed;
            }
        }
        await postSettlementExpense(settlement);
        const done = await DeliverySettlement.findOneAndUpdate(
            { _id: settlement._id, status: 'procesando' },
            { $set: { status: 'aprobada' } },
            { new: true }
        );
        if (done) {
            await log('liquidacion_aprobada', {
                settlementId: settlement._id,
                actor,
                data: { number: settlement.number, egreso: settlement.earningsAmount, transactionId: settlement.expenseTransactionId ? String(settlement.expenseTransactionId) : null }
            });
        }
        return { alreadyDone: false, settlement: done || await DeliverySettlement.findById(settlementId) };
    }

    async function rejectSettlement(settlementId, { actor, note }) {
        const reason = clean(note, 300);
        if (!reason) throw new DeliveryError('Indicá el motivo del rechazo.');
        const claimed = await DeliverySettlement.findOneAndUpdate(
            { _id: settlementId, status: 'pendiente' },
            { $set: { status: 'rechazada', decidedBy: actor, decidedAt: new Date(), decisionNote: reason } },
            { new: true }
        );
        if (!claimed) throw new DeliveryError('Solo se puede rechazar una liquidación pendiente.', 'conflict');
        await DeliveryOrder.updateMany({ earningSettlementId: claimed._id }, { $set: { earningSettlementId: null } });
        await DeliveryPayment.updateMany({ settlementId: claimed._id }, { $set: { settlementId: null } });
        await log('liquidacion_rechazada', { settlementId: claimed._id, actor, data: { number: claimed.number, motivo: reason } });
        return claimed;
    }

    // ---------- Impresión térmica de delivery ----------

    function printableFilter(extra = {}) {
        const leaseLimit = new Date(Date.now() - PRINT_LEASE_MS);
        return {
            logisticsStatus: { $nin: ['cancelado'] },
            $or: [
                { printState: 'pending' },
                { printState: 'printing', printLeaseAt: { $lt: leaseLimit } }
            ],
            ...extra
        };
    }

    async function pendingPrint() {
        return DeliveryOrder.find(printableFilter()).sort({ createdAt: 1 });
    }

    async function leasePrint({ ids, all }, actor) {
        let targets;
        if (all) {
            targets = (await pendingPrint()).map((o) => o._id);
        } else {
            targets = (ids || []).filter(isObjectId).map((id) => new OID(id));
        }
        const batchId = crypto.randomBytes(9).toString('base64url');
        const leased = [];
        for (const id of targets) {
            const res = await DeliveryOrder.updateOne(
                printableFilter({ _id: id }),
                { $set: { printState: 'printing', printBatchId: batchId, printLeaseAt: new Date() } }
            );
            if (res.modifiedCount === 1) leased.push(id);
        }
        const orders = leased.length
            ? await DeliveryOrder.find({ _id: { $in: leased }, printBatchId: batchId }).sort({ createdAt: 1 })
            : [];
        if (orders.length) await log('impresion_iniciada', { actor, data: { batchId, pedidos: orders.map((o) => o.number) } });
        return { batchId, orders };
    }

    async function confirmPrint(batchId, actor) {
        const orders = await DeliveryOrder.find({ printBatchId: batchId, printState: 'printing' }).select('_id number');
        const res = await DeliveryOrder.updateMany(
            { printBatchId: batchId, printState: 'printing' },
            { $set: { printState: 'printed', printedAt: new Date() }, $inc: { printCount: 1 } }
        );
        if (res.modifiedCount) {
            await log('impresion_confirmada', { actor, data: { batchId, pedidos: orders.map((o) => o.number) } });
        }
        return res.modifiedCount;
    }

    async function releasePrint(batchId, actor) {
        const res = await DeliveryOrder.updateMany(
            { printBatchId: batchId, printState: 'printing' },
            { $set: { printState: 'pending', printBatchId: '' } }
        );
        if (res.modifiedCount) await log('impresion_liberada', { actor, data: { batchId } });
        return res.modifiedCount;
    }

    async function requestReprint(orderId, { actor, reason }) {
        const why = clean(reason, 300);
        if (!why) throw new DeliveryError('Indicá el motivo de la reimpresión.');
        const updated = await DeliveryOrder.findOneAndUpdate(
            { _id: orderId, printState: 'printed', logisticsStatus: { $ne: 'cancelado' } },
            { $set: { printState: 'pending', printBatchId: '' } },
            { new: true }
        );
        if (!updated) throw new DeliveryError('Solo se puede reimprimir un ticket que ya fue impreso.', 'conflict');
        await log('reimpresion_autorizada', { orderId, actor, data: { motivo: why, impresiones: updated.printCount } });
        return updated;
    }

    // ---------- Consultas ----------

    function paymentFilter(state) {
        const pending = { $add: [{ $subtract: ['$productsAmount', '$productsReceived'] }, { $subtract: ['$deliveryFee', '$deliveryReceived'] }] };
        const received = { $add: ['$productsReceived', '$deliveryReceived'] };
        if (state === 'pagado') return { $expr: { $eq: [pending, 0] } };
        if (state === 'pendiente') return { $expr: { $and: [{ $gt: [pending, 0] }, { $eq: [received, 0] }] } };
        if (state === 'parcial') return { $expr: { $and: [{ $gt: [pending, 0] }, { $gt: [received, 0] }] } };
        return {};
    }

    async function listOrders(filters = {}) {
        const query = {};
        if (filters.status && require('./models').ORDER_STATUSES.includes(filters.status)) query.logisticsStatus = filters.status;
        if (filters.city) query.city = new RegExp(`^${String(filters.city).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i');
        if (filters.driverId && isObjectId(filters.driverId)) query.driverId = filters.driverId;
        if (filters.driverId === 'none') query.driverId = null;
        const range = {};
        if (filters.from && !Number.isNaN(Date.parse(filters.from))) range.$gte = new Date(`${filters.from}T00:00:00-03:00`);
        if (filters.to && !Number.isNaN(Date.parse(filters.to))) range.$lte = new Date(`${filters.to}T23:59:59.999-03:00`);
        if (Object.keys(range).length) query.createdAt = range;
        Object.assign(query, paymentFilter(filters.payment));
        return DeliveryOrder.find(query).sort({ createdAt: -1 }).limit(200);
    }

    async function dashboard() {
        const byStatus = await DeliveryOrder.aggregate([{ $group: { _id: '$logisticsStatus', count: { $sum: 1 } } }]);
        const counts = Object.fromEntries(byStatus.map((s) => [s._id, s.count]));
        const pendingMoney = await DeliveryOrder.aggregate([
            { $match: { logisticsStatus: { $nin: ['cancelado', 'no_entregado'] } } },
            { $group: {
                _id: null,
                products: { $sum: { $subtract: ['$productsAmount', '$productsReceived'] } },
                delivery: { $sum: { $subtract: ['$deliveryFee', '$deliveryReceived'] } }
            } }
        ]);
        const received = await DeliveryPayment.aggregate([
            { $match: { ledgerStatus: 'registrado' } },
            { $group: { _id: { concept: '$concept', method: '$method' }, total: { $sum: '$amount' } } }
        ]);
        const heldByDrivers = await DeliveryPayment.aggregate([
            { $match: { 'collectedBy.kind': 'repartidor', method: 'efectivo', settlementId: null, ledgerStatus: 'registrado' } },
            { $group: { _id: null, total: { $sum: '$amount' } } }
        ]);
        const settled = await DeliverySettlement.aggregate([
            { $match: { status: 'aprobada' } },
            { $group: { _id: null, total: { $sum: '$earningsAmount' } } }
        ]);
        const activeDrivers = await DeliveryDriver.countDocuments({ active: true });
        const pendingSettlements = await DeliverySettlement.countDocuments({ status: 'pendiente' });
        const receivedMap = { efectivo: 0, transferencia: 0, productos: 0, delivery: 0 };
        for (const row of received) {
            receivedMap[row._id.method] += row.total;
            receivedMap[row._id.concept] += row.total;
        }
        return {
            counts,
            pendingProducts: pendingMoney[0]?.products || 0,
            pendingDelivery: pendingMoney[0]?.delivery || 0,
            received: receivedMap,
            heldByDrivers: heldByDrivers[0]?.total || 0,
            settledEarnings: settled[0]?.total || 0,
            activeDrivers,
            pendingSettlements
        };
    }

    return {
        models: M,
        DeliveryError,
        getSettings,
        planStock,
        recordPayment,
        reconcileOrder,
        createOrder,
        confirmDelivery,
        closeOrder,
        requestSettlement,
        approveSettlement,
        rejectSettlement,
        pendingPrint,
        leasePrint,
        confirmPrint,
        releasePrint,
        requestReprint,
        listOrders,
        dashboard,
        log
    };
}

module.exports = { createDeliveryService, DeliveryError, isObjectId, clean, PRINT_LEASE_MS };
