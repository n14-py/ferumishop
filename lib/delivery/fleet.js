'use strict';

const bcrypt = require('bcrypt');
const mongoose = require('mongoose');
const money = require('./money');
const geo = require('./geo');
const { DeliveryError, clean, isObjectId } = require('./service');

const ACTIVE_STATUSES = ['asignado', 'en_camino', 'llego'];
const REASSIGNABLE = ['pendiente', 'asignado', 'en_camino', 'llego', 'no_entregado'];
const UNASSIGNABLE = ['pendiente', 'asignado', 'en_camino', 'llego'];
const MAX_FAILED_LOGINS = 5;
const LOCK_MS = 15 * 60 * 1000;
const MIN_PASSWORD = 8;
const DUMMY_HASH = bcrypt.hashSync('ferumi-dummy-password', 10);

function normalizeUsername(value) {
    return String(value || '').trim().toLowerCase();
}

function assertUsername(username) {
    if (!/^[a-z0-9._-]{3,30}$/.test(username)) {
        throw new DeliveryError('El usuario debe tener entre 3 y 30 caracteres: letras, números, punto, guion o guion bajo.');
    }
}

function assertPassword(password) {
    const value = String(password || '');
    if (value.length < MIN_PASSWORD) throw new DeliveryError(`La contraseña debe tener al menos ${MIN_PASSWORD} caracteres.`);
    if (value.length > 100) throw new DeliveryError('La contraseña es demasiado larga.');
    return value;
}

function repartidorActor(driver) {
    return { kind: 'repartidor', id: String(driver._id), name: driver.name };
}

function createFleetService(svc) {
    const { DeliveryOrder, DeliveryPayment, DeliverySettlement, DeliveryDriver, DeliveryRun } = svc.models;

    // ---------- Cuentas de repartidores ----------

    async function createDriver(input, actor) {
        const username = normalizeUsername(input.username);
        assertUsername(username);
        const name = clean(input.name, 80);
        if (!name) throw new DeliveryError('Ingresá el nombre del repartidor.');
        const password = assertPassword(input.password);
        if (await DeliveryDriver.exists({ username })) throw new DeliveryError('Ya existe un repartidor con ese usuario.', 'conflict');
        const driver = await DeliveryDriver.create({
            username,
            name,
            phone: clean(input.phone, 30),
            notes: clean(input.notes, 300),
            passwordHash: await bcrypt.hash(password, 10)
        });
        await svc.log('repartidor_creado', { actor, data: { driverId: String(driver._id), username } });
        return driver;
    }

    async function updateDriver(driverId, input, actor) {
        const name = clean(input.name, 80);
        if (!name) throw new DeliveryError('Ingresá el nombre del repartidor.');
        const driver = await DeliveryDriver.findByIdAndUpdate(
            driverId,
            { $set: { name, phone: clean(input.phone, 30), notes: clean(input.notes, 300) } },
            { new: true }
        );
        if (!driver) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
        await svc.log('repartidor_editado', { actor, data: { driverId: String(driver._id) } });
        return driver;
    }

    async function setActive(driverId, active, actor) {
        const update = active
            ? { $set: { active: true, failedLogins: 0, lockedUntil: null } }
            : { $set: { active: false }, $inc: { sessionVersion: 1 } };
        const driver = await DeliveryDriver.findByIdAndUpdate(driverId, update, { new: true });
        if (!driver) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
        await svc.log(active ? 'repartidor_activado' : 'repartidor_desactivado', { actor, data: { driverId: String(driver._id) } });
        return driver;
    }

    async function resetPassword(driverId, password, actor) {
        const value = assertPassword(password);
        const driver = await DeliveryDriver.findByIdAndUpdate(
            driverId,
            { $set: { passwordHash: await bcrypt.hash(value, 10), failedLogins: 0, lockedUntil: null }, $inc: { sessionVersion: 1 } },
            { new: true }
        );
        if (!driver) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
        await svc.log('repartidor_clave_restablecida', { actor, data: { driverId: String(driver._id) } });
        return driver;
    }

    async function authenticate(usernameInput, password) {
        const username = normalizeUsername(usernameInput);
        const generic = new DeliveryError('Usuario o contraseña incorrectos.', 'auth');
        const driver = username && username.length <= 60 ? await DeliveryDriver.findOne({ username }) : null;
        if (!driver) {
            await bcrypt.compare(String(password || ''), DUMMY_HASH);
            throw generic;
        }
        if (driver.lockedUntil && driver.lockedUntil > new Date()) {
            throw new DeliveryError('Demasiados intentos fallidos. Esperá unos minutos o pedile al administrador que restablezca tu clave.', 'locked');
        }
        const ok = await bcrypt.compare(String(password || '').slice(0, 100), driver.passwordHash);
        if (!ok) {
            const failed = (driver.failedLogins || 0) + 1;
            const set = { failedLogins: failed };
            if (failed >= MAX_FAILED_LOGINS) {
                set.lockedUntil = new Date(Date.now() + LOCK_MS);
                set.failedLogins = 0;
            }
            await DeliveryDriver.updateOne({ _id: driver._id }, { $set: set });
            throw generic;
        }
        if (!driver.active) throw new DeliveryError('Tu cuenta está desactivada. Contactá al administrador.', 'inactive');
        await DeliveryDriver.updateOne({ _id: driver._id }, { $set: { failedLogins: 0, lockedUntil: null, lastLoginAt: new Date() } });
        return driver;
    }

    async function driverFromSession(parsed) {
        if (!parsed || !isObjectId(parsed.driverId)) return null;
        const driver = await DeliveryDriver.findById(parsed.driverId);
        if (!driver || !driver.active) return null;
        if ((driver.sessionVersion || 1) !== parsed.version) return null;
        return driver;
    }

    // ---------- Asignación ----------

    async function assignOrders(orderIds, driverId, actor) {
        if (!isObjectId(driverId)) throw new DeliveryError('Elegí un repartidor.');
        const driver = await DeliveryDriver.findById(driverId);
        if (!driver) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
        if (!driver.active) throw new DeliveryError('El repartidor está desactivado.');
        const ids = [...new Set((orderIds || []).map(String))].filter(isObjectId);
        if (!ids.length) throw new DeliveryError('Elegí al menos un pedido.');

        let assigned = 0;
        const skipped = [];
        for (const id of ids) {
            const before = await DeliveryOrder.findOneAndUpdate(
                { _id: id, stockState: 'none', logisticsStatus: { $in: REASSIGNABLE } },
                { $set: { driverId: driver._id, logisticsStatus: 'asignado', assignedAt: new Date(), onTheWayAt: null, arrivedAt: null, closedAt: null } },
                { new: false }
            );
            if (!before) {
                const order = await DeliveryOrder.findById(id).select('number');
                skipped.push(order ? order.number : id);
                continue;
            }
            assigned += 1;
            await svc.log('pedido_asignado', {
                orderId: before._id,
                actor,
                data: { repartidor: driver.name, anterior: before.driverId ? String(before.driverId) : null }
            });
        }
        return { assigned, skipped, driver };
    }

    async function unassignOrder(orderId, actor) {
        const before = await DeliveryOrder.findOneAndUpdate(
            { _id: orderId, stockState: 'none', logisticsStatus: { $in: UNASSIGNABLE }, driverId: { $ne: null } },
            { $set: { driverId: null, logisticsStatus: 'pendiente', assignedAt: null, onTheWayAt: null, arrivedAt: null } },
            { new: false }
        );
        if (!before) throw new DeliveryError('El pedido no tiene repartidor o ya no se puede desasignar.', 'conflict');
        await svc.log('pedido_desasignado', { orderId: before._id, actor, data: { anterior: String(before.driverId) } });
        return before;
    }

    // ---------- Acciones del repartidor ----------

    async function ownedOrder(driverId, orderId) {
        if (!isObjectId(orderId)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
        const order = await DeliveryOrder.findOne({ _id: orderId, driverId });
        if (!order) throw new DeliveryError('Pedido no encontrado.', 'not_found');
        return order;
    }

    async function driverSetStatus(driver, orderId, action, { reason } = {}) {
        await ownedOrder(driver._id, orderId);
        const actor = repartidorActor(driver);
        const now = new Date();
        let filter;
        let set;
        let eventType;
        if (action === 'en_camino') {
            filter = { logisticsStatus: 'asignado' };
            set = { logisticsStatus: 'en_camino', onTheWayAt: now };
            eventType = 'pedido_en_camino';
        } else if (action === 'llego') {
            filter = { logisticsStatus: { $in: ['asignado', 'en_camino'] } };
            set = { logisticsStatus: 'llego', arrivedAt: now };
            eventType = 'pedido_llego';
        } else if (action === 'no_entregado') {
            const why = clean(reason, 300);
            if (!why) throw new DeliveryError('Contá por qué no se pudo entregar.');
            filter = { logisticsStatus: { $in: ACTIVE_STATUSES }, stockState: 'none' };
            set = { logisticsStatus: 'no_entregado', closedAt: now, driverNote: why };
            eventType = 'pedido_no_entregado';
        } else {
            throw new DeliveryError('Acción inválida.');
        }
        const updated = await DeliveryOrder.findOneAndUpdate({ _id: orderId, driverId: driver._id, ...filter }, { $set: set }, { new: true });
        if (!updated) throw new DeliveryError('El pedido ya cambió de estado. Actualizá la pantalla.', 'conflict');
        await svc.log(eventType, { orderId: updated._id, actor, data: action === 'no_entregado' ? { motivo: set.driverNote, origen: 'repartidor' } : { origen: 'repartidor' } });
        return updated;
    }

    async function driverConfirmDelivery(driver, orderId, input = {}) {
        const order = await ownedOrder(driver._id, orderId);
        if (order.logisticsStatus === 'cancelado') throw new DeliveryError('El pedido fue cancelado por el administrador.');
        const actor = repartidorActor(driver);
        const pending = money.pendingOf(order);
        const clientKey = clean(input.key, 60);
        if (!clientKey) throw new DeliveryError('Falta la clave de la operación. Actualizá la pantalla.');
        const collections = [];
        const replay = order.stockState === 'deducted';
        for (const [concept, available] of [['productos', replay ? Infinity : pending.products], ['delivery', replay ? Infinity : pending.delivery]]) {
            const raw = input[concept] || {};
            const amount = money.toGs(raw.amount);
            if (amount <= 0) continue;
            if (amount > available) throw new DeliveryError(`Lo cobrado por ${concept === 'productos' ? 'productos' : 'delivery'} supera lo pendiente (${money.gs(available)}).`, 'over_collect');
            if (!['efectivo', 'transferencia'].includes(raw.method)) throw new DeliveryError(`Elegí cómo te pagaron ${concept === 'productos' ? 'los productos' : 'el delivery'}.`);
            collections.push({ concept, amount, method: raw.method, key: `driver:${order._id}:${concept}:${clientKey}` });
        }
        const result = await svc.confirmDelivery(order._id, { actor, collections, note: input.note });
        return result;
    }

    async function updateLocation(orderId, raw, actor, driverId = null) {
        if (!isObjectId(orderId)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
        const text = clean(raw, 500);
        const parsed = geo.parseLocation(text);
        if (!parsed) throw new DeliveryError('No pude leer esa ubicación. Pegá un enlace de Google Maps o las coordenadas (ej. -25.2866,-57.6470) dentro de Paraguay.');
        const filter = { _id: orderId, logisticsStatus: { $nin: ['entregado', 'cancelado'] } };
        if (driverId) filter.driverId = driverId;
        const updated = await DeliveryOrder.findOneAndUpdate(
            filter,
            { $set: { coords: { lat: parsed.lat, lng: parsed.lng }, geoStatus: 'valid', locationRaw: text } },
            { new: true }
        );
        if (!updated) throw new DeliveryError('Pedido no encontrado o ya cerrado.', 'not_found');
        await svc.log('ubicacion_corregida', { orderId: updated._id, actor, data: { lat: parsed.lat, lng: parsed.lng } });
        return updated;
    }

    // ---------- Consultas del repartidor ----------

    async function activeOrders(driverId) {
        return DeliveryOrder.find({ driverId, logisticsStatus: { $in: ACTIVE_STATUSES } }).sort({ assignedAt: 1, createdAt: 1 });
    }

    async function historyOrders(driverId, limit = 80) {
        return DeliveryOrder.find({ driverId, logisticsStatus: { $in: ['entregado', 'no_entregado'] } })
            .sort({ closedAt: -1, updatedAt: -1 })
            .limit(limit);
    }

    async function finance(driverId) {
        const oid = new mongoose.Types.ObjectId(String(driverId));
        const [delivered, earningsAll, earningsOpen, collected, cashOpen, settled, pendingRequests, settlements] = await Promise.all([
            DeliveryOrder.countDocuments({ driverId: oid, logisticsStatus: 'entregado' }),
            DeliveryOrder.aggregate([{ $match: { driverId: oid, logisticsStatus: 'entregado' } }, { $group: { _id: null, t: { $sum: { $ifNull: ['$driverEarning', 0] } } } }]),
            DeliveryOrder.aggregate([{ $match: { driverId: oid, logisticsStatus: 'entregado', earningSettlementId: null, driverEarning: { $ne: null } } }, { $group: { _id: null, t: { $sum: '$driverEarning' } } }]),
            DeliveryPayment.aggregate([
                { $match: { 'collectedBy.kind': 'repartidor', 'collectedBy.id': String(oid), ledgerStatus: 'registrado' } },
                { $group: { _id: '$method', t: { $sum: '$amount' } } }
            ]),
            DeliveryPayment.aggregate([
                { $match: { 'collectedBy.kind': 'repartidor', 'collectedBy.id': String(oid), method: 'efectivo', settlementId: null, ledgerStatus: 'registrado' } },
                { $group: { _id: null, t: { $sum: '$amount' } } }
            ]),
            DeliverySettlement.aggregate([{ $match: { driverId: oid, status: 'aprobada' } }, { $group: { _id: null, t: { $sum: '$earningsAmount' } } }]),
            DeliverySettlement.countDocuments({ driverId: oid, status: { $in: ['pendiente', 'procesando'] } }),
            DeliverySettlement.find({ driverId: oid }).sort({ requestedAt: -1 }).limit(30).lean()
        ]);
        const byMethod = Object.fromEntries(collected.map((c) => [c._id, c.t]));
        const cash = byMethod.efectivo || 0;
        const transfer = byMethod.transferencia || 0;
        const cashHeld = cashOpen[0]?.t || 0;
        const earningsPending = earningsOpen[0]?.t || 0;
        return {
            delivered,
            collectedTotal: cash + transfer,
            cashCollected: cash,
            transferCollected: transfer,
            earningsTotal: earningsAll[0]?.t || 0,
            earningsPending,
            earningsSettled: settled[0]?.t || 0,
            cashHeld,
            toHandOver: Math.max(0, cashHeld - earningsPending),
            owedToDriver: Math.max(0, earningsPending - cashHeld),
            pendingRequests,
            settlements
        };
    }

    async function returnState(driverId) {
        const [active, lastClosed, lastRun, dayClosed] = await Promise.all([
            DeliveryOrder.countDocuments({ driverId, logisticsStatus: { $in: ACTIVE_STATUSES } }),
            DeliveryOrder.findOne({ driverId, logisticsStatus: { $in: ['entregado', 'no_entregado'] } }).sort({ closedAt: -1, deliveredAt: -1 }).select('closedAt deliveredAt updatedAt'),
            DeliveryRun.findOne({ driverId }).sort({ returnedAt: -1 }),
            DeliveryOrder.countDocuments({
                driverId,
                logisticsStatus: { $in: ['entregado', 'no_entregado'] },
                closedAt: { $gte: new Date(Date.now() - 18 * 60 * 60 * 1000) }
            })
        ]);
        const closedAt = lastClosed ? (lastClosed.closedAt || lastClosed.deliveredAt || lastClosed.updatedAt) : null;
        const returnedAt = lastRun ? lastRun.returnedAt : null;
        const pendingReturn = !active && !!closedAt && (!returnedAt || returnedAt < closedAt);
        return {
            active,
            needsReturn: pendingReturn,
            completed: !active && !pendingReturn && !!returnedAt && dayClosed > 0,
            returnedAt
        };
    }

    async function confirmReturn(driver) {
        const state = await returnState(driver._id);
        if (state.active) throw new DeliveryError('Todavía tenés entregas pendientes.', 'conflict');
        if (!state.needsReturn) return { alreadyDone: true };
        await DeliveryRun.create({ driverId: driver._id, returnedAt: new Date() });
        await svc.log('regreso_confirmado', { actor: repartidorActor(driver), data: { driverId: String(driver._id) } });
        return { alreadyDone: false };
    }

    async function driverStats(driverId) {
        const [fin, state, active] = await Promise.all([finance(driverId), returnState(driverId), activeOrders(driverId)]);
        return { finance: fin, state, activeCount: active.length };
    }

    return {
        repartidorActor,
        createDriver,
        updateDriver,
        setActive,
        resetPassword,
        authenticate,
        driverFromSession,
        assignOrders,
        unassignOrder,
        driverSetStatus,
        updateLocation,
        driverConfirmDelivery,
        activeOrders,
        historyOrders,
        finance,
        returnState,
        confirmReturn,
        driverStats
    };
}

module.exports = { createFleetService, ACTIVE_STATUSES, MIN_PASSWORD };
