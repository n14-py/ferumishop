'use strict';

const crypto = require('crypto');
const shop = require('../lib/orders');
const money = require('../lib/delivery/money');
const ticket = require('../lib/delivery/ticket');
const { createDeliveryService, DeliveryError, isObjectId, clean } = require('../lib/delivery/service');
const { createFleetService } = require('../lib/delivery/fleet');
const { createRouteService } = require('../lib/delivery/route');
const { requirePermission, actorFromUser, can } = require('../lib/delivery/permissions');
const { ORDER_STATUSES } = require('../lib/delivery/models');

const STATUS_LABELS = {
    pendiente: 'Pendiente',
    asignado: 'Asignado',
    en_camino: 'En camino',
    llego: 'Llegó al destino',
    entregado: 'Entregado',
    no_entregado: 'No entregado',
    cancelado: 'Cancelado'
};

const EVENT_LABELS = {
    pedido_creado: 'Pedido creado',
    cobro_registrado: 'Cobro registrado',
    entrega_confirmada: 'Entrega confirmada y stock descontado',
    pedido_cancelado: 'Pedido cancelado',
    pedido_no_entregado: 'Marcado como no entregado',
    impresion_iniciada: 'Impresión iniciada',
    impresion_confirmada: 'Impresión confirmada',
    impresion_liberada: 'Impresión liberada',
    reimpresion_autorizada: 'Reimpresión autorizada',
    liquidacion_solicitada: 'Liquidación solicitada',
    liquidacion_aprobada: 'Liquidación aprobada',
    liquidacion_rechazada: 'Liquidación rechazada',
    ubicacion_corregida: 'Ubicación corregida',
    pedido_asignado: 'Pedido asignado',
    pedido_desasignado: 'Pedido desasignado',
    pedido_en_camino: 'El repartidor salió hacia el cliente',
    pedido_llego: 'El repartidor llegó al destino',
    regreso_confirmado: 'El repartidor regresó a Ferumi'
};

function sameOrigin(req) {
    const host = String(req.get('host') || '').toLowerCase();
    if (!host) return false;
    if (req.get('sec-fetch-site') === 'same-origin') return true;
    const source = req.get('origin') || req.get('referer');
    if (!source) return false;
    try {
        return new URL(source).host.toLowerCase() === host;
    } catch {
        return false;
    }
}

function noStore(res) {
    res.set('Cache-Control', 'private, no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Robots-Tag', 'noindex, nofollow');
}

function wantsJson(req) {
    return String(req.get('accept') || '').includes('application/json');
}

function createRateLimiter({ windowMs, max }) {
    const hits = new Map();
    return function rateLimit(req, res, next) {
        const now = Date.now();
        const key = req.ip || 'unknown';
        const entry = (hits.get(key) || []).filter((t) => now - t < windowMs);
        entry.push(now);
        hits.set(key, entry);
        if (hits.size > 5000) {
            for (const [k, v] of hits) if (!v.some((t) => now - t < windowMs)) hits.delete(k);
        }
        if (entry.length > max) {
            return res.status(429).type('text/plain').send('Demasiados intentos. Esperá un momento.');
        }
        return next();
    };
}

module.exports = function registerDelivery(app, deps) {
    const { Product, Transaction } = deps;
    const svc = createDeliveryService({ Product, Transaction });
    const fleet = createFleetService(svc);
    const routing = createRouteService(deps.routing || {});
    const { DeliveryOrder, DeliveryPayment, DeliverySettlement, DeliveryEvent, DeliveryZone, DeliveryDriver } = svc.models;

    const view = requirePermission('delivery.view');
    const write = requirePermission('delivery.orders.write');
    const confirmPerm = requirePermission('delivery.confirm');
    const paymentsPerm = requirePermission('delivery.payments');
    const settlementsPerm = requirePermission('delivery.settlements');
    const configPerm = requirePermission('delivery.config');
    const printPerm = requirePermission('delivery.print');
    const assignPerm = requirePermission('delivery.assign');
    const driversPerm = requirePermission('delivery.drivers');

    function originGuard(req, res, next) {
        if (sameOrigin(req)) return next();
        noStore(res);
        if (wantsJson(req)) return res.status(403).json({ ok: false, message: 'Solicitud rechazada. Actualizá la página e intentá de nuevo.' });
        return res.status(403).type('text/plain').send('Solicitud rechazada. Actualizá la página e intentá de nuevo.');
    }

    function flash(req) {
        const data = { success: req.session.deliverySuccess || null, error: req.session.deliveryError || null };
        delete req.session.deliverySuccess;
        delete req.session.deliveryError;
        return data;
    }

    function baseLocals(req, section, extra = {}) {
        return {
            pageTitle: 'Delivery',
            section,
            perms: {
                write: can(req.user, 'delivery.orders.write'),
                confirm: can(req.user, 'delivery.confirm'),
                payments: can(req.user, 'delivery.payments'),
                settlements: can(req.user, 'delivery.settlements'),
                config: can(req.user, 'delivery.config'),
                print: can(req.user, 'delivery.print'),
                assign: can(req.user, 'delivery.assign'),
                drivers: can(req.user, 'delivery.drivers')
            },
            thermalUrl: `${req.protocol}://${req.get('host')}/logistica/delivery/termica/pendientes`,
            repartoUrl: `${req.protocol}://${req.get('host')}/reparto`,
            statusLabels: STATUS_LABELS,
            eventLabels: EVENT_LABELS,
            money,
            gs: money.gs,
            fmt: shop.formatParaguayDateTime,
            paymentLabel: { pagado: 'Pagado', parcial: 'Parcial', pendiente: 'Pendiente' },
            ...flash(req),
            ...extra
        };
    }

    function fail(req, res, err, redirectTo) {
        const known = err instanceof DeliveryError;
        if (!known) console.error('[delivery]', err);
        const message = known ? err.message : 'Ocurrió un error inesperado. No se aplicaron cambios incompletos; revisá el estado del pedido.';
        if (wantsJson(req)) {
            return res.status(known ? 400 : 500).json({ ok: false, message, shortages: err.shortages });
        }
        req.session.deliveryError = message;
        if (err.shortages && err.shortages.length) {
            req.session.deliveryError += ' ' + err.shortages.map((s) => `${s.name}${s.variantName ? ` (${s.variantName})` : ''}: necesita ${s.needed}, hay ${s.available}`).join('; ') + '.';
        }
        return res.redirect(redirectTo);
    }

    // ---------- Registro de la venta con delivery (desde el modal de Caja) ----------

    app.post('/admin/delivery/ventas', write, originGuard, async (req, res) => {
        noStore(res);
        try {
            const body = req.body || {};
            const items = shop.parseCajaSaleItems(body);
            if (!items.length) throw new DeliveryError('Seleccioná al menos un producto.');
            const { order, duplicate } = await svc.createOrder({
                customerName: body.customerName,
                customerPhone: body.customerPhone,
                city: body.deliveryCity,
                address: body.deliveryAddress,
                location: body.locationCoords,
                items,
                deliveryFee: body.deliveryFee,
                zoneId: body.deliveryZoneId,
                notes: body.deliveryNotes,
                paymentMode: body.deliveryPaymentMode,
                paidProducts: body.paidProducts,
                paidDelivery: body.paidDelivery,
                method: body.paymentMethod,
                idempotencyKey: body.deliveryIdempotencyKey
            }, actorFromUser(req.user));
            req.session.deliverySuccess = duplicate
                ? `El pedido ${order.number} ya estaba registrado. No se duplicó.`
                : `Pedido ${order.number} registrado. El stock se descuenta al confirmar la entrega.`;
            return res.redirect(`/admin/delivery/pedidos/${order._id}`);
        } catch (err) {
            const known = err instanceof DeliveryError;
            if (!known) console.error('[delivery] crear pedido', err);
            req.session.error = known ? err.message : 'No se pudo registrar el pedido de delivery. Revisá si quedó guardado en Delivery antes de repetirlo.';
            return res.redirect('/admin/caja');
        }
    });

    app.get('/admin/delivery/api/zonas', write, async (req, res) => {
        noStore(res);
        const zones = await DeliveryZone.find({ active: true }).sort({ city: 1, area: 1 }).lean();
        res.json({
            ok: true,
            zones: zones.map((z) => ({ id: String(z._id), city: z.city, area: z.area, price: z.price }))
        });
    });

    // ---------- Panel ----------

    app.get('/admin/delivery', view, async (req, res, next) => {
        try {
            noStore(res);
            const filters = {
                from: clean(req.query.desde, 10),
                to: clean(req.query.hasta, 10),
                status: clean(req.query.estado, 20),
                city: clean(req.query.ciudad, 80),
                payment: clean(req.query.pago, 20),
                driverId: clean(req.query.repartidor, 40)
            };
            const [stats, orders, drivers, cities] = await Promise.all([
                svc.dashboard(),
                svc.listOrders(filters),
                DeliveryDriver.find().select('name active').sort({ name: 1 }).lean(),
                DeliveryOrder.distinct('city')
            ]);
            const driverNames = Object.fromEntries(drivers.map((d) => [String(d._id), d.name]));
            res.render('admin/delivery/panel', baseLocals(req, 'panel', {
                stats,
                orders,
                filters,
                drivers,
                driverNames,
                cities: cities.filter(Boolean).sort(),
                statuses: ORDER_STATUSES
            }));
        } catch (err) { next(err); }
    });

    app.get('/admin/delivery/pedidos/:id', view, async (req, res, next) => {
        try {
            noStore(res);
            if (!isObjectId(req.params.id)) return res.status(404).render('admin/error', { pageTitle: 'Delivery', message: 'Pedido no encontrado.' });
            await svc.reconcileOrder(req.params.id);
            const order = await DeliveryOrder.findById(req.params.id);
            if (!order) return res.status(404).render('admin/error', { pageTitle: 'Delivery', message: 'Pedido no encontrado.' });
            const [payments, events, stock, driver, activeDrivers] = await Promise.all([
                DeliveryPayment.find({ orderId: order._id }).sort({ createdAt: 1 }).lean(),
                DeliveryEvent.find({ orderId: order._id }).sort({ at: -1 }).limit(60).lean(),
                order.stockState === 'none' && !['cancelado'].includes(order.logisticsStatus) ? svc.planStock(order) : null,
                order.driverId ? DeliveryDriver.findById(order.driverId).select('name').lean() : null,
                DeliveryDriver.find({ active: true }).select('name').sort({ name: 1 }).lean()
            ]);
            res.render('admin/delivery/pedido', baseLocals(req, 'panel', {
                order,
                payments,
                events,
                stock,
                driver,
                activeDrivers,
                paymentKey: crypto.randomBytes(12).toString('hex'),
                publicLink: ticket.publicUrl(order),
                waLink: shop.normalizePhone(order.customerPhone) ? `https://wa.me/${shop.normalizePhone(order.customerPhone)}` : ''
            }));
        } catch (err) { next(err); }
    });

    app.post('/admin/delivery/pedidos/:id/confirmar-entrega', confirmPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
            const result = await svc.confirmDelivery(req.params.id, {
                actor: actorFromUser(req.user),
                note: req.body?.note
            });
            if (wantsJson(req)) return res.json({ ok: true, alreadyDone: result.alreadyDone });
            req.session.deliverySuccess = result.alreadyDone
                ? 'La entrega ya estaba confirmada y el stock ya fue descontado. No se descontó de nuevo.'
                : 'Entrega confirmada. El stock fue descontado.';
            return res.redirect(back);
        } catch (err) { return fail(req, res, err, back); }
    });

    app.post('/admin/delivery/pedidos/:id/cobro', paymentsPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
            const { duplicate } = await svc.recordPayment(req.params.id, {
                concept: req.body?.concept,
                amount: req.body?.amount,
                method: req.body?.method,
                key: `admin:${req.params.id}:${clean(req.body?.key, 80)}`,
                actor: actorFromUser(req.user),
                source: 'administrador',
                note: req.body?.note
            });
            req.session.deliverySuccess = duplicate ? 'Ese cobro ya estaba registrado. No se duplicó.' : 'Cobro registrado en la caja.';
            return res.redirect(back);
        } catch (err) { return fail(req, res, err, back); }
    });

    app.post('/admin/delivery/pedidos/:id/cerrar', confirmPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
            await svc.closeOrder(req.params.id, req.body?.status, { actor: actorFromUser(req.user), reason: req.body?.reason });
            req.session.deliverySuccess = 'Pedido actualizado. No se modificó el stock.';
            return res.redirect(back);
        } catch (err) { return fail(req, res, err, back); }
    });

    app.post('/admin/delivery/pedidos/:id/reimprimir', printPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
            await svc.requestReprint(req.params.id, { actor: actorFromUser(req.user), reason: req.body?.reason });
            req.session.deliverySuccess = 'Ticket habilitado para reimprimir en la pantalla térmica de delivery.';
            return res.redirect(back);
        } catch (err) { return fail(req, res, err, back); }
    });


    // ---------- Asignación de pedidos ----------

    app.post('/admin/delivery/pedidos/:id/asignar', assignPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
            const { assigned, driver } = await fleet.assignOrders([req.params.id], req.body?.driverId, actorFromUser(req.user));
            if (!assigned) throw new DeliveryError('No se pudo asignar: el pedido ya fue entregado, cancelado o tiene el stock descontado.');
            req.session.deliverySuccess = `Pedido asignado a ${driver.name}.`;
        } catch (err) { return fail(req, res, err, back); }
        return res.redirect(back);
    });

    app.post('/admin/delivery/pedidos/:id/desasignar', assignPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Pedido no encontrado.', 'not_found');
            await fleet.unassignOrder(req.params.id, actorFromUser(req.user));
            req.session.deliverySuccess = 'Pedido desasignado. Volvió a Pendiente.';
        } catch (err) { return fail(req, res, err, back); }
        return res.redirect(back);
    });

    app.post('/admin/delivery/pedidos/:id/ubicacion', write, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/pedidos/${req.params.id}`;
        try {
            await fleet.updateLocation(req.params.id, req.body?.location, actorFromUser(req.user));
            req.session.deliverySuccess = 'Ubicación corregida.';
        } catch (err) { return fail(req, res, err, back); }
        return res.redirect(back);
    });

    app.post('/admin/delivery/asignar', assignPerm, originGuard, async (req, res) => {
        noStore(res);
        try {
            const raw = req.body?.ids;
            const ids = (Array.isArray(raw) ? raw : raw ? [raw] : []).map(String);
            const { assigned, skipped, driver } = await fleet.assignOrders(ids, req.body?.driverId, actorFromUser(req.user));
            req.session.deliverySuccess = `${assigned} pedido(s) asignado(s) a ${driver.name}.`
                + (skipped.length ? ` No se pudieron asignar: ${skipped.join(', ')}.` : '');
        } catch (err) { return fail(req, res, err, '/admin/delivery'); }
        return res.redirect('/admin/delivery');
    });

    // ---------- Repartidores ----------

    app.get('/admin/delivery/repartidores', driversPerm, async (req, res, next) => {
        try {
            noStore(res);
            const drivers = await DeliveryDriver.find().sort({ active: -1, name: 1 }).lean();
            const [activeCounts, delivered] = await Promise.all([
                DeliveryOrder.aggregate([{ $match: { logisticsStatus: { $in: ['asignado', 'en_camino', 'llego'] }, driverId: { $ne: null } } }, { $group: { _id: '$driverId', n: { $sum: 1 } } }]),
                DeliveryOrder.aggregate([{ $match: { logisticsStatus: 'entregado', driverId: { $ne: null } } }, { $group: { _id: '$driverId', n: { $sum: 1 } } }])
            ]);
            res.render('admin/delivery/repartidores', baseLocals(req, 'repartidores', {
                drivers,
                activeCounts: Object.fromEntries(activeCounts.map((r) => [String(r._id), r.n])),
                deliveredCounts: Object.fromEntries(delivered.map((r) => [String(r._id), r.n]))
            }));
        } catch (err) { next(err); }
    });

    app.post('/admin/delivery/repartidores', driversPerm, originGuard, async (req, res) => {
        noStore(res);
        try {
            const driver = await fleet.createDriver(req.body || {}, actorFromUser(req.user));
            req.session.deliverySuccess = `Cuenta creada para ${driver.name}. Compartile el usuario y la contraseña de forma privada.`;
            return res.redirect(`/admin/delivery/repartidores/${driver._id}`);
        } catch (err) { return fail(req, res, err, '/admin/delivery/repartidores'); }
    });

    app.get('/admin/delivery/repartidores/:id', driversPerm, async (req, res, next) => {
        try {
            noStore(res);
            if (!isObjectId(req.params.id)) return res.status(404).render('admin/error', { pageTitle: 'Delivery', message: 'Repartidor no encontrado.' });
            const driver = await DeliveryDriver.findById(req.params.id).lean();
            if (!driver) return res.status(404).render('admin/error', { pageTitle: 'Delivery', message: 'Repartidor no encontrado.' });
            const [finance, active, history] = await Promise.all([
                fleet.finance(driver._id),
                fleet.activeOrders(driver._id),
                fleet.historyOrders(driver._id, 40)
            ]);
            res.render('admin/delivery/repartidor', baseLocals(req, 'repartidores', { driver, finance, active, history }));
        } catch (err) { next(err); }
    });

    app.post('/admin/delivery/repartidores/:id/editar', driversPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/repartidores/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
            await fleet.updateDriver(req.params.id, req.body || {}, actorFromUser(req.user));
            req.session.deliverySuccess = 'Datos guardados.';
        } catch (err) { return fail(req, res, err, back); }
        return res.redirect(back);
    });

    app.post('/admin/delivery/repartidores/:id/estado', driversPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/repartidores/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
            const driver = await fleet.setActive(req.params.id, req.body?.active === '1', actorFromUser(req.user));
            req.session.deliverySuccess = driver.active ? 'Cuenta activada.' : 'Cuenta desactivada. Su sesión se cerró.';
        } catch (err) { return fail(req, res, err, back); }
        return res.redirect(back);
    });

    app.post('/admin/delivery/repartidores/:id/clave', driversPerm, originGuard, async (req, res) => {
        noStore(res);
        const back = `/admin/delivery/repartidores/${req.params.id}`;
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Repartidor no encontrado.', 'not_found');
            await fleet.resetPassword(req.params.id, req.body?.password, actorFromUser(req.user));
            req.session.deliverySuccess = 'Contraseña restablecida. Se cerró su sesión en todos los dispositivos.';
        } catch (err) { return fail(req, res, err, back); }
        return res.redirect(back);
    });

    // ---------- Liquidaciones ----------

    app.get('/admin/delivery/liquidaciones', view, async (req, res, next) => {
        try {
            noStore(res);
            const [settlements, drivers] = await Promise.all([
                DeliverySettlement.find().sort({ requestedAt: -1 }).limit(100).lean(),
                DeliveryDriver.find().select('name').lean()
            ]);
            res.render('admin/delivery/liquidaciones', baseLocals(req, 'liquidaciones', {
                settlements,
                driverNames: Object.fromEntries(drivers.map((d) => [String(d._id), d.name]))
            }));
        } catch (err) { next(err); }
    });

    app.post('/admin/delivery/liquidaciones/:id/aprobar', settlementsPerm, originGuard, async (req, res) => {
        noStore(res);
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Liquidación no encontrada.', 'not_found');
            const { alreadyDone } = await svc.approveSettlement(req.params.id, { actor: actorFromUser(req.user), note: req.body?.note });
            req.session.deliverySuccess = alreadyDone ? 'La liquidación ya estaba aprobada. No se duplicó el egreso.' : 'Liquidación aprobada y egreso registrado en la caja.';
        } catch (err) { return fail(req, res, err, '/admin/delivery/liquidaciones'); }
        return res.redirect('/admin/delivery/liquidaciones');
    });

    app.post('/admin/delivery/liquidaciones/:id/rechazar', settlementsPerm, originGuard, async (req, res) => {
        noStore(res);
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Liquidación no encontrada.', 'not_found');
            await svc.rejectSettlement(req.params.id, { actor: actorFromUser(req.user), note: req.body?.note });
            req.session.deliverySuccess = 'Liquidación rechazada. La caja no se modificó.';
        } catch (err) { return fail(req, res, err, '/admin/delivery/liquidaciones'); }
        return res.redirect('/admin/delivery/liquidaciones');
    });

    // ---------- Configuración (tarifas y ganancia del repartidor) ----------

    app.get('/admin/delivery/configuracion', configPerm, async (req, res, next) => {
        try {
            noStore(res);
            const [settings, zones] = await Promise.all([
                svc.getSettings(),
                DeliveryZone.find().sort({ city: 1, area: 1 }).lean()
            ]);
            res.render('admin/delivery/configuracion', baseLocals(req, 'configuracion', {
                settings,
                zones,
                mapbox: { configured: routing.tokenConfigured(), public: !!routing.publicToken() }
            }));
        } catch (err) { next(err); }
    });

    app.post('/admin/delivery/configuracion/ajustes', configPerm, originGuard, async (req, res) => {
        try {
            const mode = req.body?.driverShareMode === 'fixed' ? 'fixed' : 'percent';
            const value = money.toGs(req.body?.driverShareValue);
            if (mode === 'percent' && value > 100) throw new DeliveryError('El porcentaje no puede superar 100.');
            const settings = await svc.getSettings();
            settings.driverShareMode = mode;
            settings.driverShareValue = value;
            await settings.save();
            await svc.log('ajustes_actualizados', { actor: actorFromUser(req.user), data: { mode, value } });
            req.session.deliverySuccess = 'Ganancia del repartidor actualizada. Aplica a las entregas que se confirmen desde ahora.';
        } catch (err) { return fail(req, res, err, '/admin/delivery/configuracion'); }
        return res.redirect('/admin/delivery/configuracion');
    });

    app.post('/admin/delivery/configuracion/zonas', configPerm, originGuard, async (req, res) => {
        try {
            const body = req.body || {};
            const city = clean(body.city, 80);
            if (!city) throw new DeliveryError('Ingresá la ciudad.');
            const price = money.toGs(body.price);
            const driverPay = body.driverPay === '' || body.driverPay === undefined ? null : money.toGs(body.driverPay);
            if (driverPay != null && driverPay > price) throw new DeliveryError('La ganancia del repartidor no puede superar el precio del delivery.');
            const data = { city, area: clean(body.area, 80), price, driverPay, special: body.special === 'on', notes: clean(body.notes, 200) };
            if (body.id && isObjectId(body.id)) {
                await DeliveryZone.updateOne({ _id: body.id }, { $set: data });
            } else {
                await DeliveryZone.create(data);
            }
            await svc.log('zona_guardada', { actor: actorFromUser(req.user), data });
            req.session.deliverySuccess = 'Tarifa guardada.';
        } catch (err) { return fail(req, res, err, '/admin/delivery/configuracion'); }
        return res.redirect('/admin/delivery/configuracion');
    });

    app.post('/admin/delivery/configuracion/zonas/:id/estado', configPerm, originGuard, async (req, res) => {
        try {
            if (!isObjectId(req.params.id)) throw new DeliveryError('Zona no encontrada.', 'not_found');
            const zone = await DeliveryZone.findById(req.params.id);
            if (!zone) throw new DeliveryError('Zona no encontrada.', 'not_found');
            zone.active = !zone.active;
            await zone.save();
            await svc.log('zona_estado', { actor: actorFromUser(req.user), data: { zone: String(zone._id), active: zone.active } });
            req.session.deliverySuccess = zone.active ? 'Zona activada.' : 'Zona desactivada. Los pedidos existentes no cambian.';
        } catch (err) { return fail(req, res, err, '/admin/delivery/configuracion'); }
        return res.redirect('/admin/delivery/configuracion');
    });

    // ---------- Pantalla térmica exclusiva de delivery ----------
    // URL pensada para la impresora: pública, sin contraseña ni sesión, igual que la cola térmica clásica.
    // Las operaciones son idempotentes por lote (lease), solo aceptan solicitudes del mismo origen y están limitadas por IP.

    const printerLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 120 });
    const printerActor = { kind: 'sistema', id: 'termica', name: 'Impresora térmica' };

    app.get('/logistica/delivery/termica/pendientes', printerLimiter, async (req, res, next) => {
        try {
            noStore(res);
            const orders = await svc.pendingPrint();
            res.render('public/delivery-cola', {
                tickets: orders.map(ticket.ticketFromOrder),
                gs: ticket.gsPlain,
                flashError: req.query.error ? clean(req.query.error, 200) : ''
            });
        } catch (err) { next(err); }
    });

    app.post('/logistica/delivery/termica/imprimir', printerLimiter, originGuard, async (req, res, next) => {
        try {
            noStore(res);
            const raw = req.body?.ids;
            const ids = (Array.isArray(raw) ? raw : raw ? [raw] : []).map(String);
            const all = req.body?.all === '1';
            if (!all && !ids.length) return res.redirect('/logistica/delivery/termica/pendientes?error=' + encodeURIComponent('Elegí al menos un ticket.'));
            const { batchId, orders } = await svc.leasePrint({ ids, all }, printerActor);
            if (!orders.length) {
                return res.redirect('/logistica/delivery/termica/pendientes?error=' + encodeURIComponent('Esos tickets ya se estaban imprimiendo o ya fueron impresos.'));
            }
            res.render('public/delivery-ticket-lote', {
                batchId,
                tickets: orders.map(ticket.ticketFromOrder),
                gs: ticket.gsPlain
            });
        } catch (err) { next(err); }
    });

    app.post('/logistica/delivery/termica/lote/:batchId/confirmar', printerLimiter, originGuard, async (req, res, next) => {
        try {
            noStore(res);
            await svc.confirmPrint(clean(req.params.batchId, 40), printerActor);
            res.redirect('/logistica/delivery/termica/pendientes');
        } catch (err) { next(err); }
    });

    app.post('/logistica/delivery/termica/lote/:batchId/liberar', printerLimiter, originGuard, async (req, res, next) => {
        try {
            noStore(res);
            await svc.releasePrint(clean(req.params.batchId, 40), printerActor);
            res.redirect('/logistica/delivery/termica/pendientes');
        } catch (err) { next(err); }
    });

    // ---------- Página del QR (capability URL con token de 128 bits) ----------

    const qrLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 40 });
    app.get('/d/:token', qrLimiter, async (req, res, next) => {
        try {
            noStore(res);
            const token = String(req.params.token || '');
            if (!/^[A-Za-z0-9_-]{22}$/.test(token)) {
                return res.status(404).render('public/error', { pageTitle: 'Pedido', message: 'Pedido no encontrado.' });
            }
            const order = await DeliveryOrder.findOne({ publicToken: token });
            if (!order) return res.status(404).render('public/error', { pageTitle: 'Pedido', message: 'Pedido no encontrado.' });
            const data = ticket.publicView(order);
            res.render('public/delivery-qr', {
                pageTitle: `Entrega ${order.number}`,
                pedido: data,
                statusLabels: STATUS_LABELS,
                gs: ticket.gsPlain
            });
        } catch (err) { next(err); }
    });

    require('./reparto')(app, { svc, fleet, routing, upload: deps.upload, SiteConfig: deps.SiteConfig, noStore, originGuard, createRateLimiter });

    return { svc, fleet, routing };
};

module.exports.STATUS_LABELS = STATUS_LABELS;
