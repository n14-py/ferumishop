'use strict';

const crypto = require('crypto');
const mongoose = require('mongoose');
const shop = require('../lib/orders');
const money = require('../lib/delivery/money');
const geo = require('../lib/delivery/geo');
const session = require('../lib/delivery/driver-session');
const { DeliveryError, isObjectId, clean } = require('../lib/delivery/service');

const STATUS_LABELS = {
    pendiente: 'Pendiente',
    asignado: 'Asignado',
    en_camino: 'En camino',
    llego: 'Llegué al destino',
    entregado: 'Entregado',
    no_entregado: 'No entregado',
    cancelado: 'Cancelado'
};

const SETTLEMENT_LABELS = { pendiente: 'Pendiente de confirmación', procesando: 'Procesando', aprobada: 'Aprobada', rechazada: 'Rechazada' };

const WA_ON_THE_WAY = 'Hola, soy el delivery de Ferumi Shop. Tu pedido está en camino. ¡En breve estaremos contigo!';
const WA_ARRIVED = 'Hola, soy el delivery de Ferumi Shop. Ya me encuentro en tu ubicación para entregarte tu pedido.';

const FLASH_COOKIE = 'fd_flash';
const SETTLEMENT_METHODS = ['Transferencia bancaria', 'Giro o billetera', 'Efectivo entregado en el local'];

function waUrl(phone, text) {
    const digits = shop.normalizePhone(phone);
    if (!digits) return '';
    return `https://wa.me/${digits}?text=${encodeURIComponent(text)}`;
}

function parsePosition(query) {
    const lat = Number(query.lat);
    const lng = Number(query.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return null;
    return { lat, lng };
}

module.exports = function registerReparto(app, deps) {
    const { svc, fleet, routing, upload, noStore, originGuard, createRateLimiter } = deps;
    const { DeliveryOrder } = svc.models;
    const loginLimiter = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 30 });
    const apiLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 90 });

    function setFlash(res, type, message) {
        res.cookie(FLASH_COOKIE, JSON.stringify({ type, message: String(message).slice(0, 300) }), {
            httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', path: '/reparto', maxAge: 60 * 1000
        });
    }

    function takeFlash(req, res) {
        const raw = session.readCookie(req, FLASH_COOKIE);
        if (!raw) return null;
        res.clearCookie(FLASH_COOKIE, { path: '/reparto' });
        try {
            const data = JSON.parse(raw);
            return data && data.message ? { type: data.type === 'ok' ? 'ok' : 'err', message: String(data.message).slice(0, 300) } : null;
        } catch {
            return null;
        }
    }

    function failTo(res, err, to) {
        const known = err instanceof DeliveryError;
        if (!known) console.error('[reparto]', err);
        let message = known ? err.message : 'Ocurrió un error inesperado. No se aplicaron cambios incompletos; revisá el estado del pedido.';
        if (err.shortages && err.shortages.length) {
            message += ' ' + err.shortages.map((s) => `${s.name}: necesita ${s.needed}, hay ${s.available}`).join('; ') + '. Avisale al administrador.';
        }
        setFlash(res, 'err', message);
        return res.redirect(to);
    }

    async function requireDriver(req, res, next) {
        try {
            const driver = await fleet.driverFromSession(session.parseToken(session.readCookie(req)));
            if (!driver) {
                session.clearSession(res);
                if (req.originalUrl.startsWith('/reparto/api/')) return res.status(401).json({ ok: false, message: 'Tu sesión venció. Volvé a ingresar.' });
                return res.redirect('/reparto/login');
            }
            req.driver = driver;
            req.activeCount = await DeliveryOrder.countDocuments({ driverId: driver._id, logisticsStatus: { $in: ['asignado', 'en_camino', 'llego'] } });
            noStore(res);
            return next();
        } catch (err) { return next(err); }
    }

    async function storeLocation() {
        const model = deps.SiteConfig || mongoose.models.SiteConfig;
        const config = model ? await model.findOne({ configKey: 'main_config' }).lean() : null;
        const store = shop.storeFromConfig(config);
        return { lat: store.lat, lng: store.lng, address: store.address, name: 'Ferumi' };
    }

    function present(order, seq = null) {
        const pend = money.pendingOf(order);
        const geoOk = order.geoStatus === 'valid' && order.coords && order.coords.lat != null;
        const lat = geoOk ? order.coords.lat : null;
        const lng = geoOk ? order.coords.lng : null;
        const phoneDigits = shop.normalizePhone(order.customerPhone);
        return {
            id: String(order._id),
            number: order.number,
            seq,
            customer: order.customerName,
            phone: order.customerPhone,
            tel: phoneDigits ? `+${phoneDigits}` : '',
            waOnTheWay: waUrl(order.customerPhone, WA_ON_THE_WAY),
            waArrived: waUrl(order.customerPhone, WA_ARRIVED),
            waChat: phoneDigits ? `https://wa.me/${phoneDigits}` : '',
            address: order.address,
            city: order.city,
            notes: order.notes,
            items: (order.items || []).map((i) => ({ name: i.name, variantName: i.variantName, quantity: i.quantity })),
            status: order.logisticsStatus,
            statusLabel: STATUS_LABELS[order.logisticsStatus] || order.logisticsStatus,
            productsAmount: order.productsAmount,
            deliveryFee: order.deliveryFee,
            total: order.totalAmount,
            pending: pend.total,
            pendingProducts: pend.products,
            pendingDelivery: pend.delivery,
            paymentState: money.paymentState(order),
            geoOk,
            lat,
            lng,
            navUrl: geoOk ? `https://www.google.com/maps/dir/?api=1&destination=${lat},${lng}&travelmode=driving` : '',
            wazeUrl: geoOk ? `https://waze.com/ul?ll=${lat},${lng}&navigate=yes` : '',
            mapsUrl: geoOk ? geo.mapsUrl(order.coords) : '',
            locationRaw: order.locationRaw,
            driverNote: order.driverNote,
            deliveredAt: order.deliveredAt,
            closedAt: order.closedAt,
            earning: order.driverEarning
        };
    }

    /**
     * Ordena las entregas activas. Un pedido en "llegué" o "en camino" queda primero (ya está en curso);
     * el resto se optimiza con Mapbox (o por distancia si no hay proveedor) y el recorrido termina en el local.
     */
    async function buildRoute(driver, position) {
        const [orders, store] = await Promise.all([fleet.activeOrders(driver._id), storeLocation()]);
        const withGeo = orders.filter((o) => o.geoStatus === 'valid' && o.coords && o.coords.lat != null);
        const withoutGeo = orders.filter((o) => !(o.geoStatus === 'valid' && o.coords && o.coords.lat != null));
        const byId = new Map(withGeo.map((o) => [String(o._id), o]));

        const current = withGeo
            .filter((o) => o.logisticsStatus === 'llego' || o.logisticsStatus === 'en_camino')
            .sort((a, b) => (a.logisticsStatus === 'llego' ? -1 : 1) - (b.logisticsStatus === 'llego' ? -1 : 1)
                || new Date(a.arrivedAt || a.onTheWayAt || 0) - new Date(b.arrivedAt || b.onTheWayAt || 0))[0] || null;
        const rest = withGeo.filter((o) => !current || String(o._id) !== String(current._id));
        const asPoint = (o) => ({ id: String(o._id), lat: o.coords.lat, lng: o.coords.lng });

        let start = { lat: store.lat, lng: store.lng };
        if (current) {
            start = { lat: current.coords.lat, lng: current.coords.lng };
        } else if (position && require('../lib/delivery/route').haversineKm(position, store) > 0.3) {
            start = position;
        }
        const plan = await routing.plan({ start, end: { lat: store.lat, lng: store.lng }, stops: rest.map(asPoint) });

        const orderedIds = [...(current ? [String(current._id)] : []), ...plan.order];
        const stops = orderedIds.map((id, index) => present(byId.get(id), index + 1));
        const pending = withoutGeo.map((o) => present(o, null));
        return { store, plan, stops, geoPending: pending, current: current ? String(current._id) : null, startedFrom: current ? 'pedido' : (start === position ? 'posicion' : 'local') };
    }

    function locals(req, res, nav, extra = {}) {
        return {
            driver: req.driver,
            activeCount: req.activeCount || 0,
            nav,
            statusLabels: STATUS_LABELS,
            gs: money.gs,
            fmt: shop.formatParaguayDateTime,
            flash: takeFlash(req, res),
            ...extra
        };
    }

    // ---------- Acceso ----------

    app.get('/reparto-manifest.webmanifest', (_req, res) => {
        res.type('application/manifest+json').json({
            name: 'Ferumi Reparto',
            short_name: 'Reparto',
            start_url: '/reparto',
            scope: '/reparto',
            display: 'standalone',
            orientation: 'portrait',
            background_color: '#fbf3fb',
            theme_color: '#dd518f',
            icons: [{ src: '/favicon.png', sizes: 'any', type: 'image/png', purpose: 'any' }]
        });
    });

    app.get('/reparto/entregas/delivery', (_req, res) => res.redirect('/reparto'));

    app.get('/reparto/login', async (req, res, next) => {
        try {
            noStore(res);
            const driver = await fleet.driverFromSession(session.parseToken(session.readCookie(req)));
            if (driver) return res.redirect('/reparto');
            return res.render('reparto/login', { flash: takeFlash(req, res), username: '' });
        } catch (err) { return next(err); }
    });

    app.post('/reparto/login', loginLimiter, originGuard, async (req, res) => {
        noStore(res);
        const username = clean(req.body?.username, 60);
        try {
            const driver = await fleet.authenticate(username, req.body?.password);
            session.setSession(res, driver);
            return res.redirect('/reparto');
        } catch (err) {
            const known = err instanceof DeliveryError;
            if (!known) console.error('[reparto] login', err);
            return res.status(known ? 401 : 500).render('reparto/login', {
                flash: { type: 'err', message: known ? err.message : 'No se pudo iniciar sesión. Intentá de nuevo.' },
                username
            });
        }
    });

    app.post('/reparto/salir', originGuard, (req, res) => {
        session.clearSession(res);
        res.redirect('/reparto/login');
    });

    // ---------- Pantallas ----------

    app.get('/reparto', requireDriver, async (req, res, next) => {
        try {
            const [stats, route] = await Promise.all([fleet.driverStats(req.driver._id), buildRoute(req.driver, null)]);
            const deliveredToday = await DeliveryOrder.countDocuments({ driverId: req.driver._id, logisticsStatus: 'entregado', deliveredAt: { $gte: new Date(Date.now() - 24 * 60 * 60 * 1000) } });
            res.render('reparto/inicio', locals(req, res, 'inicio', {
                stats,
                route,
                next: route.stops[0] || route.geoPending[0] || null,
                deliveredToday,
                mapboxReady: routing.tokenConfigured()
            }));
        } catch (err) { next(err); }
    });

    app.get('/reparto/mapa', requireDriver, async (req, res, next) => {
        try {
            res.render('reparto/mapa', locals(req, res, 'mapa', { mapboxToken: routing.publicToken(), mapboxConfigured: routing.tokenConfigured() }));
        } catch (err) { next(err); }
    });

    app.get('/reparto/pedidos', requireDriver, async (req, res, next) => {
        try {
            const history = req.query.v === 'historial';
            if (history) {
                const orders = await fleet.historyOrders(req.driver._id, 80);
                return res.render('reparto/pedidos', locals(req, res, 'pedidos', { history: true, stops: orders.map((o) => present(o)), geoPending: [], plan: null }));
            }
            const route = await buildRoute(req.driver, null);
            return res.render('reparto/pedidos', locals(req, res, 'pedidos', { history: false, stops: route.stops, geoPending: route.geoPending, plan: route.plan }));
        } catch (err) { return next(err); }
    });

    app.get('/reparto/pedidos/:id', requireDriver, async (req, res, next) => {
        try {
            if (!isObjectId(req.params.id)) return res.status(404).render('reparto/error', locals(req, res, 'pedidos', { message: 'Pedido no encontrado.' }));
            const order = await DeliveryOrder.findOne({ _id: req.params.id, driverId: req.driver._id });
            if (!order) return res.status(404).render('reparto/error', locals(req, res, 'pedidos', { message: 'Pedido no encontrado.' }));
            const active = ['asignado', 'en_camino', 'llego'].includes(order.logisticsStatus);
            let seq = null;
            let nextLeg = null;
            if (active) {
                const route = await buildRoute(req.driver, null);
                const index = route.stops.findIndex((s) => s.id === String(order._id));
                seq = index >= 0 ? index + 1 : null;
                nextLeg = route.plan;
            }
            res.render('reparto/pedido', locals(req, res, 'pedidos', {
                order: present(order, seq),
                active,
                canDeliver: ['asignado', 'en_camino', 'llego', 'no_entregado'].includes(order.logisticsStatus),
                key: crypto.randomBytes(10).toString('hex'),
                routeNote: nextLeg && nextLeg.note
            }));
        } catch (err) { next(err); }
    });

    app.get('/reparto/ganancias', requireDriver, async (req, res, next) => {
        try {
            const finance = await fleet.finance(req.driver._id);
            res.render('reparto/ganancias', locals(req, res, 'ganancias', {
                finance,
                settlementLabels: SETTLEMENT_LABELS,
                methods: SETTLEMENT_METHODS,
                canUpload: !!(upload && typeof upload.single === 'function'),
                today: new Date().toISOString().slice(0, 10)
            }));
        } catch (err) { next(err); }
    });

    // ---------- Acciones ----------

    app.post('/reparto/pedidos/:id/estado', requireDriver, originGuard, async (req, res) => {
        const back = `/reparto/pedidos/${req.params.id}`;
        try {
            await fleet.driverSetStatus(req.driver, req.params.id, req.body?.action, { reason: req.body?.reason });
            setFlash(res, 'ok', {
                en_camino: 'Marcado como en camino.',
                llego: 'Llegada confirmada.',
                no_entregado: 'Pedido marcado como no entregado. No se descontó stock.'
            }[req.body?.action] || 'Estado actualizado.');
            return res.redirect(req.body?.action === 'no_entregado' ? '/reparto' : back);
        } catch (err) { return failTo(res, err, back); }
    });

    app.post('/reparto/pedidos/:id/entregar', requireDriver, originGuard, async (req, res) => {
        const back = `/reparto/pedidos/${req.params.id}`;
        try {
            const body = req.body || {};
            const result = await fleet.driverConfirmDelivery(req.driver, req.params.id, {
                key: body.key,
                note: body.note,
                productos: { amount: body.amountProductos, method: body.methodProductos },
                delivery: { amount: body.amountDelivery, method: body.methodDelivery }
            });
            setFlash(res, 'ok', result.alreadyDone ? 'Esta entrega ya estaba confirmada. No se descontó stock de nuevo.' : 'Entrega confirmada. ¡Buen trabajo!');
            return res.redirect('/reparto');
        } catch (err) { return failTo(res, err, back); }
    });

    app.post('/reparto/pedidos/:id/ubicacion', requireDriver, originGuard, async (req, res) => {
        const back = `/reparto/pedidos/${req.params.id}`;
        try {
            await fleet.updateLocation(req.params.id, req.body?.location, fleet.repartidorActor(req.driver), req.driver._id);
            setFlash(res, 'ok', 'Ubicación guardada. La ruta se recalculó.');
        } catch (err) { return failTo(res, err, back); }
        return res.redirect(back);
    });

    app.post('/reparto/regreso', requireDriver, originGuard, async (req, res) => {
        try {
            const result = await fleet.confirmReturn(req.driver);
            setFlash(res, 'ok', result.alreadyDone ? 'El regreso ya estaba confirmado.' : '¡Jornada completada!');
            return res.redirect('/reparto');
        } catch (err) { return failTo(res, err, '/reparto'); }
    });

    function uploadReceipt(req, res, next) {
        if (!upload || typeof upload.single !== 'function' || !String(req.headers['content-type'] || '').startsWith('multipart/form-data')) return next();
        return upload.single('receipt')(req, res, (err) => {
            if (err) {
                setFlash(res, 'err', 'No se pudo subir el comprobante. Probá con una foto JPG o PNG más liviana.');
                return res.redirect('/reparto/ganancias');
            }
            return next();
        });
    }

    app.post('/reparto/liquidar', requireDriver, originGuard, uploadReceipt, async (req, res) => {
        try {
            const body = req.body || {};
            const amount = money.toGs(body.amount);
            const date = body.date && !Number.isNaN(Date.parse(body.date)) ? new Date(`${body.date}T12:00:00-03:00`) : new Date();
            if (date.getTime() > Date.now() + 24 * 60 * 60 * 1000) throw new DeliveryError('La fecha no puede ser futura.');
            const method = SETTLEMENT_METHODS.includes(body.method) ? body.method : '';
            if (!method) throw new DeliveryError('Elegí el método de la transferencia.');
            const receiptUrl = req.file && /^https:\/\//.test(String(req.file.path || '')) ? req.file.path : '';
            const settlement = await svc.requestSettlement(req.driver._id, {
                transferAmount: amount,
                method,
                transferDate: date,
                receiptUrl,
                note: body.note
            });
            setFlash(res, 'ok', `Liquidación ${settlement.number} enviada. Queda pendiente hasta que el administrador la confirme.`);
        } catch (err) { return failTo(res, err, '/reparto/ganancias'); }
        return res.redirect('/reparto/ganancias');
    });

    // ---------- API del mapa ----------

    app.get('/reparto/api/ruta', requireDriver, apiLimiter, async (req, res) => {
        try {
            const route = await buildRoute(req.driver, parsePosition(req.query));
            res.json({
                ok: true,
                store: route.store,
                provider: route.plan.provider,
                estimated: route.plan.estimated,
                profile: route.plan.profile,
                note: route.plan.note || '',
                geometry: route.plan.geometry,
                distanceM: route.plan.distanceM,
                durationS: route.plan.durationS,
                startedFrom: route.startedFrom,
                current: route.current,
                stops: route.stops,
                geoPending: route.geoPending
            });
        } catch (err) {
            console.error('[reparto] ruta', err);
            res.status(500).json({ ok: false, message: 'No se pudo calcular la ruta. Intentá de nuevo.' });
        }
    });

    app.get('/reparto/api/tramo', requireDriver, apiLimiter, async (req, res) => {
        try {
            const from = parsePosition(req.query);
            if (!from || !isObjectId(req.query.id)) return res.status(400).json({ ok: false, message: 'Datos inválidos.' });
            const order = await DeliveryOrder.findOne({ _id: req.query.id, driverId: req.driver._id, logisticsStatus: { $in: ['asignado', 'en_camino', 'llego'] } });
            if (!order || order.geoStatus !== 'valid') return res.status(404).json({ ok: false, message: 'Pedido sin ubicación.' });
            const leg = await routing.leg({ from, to: { lat: order.coords.lat, lng: order.coords.lng } });
            return res.json(leg);
        } catch (err) {
            console.error('[reparto] tramo', err);
            return res.status(500).json({ ok: false, message: 'No se pudo calcular el tramo.' });
        }
    });

    app.use('/reparto', (req, res) => {
        noStore(res);
        res.status(404).render('reparto/error', { driver: null, nav: '', message: 'Página no encontrada.', flash: null, gs: money.gs, statusLabels: STATUS_LABELS, fmt: shop.formatParaguayDateTime });
    });
};

module.exports.STATUS_LABELS = STATUS_LABELS;
