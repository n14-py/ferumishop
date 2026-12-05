'use strict';

const drop = require('../lib/drop001');

function wantsJson(req) {
    const type = String(req.get('content-type') || '');
    const accept = String(req.get('accept') || '');
    return type.includes('application/json') || accept.includes('application/json');
}

function sameOrigin(req) {
    const host = String(req.get('host') || '').toLowerCase();
    if (!host) return false;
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
}

function rejectedOrigin(req, res) {
    if (sameOrigin(req)) return false;
    noStore(res);
    const message = 'No pudimos enviar el formulario. Actualizá la página e intentá de nuevo.';
    if (wantsJson(req)) res.status(403).json({ success: false, message });
    else res.status(403).type('text/plain').send(message);
    return true;
}

function ticketPayload(result) {
    return drop.presentTicket(result.entry, result.videos, result.claim);
}

function sendResult(req, res, result) {
    noStore(res);
    if (!result.ok) {
        if (wantsJson(req)) return res.status(result.status || 400).json({ success: false, message: result.error });
        if (req.session) req.session.dropError = result.error;
        return res.redirect('/participardrop-001#participar');
    }
    drop.writeSessionCookie(res, result.entry, result.claim);
    if (!result.replay && result.added === undefined) console.log(`[drop001] ${result.entry.code}`);
    if (wantsJson(req)) {
        return res.status(result.status || 200).json({
            success: true,
            ticket: ticketPayload(result),
            replay: Boolean(result.replay),
            added: result.added,
            notice: result.notice || ''
        });
    }
    return res.redirect('/participardrop-001#drop-ticket');
}

function fail(req, res, next, err) {
    console.error('[drop001]', err && err.message ? err.message : err);
    if (wantsJson(req)) {
        noStore(res);
        return res.status(500).json({ success: false, message: 'No pudimos completar la acción. Probá de nuevo en un momento.' });
    }
    return next(err);
}

async function publicPage(req) {
    const [prizes, board] = await Promise.all([
        drop.listPrizes(),
        drop.listPublic({ page: 1, limit: 12 })
    ]);
    const ticket = await drop.ticketFromCookie(drop.readSessionCookie(req));
    let formError = '';
    if (req.session && req.session.dropError) {
        formError = String(req.session.dropError);
        delete req.session.dropError;
    }
    return {
        pageTitle: 'DROP 001',
        seoDescription: 'Participá del DROP 001 de FERUMI. Registrá el enlace de tu video y obtené tu número de participación.',
        prizes,
        board,
        ticket,
        formError,
        formToken: drop.issueForm()
    };
}

function adminQuery(base, params) {
    const search = new URLSearchParams();
    ['q', 'orden', 'plataforma', 'page'].forEach((key) => {
        if (params[key]) search.set(key, String(params[key]));
    });
    const text = search.toString();
    return text ? `${base}?${text}` : base;
}

function registerDrop(app, deps) {
    const requireAdmin = deps.requireAdmin;
    const upload = deps.upload;

    app.get('/participardrop-001', async (req, res, next) => {
        try {
            noStore(res);
            res.render('public/drop001', await publicPage(req));
        } catch (err) {
            fail(req, res, next, err);
        }
    });

    app.get('/participardrop-001/formulario', (req, res) => {
        noStore(res);
        res.set('X-Robots-Tag', 'noindex');
        res.json({ formToken: drop.issueForm() });
    });

    app.get('/participardrop-001/participantes', async (req, res, next) => {
        try {
            noStore(res);
            res.set('X-Robots-Tag', 'noindex');
            const board = await drop.listPublic({ page: req.query.page, limit: req.query.limit });
            res.json({ success: true, ...board });
        } catch (err) {
            fail(req, res, next, err);
        }
    });

    app.post('/participardrop-001/registro', async (req, res, next) => {
        try {
            if (rejectedOrigin(req, res)) return;
            const result = await drop.register({ body: req.body || {}, ip: drop.clientIp(req) });
            sendResult(req, res, result);
        } catch (err) {
            fail(req, res, next, err);
        }
    });

    app.post('/participardrop-001/videos', async (req, res, next) => {
        try {
            if (rejectedOrigin(req, res)) return;
            const result = await drop.addVideos({
                body: req.body || {},
                ip: drop.clientIp(req),
                cookie: drop.readSessionCookie(req)
            });
            sendResult(req, res, result);
        } catch (err) {
            fail(req, res, next, err);
        }
    });

    app.post('/participardrop-001/salir', (req, res) => {
        if (rejectedOrigin(req, res)) return;
        drop.clearSessionCookie(res);
        noStore(res);
        if (wantsJson(req)) return res.json({ success: true });
        return res.redirect('/participardrop-001#participar');
    });

    app.get('/admin/drop-001', requireAdmin, async (req, res, next) => {
        try {
            noStore(res);
            res.set('X-Robots-Tag', 'noindex');
            const filters = {
                q: req.query.q,
                orden: req.query.orden,
                plataforma: req.query.plataforma,
                page: req.query.page
            };
            const [list, totals, prizes] = await Promise.all([
                drop.adminList(filters),
                drop.stats(),
                drop.listPrizes()
            ]);
            const flash = {
                success: req.session && req.session.success,
                error: req.session && req.session.error,
                issuedClaim: req.session && req.session.dropClaim
            };
            if (req.session) {
                delete req.session.success;
                delete req.session.error;
                delete req.session.dropClaim;
            }
            const queryBase = { q: list.q, orden: list.orden, plataforma: list.plataforma };
            res.render('admin/drop001', {
                pageTitle: 'DROP 001',
                list,
                totals,
                prizes,
                ...flash,
                exportUrl: adminQuery('/admin/drop-001/export.csv', queryBase),
                prevUrl: list.page > 1 ? adminQuery('/admin/drop-001', { ...queryBase, page: list.page - 1 }) : '',
                nextUrl: list.page < list.pages ? adminQuery('/admin/drop-001', { ...queryBase, page: list.page + 1 }) : ''
            });
        } catch (err) {
            next(err);
        }
    });

    app.get('/admin/drop-001/export.csv', requireAdmin, async (req, res, next) => {
        try {
            noStore(res);
            res.set('X-Robots-Tag', 'noindex');
            const csv = await drop.exportRows({
                q: req.query.q,
                orden: req.query.orden,
                plataforma: req.query.plataforma
            });
            res.set('Content-Type', 'text/csv; charset=utf-8');
            res.set('Content-Disposition', 'attachment; filename="ferumi-drop001-participantes.csv"');
            res.send(csv);
        } catch (err) {
            next(err);
        }
    });

    app.post('/admin/drop-001/:id/eliminar', requireAdmin, async (req, res, next) => {
        try {
            if (!sameOrigin(req)) {
                req.session.error = 'No se pudo completar la acción.';
                return res.redirect('/admin/drop-001');
            }
            const removed = await drop.removeEntry(req.params.id);
            req.session[removed ? 'success' : 'error'] = removed
                ? 'Participación eliminada.'
                : 'No encontramos esa participación.';
            res.redirect('/admin/drop-001');
        } catch (err) {
            next(err);
        }
    });

    app.post('/admin/drop-001/:id/clave', requireAdmin, async (req, res, next) => {
        try {
            if (!sameOrigin(req)) {
                req.session.error = 'No se pudo completar la acción.';
                return res.redirect('/admin/drop-001');
            }
            const issued = await drop.rotateClaim(req.params.id);
            if (!issued) {
                req.session.error = 'No encontramos esa participación.';
            } else {
                req.session.success = `Nueva clave de ${issued.code}. Copiala y enviala. La anterior ya no sirve.`;
                req.session.dropClaim = issued;
            }
            res.redirect('/admin/drop-001');
        } catch (err) {
            next(err);
        }
    });

    app.post('/admin/drop-001/premios/:slot', requireAdmin, (req, res, next) => {
        upload.single('imagen')(req, res, async (err) => {
            if (err) {
                req.session.error = 'No se pudo subir la imagen. Podés pegar el enlace de una foto.';
                return res.redirect('/admin/drop-001#premios');
            }
            try {
                if (!sameOrigin(req)) {
                    req.session.error = 'No se pudo completar la acción.';
                    return res.redirect('/admin/drop-001#premios');
                }
                if (req.body && String(req.body.quitar || '') === '1') {
                    const cleared = await drop.clearPrizeImage(req.params.slot);
                    req.session[cleared ? 'success' : 'error'] = cleared
                        ? 'Quitamos la imagen del premio.'
                        : 'Premio inválido.';
                    return res.redirect('/admin/drop-001#premios');
                }
                const uploaded = req.file && (req.file.path || req.file.secure_url || req.file.url);
                const imageUrl = uploaded || (req.body && req.body.imagenUrl) || '';
                if (!imageUrl) {
                    req.session.error = 'Elegí una imagen o pegá el enlace de una foto.';
                    return res.redirect('/admin/drop-001#premios');
                }
                const saved = await drop.savePrizeImage(req.params.slot, imageUrl);
                req.session[saved.error ? 'error' : 'success'] = saved.error || `Publicamos la imagen del premio ${req.params.slot}.`;
                res.redirect('/admin/drop-001#premios');
            } catch (error) {
                next(error);
            }
        });
    });
}

module.exports = registerDrop;
