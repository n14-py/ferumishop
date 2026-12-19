'use strict';

const ROLE_PERMISSIONS = {
    owner: ['*'],
    manager: [
        'delivery.view', 'delivery.orders.write', 'delivery.print', 'delivery.confirm',
        'delivery.payments', 'delivery.settlements', 'delivery.config', 'delivery.assign', 'delivery.drivers'
    ],
    operator: ['delivery.view', 'delivery.orders.write', 'delivery.print', 'delivery.assign'],
    viewer: ['delivery.view']
};

function roleOf(user) {
    const role = String(user?.role || 'owner');
    return Object.prototype.hasOwnProperty.call(ROLE_PERMISSIONS, role) ? role : 'viewer';
}

function can(user, permission) {
    if (!user) return false;
    const list = ROLE_PERMISSIONS[roleOf(user)] || [];
    return list.includes('*') || list.includes(permission);
}

function requirePermission(permission) {
    return function deliveryPermission(req, res, next) {
        const authenticated = typeof req.isAuthenticated === 'function' && req.isAuthenticated() && req.user;
        if (!authenticated) {
            if (req.path.includes('/api/') || req.get('accept') === 'application/json') {
                return res.status(401).json({ ok: false, message: 'Tenés que iniciar sesión.' });
            }
            return res.redirect('/admin/login');
        }
        if (!can(req.user, permission)) {
            if (req.path.includes('/api/') || req.get('accept') === 'application/json') {
                return res.status(403).json({ ok: false, message: 'No tenés permiso para esta operación.' });
            }
            return res.status(403).render('admin/error', { pageTitle: 'Sin permiso', message: 'No tenés permiso para esta sección de Delivery.' });
        }
        return next();
    };
}

function actorFromUser(user) {
    return {
        kind: 'administrador',
        id: user?._id ? String(user._id) : '',
        name: user?.username || user?.email || 'Admin'
    };
}

module.exports = { ROLE_PERMISSIONS, roleOf, can, requirePermission, actorFromUser };
