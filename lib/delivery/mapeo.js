'use strict';

const shop = require('../orders');
const money = require('./money');

const LINE = '━━━━━━━━━━━━━━━━━━';

function gs(value) {
    return `${Number(value || 0).toLocaleString('es-PY')} Gs`;
}

function today(now = new Date()) {
    return new Intl.DateTimeFormat('es-PY', { timeZone: 'America/Asuncion', day: '2-digit', month: '2-digit', year: 'numeric' }).format(now);
}

function phoneText(raw) {
    const digits = shop.normalizePhone(raw);
    if (digits) return `+${digits}`;
    return String(raw || '').trim() || 'No registrado';
}

function hasGps(order) {
    const lat = order.coords && order.coords.lat;
    const lng = order.coords && order.coords.lng;
    return order.geoStatus === 'valid' && Number.isFinite(lat) && Number.isFinite(lng);
}

function itemLine(item) {
    const quantity = Number(item.quantity) || 0;
    const variant = item.variantName ? ` (${item.variantName})` : '';
    return `- ${quantity} x ${item.name || 'Producto'}${variant} - ${gs(quantity * (Number(item.unitPrice) || 0))}`;
}

function orderBlock(order, index) {
    const pending = money.pendingOf(order);
    const address = String(order.address || '').trim();
    const notes = String(order.notes || '').trim();
    const lines = [
        `📍 ENTREGA ${index + 1}`,
        '',
        `👤 Cliente: ${order.customerName || 'No registrado'}`,
        `📱 WhatsApp: ${phoneText(order.customerPhone)}`,
        `🏙️ Ciudad: ${order.city || 'No registrada'}`,
        `🏠 Dirección: ${address || 'No registrada'}`,
        '',
        '🛍️ PEDIDO:',
        ...((order.items || []).length ? order.items.map(itemLine) : ['- Sin productos registrados']),
        '',
        '💰 RESUMEN:',
        `- Productos: ${gs(order.productsAmount)}`,
        `- Delivery: ${gs(order.deliveryFee)}`,
        `- TOTAL: ${gs(order.totalAmount)}`,
        `- Pagado: ${gs(money.receivedOf(order))}`,
        `- Pendiente: ${gs(pending.total)}`,
        '',
        '📌 UBICACIÓN:',
        hasGps(order)
            ? `https://www.google.com/maps?q=${order.coords.lat},${order.coords.lng}`
            : `Sin ubicación GPS registrada${address ? ` (usar la dirección: ${address})` : ''}`
    ];
    if (notes) lines.push('', `📝 Observación: ${notes}`);
    return lines.join('\n');
}

function buildMapeo(driver, orders, now = new Date()) {
    const list = orders || [];
    if (!list.length) return { count: 0, text: '' };
    const totals = list.reduce((acc, order) => {
        acc.products += order.productsAmount || 0;
        acc.delivery += order.deliveryFee || 0;
        acc.total += order.totalAmount || 0;
        acc.pending += money.pendingOf(order).total;
        return acc;
    }, { products: 0, delivery: 0, total: 0, pending: 0 });
    const parts = [
        [
            '🚚 MAPEO DE DELIVERY - FERUMI SHOP',
            `👤 Repartidor: ${driver.name}`,
            `📦 Total de entregas: ${list.length}`,
            `📅 Fecha: ${today(now)}`
        ].join('\n'),
        ...list.map(orderBlock),
        [
            '📊 RESUMEN FINAL',
            `- Total de entregas: ${list.length}`,
            `- Total de productos: ${gs(totals.products)}`,
            `- Total de delivery: ${gs(totals.delivery)}`,
            `- Total a cobrar: ${gs(totals.total)}`,
            `- Total pendiente: ${gs(totals.pending)}`
        ].join('\n')
    ];
    return { count: list.length, text: parts.join(`\n\n${LINE}\n\n`) };
}

module.exports = { buildMapeo };
