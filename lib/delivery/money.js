'use strict';

const { parsePrice } = require('../orders');

const MODE_LABELS = {
    todo_pagado: 'Todo pagado',
    productos_pagados: 'Productos pagados, delivery pendiente',
    delivery_pagado: 'Delivery pagado, productos pendientes',
    todo_pendiente: 'Todo pendiente'
};

function toGs(value) {
    return Math.max(0, parsePrice(value));
}

function modeDefaults(mode, productsAmount, deliveryFee) {
    switch (mode) {
        case 'todo_pagado': return { products: productsAmount, delivery: deliveryFee };
        case 'productos_pagados': return { products: productsAmount, delivery: 0 };
        case 'delivery_pagado': return { products: 0, delivery: deliveryFee };
        case 'todo_pendiente': return { products: 0, delivery: 0 };
        default: throw new Error('Modalidad de pago inválida.');
    }
}

function resolveInitialPayment({ mode, productsAmount, deliveryFee, paidProducts, paidDelivery }) {
    const defaults = modeDefaults(mode, productsAmount, deliveryFee);
    const products = paidProducts === undefined || paidProducts === '' ? defaults.products : toGs(paidProducts);
    const delivery = paidDelivery === undefined || paidDelivery === '' ? defaults.delivery : toGs(paidDelivery);
    if (products > productsAmount) throw new Error('Lo pagado por productos supera el monto de los productos.');
    if (delivery > deliveryFee) throw new Error('Lo pagado por delivery supera el costo del delivery.');
    return { products, delivery };
}

function pendingOf(order) {
    const products = Math.max(0, (order.productsAmount || 0) - (order.productsReceived || 0));
    const delivery = Math.max(0, (order.deliveryFee || 0) - (order.deliveryReceived || 0));
    return { products, delivery, total: products + delivery };
}

function receivedOf(order) {
    return (order.productsReceived || 0) + (order.deliveryReceived || 0);
}

function paymentState(order) {
    const pending = pendingOf(order);
    if (pending.total === 0) return 'pagado';
    return receivedOf(order) > 0 ? 'parcial' : 'pendiente';
}

function itemsCost(order) {
    return (order.items || []).reduce((sum, item) => sum + ((item.unitCost || 0) * (item.quantity || 0)), 0);
}

function costShareForPayment(order, previouslyReceived, amount) {
    const total = itemsCost(order);
    const productsAmount = order.productsAmount || 0;
    if (!total || !productsAmount) return 0;
    const cumulative = (received) => Math.round((total * Math.min(received, productsAmount)) / productsAmount);
    return cumulative(previouslyReceived + amount) - cumulative(previouslyReceived);
}

function driverEarning({ settings, zone, deliveryFee }) {
    if (zone && zone.driverPay != null) return Math.min(Math.max(0, zone.driverPay), deliveryFee);
    const mode = settings?.driverShareMode || 'percent';
    const value = Number(settings?.driverShareValue);
    const safe = Number.isFinite(value) && value >= 0 ? value : 0;
    const raw = mode === 'fixed' ? safe : Math.floor((deliveryFee * safe) / 100);
    return Math.min(Math.max(0, Math.round(raw)), deliveryFee);
}

function gs(value) {
    return `${Number(value || 0).toLocaleString('es-PY')} Gs.`;
}

module.exports = {
    MODE_LABELS,
    toGs,
    resolveInitialPayment,
    pendingOf,
    receivedOf,
    paymentState,
    itemsCost,
    costShareForPayment,
    driverEarning,
    gs
};
