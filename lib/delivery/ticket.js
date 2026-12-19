'use strict';

const shop = require('../orders');
const money = require('./money');
const geo = require('./geo');

function baseUrl() {
    return String(process.env.BASE_URL || 'https://www.ferumi.shop').replace(/\/$/, '');
}

function publicUrl(order) {
    return `${baseUrl()}/d/${encodeURIComponent(order.publicToken)}`;
}

function ticketFromOrder(order) {
    const pending = money.pendingOf(order);
    const received = money.receivedOf(order);
    return {
        id: String(order._id),
        number: order.number,
        customer: order.customerName,
        phone: order.customerPhone,
        city: order.city,
        productsAmount: order.productsAmount,
        deliveryFee: order.deliveryFee,
        total: order.totalAmount,
        paid: received,
        pending: pending.total,
        notes: order.notes,
        reprint: (order.printCount || 0) > 0,
        qrUrl: publicUrl(order)
    };
}

function gsPlain(value) {
    return `${Number(value || 0).toLocaleString('es-PY')} Gs.`;
}

function publicView(order) {
    const pending = money.pendingOf(order);
    const finished = ['entregado', 'cancelado', 'no_entregado'].includes(order.logisticsStatus);
    const expired = finished && Date.now() - new Date(order.updatedAt || order.createdAt).getTime() > 24 * 60 * 60 * 1000;
    const phone = shop.normalizePhone(order.customerPhone);
    return {
        expired,
        number: order.number,
        status: order.logisticsStatus,
        customer: order.customerName,
        phone: order.customerPhone,
        waUrl: phone ? `https://wa.me/${phone}` : '',
        city: order.city,
        address: order.address,
        notes: order.notes,
        items: (order.items || []).map((i) => ({
            name: i.name,
            variantName: i.variantName,
            quantity: i.quantity
        })),
        productsAmount: order.productsAmount,
        deliveryFee: order.deliveryFee,
        total: order.totalAmount,
        received: money.receivedOf(order),
        pending: pending.total,
        pendingProducts: pending.products,
        pendingDelivery: pending.delivery,
        paymentState: money.paymentState(order),
        mapsUrl: order.geoStatus === 'valid' ? geo.mapsUrl(order.coords) : '',
        geoPending: order.geoStatus !== 'valid'
    };
}

module.exports = { ticketFromOrder, publicView, publicUrl, gsPlain };
