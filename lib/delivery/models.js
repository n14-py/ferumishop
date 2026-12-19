'use strict';

const mongoose = require('mongoose');

const { Schema } = mongoose;

function model(name, schema) {
    return mongoose.models[name] || mongoose.model(name, schema);
}

const actorSchema = new Schema({
    kind: { type: String, enum: ['administrador', 'repartidor', 'sistema'], default: 'sistema' },
    id: { type: String, default: '' },
    name: { type: String, default: '' }
}, { _id: false });

const ORDER_STATUSES = ['pendiente', 'asignado', 'en_camino', 'llego', 'entregado', 'no_entregado', 'cancelado'];
const PAYMENT_MODES = ['todo_pagado', 'productos_pagados', 'delivery_pagado', 'todo_pendiente'];
const METHODS = ['efectivo', 'transferencia'];

const orderSchema = new Schema({
    number: { type: String, required: true, unique: true },
    publicToken: { type: String, required: true, unique: true },
    idempotencyKey: { type: String, unique: true, sparse: true },
    customerName: { type: String, required: true },
    customerPhone: { type: String, required: true },
    city: { type: String, default: '' },
    address: { type: String, default: '' },
    locationRaw: { type: String, default: '' },
    coords: { lat: { type: Number, default: null }, lng: { type: Number, default: null } },
    geoStatus: { type: String, enum: ['valid', 'pendiente_geo'], default: 'pendiente_geo' },
    items: [{
        productId: { type: Schema.Types.ObjectId, ref: 'Product' },
        name: String,
        variantName: { type: String, default: '' },
        quantity: Number,
        unitPrice: Number,
        unitCost: { type: Number, default: 0 }
    }],
    productsAmount: { type: Number, required: true, min: 0 },
    deliveryFee: { type: Number, required: true, min: 0 },
    totalAmount: { type: Number, required: true, min: 0 },
    zoneId: { type: Schema.Types.ObjectId, default: null },
    zoneName: { type: String, default: '' },
    feeManual: { type: Boolean, default: false },
    notes: { type: String, default: '' },
    paymentMode: { type: String, enum: PAYMENT_MODES, default: 'todo_pendiente' },
    productsReceived: { type: Number, default: 0, min: 0 },
    deliveryReceived: { type: Number, default: 0, min: 0 },
    paymentKeys: { type: [String], default: [] },
    logisticsStatus: { type: String, enum: ORDER_STATUSES, default: 'pendiente', index: true },
    driverId: { type: Schema.Types.ObjectId, ref: 'DeliveryDriver', default: null, index: true },
    assignedAt: Date,
    stockState: { type: String, enum: ['none', 'processing', 'deducted'], default: 'none' },
    stockDeductedAt: Date,
    stockConfirmedBy: { type: actorSchema, default: undefined },
    stockLines: [{ productId: Schema.Types.ObjectId, variantName: String, quantity: Number, _id: false }],
    deliveredAt: Date,
    closedAt: Date,
    driverNote: { type: String, default: '' },
    arrivedAt: Date,
    onTheWayAt: Date,
    driverEarning: { type: Number, default: null },
    earningSettlementId: { type: Schema.Types.ObjectId, default: null },
    printState: { type: String, enum: ['pending', 'printing', 'printed'], default: 'pending', index: true },
    printBatchId: { type: String, default: '' },
    printLeaseAt: Date,
    printedAt: Date,
    printCount: { type: Number, default: 0 },
    createdBy: { type: actorSchema, default: undefined }
}, { collection: 'delivery_orders', timestamps: true });

const paymentSchema = new Schema({
    orderId: { type: Schema.Types.ObjectId, ref: 'DeliveryOrder', required: true, index: true },
    concept: { type: String, enum: ['productos', 'delivery'], required: true },
    method: { type: String, enum: METHODS, required: true },
    amount: { type: Number, required: true, min: 1 },
    idempotencyKey: { type: String, required: true, unique: true },
    transactionId: { type: Schema.Types.ObjectId, required: true, unique: true },
    ledgerStatus: { type: String, enum: ['pendiente', 'registrado'], default: 'pendiente' },
    collectedBy: { type: actorSchema, default: undefined },
    source: { type: String, enum: ['registro', 'entrega', 'administrador'], default: 'registro' },
    settlementId: { type: Schema.Types.ObjectId, default: null },
    note: { type: String, default: '' }
}, { collection: 'delivery_payments', timestamps: true });

const settlementSchema = new Schema({
    number: { type: String, required: true, unique: true },
    driverId: { type: Schema.Types.ObjectId, ref: 'DeliveryDriver', required: true, index: true },
    status: { type: String, enum: ['pendiente', 'procesando', 'aprobada', 'rechazada'], default: 'pendiente', index: true },
    orderIds: [{ type: Schema.Types.ObjectId }],
    paymentIds: [{ type: Schema.Types.ObjectId }],
    earningsAmount: { type: Number, default: 0 },
    cashHeldAmount: { type: Number, default: 0 },
    declaredTransferAmount: { type: Number, default: 0 },
    transferMethod: { type: String, default: '' },
    transferDate: Date,
    receiptUrl: { type: String, default: '' },
    note: { type: String, default: '' },
    requestedAt: { type: Date, default: Date.now },
    decidedBy: { type: actorSchema, default: undefined },
    decidedAt: Date,
    decisionNote: { type: String, default: '' },
    expenseTransactionId: { type: Schema.Types.ObjectId, unique: true, sparse: true }
}, { collection: 'delivery_settlements', timestamps: true });

const eventSchema = new Schema({
    orderId: { type: Schema.Types.ObjectId, index: true },
    settlementId: { type: Schema.Types.ObjectId, index: true },
    type: { type: String, required: true },
    actor: { type: actorSchema, default: undefined },
    data: { type: Schema.Types.Mixed },
    at: { type: Date, default: Date.now }
}, { collection: 'delivery_events' });

const zoneSchema = new Schema({
    city: { type: String, required: true },
    area: { type: String, default: '' },
    price: { type: Number, required: true, min: 0 },
    driverPay: { type: Number, default: null },
    special: { type: Boolean, default: false },
    active: { type: Boolean, default: true },
    notes: { type: String, default: '' }
}, { collection: 'delivery_zones', timestamps: true });

const settingsSchema = new Schema({
    key: { type: String, default: 'main', unique: true },
    driverShareMode: { type: String, enum: ['percent', 'fixed'], default: 'percent' },
    driverShareValue: { type: Number, default: 75, min: 0 }
}, { collection: 'delivery_settings', timestamps: true });

const driverSchema = new Schema({
    username: { type: String, required: true, unique: true, lowercase: true, trim: true },
    name: { type: String, required: true },
    phone: { type: String, default: '' },
    passwordHash: { type: String, required: true },
    active: { type: Boolean, default: true },
    failedLogins: { type: Number, default: 0 },
    lockedUntil: Date,
    sessionVersion: { type: Number, default: 1 },
    lastLoginAt: Date,
    notes: { type: String, default: '' }
}, { collection: 'delivery_drivers', timestamps: true });

const runSchema = new Schema({
    driverId: { type: Schema.Types.ObjectId, ref: 'DeliveryDriver', required: true, index: true },
    returnedAt: { type: Date, default: Date.now }
}, { collection: 'delivery_runs', timestamps: true });

function deliveryModels() {
    return {
        DeliveryOrder: model('DeliveryOrder', orderSchema),
        DeliveryPayment: model('DeliveryPayment', paymentSchema),
        DeliverySettlement: model('DeliverySettlement', settlementSchema),
        DeliveryEvent: model('DeliveryEvent', eventSchema),
        DeliveryZone: model('DeliveryZone', zoneSchema),
        DeliverySettings: model('DeliverySettings', settingsSchema),
        DeliveryDriver: model('DeliveryDriver', driverSchema),
        DeliveryRun: model('DeliveryRun', runSchema)
    };
}

module.exports = { deliveryModels, ORDER_STATUSES, PAYMENT_MODES, METHODS };
