'use strict';

const mongoose = require('mongoose');
const { deliveryModels } = require('./models');

const BLOCK_MESSAGE = 'Este movimiento pertenece al módulo Delivery y no se puede eliminar desde Caja. Gestioná el pedido o la liquidación desde Delivery para conservar la trazabilidad financiera.';

async function transactionLink(transactionId) {
    const raw = String(transactionId || '');
    if (!mongoose.Types.ObjectId.isValid(raw)) return null;
    const { DeliveryPayment, DeliverySettlement, DeliveryOrder } = deliveryModels();
    const payment = await DeliveryPayment.findOne({ transactionId: raw }).select('orderId concept');
    if (payment) {
        const order = await DeliveryOrder.findById(payment.orderId).select('number');
        return { kind: 'cobro', reference: order?.number || String(payment.orderId), message: `${BLOCK_MESSAGE} (Cobro del pedido ${order?.number || ''}).`.replace(' ()', '') };
    }
    const settlement = await DeliverySettlement.findOne({ expenseTransactionId: raw }).select('number');
    if (settlement) {
        return { kind: 'liquidacion', reference: settlement.number, message: `${BLOCK_MESSAGE} (Liquidación ${settlement.number}).` };
    }
    return null;
}

module.exports = { transactionLink, BLOCK_MESSAGE };
