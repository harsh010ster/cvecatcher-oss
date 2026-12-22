'use strict';
const { renderConfirmation } = require('./render');

const order = { id: 'ord_1001', items: [{ sku: 'TSHIRT-M', qty: 2 }], total: '39.80' };
process.stdout.write(renderConfirmation(order, 'Thanks for your order <%= orderId %>!') + '\n');
