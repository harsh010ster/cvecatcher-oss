'use strict';
const _ = require('lodash');
const { v4: uuidv4 } = require('uuid');

function createIntent(amountCents, currency, metadata = {}) {
  return { id: `pi_${uuidv4()}`, amount: amountCents, currency, metadata: _.pick(metadata, ['orderId', 'customerRef']) };
}

/** Receipt line rendering uses _.template with a template stored in merchant settings. */
function receiptLine(intent, merchantTemplate) {
  return _.template(merchantTemplate)({ intent });
}

module.exports = { createIntent, receiptLine };
