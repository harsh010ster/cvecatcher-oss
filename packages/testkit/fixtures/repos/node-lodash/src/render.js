'use strict';
const _ = require('lodash');
const { v4: uuidv4 } = require('uuid');

/**
 * Renders a confirmation email. The template string comes from the CMS, so an attacker who can edit
 * CMS content controls the input to _.template (CVE-2021-23337: command injection via `variable`).
 */
function renderConfirmation(order, cmsTemplate, options = {}) {
  const compiled = _.template(cmsTemplate, { variable: options.variable });
  return compiled({ orderId: order.id, messageId: uuidv4(), lines: _.map(order.items, (i) => `${i.qty} x ${i.sku}`) });
}

module.exports = { renderConfirmation };
