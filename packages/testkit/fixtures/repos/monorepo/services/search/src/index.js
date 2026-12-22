'use strict';
const _ = require('lodash');
const ms = require('ms');

const CACHE_TTL = ms('5m');

/** Only collection helpers are used here; _.template is never called. */
function rank(results, query) {
  const terms = _.uniq(_.words(_.toLower(query)));
  return _.orderBy(results, [(r) => _.sumBy(terms, (t) => (r.title.toLowerCase().includes(t) ? 1 : 0))], ['desc']);
}

module.exports = { rank, CACHE_TTL };
