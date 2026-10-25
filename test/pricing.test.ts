import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_USD_RATES,
  consensusMinimumFlux,
  estimateQuote,
  estimateUsd,
  usdPerMonth,
  type PricingContext,
} from '../src/pricing.js';

import { MAINNET, MONTH_BLOCKS, v8App } from './fixtures.js';

const START = { chain: MAINNET, height: 2900000 };
const app = (cpu: number, ram: number, hdd: number, instances = 3, months = 1) =>
  v8App({ cpu, ram, hdd, instances, months });

const context: PricingContext = {
  chain: MAINNET,
  chainRates: [
    {
      height: -1,
      cpu: 0.03,
      ram: 0.01,
      hdd: 0.004,
      minPrice: 0.01,
      port: 0.4,
      scope: 0.8,
      staticip: 0.4,
    },
  ],
  height: START.height,
};

test('the worked example from the pricing guide', () => {
  // (0.75 + 0.25 + 0.10) / 3 = 0.37 per instance, x3 = 1.11/month
  assert.equal(usdPerMonth(app(0.5, 500, 5), context), 1.11);
  // small-app discount 0.8 -> 0.888, floored to the $0.99 minimum
  assert.equal(estimateUsd(app(0.5, 500, 5), DEFAULT_USD_RATES, context), 0.99);
});

test('bigger apps are priced per resource, discounted by term, and rounded up to .49/.99', () => {
  // cpu 6 + ram 4 + hdd 2 = 12 / 3 = 4 per instance, x3 = 12
  assert.equal(usdPerMonth(app(4, 8000, 100), context), 12);
  // 3 instances and > 3 cpu: medium-app 10% discount, 10.80, rounded up to 10.99
  assert.equal(estimateUsd(app(4, 8000, 100), DEFAULT_USD_RATES, context), 10.99);
  // 12 months: 12 x 10.8 = 129.6, 12% off = 114.05, rounded up to 114.49
  assert.equal(estimateUsd(app(4, 8000, 100, 3, 12), DEFAULT_USD_RATES, context), 114.49);
  // 4 instances: no hardware discount, 16.00, rounded up to 16.49
  assert.equal(estimateUsd(app(4, 8000, 100, 4), DEFAULT_USD_RATES, context), 16.49);
});

test('FLUX amount applies the pay-in-FLUX discount to the rounded USD price at the market rate', () => {
  const quote = estimateQuote(app(4, 8000, 100), DEFAULT_USD_RATES, 0.05, context);
  assert.equal(quote.usd, 10.99);
  assert.equal(quote.flux, 208.81); // 10.99 / 0.05 * 0.95
  assert.equal(quote.fluxDiscountPercent, 5);
  assert.equal(quote.usdPerMonth, 10.99);
  assert.equal(quote.source, 'local-estimate');
});

test('the consensus floor is far below the USD quote and never shown as a price', () => {
  const spec = app(4, 8000, 100);
  const minimum = consensusMinimumFlux(spec, context);
  // cpu 1.2 + ram 0.8 + hdd 0.4 = 2.4 / 3 = 0.8 per instance, x3 = 2.4 FLUX/month
  assert.equal(minimum, 2.4);
  const quote = estimateQuote(spec, DEFAULT_USD_RATES, 0.05, context);
  assert.ok(quote.flux > minimum * 10);
  assert.equal(consensusMinimumFlux({ ...spec, expire: 1 }, context), 0.01);
  assert.equal(spec.expire, MONTH_BLOCKS);
});

test('a quote counts its months from the term the spec buys', () => {
  assert.equal(estimateQuote(app(1, 1000, 10, 3, 3), DEFAULT_USD_RATES, 0.05, context).months, 3);
  assert.equal(estimateQuote(app(1, 1000, 10), DEFAULT_USD_RATES, 0.05, context).months, 1);
});
