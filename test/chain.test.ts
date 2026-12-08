import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  draftPayment,
  estimateSize,
  selectInputs,
  selectSpendable,
  DUST_LIMIT,
} from '../src/chain.js';
import utxolib from '@runonflux/utxo-lib';
import { Chain } from '@runonflux/flux-spec';
import { generateIdentity, paymentSignerFromWif } from '../src/signer.js';

const utxo = (satoshis: number, confirmations = 10, coinbase = false) => ({
  txid: 'a'.repeat(64),
  vout: 0,
  satoshis,
  confirmations,
  coinbase,
});

test('immature coinbase and unconfirmed outputs are not spendable', () => {
  const spendable = selectSpendable([
    utxo(1e8, 0),
    utxo(1e8, 50, true),
    utxo(1e8, 150, true),
    utxo(1e8, 1),
  ]);
  assert.equal(spendable.length, 2);
});

test('input selection covers amount plus an honest fee', () => {
  const selection = selectInputs([utxo(5e8), utxo(1e8)], 2e8, 64);
  assert.equal(selection.inputs.length, 1);
  assert.equal(selection.fee, estimateSize(1, 2, 64));
  assert.equal(selection.change, 5e8 - 2e8 - selection.fee);
  assert.throws(() => selectInputs([utxo(1e8)], 2e8, 64), /Insufficient funds/);
});

test('a payment is drafted unsigned: the network address, then change, with the hash last', () => {
  const payer = generateIdentity();
  const hash = 'f'.repeat(64);
  const draft = draftPayment({
    chain: Chain.MAIN,
    payer: payer.fluxAddress,
    amountSat: 193200000,
    hash,
    utxos: [{ ...utxo(3e8), txid: 'b'.repeat(64) }],
    height: 2925000,
  });
  assert.equal(draft.inputs, 1);
  assert.ok(draft.fee < 1000);
  assert.ok(draft.change > DUST_LIMIT);
  assert.deepEqual(draft.unsigned.inputValues, [3e8]);
  const network = utxolib.networks.flux;
  const tx = utxolib.Transaction.fromHex(draft.unsigned.hex, network);
  assert.equal(tx.ins[0]!.script.length, 0);
  const outs = tx.outs;
  assert.equal(outs.length, 3);
  assert.equal(
    utxolib.address.fromOutputScript(outs[0]!.script, network),
    't3NryfAQLGeFs9jEoeqsxmBN2QLRaRKFLUX',
  );
  assert.equal(outs[0]!.value, 193200000);
  assert.equal(utxolib.address.fromOutputScript(outs[1]!.script, network), payer.fluxAddress);
  assert.equal(outs[2]!.value, 0);
  assert.equal(
    Buffer.from(utxolib.script.nullData.output.decode(outs[2]!.script)).toString('utf8'),
    hash,
  );
});

test('the payment signer signs every input and leaves the outputs as drafted', async () => {
  const payer = generateIdentity();
  const draft = draftPayment({
    chain: Chain.MAIN,
    payer: payer.fluxAddress,
    amountSat: 1e8,
    hash: 'a'.repeat(64),
    utxos: [
      { ...utxo(6e7), txid: 'b'.repeat(64) },
      { ...utxo(6e7), txid: 'c'.repeat(64) },
    ],
    height: 2925000,
  });
  const network = utxolib.networks.flux;
  const signed = utxolib.Transaction.fromHex(
    await paymentSignerFromWif(payer.wif, Chain.MAIN).signTransaction(draft.unsigned),
    network,
  );
  const unsigned = utxolib.Transaction.fromHex(draft.unsigned.hex, network);
  assert.equal(signed.ins.length, 2);
  assert.ok(signed.ins.every((input) => input.script.length > 0));
  assert.deepEqual(
    signed.outs.map((out) => [out.script.toString('hex'), out.value]),
    unsigned.outs.map((out) => [out.script.toString('hex'), out.value]),
  );
});

test('a payment refuses a hash that is not a message hash', () => {
  assert.throws(
    () =>
      draftPayment({
        chain: Chain.MAIN,
        payer: generateIdentity().fluxAddress,
        amountSat: 1e8,
        hash: 'x'.repeat(64),
        utxos: [utxo(3e8)],
        height: 2925000,
      }),
    /hash must be 64 lowercase hex characters/,
  );
});

test('a labnet payment is written in labnet addresses and signed on its network', async () => {
  const labnet = Chain.named('labnet');
  const payer = paymentSignerFromWif(generateIdentity().wif, labnet);
  const hash = 'e'.repeat(64);
  const draft = draftPayment({
    chain: labnet,
    payer: payer.address,
    amountSat: 1e8,
    hash,
    utxos: [{ ...utxo(3e8), txid: 'b'.repeat(64) }],
    height: 2662,
  });
  const network = utxolib.networks.fluxtestnet;
  const signed = utxolib.Transaction.fromHex(await payer.signTransaction(draft.unsigned), network);
  assert.ok(signed.ins.every((input) => input.script.length > 0));
  assert.deepEqual(
    signed.outs.slice(0, 2).map((out) => utxolib.address.fromOutputScript(out.script, network)),
    ['tmRj9rspfGbyuhVZvupXNttvP4j9YmzWbkv', payer.address],
  );
  assert.equal(
    Buffer.from(utxolib.script.nullData.output.decode(signed.outs[2]!.script)).toString('utf8'),
    hash,
  );
});
