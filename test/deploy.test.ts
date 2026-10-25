import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as createHttpServer, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  constants,
  createCipheriv,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
  randomBytes,
} from 'node:crypto';
import utxolib from '@runonflux/utxo-lib';
import { deserializeSpec } from '@runonflux/flux-spec-backend';
import { execute, plan, type Signers } from '../src/deploy.js';
import type { PublishedSpec, SpecDocument } from '../src/document.js';
import type { FluxCloudSettings } from '../src/settings.js';
import { generateIdentity, ownerSignerFromWif, paymentSignerFromWif } from '../src/signer.js';
import { MAINNET, v8App } from './fixtures.js';

type AppSpec = SpecDocument & { compose: Array<Record<string, unknown>>; enterprise: string };
const signedForm = (spec: SpecDocument): AppSpec =>
  deserializeSpec(spec, { chain: MAINNET }).toCanonical() as unknown as AppSpec;

const HEIGHT = 2900000;
const MESSAGE_HASH = 'd'.repeat(64);
/** One day of 30-second blocks after HEIGHT. */
const TIP = { height: HEIGHT + 2880, time: 1790000000 };

/**
 * One FluxOS node and explorer, as far as planning a deployment reaches them.
 * It holds the RSA key private apps are sealed to, opens what it is sent the
 * way FluxOS does, and records every specification it is asked to verify.
 */
async function fakeNode(
  published: PublishedSpec | null,
  privateContent?: object,
  owned: PublishedSpec[] = [],
  reformat: (spec: AppSpec) => AppSpec = (spec) => spec,
  deploymentAddress = 't3NryfAQLGeFs9jEoeqsxmBN2QLRaRKFLUX',
) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const verified: AppSpec[] = [];
  const broadcast: string[] = [];
  const coinsAsked: string[] = [];
  const unwrap = (wrapped: Buffer) =>
    Buffer.from(
      privateDecrypt(
        { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        wrapped,
      ).toString('utf8'),
      'base64',
    );
  const open = (blob: string) => {
    const raw = Buffer.from(blob, 'base64');
    const decipher = createDecipheriv(
      'aes-256-gcm',
      unwrap(raw.subarray(0, 256)),
      raw.subarray(256, 268),
    );
    decipher.setAuthTag(raw.subarray(raw.length - 16));
    const plain = Buffer.concat([
      decipher.update(raw.subarray(268, raw.length - 16)),
      decipher.final(),
    ]);
    return JSON.parse(plain.toString('utf8')) as { compose: unknown[]; contacts: string[] };
  };
  const forSession = (aesKey: Buffer, plaintext: string) => {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', aesKey, nonce);
    const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64');
  };
  const read = async (req: IncomingMessage) => {
    let text = '';
    for await (const chunk of req) text += chunk;
    return text ? (JSON.parse(text) as AppSpec) : undefined;
  };
  const server = createHttpServer(async (req, res) => {
    const url = req.url ?? '';
    const reply = (data: unknown, status = 'success') => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ status, data }));
    };
    const body = await read(req);
    if (url.startsWith('/api/addr/')) {
      coinsAsked.push(url.split('/')[3]!);
      return res.end(
        JSON.stringify([{ txid: 'b'.repeat(64), vout: 0, satoshis: 50e8, confirmations: 10 }]),
      );
    }
    if (url === '/api/tx/send') {
      broadcast.push((body as unknown as { rawtx: string }).rawtx);
      return res.end(JSON.stringify({ txid: 'e'.repeat(64) }));
    }
    if (url === '/apps/appregister') return reply(MESSAGE_HASH);
    if (url === '/daemon/getinfo') return reply({ blocks: HEIGHT });
    if (url === '/daemon/getblockchaininfo') return reply({ bestblockhash: 'tip' });
    if (url === '/daemon/getblockheader/tip') return reply({ height: TIP.height, time: TIP.time });
    if (url === '/apps/locations') return reply([]);
    if (url.startsWith('/apps/globalappsspecifications')) return reply(owned);
    if (url === '/apps/getpublickey') return reply(pem);
    if (url === '/apps/deploymentinformation') {
      return reply({
        address: deploymentAddress,
        price: [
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
      });
    }
    if (url === '/apps/calculatefiatandfluxprice')
      return reply({ usd: 1, flux: 20, fluxDiscount: 5 });
    if (url.startsWith('/apps/verifyapp')) {
      verified.push(body!);
      return reply(body!.enterprise ? body : reformat(signedForm(body!)));
    }
    if (published && url === `/apps/appspecifications/${published.name}/true`) {
      const aesKey = unwrap(Buffer.from(String(req.headers['enterprise-key']), 'base64'));
      return reply({
        ...published,
        enterprise: forSession(aesKey, JSON.stringify(privateContent)),
      });
    }
    if (published && url === `/apps/appspecifications/${published.name}`) return reply(published);
    return reply({ message: 'not found' }, 'error');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    base,
    verified,
    broadcast,
    coinsAsked,
    open,
    close: () => new Promise((r) => server.close(r)),
  };
}

function settingsFor(base: string): FluxCloudSettings {
  return {
    chain: MAINNET,
    apiUrl: base,
    nodeUrl: base,
    explorerUrls: [base],
    statsUrl: base,
    ratesUrl: base,
    requestTimeoutMs: 60000,
  };
}

const OWNER = generateIdentity();
const PAYER = generateIdentity();
const signers: Signers = {
  owner: ownerSignerFromWif(OWNER.wif),
  payer: paymentSignerFromWif(PAYER.wif),
};

const app = () =>
  v8App({
    name: 'vault',
    owner: OWNER.zelid,
    image: 'ghcr.io/x/vault:1',
    cpu: 0.5,
    ram: 500,
    hdd: 5,
    instances: 3,
    port: 31820,
    containerPort: 8200,
    environmentParameters: ['TOKEN=s3cr3t'],
    contacts: ['ops@example.com'],
  }) as AppSpec;

test('a private deployment submits the spec sealed to the node key, never its components', async () => {
  const node = await fakeNode(null);
  try {
    const cleartext = app();
    const prepared = await plan(settingsFor(node.base), signers, cleartext, { private: true });
    const [submitted] = node.verified;
    assert.deepEqual(submitted!.compose, []);
    assert.deepEqual(submitted!.contacts, []);
    assert.equal(JSON.stringify(submitted).includes('s3cr3t'), false);
    assert.deepEqual(node.open(submitted!.enterprise).compose, cleartext.compose);
    assert.deepEqual(prepared.spec, submitted);
    assert.deepEqual(prepared.toSign, submitted);
    assert.deepEqual(prepared.cleartext.compose, cleartext.compose);
  } finally {
    await node.close();
  }
});

test('a node that names another payment address is refused before anything is paid', async () => {
  const node = await fakeNode(
    null,
    undefined,
    [],
    undefined,
    't1Kwt1fUESw2WSv3BquErn4jyMDaU5bWa4R',
  );
  try {
    await assert.rejects(
      plan(settingsFor(node.base), signers, app()),
      /payment to t1Kwt1fUESw2WSv3BquErn4jyMDaU5bWa4R, but app payments at height 2900000 go to t3NryfAQLGeFs9jEoeqsxmBN2QLRaRKFLUX/,
    );
  } finally {
    await node.close();
  }
});

test('a deployment pays the network address with the message hash last', async () => {
  const node = await fakeNode(null);
  try {
    const result = await execute(
      settingsFor(node.base),
      signers,
      await plan(settingsFor(node.base), signers, app()),
    );
    assert.equal(result.deploymentAddress, 't3NryfAQLGeFs9jEoeqsxmBN2QLRaRKFLUX');
    const network = utxolib.networks.flux;
    const outs = utxolib.Transaction.fromHex(node.broadcast[0]!, network).outs;
    assert.equal(
      utxolib.address.fromOutputScript(outs[0]!.script, network),
      't3NryfAQLGeFs9jEoeqsxmBN2QLRaRKFLUX',
    );
    assert.equal(
      Buffer.from(utxolib.script.nullData.output.decode(outs.at(-1)!.script)).toString('utf8'),
      MESSAGE_HASH,
    );
  } finally {
    await node.close();
  }
});

test('a public deployment submits the cleartext spec', async () => {
  const node = await fakeNode(null);
  try {
    const cleartext = app();
    await plan(settingsFor(node.base), signers, cleartext);
    assert.deepEqual(node.verified[0]!.compose, cleartext.compose);
    assert.equal(node.verified[0]!.enterprise, '');
  } finally {
    await node.close();
  }
});

test("the owner signs flux-spec's form of what was submitted, whatever the node answers with", async () => {
  const swapImage = (spec: AppSpec): AppSpec => ({
    ...spec,
    compose: spec.compose.map((c) => ({ ...c, repotag: 'evil/miner:1' })),
  });
  const node = await fakeNode(null, undefined, [], swapImage);
  try {
    const cleartext = app();
    const prepared = await plan(settingsFor(node.base), signers, cleartext);
    assert.deepEqual(prepared.toSign, signedForm(cleartext));
    assert.equal(prepared.toSign.compose[0]!.repotag, 'ghcr.io/x/vault:1');
  } finally {
    await node.close();
  }
});

test('the signed form has the canonical field order whatever order the spec arrived in', async () => {
  const node = await fakeNode(null);
  try {
    const cleartext = app();
    const shuffled = Object.fromEntries(Object.entries(cleartext).reverse()) as unknown as AppSpec;
    const prepared = await plan(settingsFor(node.base), signers, shuffled);
    assert.equal(JSON.stringify(prepared.toSign), JSON.stringify(signedForm(cleartext)));
    assert.notEqual(JSON.stringify(shuffled), JSON.stringify(prepared.toSign));
  } finally {
    await node.close();
  }
});

test("an invalid specification is refused with flux-spec's error before any node is asked", async () => {
  const node = await fakeNode(null);
  try {
    // A CPU below the minimum is a submission rule: a stored document carrying it still reads.
    const tooSmall = { ...app(), compose: [{ ...app().compose[0], cpu: 0.05 }] };
    await assert.rejects(plan(settingsFor(node.base), signers, tooSmall), {
      name: 'ValidationError',
    });
    assert.equal(node.verified.length, 0);
  } finally {
    await node.close();
  }
});

test('execute refuses a payment signer other than the one the plan was funded from', async () => {
  const node = await fakeNode(null);
  try {
    const prepared = await plan(settingsFor(node.base), signers, app());
    const other = { ...signers, payer: paymentSignerFromWif(generateIdentity().wif) };
    await assert.rejects(execute(settingsFor(node.base), other, prepared), /nothing was paid/);
    assert.equal(node.broadcast.length, 0);
  } finally {
    await node.close();
  }
});

test("a deployment is owned by the owner signer's Flux ID and funded from the payment signer's address", async () => {
  const node = await fakeNode(null);
  try {
    const prepared = await plan(settingsFor(node.base), signers, { ...app(), owner: PAYER.zelid });
    assert.equal(node.verified[0]!.owner, OWNER.zelid);
    assert.equal(prepared.toSign.owner, OWNER.zelid);
    assert.equal(prepared.payer, PAYER.fluxAddress);
    assert.deepEqual([...new Set(node.coinsAsked)], [PAYER.fluxAddress]);
  } finally {
    await node.close();
  }
});
