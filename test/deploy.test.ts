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
import { TransportEnvelope, buildTransportAad } from '@runonflux/flux-spec';
import {
  computeMessageHash,
  computeMessageHashV2,
  deserializeSpec,
} from '@runonflux/flux-spec-backend';
import { TestTransportNode } from '@runonflux/flux-spec-crypto/testing';
import { check, execute, plan, type Signers } from '../src/deploy.js';
import type { SpecDocument } from '@runonflux/flux-spec';
import type { PublishedSpec } from '../src/document.js';
import type { FluxAppsSettings } from '../src/settings.js';
import { generateIdentity, ownerSignerFromWif, paymentSignerFromWif } from '../src/signer.js';
import { MAINNET, v8App } from './fixtures.js';

type AppSpec = SpecDocument & { compose: Array<Record<string, unknown>>; enterprise: string };
const signedForm = (spec: SpecDocument): AppSpec =>
  deserializeSpec(spec, { chain: MAINNET }).toCanonical() as unknown as AppSpec;

/** A message as a node's verify, quote and submission routes take it. */
interface Message {
  type: string;
  version: number;
  appSpecification: Record<string, unknown>;
  timestamp: number;
  contentHash?: string;
  extend?: boolean;
  signature?: string;
}

/** How a node with the /v2 surface prices a UNIFIED message. */
interface UnifiedNode {
  /** Satoshis, as a decimal string. */
  fee?: string;
  usd?: number | null;
  /** The latest block time the payment can be mined at, for a message signed at `timestamp`. */
  payBy?: (timestamp: number) => number;
  /** The ArcaneOS node's transport key: it offers it attested, and opens what is sealed to it. */
  transport?: TestTransportNode;
}

const HEIGHT = 2900000;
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
  unified: UnifiedNode = {},
) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const verified: AppSpec[] = [];
  const broadcast: string[] = [];
  const coinsAsked: string[] = [];
  const registered: Array<{ url: string; body: Message; zelidauth: string | undefined }> = [];
  const routes: string[] = [];
  const sent: string[] = [];
  const opened: Array<Record<string, unknown>> = [];
  const quoted: Message[] = [];
  const hashes: string[] = [];
  const listening = { port: 0 };
  /** The hash the node answers a submission with; unset, the message's own, as FluxOS gives it. */
  const answer: { hash?: string } = {};
  /** The node's v1-v8 price quote. */
  const price = { usd: 1, flux: 20, fluxDiscount: 5 };
  const hashOf = (message: Message) => {
    const hash =
      message.contentHash === undefined
        ? computeMessageHash(
            message.type,
            message.version,
            message.appSpecification,
            message.timestamp,
            message.signature!,
          )
        : computeMessageHashV2(
            message.type,
            message.version,
            message.contentHash,
            message.timestamp,
            message.extend!,
            message.signature!,
          );
    hashes.push(hash);
    return hash;
  };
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
    if (text) sent.push(text);
    return text ? (JSON.parse(text) as AppSpec) : undefined;
  };
  /** A sealed message's spec, opened as an ArcaneOS node opens it. */
  const openSealed = async (message: Message) => {
    const sealed = message.appSpecification as { transportEncrypted?: unknown };
    if (!unified.transport || !sealed.transportEncrypted) return;
    const plaintext = await unified.transport.open({
      envelope: TransportEnvelope.fromJSON(sealed.transportEncrypted),
      aad: buildTransportAad({
        contentHash: message.contentHash!,
        timestamp: message.timestamp,
        type: message.type,
      }),
    });
    opened.push(JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>);
  };
  const server = createHttpServer(async (req, res) => {
    const url = req.url ?? '';
    const reply = (data: unknown, status = 'success') => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ status, data }));
    };
    const body = await read(req);
    routes.push(url);
    const v2 = (status: number, payload: object) => {
      res.statusCode = status;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ...payload, meta: { requestId: 'r' } }));
    };
    if (url.startsWith('/v2/')) await openSealed(body as unknown as Message);
    if (url === '/v2/apps/verifications') {
      verified.push((body as unknown as Message).appSpecification as AppSpec);
      return v2(200, { data: { appSpecification: (body as unknown as Message).appSpecification } });
    }
    if (url === '/v2/apps/quotes') {
      const message = body as unknown as Message;
      quoted.push(message);
      return v2(200, {
        data: {
          fee: unified.fee ?? '123456789',
          usd: unified.usd === undefined ? 4.99 : unified.usd,
          fiatMarkupBp: 500,
          payBy: (unified.payBy ?? ((t: number) => t + 3600000))(message.timestamp),
        },
      });
    }
    if (url === '/v2/apps/submissions') {
      registered.push({
        url,
        body: body as unknown as Message,
        zelidauth: req.headers.zelidauth as string,
      });
      return v2(201, { data: { hash: answer.hash ?? hashOf(body as unknown as Message) } });
    }
    if (url === '/apps/appregister' || url === '/apps/appupdate') {
      registered.push({
        url,
        body: body as unknown as Message,
        zelidauth: req.headers.zelidauth as string,
      });
      return reply(answer.hash ?? hashOf(body as unknown as Message));
    }
    if (url.startsWith('/apps/transportpubkey/') && unified.transport) {
      const { pathname, searchParams } = new URL(url, 'http://node');
      return reply({
        status: 'ok',
        ...unified.transport.offer({
          appName: decodeURIComponent(pathname.split('/').pop()!),
          fluxID: searchParams.get('fluxid')!,
        }),
      });
    }
    if (url.startsWith('/apps/transportpubkey/')) {
      return reply({
        status: 'ok',
        publicKey: Buffer.alloc(32).toString('base64'),
        timestamp: Math.floor(Date.now() / 1000),
        attestation: Buffer.alloc(64).toString('base64'),
      });
    }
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
    if (url === '/daemon/viewdeterministiczelnodelist') {
      return reply([{ ip: `127.0.0.1:${listening.port}`, network: 'ipv4', tier: 'CUMULUS' }]);
    }
    if (url === '/flux/connectedpeersinfo') return reply(new Array(8).fill({}));
    if (url === '/flux/incomingconnectionsinfo') return reply(new Array(4).fill({}));
    if (url === '/flux/info') return reply({ flux: { arcaneVersion: '1.0.0' } });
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
    if (url === '/apps/calculatefiatandfluxprice') return reply(price);
    if (url.startsWith('/apps/verifyapp')) {
      verified.push(body!);
      return reply(body!.enterprise ? body : reformat(signedForm(body!)));
    }
    if (published && url === `/apps/apporiginalowner/${published.name}`)
      return reply(published.owner);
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
  listening.port = (server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${listening.port}`;
  return {
    base,
    verified,
    broadcast,
    coinsAsked,
    registered,
    quoted,
    routes,
    sent,
    opened,
    open,
    hashes,
    answer,
    price,
    close: () => new Promise((r) => server.close(r)),
  };
}

function settingsFor(base: string, chain = MAINNET): FluxAppsSettings {
  return {
    chain,
    apiUrl: base,
    nodeUrl: base,
    explorerUrls: [base],
    requestTimeoutMs: 60000,
  };
}

const OWNER = generateIdentity();
const PAYER = generateIdentity();
/** A transparent address that is not the network's payment address. */
const OTHER_ADDRESS = generateIdentity().fluxAddress;
const signers: Signers = {
  owner: ownerSignerFromWif(OWNER.wif),
  payer: paymentSignerFromWif(PAYER.wif, MAINNET),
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
    assert.equal(prepared.spec.isEncrypted, true);
    assert.deepEqual(prepared.cleartext.compose, cleartext.compose);

    await execute(settingsFor(node.base), signers, prepared);
    const [entry] = node.registered;
    assert.ok(entry);
    const { body } = entry;
    const sent = body.appSpecification as unknown as AppSpec;
    assert.deepEqual(sent.compose, []);
    assert.equal(JSON.stringify(body).includes('s3cr3t'), false);
    assert.deepEqual(node.open(sent.enterprise).compose, cleartext.compose);
  } finally {
    await node.close();
  }
});

test('a node that names another payment address is refused before anything is paid', async () => {
  const node = await fakeNode(null, undefined, [], undefined, OTHER_ADDRESS);
  try {
    await assert.rejects(
      plan(settingsFor(node.base), signers, app()),
      new RegExp(
        `payment to ${OTHER_ADDRESS}, but app payments at height 2900000 go to t3NryfAQLGeFs9jEoeqsxmBN2QLRaRKFLUX`,
      ),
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
      node.hashes[0],
    );
  } finally {
    await node.close();
  }
});

test('a node that answers a submission with another message hash is refused before anything is paid', async () => {
  const node = await fakeNode(null);
  try {
    const prepared = await plan(settingsFor(node.base), signers, app());
    node.answer.hash = 'd'.repeat(64);
    await assert.rejects(
      execute(settingsFor(node.base), signers, prepared),
      /the signed message hashes to [0-9a-f]{64}; nothing was paid/,
    );
    assert.deepEqual(node.broadcast, []);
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
    await execute(
      settingsFor(node.base),
      signers,
      await plan(settingsFor(node.base), signers, cleartext),
    );
    const signed = node.registered[0]!.body.appSpecification as unknown as AppSpec;
    assert.deepEqual(signed, signedForm(cleartext));
    assert.equal(signed.compose[0]!.repotag, 'ghcr.io/x/vault:1');
  } finally {
    await node.close();
  }
});

test('the signed form has the canonical field order whatever order the spec arrived in', async () => {
  const node = await fakeNode(null);
  try {
    const cleartext = app();
    const shuffled = Object.fromEntries(Object.entries(cleartext).reverse()) as unknown as AppSpec;
    await execute(
      settingsFor(node.base),
      signers,
      await plan(settingsFor(node.base), signers, shuffled),
    );
    const signed = node.registered[0]!.body.appSpecification;
    assert.equal(JSON.stringify(signed), JSON.stringify(signedForm(cleartext)));
    assert.notEqual(JSON.stringify(shuffled), JSON.stringify(signed));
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
    const other = { ...signers, payer: paymentSignerFromWif(generateIdentity().wif, MAINNET) };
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
    assert.equal(prepared.spec.owner, OWNER.zelid);
    assert.equal(prepared.payer, PAYER.fluxAddress);
    assert.deepEqual([...new Set(node.coinsAsked)], [PAYER.fluxAddress]);
  } finally {
    await node.close();
  }
});

const v9App = (): AppSpec =>
  ({
    version: 9,
    name: 'vault9',
    description: 'A v9 app',
    owner: OWNER.zelid,
    instances: 3,
    ttl: 2592000,
    components: {
      web: {
        name: 'web',
        description: 'Web server',
        image: 'nginx:latest',
        cpu: 0.5,
        memory: 300,
        persistentStorage: {
          sizeGb: 5,
          mounts: { '/data': { source: 'data', destination: '/data' } },
          sync: null,
        },
        ports: { http: { containerPort: 80, hostPort: 31000 } },
        rootFsGb: 2,
      },
    },
    contacts: { email: ['ops@example.com'], storageRef: null },
  }) as unknown as AppSpec;

const unifiedNode = (unified: UnifiedNode = {}, published: PublishedSpec | null = null) =>
  fakeNode(published, undefined, [], undefined, undefined, unified);

test('a v9 deployment is quoted, signed and paid at one signed time, and pays exactly that price', async () => {
  const node = await unifiedNode({ fee: '123456789' });
  try {
    const prepared = await plan(settingsFor(node.base), signers, v9App());
    assert.equal(prepared.quote.flux, 1.23456789);
    await execute(settingsFor(node.base), signers, prepared);

    const [{ url, body, zelidauth }] = node.registered as [
      { url: string; body: Message; zelidauth: string },
    ];
    assert.equal(url, '/v2/apps/submissions');
    assert.ok(node.routes.includes('/v2/apps/verifications'));
    assert.equal(node.routes.filter((r) => r.startsWith('/apps/verifyapp')).length, 0);
    assert.ok(zelidauth, 'submitted as the signed-in owner');
    assert.equal(body.version, 2);
    assert.equal(body.extend, true, 'a registration buys its term');
    const priced = node.quoted.at(-1)!;
    assert.equal(priced.timestamp, body.timestamp, 'priced at the time it was signed');
    assert.equal(priced.contentHash, body.contentHash);

    const network = utxolib.networks.flux;
    const outs = utxolib.Transaction.fromHex(node.broadcast[0]!, network).outs;
    assert.equal(outs[0]!.value, 123456789);
  } finally {
    await node.close();
  }
});

test('a plan holds no signed time: its message is stamped when it is executed', async () => {
  const node = await unifiedNode();
  try {
    const prepared = await plan(settingsFor(node.base), signers, v9App());
    const planned = node.quoted[0]!.timestamp;
    const afterPlan = Date.now();
    await new Promise((resolve) => setTimeout(resolve, 5));
    await execute(settingsFor(node.base), signers, prepared);
    assert.ok(node.registered[0]!.body.timestamp > afterPlan);
    assert.ok(planned <= afterPlan);
  } finally {
    await node.close();
  }
});

test('a free v8 update is submitted and not paid: the network pays it', async () => {
  const published = { ...app(), hash: 'a'.repeat(64), height: HEIGHT } as PublishedSpec;
  const node = await fakeNode(published);
  Object.assign(node.price, { usd: 0, flux: 0, fluxDiscount: 0 });
  try {
    const prepared = await plan(settingsFor(node.base), signers, app());
    assert.equal(prepared.action, 'update');
    assert.equal(prepared.free, true);
    assert.equal(prepared.requiredFlux, 0);
    assert.equal(prepared.funded, true);
    const result = await execute(settingsFor(node.base), signers, prepared);
    assert.deepEqual(
      node.registered.map((r) => r.url),
      ['/apps/appupdate'],
    );
    assert.equal(node.broadcast.length, 0);
    assert.equal(result.txid, null);
    assert.equal(result.paidFlux, 0);
    assert.equal(result.messageHash, node.hashes[0]);
  } finally {
    await node.close();
  }
});

test('a transfer is an update naming the new owner, signed by the owner on record', async () => {
  const published = { ...app(), hash: 'a'.repeat(64), height: HEIGHT } as PublishedSpec;
  const node = await fakeNode(published);
  const next = generateIdentity();
  try {
    const prepared = await plan(settingsFor(node.base), signers, app(), { transferTo: next.zelid });
    assert.equal(prepared.action, 'update');
    assert.equal(prepared.cleartext.owner, next.zelid);
    assert.equal(node.verified[0]!.owner, next.zelid);
    await execute(settingsFor(node.base), signers, prepared);
    const [{ url, body, zelidauth }] = node.registered as [
      { url: string; body: Message; zelidauth: string },
    ];
    assert.equal(url, '/apps/appupdate');
    assert.equal(body.appSpecification.owner, next.zelid);
    assert.equal(JSON.parse(zelidauth).zelid, OWNER.zelid);
  } finally {
    await node.close();
  }
});

test("a transfer is refused for an app that is not registered, not the signer's, or already the new owner's", async () => {
  const stranger = generateIdentity();
  const unregistered = await fakeNode(null);
  const theirs = await fakeNode({
    ...app(),
    owner: stranger.zelid,
    hash: 'b'.repeat(64),
    height: HEIGHT,
  } as PublishedSpec);
  const ours = await fakeNode({ ...app(), hash: 'c'.repeat(64), height: HEIGHT } as PublishedSpec);
  try {
    await assert.rejects(
      plan(settingsFor(unregistered.base), signers, app(), { transferTo: stranger.zelid }),
      /vault is not registered, so it cannot be transferred/,
    );
    await assert.rejects(
      plan(settingsFor(theirs.base), signers, app(), { transferTo: generateIdentity().zelid }),
      new RegExp(`vault is owned by ${stranger.zelid}; only that Flux ID can transfer it`),
    );
    await assert.rejects(
      plan(settingsFor(ours.base), signers, app(), { transferTo: OWNER.zelid }),
      new RegExp(`vault is already owned by ${OWNER.zelid}`),
    );
    await assert.rejects(
      plan(settingsFor(theirs.base), signers, app()),
      new RegExp(`vault is already registered on the network by ${stranger.zelid}`),
    );
    for (const node of [unregistered, theirs, ours]) assert.deepEqual(node.registered, []);
  } finally {
    await Promise.all([unregistered.close(), theirs.close(), ours.close()]);
  }
});

test('a private v8 transfer is sealed to the key the node gives the new owner', async () => {
  const published = {
    ...app(),
    compose: [],
    contacts: [],
    enterprise: 'c2VhbGVk',
    hash: 'd'.repeat(64),
    height: HEIGHT,
  } as unknown as PublishedSpec;
  const node = await fakeNode(published);
  const next = generateIdentity();
  try {
    const cleartext = app();
    await check(settingsFor(node.base), signers.owner, cleartext, {
      private: true,
      transferTo: next.zelid,
    });
    const keyAsked = node.sent.map((text) => JSON.parse(text) as Record<string, unknown>);
    assert.ok(keyAsked.some((body) => body.owner === next.zelid && body.name === 'vault'));
    const [submitted] = node.verified;
    assert.equal(submitted!.owner, next.zelid);
    assert.deepEqual(node.open(submitted!.enterprise).compose, cleartext.compose);
  } finally {
    await node.close();
  }
});

test('a v8 price below the chain floor is refused before anything is signed or paid', async () => {
  const node = await fakeNode(null);
  Object.assign(node.price, { usd: 0.0001, flux: 0.001, fluxDiscount: 0 });
  try {
    const prepared = await plan(settingsFor(node.base), signers, app());
    assert.equal(prepared.free, false);
    assert.ok(prepared.consensusMinimumFlux! > 0.001);
    assert.match(
      prepared.warnings.join('\n'),
      /consensus needs at least .* deploying would be refused/,
    );
    await assert.rejects(
      execute(settingsFor(node.base), signers, prepared),
      /quoted 0\.001 FLUX, below the .* FLUX consensus accepts; nothing was signed or paid/,
    );
    assert.equal(node.registered.length, 0);
    assert.equal(node.broadcast.length, 0);
  } finally {
    await node.close();
  }
});

test('a price that with the fee comes to more than maxFlux is refused before anything is signed or paid', async () => {
  const node = await unifiedNode({ fee: '123456789' });
  try {
    const prepared = await plan(settingsFor(node.base), signers, v9App());
    await assert.rejects(
      execute(settingsFor(node.base), signers, prepared, undefined, { maxFlux: 1.235 }),
      /costs about 1\.23556789 FLUX with the fee, more than the 1\.235 FLUX allowed; nothing was signed or paid/,
    );
    assert.equal(node.registered.length, 0);
    assert.equal(node.broadcast.length, 0);
  } finally {
    await node.close();
  }
});

test('a payment that cannot be mined before its payBy is not broadcast', async () => {
  const node = await unifiedNode({ payBy: (timestamp) => timestamp + 60000 });
  try {
    const prepared = await plan(settingsFor(node.base), signers, v9App());
    await assert.rejects(
      execute(settingsFor(node.base), signers, prepared),
      /too soon to broadcast it; nothing was paid/,
    );
    assert.equal(node.broadcast.length, 0);
  } finally {
    await node.close();
  }
});

test('an update buys a new term only when asked to', async () => {
  const published = { ...v9App(), hash: 'a'.repeat(64), height: HEIGHT } as PublishedSpec;
  const node = await unifiedNode({}, published);
  try {
    const kept = await plan(settingsFor(node.base), signers, v9App());
    const renewed = await plan(settingsFor(node.base), signers, v9App(), { extend: true });
    assert.equal(kept.action, 'update');
    assert.deepEqual(
      node.quoted.map((m) => [m.type, m.extend]),
      [
        ['fluxappupdate', false],
        ['fluxappupdate', true],
      ],
    );
    assert.equal(renewed.extend, true);
  } finally {
    await node.close();
  }
});

test('a v8 update keeps the end of the term it replaces unless it extends it', async () => {
  const term = (app() as { expire: number }).expire;
  const published = { ...app(), hash: 'a'.repeat(64), height: HEIGHT - 1000 } as PublishedSpec;
  const node = await fakeNode(published);
  try {
    await plan(settingsFor(node.base), signers, app());
    await plan(settingsFor(node.base), signers, app(), { extend: true });
    assert.deepEqual(
      node.verified.map((spec) => (spec as { expire?: number }).expire),
      [term - 1000, term],
    );
  } finally {
    await node.close();
  }
});

test('a private v9 spec is not sent to a transport key the network did not attest', async () => {
  const node = await unifiedNode();
  try {
    await assert.rejects(
      plan(settingsFor(node.base), signers, v9App(), { private: true }),
      /offered a transport key for vault9 the network did not attest; nothing was sent/,
    );
    assert.equal(node.verified.length, 0);
    assert.equal(node.quoted.length, 0);
  } finally {
    await node.close();
  }
});

test("a private v9 spec reaches the node only sealed to its attested key, opens there to the owner's spec, and is paid", async () => {
  const transport = await TestTransportNode.create({ name: 'cloud-test' });
  const node = await unifiedNode({ fee: '123456789', transport });
  const MARKER = 'registryuser:hunter2';
  const secret = v9App() as unknown as { components: { web: Record<string, unknown> } };
  secret.components.web.imageAuth = MARKER;
  try {
    const settings = settingsFor(node.base, transport.chain);
    const prepared = await plan(settings, signers, secret as unknown as AppSpec, { private: true });
    await execute(settings, signers, prepared);

    const [entry] = node.registered;
    assert.ok(entry);
    const { url, body } = entry;
    assert.equal(url, '/v2/apps/submissions');
    assert.deepEqual(Object.keys(body.appSpecification), ['name', 'owner', 'transportEncrypted']);
    assert.ok(node.sent.length > 0);
    for (const text of node.sent)
      assert.equal(text.includes(MARKER), false, 'nothing private in the clear');

    // Verified, quoted at plan and at execute, and submitted: each opened by the
    // node to the owner's spec, under the fields its message carries.
    assert.equal(node.opened.length, 4);
    for (const spec of node.opened) {
      assert.equal(spec.name, 'vault9');
      assert.equal(spec.owner, OWNER.zelid);
      assert.equal((spec.components as { web: { imageAuth: string } }).web.imageAuth, MARKER);
    }

    const network = utxolib.networks.flux;
    const outs = utxolib.Transaction.fromHex(node.broadcast[0]!, network).outs;
    assert.equal(outs[0]!.value, 123456789);
  } finally {
    await node.close();
  }
});

test('a check needs only the Flux ID: it verifies and prices a v9 spec, and spends nothing', async () => {
  const node = await unifiedNode({ fee: '123456789' });
  try {
    const checked = await check(settingsFor(node.base), OWNER.zelid, v9App());
    assert.equal(checked.action, 'register');
    assert.equal(checked.quote.flux, 1.23456789);
    assert.equal(checked.cleartext.owner, OWNER.zelid);
    assert.ok(node.routes.includes('/v2/apps/verifications'));
    assert.ok(node.routes.includes('/v2/apps/quotes'));
    assert.deepEqual(node.registered, [], 'nothing was submitted');
    assert.deepEqual(node.broadcast, [], 'nothing was paid');
    assert.equal('payer' in checked, false, 'a check holds no payer');
  } finally {
    await node.close();
  }
});

test('a check of a v8 spec verifies it on the v1 routes and prices it there', async () => {
  const node = await fakeNode(null);
  try {
    const checked = await check(settingsFor(node.base), OWNER.zelid, app());
    assert.equal(checked.action, 'register');
    assert.equal(node.verified.length, 1);
    assert.ok(checked.quote.flux > 0);
    assert.deepEqual(node.registered, []);
  } finally {
    await node.close();
  }
});

test('a private v8 spec is not sealed to a key fewer than two ArcaneOS nodes give, unless a node is pinned', async () => {
  const node = await fakeNode(null);
  try {
    await assert.rejects(
      check({ ...settingsFor(node.base), nodeUrl: undefined }, OWNER.zelid, app(), {
        private: true,
      }),
      /1 of 1 ArcaneOS nodes returned vault's sealing key; 2 must agree/,
    );
    assert.equal(node.verified.length, 0, 'nothing was sent');
  } finally {
    await node.close();
  }
});

test('a Flux ID alone checks a private v8 spec, sealed to the key the node gives', async () => {
  const node = await fakeNode(null);
  try {
    const cleartext = app();
    const checked = await check(settingsFor(node.base), OWNER.zelid, cleartext, { private: true });
    assert.equal(checked.action, 'register');
    const [submitted] = node.verified;
    assert.deepEqual(node.open(submitted!.enterprise).compose, cleartext.compose);
    assert.deepEqual(node.registered, []);
  } finally {
    await node.close();
  }
});

test('a plan is the check with what its payer holds, funded only when that covers it', async () => {
  // The payer holds 50 FLUX.
  for (const [fee, funded] of [
    ['123456789', true],
    ['6000000000', false],
  ] as const) {
    const node = await unifiedNode({ fee });
    try {
      const prepared = await plan(settingsFor(node.base), signers, v9App());
      assert.equal(prepared.payer, PAYER.fluxAddress);
      assert.equal(prepared.balanceFlux, 50);
      assert.equal(prepared.funded, funded, fee);
    } finally {
      await node.close();
    }
  }
});
