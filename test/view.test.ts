import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  constants,
  createCipheriv,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
  randomBytes,
} from 'node:crypto';
import {
  FluxAppSpecBase,
  SPEC_VIEW_INFO,
  VIEWER_KEY_MAX_AGE_MS,
  ValidationPurpose,
  authorizeViewerKey,
  buildSpecViewAad,
  canonicalJson,
} from '@runonflux/flux-spec';
import { RegisteredSpec, SealedSpecV9, verifyBtcMessage } from '@runonflux/flux-spec-backend';
import { sealView } from '@runonflux/flux-spec-crypto';
import { InsecureTestCryptoProvider } from '@runonflux/flux-spec-crypto/testing';
import { openPublishedSpec } from '../src/deploy.js';
import type { PublishedSpec, SpecDocument } from '../src/document.js';
import type { FluxCloudSettings } from '../src/settings.js';
import { generateIdentity, ownerSignerFromWif, type OwnerSigner } from '../src/signer.js';
import { MAINNET, sealedV8, v8App } from './fixtures.js';

const OWNER = generateIdentity();
const owner = ownerSignerFromWif(OWNER.wif);
const HEIGHT = 2900000;
const v9Storage = new InsecureTestCryptoProvider();

/** What a view that is not this app's, as sealed to this viewer, fails with. */
const NOT_OPENED = /does not open under this key, info and aad/;

const canonical = (spec: { toCanonical(): unknown }) => canonicalJson(spec.toCanonical());
const cleartextOf = (doc: SpecDocument) =>
  FluxAppSpecBase.getVersionClass(doc.version)!.fromSubmission(doc, {
    purpose: ValidationPurpose.REGISTRATION,
    chain: MAINNET,
  });

const v8Doc = () =>
  v8App({
    name: 'vault',
    owner: OWNER.zelid,
    environmentParameters: ['TOKEN=s3cr3t'],
    contacts: ['ops@example.com'],
  });

const v9Doc = (): SpecDocument =>
  ({
    version: 9,
    name: 'vault9',
    description: 'A private v9 app',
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
  }) as SpecDocument;

const encode = (text: string) => new TextEncoder().encode(text);
interface NodeOptions {
  /** Private reads still to answer with HTTP 503; nodes given the same object share the count. */
  busy?: { reads: number };
  /** Changes the sealed view's reply before it is sent. */
  tamper?: (reply: { appName: string; timestamp: number; transportEncrypted?: unknown }) => void;
  /** Answers with the view of an app of this name instead of the one asked for. */
  viewOf?: string;
}

/**
 * One ArcaneOS node holding the network's private apps, answering
 * `GET /apps/appspecifications/:app/true` as FluxOS does: the session must be
 * the app owner's; `flux-transport-pubkey` is honoured only with the owner's
 * signature over it and gets the canonical spec HPKE-sealed to it;
 * `enterprise-key` gets a v8 app's components and contacts re-encrypted for
 * the caller's AES key, and is refused for a v9 app.
 */
async function arcaneNode(published: PublishedSpec[], options: NodeOptions = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const asked: Array<{ name: string; channel: string }> = [];
  const busy = options.busy ?? { reads: 0 };
  let reads = 0;

  const unwrap = (wrapped: Buffer) =>
    Buffer.from(
      privateDecrypt(
        { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        wrapped,
      ).toString('utf8'),
      'base64',
    );
  const openEnterprise = (blob: string) => {
    const raw = Buffer.from(blob, 'base64');
    const decipher = createDecipheriv(
      'aes-256-gcm',
      unwrap(raw.subarray(0, 256)),
      raw.subarray(256, 268),
    );
    decipher.setAuthTag(raw.subarray(raw.length - 16));
    return Buffer.concat([
      decipher.update(raw.subarray(268, raw.length - 16)),
      decipher.final(),
    ]).toString('utf8');
  };
  const forSession = (aesKey: Buffer, plaintext: string) => {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', aesKey, nonce);
    const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64');
  };

  async function view(req: IncomingMessage, record: PublishedSpec): Promise<unknown> {
    const registered = RegisteredSpec.deserialize(record, { chain: MAINNET });
    const transportKey = req.headers['flux-transport-pubkey'];
    if (transportKey) {
      asked.push({ name: record.name, channel: 'flux-transport-pubkey' });
      const viewer = await authorizeViewerKey(
        {
          appName: record.name,
          owner: record.owner,
          publicKey: new Uint8Array(Buffer.from(String(transportKey), 'base64')),
          timestamp: Number(req.headers['flux-transport-pubkey-timestamp']),
          signature: req.headers['flux-transport-pubkey-signature'],
          maxAgeMs: VIEWER_KEY_MAX_AGE_MS,
        },
        verifyBtcMessage,
      );
      if (!viewer) throw new Error('The viewer key is not signed by the application owner');
      const opened = await (
        registered.spec as unknown as { decrypt(p: unknown): Promise<{ toCanonical(): unknown }> }
      ).decrypt(v9Storage);
      const timestamp = Date.now();
      const sealed = (
        await sealView({
          plaintext: encode(canonical(opened)),
          aad: buildSpecViewAad({ appName: options.viewOf ?? record.name, timestamp }),
          publicKey: viewer.publicKey,
          info: SPEC_VIEW_INFO,
        })
      ).toJSON();
      const reply: { appName: string; timestamp: number; transportEncrypted?: unknown } = {
        appName: options.viewOf ?? record.name,
        timestamp,
        transportEncrypted: sealed,
      };
      options.tamper?.(reply);
      return { encrypted: true, ...reply };
    }
    asked.push({ name: record.name, channel: 'enterprise-key' });
    if (record.version >= 9) {
      throw new Error(
        'A version 9 application must be viewed via the flux-transport-pubkey channel.',
      );
    }
    const aesKey = unwrap(Buffer.from(String(req.headers['enterprise-key']), 'base64'));
    const { enterprise } = record as unknown as { enterprise: string };
    return { ...record, enterprise: forSession(aesKey, openEnterprise(enterprise)) };
  }

  const server: Server = createServer((req, res) => {
    const reply = (data: unknown, status = 'success') => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ status, data }));
    };
    void (async () => {
      const url = req.url ?? '';
      if (url === '/flux/connectedpeersinfo') return reply(new Array(8).fill({}));
      if (url === '/flux/incomingconnectionsinfo') return reply(new Array(4).fill({}));
      if (url === '/flux/info') return reply({ flux: { arcaneVersion: '1.0.0' } });
      if (url === '/apps/getpublickey') return reply(pem);
      const record = published.find((p) => url === `/apps/appspecifications/${p.name}/true`);
      if (!record) return reply({ message: 'not found' }, 'error');
      reads += 1;
      if (busy.reads > 0) {
        busy.reads -= 1;
        res.statusCode = 503;
        return res.end('busy');
      }
      const session = JSON.parse(String(req.headers.zelidauth ?? '{}')) as { zelid?: string };
      if (session.zelid !== record.owner) {
        return reply(
          { code: 401, name: 'Unauthorized', message: 'Unauthorized. Access denied.' },
          'error',
        );
      }
      try {
        return reply(await view(req, record));
      } catch (error) {
        return reply({ message: (error as Error).message }, 'error');
      }
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    port,
    pem,
    base: `http://127.0.0.1:${port}`,
    asked,
    /** Every private read it received, refused or not. */
    reads: () => reads,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

/**
 * A load balancer whose deterministic node list is `ports`, and whose app
 * locations are `running` (every node in the list unless given).
 */
async function balancer(ports: number[], running: number[] = ports) {
  const server = createServer((req, res) => {
    const listed = (req.url ?? '').startsWith('/apps/location/') ? running : ports;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        status: 'success',
        data: listed.map((port) => ({ ip: `127.0.0.1:${port}`, tier: 'CUMULUS', network: 'ipv4' })),
      }),
    );
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function settingsFor({ apiUrl, nodeUrl }: { apiUrl: string; nodeUrl?: string }): FluxCloudSettings {
  return {
    chain: MAINNET,
    apiUrl,
    nodeUrl,
    explorerUrls: [apiUrl],
    statsUrl: apiUrl,
    ratesUrl: apiUrl,
    requestTimeoutMs: 60000,
  };
}

async function publishedV8(pem: string): Promise<PublishedSpec> {
  const sealed = await sealedV8(v8Doc(), pem);
  return { ...sealed, hash: 'a'.repeat(64), height: HEIGHT };
}

async function publishedV9(): Promise<PublishedSpec> {
  const sealed = await SealedSpecV9.fromSpec(cleartextOf(v9Doc()), v9Storage);
  return {
    ...(sealed.serialize() as SpecDocument),
    hash: 'b'.repeat(64),
    height: HEIGHT,
    registeredAt: 1790000000,
  } as PublishedSpec;
}

/** One node pinned, serving `records` built from its own RSA key. */
async function pinned(build: (pem: string) => Promise<PublishedSpec[]>, options: NodeOptions = {}) {
  const records: PublishedSpec[] = [];
  const node = await arcaneNode(records, options);
  records.push(...(await build(node.pem)));
  return { node, records, settings: settingsFor({ apiUrl: node.base, nodeUrl: node.base }) };
}

test('a private v8 app opens to the cleartext its owner sealed, over the enterprise-key channel', async () => {
  const { node, records, settings } = await pinned(async (pem) => [await publishedV8(pem)]);
  try {
    const opened = await openPublishedSpec(settings, owner, records[0]!);
    assert.equal(canonical(opened), canonical(cleartextOf(v8Doc())));
    assert.deepEqual(node.asked, [{ name: 'vault', channel: 'enterprise-key' }]);
  } finally {
    await node.close();
  }
});

test('a private v9 app opens to its canonical cleartext, sealed to a key its owner signed', async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()]);
  try {
    const opened = await openPublishedSpec(settings, owner, records[0]!);
    assert.equal(canonical(opened), canonical(cleartextOf(v9Doc())));
    assert.deepEqual(node.asked, [{ name: 'vault9', channel: 'flux-transport-pubkey' }]);
  } finally {
    await node.close();
  }
});

test('a cleartext app is read as published, without asking a node', async () => {
  const doc = { ...v8Doc(), hash: 'c'.repeat(64), height: HEIGHT } as PublishedSpec;
  const { node, settings } = await pinned(async () => [doc]);
  try {
    const opened = await openPublishedSpec(settings, owner, doc);
    assert.equal(canonical(opened), canonical(cleartextOf(v8Doc())));
    assert.deepEqual(node.asked, []);
  } finally {
    await node.close();
  }
});

test("a node answering with another app's view is not believed", async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()], {
    viewOf: 'other',
  });
  try {
    await assert.rejects(openPublishedSpec(settings, owner, records[0]!), NOT_OPENED);
  } finally {
    await node.close();
  }
});

test('a view whose sealing time was changed in transit does not open', async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()], {
    tamper: (reply) => {
      reply.timestamp += 1;
    },
  });
  try {
    await assert.rejects(openPublishedSpec(settings, owner, records[0]!), NOT_OPENED);
  } finally {
    await node.close();
  }
});

test('a reply without a sealed view is refused by name', async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()], {
    tamper: (reply) => {
      delete reply.transportEncrypted;
    },
  });
  try {
    await assert.rejects(
      openPublishedSpec(settings, owner, records[0]!),
      /Node returned no sealed view of vault9/,
    );
  } finally {
    await node.close();
  }
});

test('only the owner can open a private app', async () => {
  const stranger: OwnerSigner = ownerSignerFromWif(generateIdentity().wif);
  const { node, records, settings } = await pinned(async () => [await publishedV9()]);
  try {
    await assert.rejects(openPublishedSpec(settings, stranger, records[0]!), /Unauthorized/);
  } finally {
    await node.close();
  }
});

test('a busy node is passed over for the next ArcaneOS node; a refusal is final', async () => {
  const v9 = await publishedV9();
  const busy = { reads: 1 };
  const nodes = [await arcaneNode([v9], { busy }), await arcaneNode([v9], { busy })];
  const lb = await balancer(nodes.map((n) => n.port));
  try {
    const settings = settingsFor({ apiUrl: lb.base });
    const opened = await openPublishedSpec(settings, owner, v9);
    assert.equal(canonical(opened), canonical(cleartextOf(v9Doc())));

    const stranger = ownerSignerFromWif(generateIdentity().wif);
    const reads = () => nodes.reduce((sum, n) => sum + n.reads(), 0);
    assert.equal(reads(), 2);
    await assert.rejects(openPublishedSpec(settings, stranger, v9), /Unauthorized/);
    assert.equal(reads(), 3);
  } finally {
    await Promise.all([...nodes.map((n) => n.close()), lb.close()]);
  }
});

test("the owner's session goes only to nodes running the app", async () => {
  const records: PublishedSpec[] = [];
  const running = await arcaneNode(records);
  const idle = await arcaneNode(records);
  records.push(await publishedV8(running.pem));
  const lb = await balancer([idle.port, running.port], [running.port]);
  try {
    const opened = await openPublishedSpec(settingsFor({ apiUrl: lb.base }), owner, records[0]!);
    assert.equal(canonical(opened), canonical(cleartextOf(v8Doc())));
    assert.equal(running.reads(), 1);
    assert.equal(idle.reads(), 0, 'a node not running the app was sent the session');
  } finally {
    await Promise.all([running.close(), idle.close(), lb.close()]);
  }
});

test('a private app with no running instance is not opened, and no node is sent the session', async () => {
  const v9 = await publishedV9();
  const node = await arcaneNode([v9]);
  const lb = await balancer([node.port], []);
  try {
    await assert.rejects(
      openPublishedSpec(settingsFor({ apiUrl: lb.base }), owner, v9),
      /vault9 has no running instance/,
    );
    assert.equal(node.reads(), 0);
  } finally {
    await Promise.all([node.close(), lb.close()]);
  }
});
