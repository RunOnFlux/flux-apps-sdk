import { Chain, ValidationPurpose } from '@runonflux/flux-spec';
import { FluxAppSpecV8 } from '@runonflux/flux-spec-backend';
import { EnterpriseSealProvider } from '@runonflux/flux-spec-crypto';
import type { SpecDocument } from '../src/document.js';
import { generateIdentity } from '../src/signer.js';

export const MAINNET = Chain.named('main');
export const OWNER = generateIdentity().zelid;
/** Blocks in one network month at 30-second blocks. */
export const MONTH_BLOCKS = 88000;

/** A one-component v8 specification document. */
export function v8App({
  name = 'p',
  owner = OWNER,
  image = 'a:1',
  cpu = 1,
  ram = 1000,
  hdd = 5,
  instances = 3,
  months = 1,
  port = 37637,
  containerPort = 80,
  environmentParameters = [] as string[],
  contacts = [] as string[],
} = {}): SpecDocument {
  return {
    version: 8,
    name,
    description: `${name} on Flux Cloud`,
    owner,
    compose: [
      {
        name,
        description: `${name} component of ${name}`,
        repotag: image,
        ports: [port],
        domains: [''],
        environmentParameters,
        commands: [],
        containerPorts: [containerPort],
        containerData: 'r:/data',
        cpu,
        ram,
        hdd,
        repoauth: '',
      },
    ],
    instances,
    contacts,
    geolocation: [],
    expire: months * MONTH_BLOCKS,
    nodes: [],
    staticip: false,
    enterprise: '',
  };
}

/** A v8 document as its private app is published: sealed by flux-spec to the node key `pem`. */
export async function sealedV8(
  doc: SpecDocument,
  pem: string,
): Promise<SpecDocument & { compose: unknown[]; contacts: unknown[]; enterprise: string }> {
  const opened = FluxAppSpecV8.fromPrivateSubmission(doc, {
    purpose: ValidationPurpose.REGISTRATION,
    chain: MAINNET,
  });
  const sealed = await opened.seal(await EnterpriseSealProvider.fromPublicKey(pem));
  return sealed.serialize() as unknown as SpecDocument & {
    compose: unknown[];
    contacts: unknown[];
    enterprise: string;
  };
}
