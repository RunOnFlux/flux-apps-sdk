// The parts of @runonflux/flux-spec this client uses. flux-spec is plain ESM
// JavaScript with no bundled declarations.

declare module '@runonflux/flux-spec' {
  export class Chain {
    static named(name: string): Chain;
    readonly name: string;
    blockSecondsAt(height: number): number;
    /** Blocks that last `seconds` from `atHeight`, across block-time changes. */
    blocksFor(seconds: number, atHeight: number): number;
  }

  /** One network month: the term a spec with no term field runs for. */
  export const DEFAULT_LIFETIME_SECONDS: number;

  export const ValidationPurpose: { readonly REGISTRATION: string };

  /** The message types an owner signs, among the other transport purposes. */
  export const TRANSPORT_PURPOSE: {
    readonly REGISTER: 'fluxappregister';
    readonly UPDATE: 'fluxappupdate';
    readonly PREFLIGHT: 'fluxapppreflight';
  };

  /** The address a deployment pays at a height. */
  export function appPaymentAddress(chain: Chain, height: number): string;
  /** A payment's outputs in the order a node reads them: the hash's OP_RETURN last. */
  export function appPaymentOutputs(params: {
    chain: Chain;
    height: number;
    hash: string;
    valueSat: number;
    change?: { address: string; valueSat: number } | null;
  }): Array<{ address: string; valueSat: number } | { opReturn: string }>;

  export interface ValidationEntry {
    path: Array<string | number>;
    code: string;
    message: string;
  }

  export class ValidationError extends Error {
    errors: ValidationEntry[];
    static isValidationError(error: unknown): error is ValidationError;
  }

  export interface ResourceTotals {
    cpu: number;
    memoryMb: number;
    storageGb: number;
    componentCount: number;
  }

  export interface AppComponent {
    readonly name: string;
    readonly image: string;
    readonly cpu: number;
    /** MB. */
    readonly memory: number;
    /** `sync` is null for data that lives on one node. */
    readonly persistentStorage: {
      readonly sizeGb: number;
      readonly sync: { readonly mode: string } | null;
    };
    hostPorts(): number[];
    containerPorts(): number[];
    /** The name FluxOS gives this component's container in `appName`. */
    containerIdentifier(appName: string): string;
  }

  /**
   * A spec of any version, cleartext or sealed. A sealed spec answers its
   * cleartext metadata and terms; `components` is undefined on it.
   */
  export interface AppSpec {
    readonly name: string;
    readonly version: number;
    readonly owner: string;
    readonly instances: number;
    readonly chain: Chain;
    readonly components?: Readonly<Record<string, AppComponent>>;
    resourceTotals(): ResourceTotals | null;
    /** The term this spec buys, judged from the height it is registered at. */
    termSeconds(state: { height: number; registeredAt?: number | null }): number;
    toCanonical(): Record<string, unknown> | null;
    serialize(): Record<string, unknown>;
    /** The update that ends this app; throws for a version that cannot express one. */
    cancellation(): AppSpec;
    /** How a sealed spec's cleartext is handed to a viewer: one of VIEW_MECHANISM. Undefined on a cleartext spec. */
    readonly viewMechanism?: string;
  }

  export interface AppSpecClass {
    fromSubmission(
      blob: object,
      context: { purpose: string; chain: Chain; height?: number },
    ): AppSpec;
    deserialize(doc: object, context: { chain: Chain; height?: number }): AppSpec;
  }

  export const FluxAppSpecBase: {
    /** The class for a spec version; undefined for a version no loaded package registers. */
    getVersionClass(version: number): AppSpecClass | undefined;
  };

  export function buildSignaturePayload(
    type: string,
    appEventVersion: number,
    formattedSpec: object,
    timestamp: number,
  ): string;

  export class CryptoProvider {
    encrypt(plaintext: Uint8Array, aad?: Uint8Array): Promise<unknown>;
  }

  /** An HPKE-sealed payload as it crosses the wire. */
  export class TransportEnvelope {
    static fromJSON(obj: unknown): TransportEnvelope;
    toJSON(): Record<string, string>;
  }

  /** The `info` a node seals an app's view under. */
  export const SPEC_VIEW_INFO: string;
  /** The AAD a node binds an app's view to: its name and the unix milliseconds it was sealed. */
  export function buildSpecViewAad(fields: { appName: string; timestamp: number }): Uint8Array;
  /** The text an app's owner signs to let a node seal the app's view to `publicKey`. */
  export function buildViewerKeyMessage(fields: {
    appName: string;
    publicKey: Uint8Array;
    /** Unix seconds. */
    timestamp: number;
  }): string;
}

declare module '@runonflux/flux-spec-backend' {
  import type { AppSpec, Chain, CryptoProvider, ResourceTotals } from '@runonflux/flux-spec';

  /** A spec as the network registered it, with that registration's chain facts. */
  export class RegisteredSpec {
    static deserialize(doc: object, context: { chain: Chain }): RegisteredSpec;
    readonly spec: AppSpec;
    readonly hash: string;
    readonly height: number;
    readonly name: string;
    readonly owner: string;
    readonly isEncrypted: boolean;
    expiresAt(): { height: number } | { time: number };
    termSeconds(): number;
    remainingSeconds(tipBlockTime: number, currentHeight: number): number;
    resourceTotals(): ResourceTotals | null;
  }

  export function deserializeSpec(doc: object, context: { chain: Chain; height?: number }): AppSpec;

  /** The ways a sealed spec's cleartext is handed to a viewer. */
  export const VIEW_MECHANISM: {
    readonly HPKE_VIEW: string;
    readonly ENTERPRISE_KEY: string;
  };

  /** Whether `signature` (base64) is `address`'s signature over `message`, as every node checks it. */
  export function verifyBtcMessage(
    message: string,
    address: string,
    signature: string,
  ): Promise<boolean>;

  export const SealedSpecV8: {
    fromSpec(spec: AppSpec, cryptoProvider: CryptoProvider): Promise<AppSpec>;
  };
}

declare module '@runonflux/flux-spec-crypto' {
  import type { CryptoProvider, TransportEnvelope } from '@runonflux/flux-spec';

  /** A mainnet WIF's private key, and whether its address is of the compressed public key. */
  export function privateKeyFromWif(wif: string): { privateKey: Uint8Array; compressed: boolean };
  /** A Bitcoin-format message signature, base64, over flux-spec's digest. */
  export function signBtcMessage(
    message: string,
    privateKey: Uint8Array,
    options?: { compressed?: boolean },
  ): string;

  /** A viewer's throwaway X25519 key pair, and the opening of what a node seals to it. */
  export class HpkeTransportProvider {
    static create(): Promise<HpkeTransportProvider>;
    /** 32 bytes, a fresh copy. */
    readonly publicKey: Uint8Array;
    open(args: { envelope: TransportEnvelope; aad: Uint8Array; info: string }): Promise<Uint8Array>;
  }

  /** Seals a v8 enterprise spec to a node's RSA public key for one owner and app. */
  export class EnterpriseSealProvider extends CryptoProvider {
    /** PEM, or base64 DER SPKI, as `POST /apps/getpublickey` returns it. */
    static fromPublicKey(key: string): Promise<EnterpriseSealProvider>;
  }
}

declare module '@runonflux/flux-spec-policy' {
  import type { AppSpec } from '@runonflux/flux-spec';

  export const PORT_TIER: { readonly STANDARD: 'standard'; readonly PREMIUM: 'premium' };
  export function classifyPort(port: number): 'standard' | 'premium';

  export interface LegacyRateCard {
    height: number;
    cpu: number;
    ram: number;
    hdd: number;
    minPrice: number;
    port: number;
    scope: number;
    staticip: number;
  }

  export class LegacyPricingEngine {
    constructor(options: {
      chainRates: LegacyRateCard[];
      usdRates?: object;
      marketplaceApps?: Array<{ name: string; multiplier?: number }>;
      fluxUsdRate?: number;
    });
    monthlyPrice(spec: AppSpec, height: number, rates?: object): number;
    quote(
      spec: AppSpec,
      context: {
        height: number;
        previous?: { spec: AppSpec; height: number } | null;
        priceUSD?: number | null;
        free?: boolean;
      },
    ): { usd: number; flux: number; fluxDiscount: number | string };
    registrationFee(spec: AppSpec, height: number): bigint;
  }
}
