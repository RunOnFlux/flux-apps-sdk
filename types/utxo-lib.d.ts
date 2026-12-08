declare module '@runonflux/utxo-lib' {
  export interface Network {
    messagePrefix: string;
    bip32: { public: number; private: number };
    pubKeyHash: number;
    scriptHash: number;
    wif: number;
  }

  export interface ECPairInstance {
    compressed: boolean;
    d: { toBuffer(size: number): Buffer };
    getAddress(): string;
    getPublicKeyBuffer(): Buffer;
    toWIF(): string;
  }

  export const networks: {
    flux: Network;
    fluxtestnet: Network;
    bitcoin: Network;
    [name: string]: Network;
  };

  export const ECPair: {
    new (
      d: ECPairInstance['d'],
      Q: null,
      options: { network: Network; compressed: boolean },
    ): ECPairInstance;
    fromWIF(wif: string, network?: Network): ECPairInstance;
    makeRandom(options?: { network?: Network; compressed?: boolean }): ECPairInstance;
  };

  export class Transaction {
    static SIGHASH_ALL: number;
    static fromHex(hex: string, network?: Network): Transaction;
    ins: Array<{ script: Buffer }>;
    outs: Array<{ script: Buffer; value: number }>;
    toHex(): string;
    getId(): string;
  }

  export class TransactionBuilder {
    constructor(network: Network, maximumFeeRate?: number);
    setVersion(version: number): void;
    setVersionGroupId(id: number): void;
    setExpiryHeight(height: number): void;
    addInput(txid: string, vout: number): number;
    addOutput(scriptPubKeyOrAddress: string | Buffer, value: number): number;
    sign(
      index: number,
      keyPair: ECPairInstance,
      redeemScript: Buffer | undefined,
      hashType: number,
      witnessValue: number,
    ): void;
    build(): Transaction;
    buildIncomplete(): Transaction;
    static fromTransaction(transaction: Transaction, network?: Network): TransactionBuilder;
  }

  export const script: {
    nullData: { output: { encode(data: Buffer): Buffer; decode(script: Buffer): Buffer } };
  };

  export const address: {
    fromOutputScript(script: Buffer, network?: Network): string;
    toOutputScript(address: string, network?: Network): Buffer;
    fromBase58Check(address: string): { hash: Buffer; version: number };
  };
}
