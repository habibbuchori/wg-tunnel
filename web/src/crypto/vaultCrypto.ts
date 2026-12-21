import type { EncryptedVaultPayload, VaultData } from '../types/vault';

const VAULT_CANARY = 'wg-panel-zk-vault-v1';
export const DEFAULT_KDF_ITERATIONS = 600_000;

interface VaultEnvelope {
  canary: string;
  data: VaultData;
}

export function isWebCryptoAvailable(): boolean {
  return typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.subtle !== 'undefined';
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function deriveAesKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (!isWebCryptoAvailable()) {
    throw new Error('Web Crypto API tidak tersedia. Pastikan panel dibuka melalui HTTPS atau Local Offline UI (127.0.0.1).');
  }
  const enc = new TextEncoder();
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as unknown as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypts the entire VPN Vault client-side with PBKDF2-HMAC-SHA256 + AES-256-GCM.
 * Generates a fresh 96-bit random IV on every save.
 */
export async function encryptVault(
  data: VaultData,
  passphrase: string,
  options?: { saltB64?: string; iterations?: number; version?: number },
): Promise<EncryptedVaultPayload> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Master Passphrase minimal 8 karakter.');
  }
  const iterations = options?.iterations ?? DEFAULT_KDF_ITERATIONS;
  const salt = options?.saltB64
    ? base64ToBytes(options.saltB64)
    : globalThis.crypto.getRandomValues(new Uint8Array(32));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));

  const key = await deriveAesKey(passphrase, salt, iterations);
  const envelope: VaultEnvelope = {
    canary: VAULT_CANARY,
    data,
  };
  const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
  const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as unknown as BufferSource },
    key,
    plaintext,
  );

  return {
    ciphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    iterations,
    version: options?.version ?? 1,
  };
}

/**
 * Decrypts a vault payload locally in browser RAM and verifies the authenticity canary.
 */
export async function decryptVault(payload: EncryptedVaultPayload, passphrase: string): Promise<VaultData> {
  const salt = base64ToBytes(payload.salt);
  const iv = base64ToBytes(payload.iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  const key = await deriveAesKey(passphrase, salt, payload.iterations);

  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as unknown as BufferSource },
      key,
      ciphertext as unknown as BufferSource,
    );
  } catch {
    throw new Error('Master Passphrase salah atau data vault rusak/termodifikasi.');
  }

  let parsed: VaultEnvelope;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plainBuf)) as VaultEnvelope;
  } catch {
    throw new Error('Format isi vault tidak valid.');
  }

  if (parsed.canary !== VAULT_CANARY || !parsed.data || !parsed.data.settings) {
    throw new Error('Verifikasi integritas vault gagal.');
  }
  return parsed.data;
}
