import { base64ToBytes, bytesToBase64, isWebCryptoAvailable } from './vaultCrypto';

const QUICK_PIN_CANARY = 'wg-panel-quick-pin-v1';
export const QUICK_PIN_ITERATIONS = 300_000;
export const QUICK_PIN_MAX_ATTEMPTS = 5;
const STORAGE_PREFIX = 'wgp_quick_unlock_v1';

export interface QuickUnlockRecord {
  version: 1;
  username: string;
  vaultSalt: string;
  ciphertext: string;
  iv: string;
  salt: string;
  iterations: number;
  createdAt: number;
  expiresAt: number;
  failedAttempts: number;
  maxAttempts: number;
}

interface QuickUnlockEnvelope {
  canary: string;
  passphrase: string;
  vaultSalt: string;
  username: string;
}

export type QuickUnlockErrorCode =
  | 'invalid_pin'
  | 'wrong_pin'
  | 'expired'
  | 'locked_out'
  | 'vault_salt_mismatch'
  | 'corrupted';

export class QuickUnlockError extends Error {
  code: QuickUnlockErrorCode;
  remainingAttempts?: number;

  constructor(code: QuickUnlockErrorCode, message: string, remainingAttempts?: number) {
    super(message);
    this.name = 'QuickUnlockError';
    this.code = code;
    this.remainingAttempts = remainingAttempts;
  }
}

export function isValidQuickPin(pin: string): boolean {
  return /^\d{6}$/.test(pin);
}

async function derivePinKey(pin: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (!isWebCryptoAvailable()) {
    throw new Error('Web Crypto API tidak tersedia. Pastikan panel dibuka melalui HTTPS atau Local Offline UI (127.0.0.1).');
  }
  const enc = new TextEncoder();
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(pin),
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

export async function createQuickUnlockRecord(opts: {
  passphrase: string;
  pin: string;
  username: string;
  vaultSalt: string;
  expiresAt: number;
  iterations?: number;
}): Promise<QuickUnlockRecord> {
  if (!isValidQuickPin(opts.pin)) {
    throw new QuickUnlockError('invalid_pin', 'PIN Unlock harus tepat 6 digit angka.');
  }
  if (!opts.passphrase) {
    throw new QuickUnlockError('corrupted', 'Master Passphrase tidak tersedia untuk dibungkus.');
  }
  const iterations = opts.iterations ?? QUICK_PIN_ITERATIONS;
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await derivePinKey(opts.pin, salt, iterations);

  const envelope: QuickUnlockEnvelope = {
    canary: QUICK_PIN_CANARY,
    passphrase: opts.passphrase,
    vaultSalt: opts.vaultSalt,
    username: opts.username,
  };
  const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as unknown as BufferSource },
    key,
    plaintext,
  );
  const now = Date.now();
  return {
    version: 1,
    username: opts.username,
    vaultSalt: opts.vaultSalt,
    ciphertext: bytesToBase64(new Uint8Array(ctBuf)),
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    iterations,
    createdAt: now,
    expiresAt: opts.expiresAt,
    failedAttempts: 0,
    maxAttempts: QUICK_PIN_MAX_ATTEMPTS,
  };
}

export async function unwrapQuickUnlockRecord(
  record: QuickUnlockRecord,
  pin: string,
  expectedVaultSalt?: string,
  nowMs: number = Date.now(),
): Promise<string> {
  if (!record || record.version !== 1 || !record.ciphertext || !record.iv || !record.salt) {
    throw new QuickUnlockError('corrupted', 'Data PIN Unlock di browser rusak.');
  }
  if (nowMs >= record.expiresAt) {
    throw new QuickUnlockError('expired', 'Masa berlaku PIN Unlock telah berakhir. Masukkan Master Passphrase.');
  }
  if (record.failedAttempts >= record.maxAttempts) {
    throw new QuickUnlockError('locked_out', 'PIN Unlock dinonaktifkan karena terlalu banyak percobaan salah.');
  }
  if (expectedVaultSalt && record.vaultSalt !== expectedVaultSalt) {
    throw new QuickUnlockError(
      'vault_salt_mismatch',
      'Master Passphrase Vault telah berubah. Masukkan Master Passphrase terbaru.',
    );
  }
  if (!isValidQuickPin(pin)) {
    throw new QuickUnlockError('invalid_pin', 'PIN Unlock harus tepat 6 digit angka.');
  }

  const salt = base64ToBytes(record.salt);
  const iv = base64ToBytes(record.iv);
  const ciphertext = base64ToBytes(record.ciphertext);
  const key = await derivePinKey(pin, salt, record.iterations);

  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as unknown as BufferSource },
      key,
      ciphertext as unknown as BufferSource,
    );
  } catch {
    const remaining = Math.max(0, record.maxAttempts - record.failedAttempts - 1);
    throw new QuickUnlockError('wrong_pin', 'PIN Unlock salah.', remaining);
  }

  let parsed: QuickUnlockEnvelope;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plainBuf)) as QuickUnlockEnvelope;
  } catch {
    throw new QuickUnlockError('corrupted', 'Isi PIN Unlock tidak valid.');
  }

  if (parsed.canary !== QUICK_PIN_CANARY || !parsed.passphrase) {
    throw new QuickUnlockError('corrupted', 'Verifikasi integritas PIN Unlock gagal.');
  }
  if (expectedVaultSalt && parsed.vaultSalt !== expectedVaultSalt) {
    throw new QuickUnlockError(
      'vault_salt_mismatch',
      'Master Passphrase Vault telah berubah. Masukkan Master Passphrase terbaru.',
    );
  }
  return parsed.passphrase;
}

function storageKey(basePath: string, username: string): string {
  const safeBase = (basePath || 'root').replace(/[^a-zA-Z0-9_-]/g, '_');
  const safeUser = username.toLowerCase().replace(/[^a-zA-Z0-9_.-]/g, '_');
  return `${STORAGE_PREFIX}:${safeBase}:${safeUser}`;
}

export function loadQuickUnlockRecord(
  basePath: string,
  username: string,
  nowMs: number = Date.now(),
): QuickUnlockRecord | null {
  if (!username) return null;
  try {
    if (typeof window === 'undefined' || !window.localStorage) return null;
    const key = storageKey(basePath, username);
    const raw = window.localStorage.getItem(key);
    if (!raw) return null;
    const rec = JSON.parse(raw) as QuickUnlockRecord;
    if (
      !rec ||
      rec.version !== 1 ||
      typeof rec.expiresAt !== 'number' ||
      typeof rec.failedAttempts !== 'number' ||
      typeof rec.maxAttempts !== 'number' ||
      !rec.ciphertext ||
      !rec.iv ||
      !rec.salt ||
      !rec.vaultSalt
    ) {
      window.localStorage.removeItem(key);
      return null;
    }
    if (nowMs >= rec.expiresAt || rec.failedAttempts >= rec.maxAttempts) {
      window.localStorage.removeItem(key);
      return null;
    }
    return rec;
  } catch {
    return null;
  }
}

export function saveQuickUnlockRecord(basePath: string, record: QuickUnlockRecord): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return;
    window.localStorage.setItem(storageKey(basePath, record.username), JSON.stringify(record));
  } catch {
    // ignore storage quota/privacy mode errors
  }
}

export function clearQuickUnlockRecord(basePath: string, username?: string): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return;
    if (username) {
      window.localStorage.removeItem(storageKey(basePath, username));
      return;
    }
    const keysToRemove: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i);
      if (k && k.startsWith(STORAGE_PREFIX)) {
        keysToRemove.push(k);
      }
    }
    for (const k of keysToRemove) {
      window.localStorage.removeItem(k);
    }
  } catch {
    // ignore
  }
}

export function recordQuickUnlockFailure(
  basePath: string,
  record: QuickUnlockRecord,
): { wiped: boolean; remainingAttempts: number } {
  const nextAttempts = record.failedAttempts + 1;
  const remaining = Math.max(0, record.maxAttempts - nextAttempts);
  if (nextAttempts >= record.maxAttempts) {
    clearQuickUnlockRecord(basePath, record.username);
    return { wiped: true, remainingAttempts: 0 };
  }
  saveQuickUnlockRecord(basePath, { ...record, failedAttempts: nextAttempts });
  return { wiped: false, remainingAttempts: remaining };
}

export function formatRemainingDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return '< 1 mnt';
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  if (days > 0) {
    return hours > 0 ? `${days} hari ${hours} jam` : `${days} hari`;
  }
  if (hours > 0) {
    return mins > 0 ? `${hours} jam ${mins} mnt` : `${hours} jam`;
  }
  return `${mins} mnt`;
}
