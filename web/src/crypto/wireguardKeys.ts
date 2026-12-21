import { x25519 } from '@noble/curves/ed25519';
import { base64ToBytes, bytesToBase64 } from './vaultCrypto';

export interface WireGuardKeypair {
  privateKey: string;
  publicKey: string;
}

/**
 * Generates a real WireGuard Curve25519 (X25519) keypair 100% locally in the browser.
 * Private keys never leave the browser in plaintext.
 */
export function generateWireGuardKeypair(): WireGuardKeypair {
  const priv = new Uint8Array(32);
  globalThis.crypto.getRandomValues(priv);
  // RFC 7748 / WireGuard scalar clamping
  priv[0] &= 248;
  priv[31] &= 127;
  priv[31] |= 64;

  const pub = x25519.getPublicKey(priv);
  return {
    privateKey: bytesToBase64(priv),
    publicKey: bytesToBase64(pub),
  };
}

/**
 * Derives the WireGuard X25519 public key from a base64-encoded 32-byte private key.
 */
export function derivePublicKey(privateKeyB64: string): string {
  if (!isValidWireGuardKey(privateKeyB64)) {
    throw new Error('Private key WireGuard tidak valid (harus 32 byte Base64 / 44 karakter).');
  }
  const priv = base64ToBytes(privateKeyB64.trim());
  const pub = x25519.getPublicKey(priv);
  return bytesToBase64(pub);
}

/**
 * Generates a 256-bit random WireGuard PresharedKey (PSK) locally in the browser.
 */
export function generatePresharedKey(): string {
  const psk = new Uint8Array(32);
  globalThis.crypto.getRandomValues(psk);
  return bytesToBase64(psk);
}

/**
 * Validates a standard Base64-encoded 32-byte WireGuard key (public, private, or PSK).
 */
export function isValidWireGuardKey(keyB64: string): boolean {
  const trimmed = keyB64.trim();
  if (trimmed.length !== 44 || !trimmed.endsWith('=')) {
    return false;
  }
  try {
    const raw = base64ToBytes(trimmed);
    return raw.length === 32;
  } catch {
    return false;
  }
}
