import { describe, expect, it } from 'vitest';
import { createEmptyVault } from '../types/vault';
import { base64ToBytes, bytesToBase64, decryptVault, encryptVault } from './vaultCrypto';
import {
  createQuickUnlockRecord,
  isValidQuickPin,
  QuickUnlockError,
  unwrapQuickUnlockRecord,
} from './quickUnlock';
import {
  derivePublicKey,
  generatePresharedKey,
  generateWireGuardKeypair,
  isValidWireGuardKey,
} from './wireguardKeys';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe('WireGuard X25519 Key Generation (Client-Side)', () => {
  it('matches RFC 7748 Section 6.1 X25519 basepoint vector bit-for-bit', () => {
    // RFC 7748 Alice private key -> expected public key
    const alicePrivHex = '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a';
    const alicePubHex = '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';

    const privB64 = bytesToBase64(hexToBytes(alicePrivHex));
    const expectedPubB64 = bytesToBase64(hexToBytes(alicePubHex));

    expect(derivePublicKey(privB64)).toBe(expectedPubB64);
  });

  it('generates valid clamped 32-byte keypairs and PSKs', () => {
    const kp = generateWireGuardKeypair();
    expect(isValidWireGuardKey(kp.privateKey)).toBe(true);
    expect(isValidWireGuardKey(kp.publicKey)).toBe(true);
    expect(derivePublicKey(kp.privateKey)).toBe(kp.publicKey);

    const privRaw = base64ToBytes(kp.privateKey);
    expect(privRaw[0] & 7).toBe(0);
    expect(privRaw[31] & 128).toBe(0);
    expect(privRaw[31] & 64).toBe(64);

    const psk = generatePresharedKey();
    expect(isValidWireGuardKey(psk)).toBe(true);
    expect(isValidWireGuardKey('invalid-key')).toBe(false);
  });
});

describe('Zero-Knowledge Vault AES-256-GCM Encryption', () => {
  it('encrypts & decrypts round-trip with fresh IVs and rejects wrong passphrase/tampering', async () => {
    const vault = createEmptyVault('203.0.113.10', '10.100.0.0/24');
    vault.nodes.push({
      id: 'n1',
      name: 'MikroTik-Pusat',
      role: 'hub',
      platform: 'mikrotik_v7',
      tunnelIp: '10.100.0.1',
      lanSubnets: ['192.168.1.0/24'],
      listenPort: 51820,
      publicKey: generateWireGuardKeypair().publicKey,
      storePrivateKey: false,
      notes: 'Rahasia kantor pusat',
      createdAt: '2026-01-01T00:00:00Z',
    });

    // Use 100k iterations in unit test for fast execution while exercising real PBKDF2 + AES-GCM
    const enc1 = await encryptVault(vault, 'MasterSecret#2026', { iterations: 100_000 });
    const enc2 = await encryptVault(vault, 'MasterSecret#2026', {
      saltB64: enc1.salt,
      iterations: 100_000,
    });

    expect(enc1.iv).not.toBe(enc2.iv);
    expect(enc1.ciphertext).not.toContain('MikroTik-Pusat');
    expect(enc1.ciphertext).not.toContain('192.168.1.0');

    const dec = await decryptVault(enc1, 'MasterSecret#2026');
    expect(dec.nodes[0].name).toBe('MikroTik-Pusat');
    expect(dec.settings.vpsPublicHost).toBe('203.0.113.10');

    await expect(decryptVault(enc1, 'WrongMasterSecret')).rejects.toThrow();

    // Tampered ciphertext must fail AES-GCM authentication tag check
    const rawCt = base64ToBytes(enc1.ciphertext);
    rawCt[0] ^= 0xff;
    const tampered = { ...enc1, ciphertext: bytesToBase64(rawCt) };
    await expect(decryptVault(tampered, 'MasterSecret#2026')).rejects.toThrow();
  });
});

describe('Quick Unlock 6-Digit PIN Wrapping (Client-Side)', () => {
  it('round-trips Master Passphrase and enforces PIN format, expiry, salt binding, and lockout', async () => {
    expect(isValidQuickPin('123456')).toBe(true);
    expect(isValidQuickPin('12345')).toBe(false);
    expect(isValidQuickPin('12345a')).toBe(false);

    const now = Date.now();
    const rec = await createQuickUnlockRecord({
      passphrase: 'MasterSecret#2026',
      pin: '482910',
      username: 'admin',
      vaultSalt: 'salt-v1',
      expiresAt: now + 3600_000,
      iterations: 50_000,
    });

    expect(rec.ciphertext).not.toContain('MasterSecret#2026');
    const recovered = await unwrapQuickUnlockRecord(rec, '482910', 'salt-v1', now);
    expect(recovered).toBe('MasterSecret#2026');

    await expect(
      createQuickUnlockRecord({
        passphrase: 'MasterSecret#2026',
        pin: '12ab',
        username: 'admin',
        vaultSalt: 'salt-v1',
        expiresAt: now + 3600_000,
        iterations: 50_000,
      }),
    ).rejects.toMatchObject({ name: 'QuickUnlockError', code: 'invalid_pin' });

    await expect(
      unwrapQuickUnlockRecord(rec, '999999', 'salt-v1', now),
    ).rejects.toMatchObject({ name: 'QuickUnlockError', code: 'wrong_pin', remainingAttempts: 4 });

    await expect(
      unwrapQuickUnlockRecord(rec, '482910', 'salt-v1', now + 3600_001),
    ).rejects.toMatchObject({ name: 'QuickUnlockError', code: 'expired' });

    await expect(
      unwrapQuickUnlockRecord(rec, '482910', 'salt-v2', now),
    ).rejects.toMatchObject({ name: 'QuickUnlockError', code: 'vault_salt_mismatch' });

    const lockedRec = { ...rec, failedAttempts: rec.maxAttempts };
    await expect(
      unwrapQuickUnlockRecord(lockedRec, '482910', 'salt-v1', now),
    ).rejects.toBeInstanceOf(QuickUnlockError);
    await expect(
      unwrapQuickUnlockRecord(lockedRec, '482910', 'salt-v1', now),
    ).rejects.toMatchObject({ code: 'locked_out' });
  });
});
