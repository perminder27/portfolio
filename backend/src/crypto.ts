import fs from 'node:fs';
import crypto from 'node:crypto';
import { config } from './config';

export function publicKey(): string {
  return fs.readFileSync(config.publicKeyPath, 'utf8');
}

// Envelope: { encryptedKey, iv, authTag, ciphertext }, all base64.
// AES-256-GCM encrypts the JSON; RSA-OAEP-SHA256 wraps the one-time AES key.
export function decryptEnvelope(value: any): any {
  if (!value || typeof value !== 'object') throw new Error('Invalid encrypted payload');
  const key = crypto.privateDecrypt({
    key: fs.readFileSync(config.privateKeyPath, 'utf8'),
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: 'sha256'
  }, Buffer.from(value.encryptedKey, 'base64'));
  if (key.length !== 32) throw new Error('Invalid encryption key');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(value.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(value.authTag, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(value.ciphertext, 'base64')),
    decipher.final()
  ]);
  return JSON.parse(plain.toString('utf8'));
}
