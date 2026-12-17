/**
 * From the encapsulated GT value to a sealed record.
 *
 * Wee's scheme is a KEM: it hides one element of GT. A record is sealed the
 * same way Attribute Gate seals one (its src/fame/kem.ts): the GT element's
 * canonical bytes go through HKDF-SHA-256 to a 256-bit key, and AES-256-GCM
 * seals the record. This lab uses its own HKDF info string, so a key derived
 * here can never be confused with one derived there.
 *
 * THE TAG IS THE MATCH ORACLE. A key whose vector is not orthogonal to the
 * record's hidden vector decapsulates to an unrelated GT element, so the GCM
 * tag fails. That is a teaching adaptation, exactly like Attribute Gate's
 * FABESA wrapper: the tag recognises a key, it authenticates no sender, and
 * nothing here is a CCA claim or inherits the paper's theorem.
 */
import { gtToBytes, type GTElement } from './group';

export const HKDF_INFO = 'crypto-lab-predicate-gate/Wee17-IPE-KEM/AES-256-GCM/v1';
export const HKDF_SALT = 'crypto-lab-predicate-gate/Wee17-IPE-KEM/salt/v1';
export const NONCE_BYTES = 12;

const enc = new TextEncoder();
const dec = new TextDecoder();

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number,
): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: info as BufferSource },
    base,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

export async function aesGcmSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key as BufferSource, 'AES-GCM', false, ['encrypt']);
  const out = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
    k,
    plaintext as BufferSource,
  );
  return new Uint8Array(out);
}

export async function aesGcmOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  sealed: Uint8Array,
): Promise<Uint8Array | null> {
  const k = await crypto.subtle.importKey('raw', key as BufferSource, 'AES-GCM', false, ['decrypt']);
  try {
    const out = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
      k,
      sealed as BufferSource,
    );
    return new Uint8Array(out);
  } catch {
    return null;
  }
}

export async function deriveRecordKey(shared: GTElement): Promise<Uint8Array> {
  return hkdfSha256(gtToBytes(shared), enc.encode(HKDF_SALT), enc.encode(HKDF_INFO), 32);
}

export interface SealedRecord {
  readonly nonce: Uint8Array;
  readonly body: Uint8Array;
  readonly context: string;
}

export async function sealRecord(
  kem: GTElement,
  text: string,
  context: string,
  nonce: Uint8Array,
): Promise<SealedRecord> {
  const key = await deriveRecordKey(kem);
  const body = await aesGcmSeal(key, nonce, enc.encode(context), enc.encode(text));
  return { nonce, body, context };
}

/** null means the tag failed: the key does not match this record. */
export async function openRecord(decapsulated: GTElement, rec: SealedRecord): Promise<string | null> {
  const key = await deriveRecordKey(decapsulated);
  const out = await aesGcmOpen(key, rec.nonce, enc.encode(rec.context), rec.body);
  return out === null ? null : dec.decode(out);
}
