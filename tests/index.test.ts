import { afterEach, describe, it, expect, vi } from 'vitest';

import {
  ShamirError,
  ShamirValidationError,
  ShamirCryptoError,
  splitSecret,
  reconstructSecret,
  reconstructSecretStrict,
  type ShamirShare,
} from '../src/index.js';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('error hierarchy', () => {
  it('ShamirValidationError extends ShamirError', () => {
    const err = new ShamirValidationError('test');
    expect(err).toBeInstanceOf(ShamirError);
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('ShamirValidationError');
    expect(err.message).toBe('test');
  });

  it('ShamirCryptoError extends ShamirError', () => {
    const err = new ShamirCryptoError('test');
    expect(err).toBeInstanceOf(ShamirError);
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('ShamirCryptoError');
    expect(err.message).toBe('test');
  });
});

describe('splitSecret', () => {
  const secret5 = new Uint8Array([72, 101, 108, 108, 111]); // "Hello"

  it('splits a 5-byte secret into 3 shares with threshold 2', () => {
    const shares = splitSecret(secret5, 2, 3);
    expect(shares).toHaveLength(3);
    for (const s of shares) {
      expect(s.data).toBeInstanceOf(Uint8Array);
      expect(s.data.length).toBe(5);
      expect(s.threshold).toBe(2);
    }
    expect(shares.map(s => s.id)).toEqual([1, 2, 3]);
  });

  it('splits a 32-byte secret (key-sized)', () => {
    const secret32 = new Uint8Array(32).map((_, i) => i * 8);
    const shares = splitSecret(secret32, 3, 5);
    expect(shares).toHaveLength(5);
    for (const s of shares) {
      expect(s.data.length).toBe(32);
      expect(s.threshold).toBe(3);
    }
  });

  it('accepts secrets larger than 255 bytes', () => {
    const big = new Uint8Array(512).map((_, i) => i & 0xff);
    const shares = splitSecret(big, 2, 3);
    expect(shares).toHaveLength(3);
    for (const s of shares) {
      expect(s.data.length).toBe(512);
    }
  });

  it('rejects empty secret', () => {
    expect(() => splitSecret(new Uint8Array(0), 2, 3))
      .toThrow(ShamirValidationError);
  });

  it('rejects threshold < 2', () => {
    expect(() => splitSecret(secret5, 1, 3))
      .toThrow(ShamirValidationError);
  });

  it('rejects threshold > 255', () => {
    expect(() => splitSecret(secret5, 256, 256))
      .toThrow(ShamirValidationError);
  });

  it('rejects shares < threshold', () => {
    expect(() => splitSecret(secret5, 3, 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects shares > 255 (GF(256) limit)', () => {
    expect(() => splitSecret(secret5, 2, 256))
      .toThrow(ShamirValidationError);
  });

  it('accepts shares = 255 (GF(256) boundary)', () => {
    const shares = splitSecret(new Uint8Array([42]), 2, 255);
    expect(shares).toHaveLength(255);
  });

  it('rejects non-integer threshold', () => {
    expect(() => splitSecret(secret5, 2.5, 3))
      .toThrow(ShamirValidationError);
  });

  it('rejects non-integer shares', () => {
    expect(() => splitSecret(secret5, 2, 3.5))
      .toThrow(ShamirValidationError);
  });
});

describe('reconstructSecret', () => {
  const secret5 = new Uint8Array([72, 101, 108, 108, 111]);

  it('reconstructs with 2-of-3 (shares 1,2)', () => {
    const shares = splitSecret(secret5, 2, 3);
    const recovered = reconstructSecret([shares[0]!, shares[1]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret5));
  });

  it('reconstructs with 2-of-3 (shares 2,3)', () => {
    const shares = splitSecret(secret5, 2, 3);
    const recovered = reconstructSecret([shares[1]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret5));
  });

  it('reconstructs with 2-of-3 (shares 1,3)', () => {
    const shares = splitSecret(secret5, 2, 3);
    const recovered = reconstructSecret([shares[0]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret5));
  });

  it('uses only the first two shares of a 2-of-3 split', () => {
    const shares = splitSecret(secret5, 2, 3);
    Object.defineProperty(shares, 2, { get() { throw new Error('read extra share'); } });
    const recovered = reconstructSecret(shares, 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret5));
  });

  it('reconstructs 3-of-5 with non-adjacent shares', () => {
    const secret = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const shares = splitSecret(secret, 3, 5);
    const recovered = reconstructSecret([shares[0]!, shares[2]!, shares[4]!], 3);
    expect(Array.from(recovered)).toEqual(Array.from(secret));
  });

  it('reconstructs 5-of-5', () => {
    const secret = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const shares = splitSecret(secret, 5, 5);
    const recovered = reconstructSecret(shares, 5);
    expect(Array.from(recovered)).toEqual(Array.from(secret));
  });

  it('rejects below-threshold reconstruction when metadata is present', () => {
    const secret = new Uint8Array([10, 20, 30, 40]);
    const shares = splitSecret(secret, 5, 5);
    // shares have threshold=5 in metadata, caller passes 4 -- should throw
    expect(() => reconstructSecret(shares.slice(0, 4), 4))
      .toThrow('does not match supplied threshold');
  });

  it('reconstructs a 32-byte secret', () => {
    const secret32 = new Uint8Array(32).map((_, i) => i * 8);
    const shares = splitSecret(secret32, 3, 5);
    const recovered = reconstructSecret([shares[1]!, shares[3]!, shares[4]!], 3);
    expect(Array.from(recovered)).toEqual(Array.from(secret32));
  });

  it('reconstructs a secret larger than 255 bytes', () => {
    const big = new Uint8Array(512).map((_, i) => i & 0xff);
    const shares = splitSecret(big, 2, 3);
    const recovered = reconstructSecret([shares[0]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(big));
  });

  it('handles all-zero secret', () => {
    const secret = new Uint8Array(8).fill(0);
    const shares = splitSecret(secret, 2, 3);
    const recovered = reconstructSecret([shares[0]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret));
  });

  it('handles all-0xFF secret', () => {
    const secret = new Uint8Array(8).fill(0xff);
    const shares = splitSecret(secret, 2, 3);
    const recovered = reconstructSecret([shares[1]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret));
  });

  it('handles zero bytes interspersed', () => {
    const secret = new Uint8Array([0, 0, 0, 255, 0]);
    const shares = splitSecret(secret, 2, 3);
    const recovered = reconstructSecret([shares[0]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual(Array.from(secret));
  });

  it('handles single-byte secret', () => {
    const secret = new Uint8Array([42]);
    const shares = splitSecret(secret, 2, 3);
    const recovered = reconstructSecret([shares[0]!, shares[2]!], 2);
    expect(Array.from(recovered)).toEqual([42]);
  });

  it('rejects threshold < 2', () => {
    const shares = splitSecret(secret5, 2, 3);
    expect(() => reconstructSecret(shares, 1))
      .toThrow(ShamirValidationError);
  });

  it('rejects fewer shares than threshold', () => {
    const shares = splitSecret(secret5, 3, 5);
    expect(() => reconstructSecret([shares[0]!], 3))
      .toThrow(ShamirValidationError);
  });

  it('rejects duplicate share IDs', () => {
    const share1: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array([10]) };
    const share2: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array([20]) };
    expect(() => reconstructSecret([share1, share2], 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects share ID 0', () => {
    const share1: ShamirShare = { id: 0, threshold: 2, data: new Uint8Array([10]) };
    const share2: ShamirShare = { id: 2, threshold: 2, data: new Uint8Array([20]) };
    expect(() => reconstructSecret([share1, share2], 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects share ID > 255', () => {
    const share1: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array([10]) };
    const share2: ShamirShare = { id: 300, threshold: 2, data: new Uint8Array([20]) };
    expect(() => reconstructSecret([share1, share2], 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects mismatched share data lengths', () => {
    const share1: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array([1, 2, 3]) };
    const share2: ShamirShare = { id: 2, threshold: 2, data: new Uint8Array([4, 5]) };
    expect(() => reconstructSecret([share1, share2], 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects empty share data', () => {
    const share1: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array(0) };
    const share2: ShamirShare = { id: 2, threshold: 2, data: new Uint8Array(0) };
    expect(() => reconstructSecret([share1, share2], 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects mismatched threshold in share metadata', () => {
    const share1: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array([10]) };
    const share2: ShamirShare = { id: 2, threshold: 3, data: new Uint8Array([20]) };
    expect(() => reconstructSecret([share1, share2], 2))
      .toThrow(ShamirValidationError);
  });

  it('rejects caller threshold that does not match share metadata', () => {
    const shares = splitSecret(new Uint8Array([42]), 3, 5);
    // shares have threshold=3, but caller passes threshold=2
    expect(() => reconstructSecret([shares[0]!, shares[1]!], 2))
      .toThrow('does not match supplied threshold');
  });

  it('reconstructs with non-sequential share order', () => {
    const secret = new Uint8Array([1, 2, 3, 4]);
    const shares = splitSecret(secret, 3, 5);
    const recovered = reconstructSecret([shares[3]!, shares[1]!, shares[0]!], 3);
    expect(Array.from(recovered)).toEqual(Array.from(secret));
  });
});

describe('known answers over GF(256)', () => {
  // Independent carryless multiplication and reduction modulo 0x11b.
  // Each byte is a + b*x + c*x^2. Include zero and high-bit coefficients.
  const secret = Uint8Array.of(0, 42, 128, 255);
  const coefficients = [0, 166, 1, 1, 87, 131, 255, 0];
  const points = [
    [1, 166, 42, 84, 0],
    [2, 174, 44, 20, 26],
    [3, 8, 44, 192, 229],
    [4, 142, 62, 47, 46],
    [5, 40, 62, 251, 209],
    [254, 217, 198, 63, 19],
    [255, 127, 198, 235, 236],
  ].map(([id, ...bytes]) => ({ id: id!, threshold: 3, data: Uint8Array.from(bytes) }));

  it('draws each coefficient once in byte order and matches the fixed points', () => {
    let offset = 0;
    vi.stubGlobal('crypto', { getRandomValues(bytes: Uint8Array) {
      for (let i = 0; i < bytes.length; i++) bytes[i] = coefficients[offset++]!;
      return bytes;
    } });
    const shares = splitSecret(secret, 3, 255);
    expect(offset).toBe(coefficients.length);
    for (const point of points) expect(shares[point.id - 1]).toEqual(point);
  });

  it('recovers every ordered triple without calling splitSecret', () => {
    for (const a of points) for (const b of points) for (const c of points) {
      if (a === b || a === c || b === c) continue;
      expect(reconstructSecret([a, b, c], 3)).toEqual(secret);
      expect(reconstructSecretStrict([a, b, c], 3)).toEqual(secret);
    }
  });

  it('matches the shares decoded by shamir-words 1.2.0 and dominion-protocol 1.1.2', () => {
    // Both word formats and index:hexdata, generated with shamir-core 1.0.5.
    const fixture = [
      '136723ef135703cf7327434f7377636f93a763afd397438fb3e7c3cff3f7e3ef',
      '7122122f8c2f2f12f1025234ccaf6f0931a2bf3497af8209ea82a47417ef9949',
      'dcb706a0ff8968ced1acbdf64469d398eada447be5e42a15cbc112c0055f7cae',
    ].map((hex, i) => ({
      id: 2 * i + 1,
      threshold: 3,
      data: Uint8Array.from(hex.match(/../g)!, byte => parseInt(byte, 16)),
    }));
    const key = Uint8Array.from({ length: 32 }, (_, i) => i * 8);
    let index = 0;
    vi.stubGlobal('crypto', { getRandomValues(bytes: Uint8Array) {
      for (let i = 0; i < bytes.length; i++) bytes[i] = index++ * 17 + 13;
      return bytes;
    } });
    expect(splitSecret(key, 3, 5).filter(s => s.id % 2 === 1)).toEqual(fixture);
    expect(reconstructSecretStrict(fixture, 3)).toEqual(key);
    expect(reconstructSecret(fixture, 3)).toEqual(key);
  });
});

describe('reconstruction contracts', () => {
  const shares = splitSecret(Uint8Array.of(42), 3, 4);

  it.each([undefined, null, '3', 3.5, NaN, Infinity])(
    'strict recovery rejects malformed metadata (%s) on any used share',
    threshold => {
      const malformed = { ...shares[1], threshold } as ShamirShare;
      const input = [shares[0]!, malformed, shares[2]!];
      expect(() => reconstructSecretStrict(input, 3)).toThrow(ShamirValidationError);
      expect(reconstructSecret(input, 3)).toEqual(Uint8Array.of(42));
    },
  );

  it('requires metadata even if all used shares omit it', () => {
    const bare = shares.map(({ id, data }) => ({ id, data })) as ShamirShare[];
    expect(() => reconstructSecretStrict(bare, 2)).toThrow(ShamirValidationError);
    expect(reconstructSecret(bare, 3)).toEqual(Uint8Array.of(42));
  });

  it('rejects an integer mismatch and ignores unused entries in strict mode', () => {
    expect(() => reconstructSecretStrict(shares, 2)).toThrow(ShamirValidationError);
    const input = shares.slice();
    Object.defineProperty(input, 3, { get() { throw new Error('read extra share'); } });
    expect(reconstructSecretStrict(input, 3)).toEqual(Uint8Array.of(42));
  });

  it('snapshots fields once and leaves share data unchanged', () => {
    const original = shares[0]!;
    const before = original.data.slice();
    const reads = { id: 0, threshold: 0, data: 0 };
    const first = {
      get id() { reads.id++; return original.id; },
      get threshold() { reads.threshold++; return original.threshold; },
      get data() { reads.data++; return original.data; },
    };
    const result = reconstructSecretStrict([first, ...shares.slice(1)], 3);
    expect(result).toEqual(Uint8Array.of(42));
    result.fill(0);
    expect(original.data).toEqual(before);
    expect(reads).toEqual({ id: 1, threshold: 1, data: 1 });
  });

  it('rejects thresholds above 255 before checking the share count', () => {
    for (const recover of [reconstructSecret, reconstructSecretStrict]) {
      // shamir-words recognises the existing lower-bound error.
      expect(() => recover([], 1)).toThrow('Threshold must be an integer >= 2');
      expect(() => recover([], 2.5)).toThrow('Threshold must be an integer >= 2');
      expect(() => recover([], 256)).toThrow(/255/);
    }
  });
});

describe('random batches', () => {
  it.each([
    { length: 32, threshold: 3, sizes: [64] },
    { length: 65537, threshold: 2, sizes: [65536, 1] },
    { length: 32768, threshold: 3, sizes: [65536] },
    { length: 65537, threshold: 3, sizes: [65536, 65536, 2] },
    { length: 259, threshold: 255, sizes: [65532, 254] },
  ])('splits $length bytes at threshold $threshold', ({ length, threshold, sizes }) => {
    const draws: Uint8Array[] = [];
    vi.stubGlobal('crypto', { getRandomValues(bytes: Uint8Array) {
      if (draws.length >= sizes.length) throw new Error('unexpected random draw');
      draws.push(bytes);
      for (let i = 0; i < bytes.length; i += threshold - 1) bytes[i + threshold - 2] = draws.length;
      return bytes;
    } });
    const secret = Uint8Array.from({ length }, (_, i) => i);
    const shares = splitSecret(secret, threshold, threshold);
    expect(draws.map(bytes => bytes.length)).toEqual(sizes);
    expect(draws.every(bytes => bytes.every(byte => byte === 0))).toBe(true);
    // At x = 1 every coefficient contributes directly. Check both sides of each batch boundary.
    let start = 0;
    for (const [index, size] of sizes.entries()) {
      const end = start + size / (threshold - 1);
      for (const i of [start, end - 1]) expect(shares[0]!.data[i]).toBe(secret[i]! ^ (index + 1));
      start = end;
    }
    const recovered = reconstructSecretStrict(shares.reverse(), threshold);
    expect(recovered.length).toBe(length);
    expect(recovered.every((byte, i) => byte === (i & 255))).toBe(true);
  });

  it('clears scratch and unfinished shares after a failed draw, preserving the input and error', () => {
    const secret = new Uint8Array(65537).fill(42);
    const failure = new Error('random source failed');
    const draws: Uint8Array[] = [];
    vi.stubGlobal('crypto', { getRandomValues(bytes: Uint8Array) {
      draws.push(bytes);
      bytes.fill(17);
      if (draws.length === 2) throw failure;
      return bytes;
    } });
    const fill = vi.spyOn(Uint8Array.prototype, 'fill');
    expect(() => splitSecret(secret, 2, 3)).toThrow(failure);
    const discarded = fill.mock.contexts.filter(
      (bytes): bytes is Uint8Array => bytes instanceof Uint8Array && bytes.length === secret.length,
    );
    expect(new Set(discarded).size).toBe(3);
    expect([...draws, ...discarded].every(bytes => bytes.every(byte => byte === 0))).toBe(true);
    expect(secret.every(byte => byte === 42)).toBe(true);
  });
});
