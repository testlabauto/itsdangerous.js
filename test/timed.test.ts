import {describe, expect, test, vi} from 'vitest';
import {BadTimeSignature, SignatureExpired, TimestampSigner, URLSafeTimedSerializer} from '../src';
import {withThrows} from './utils';

describe('timed', () => {
  test('roundtrip and returnTimestamp', () => {
    const signer = new TimestampSigner({secretKey: 'secret-key'});
    const signed = signer.sign('my string');
    const [value, date] = signer.unsign(signed, undefined, true);
    expect(value).toEqual(Buffer.from('my string'));
    expect(date).toBeInstanceOf(Date);
    expect(Number.isNaN(date.getTime())).toEqual(false);
  });

  test('maxAge expires old signatures', () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2023-10-11T00:00:00Z'));
      const signer = new TimestampSigner({secretKey: 'secret-key'});
      const signed = signer.sign('my string');
      expect(signer.unsign(signed, 10)).toEqual(Buffer.from('my string'));

      vi.setSystemTime(new Date('2023-10-11T00:00:20Z'));
      const err = withThrows(() => signer.unsign(signed, 10), SignatureExpired);
      expect(err.payload).toEqual(Buffer.from('my string'));
      expect(err.dateSigned).toEqual(new Date('2023-10-11T00:00:00Z'));
      expect(signer.validate(signed, 10)).toEqual(false);
    } finally {
      vi.useRealTimers();
    }
  });

  test('URLSafeTimedSerializer enforces maxAge', () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2023-10-11T00:00:00Z'));
      const serializer = new URLSafeTimedSerializer({secretKey: 'secret-key'});
      const token = serializer.stringify({id: 42});
      expect(serializer.parse(token, undefined, 10)).toEqual({id: 42});

      vi.setSystemTime(new Date('2023-10-11T00:00:30Z'));
      expect(() => serializer.parse(token, undefined, 10)).toThrow(SignatureExpired);
    } finally {
      vi.useRealTimers();
    }
  });

  test('bad signature throws BadTimeSignature with dateSigned', () => {
    const signer = new TimestampSigner({secretKey: 'secret-key'});
    const badSigned = signer.sign('my string').slice(0, -1);
    const err = withThrows(() => signer.unsign(badSigned), BadTimeSignature);
    expect(err.payload).toEqual(Buffer.from('my string'));
    expect(err.dateSigned).toBeInstanceOf(Date);
  });
});
