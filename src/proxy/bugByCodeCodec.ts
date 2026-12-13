export const MAX_FRAME_LENGTH = 4 * 1024 * 1024;
export const DEFAULT_EMPTY_TOKEN = '00000000000000000000000000000000';

export enum FrameType {
  HEARTBEAT = 0,
  CONNECTION = 1,
  CONNECTION_SUCCESS = 2,
  CONNECTION_ERROR = 3,
  TRANSFER_DATA = 4,
  CLOSE_CONNECTION = 5,
}

export const FRAME_TYPE_LABELS: Record<FrameType, string> = {
  [FrameType.HEARTBEAT]: '心跳通信',
  [FrameType.CONNECTION]: '连接目标设备',
  [FrameType.CONNECTION_SUCCESS]: '连接成功',
  [FrameType.CONNECTION_ERROR]: '连接失败',
  [FrameType.TRANSFER_DATA]: '流量转发',
  [FrameType.CLOSE_CONNECTION]: '断开与目标设备的连接',
};

export interface CodecFrame {
  type: FrameType;
  token: string;
  targetHost?: string;
  targetPort?: number;
  data?: Uint8Array;
  timeMillis: number;
  timezone: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8');

export function generateTokenHex(): string {
  const bytes = new Uint8Array(16);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return bytesToHex(bytes);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (!clean || clean.length % 2 !== 0) return new Uint8Array(0);
  const result = new Uint8Array(clean.length / 2);
  for (let i = 0; i < result.length; i++) {
    result[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return result;
}

export function longToBigEndianBytes(value: number): Uint8Array {
  const buf = new Uint8Array(8);
  const big = BigInt(Math.trunc(value));
  for (let i = 7; i >= 0; i--) {
    buf[7 - i] = Number((big >> BigInt(i * 8)) & 0xffn);
  }
  return buf;
}

export function bigEndianBytesToLong(buf: Uint8Array): number {
  if (buf.length !== 8) {
    throw new Error(`Expected 8 bytes for long, got ${buf.length}`);
  }
  let acc = 0n;
  for (let i = 0; i < 8; i++) {
    acc = (acc << 8n) | BigInt(buf[i] & 0xff);
  }
  return Number(acc);
}

export function encodeFrame(partial: Partial<CodecFrame> & { type: FrameType }): Uint8Array {
  const frame: CodecFrame = {
    type: partial.type,
    token: partial.token ?? DEFAULT_EMPTY_TOKEN,
    targetHost: partial.targetHost,
    targetPort: partial.targetPort ?? 0,
    data: partial.data ?? new Uint8Array(0),
    timeMillis: partial.timeMillis ?? Date.now(),
    timezone: partial.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC',
  };

  const timeBytes = longToBigEndianBytes(frame.timeMillis);
  const tzBytes = textEncoder.encode(frame.timezone);
  const tokenBytes = frame.token.trim() ? hexToBytes(frame.token) : new Uint8Array(16);

  let bodyBytes: Uint8Array;
  if (frame.type === FrameType.CONNECTION) {
    if (!frame.targetHost) {
      throw new Error('CONNECTION frame requires targetHost');
    }
    const hostBytes = textEncoder.encode(frame.targetHost);
    const port = (frame.targetPort ?? 0) & 0xffff;
    bodyBytes = new Uint8Array(2 + hostBytes.length);
    bodyBytes[0] = (port >>> 8) & 0xff;
    bodyBytes[1] = port & 0xff;
    bodyBytes.set(hostBytes, 2);
  } else if (frame.type === FrameType.TRANSFER_DATA) {
    bodyBytes = frame.data ?? new Uint8Array(0);
  } else {
    bodyBytes = new Uint8Array(0);
  }

  const totalLength =
    4 + timeBytes.length + 4 + tzBytes.length + 4 + tokenBytes.length + 4 + bodyBytes.length;

  const out = new Uint8Array(1 + 4 + totalLength);
  const view = new DataView(out.buffer);
  let offset = 0;

  out[offset++] = frame.type & 0xff;
  view.setInt32(offset, totalLength, false);
  offset += 4;

  view.setInt32(offset, timeBytes.length, false);
  offset += 4;
  out.set(timeBytes, offset);
  offset += timeBytes.length;

  view.setInt32(offset, tzBytes.length, false);
  offset += 4;
  out.set(tzBytes, offset);
  offset += tzBytes.length;

  view.setInt32(offset, tokenBytes.length, false);
  offset += 4;
  out.set(tokenBytes, offset);
  offset += tokenBytes.length;

  view.setInt32(offset, bodyBytes.length, false);
  offset += 4;
  out.set(bodyBytes, offset);

  return out;
}

export function decodeFrameBytes(raw: Uint8Array): CodecFrame {
  if (raw.length < 5) {
    throw new Error('Truncated BugByCode frame');
  }
  const typeCode = raw[0] & 0xff;
  if (!(typeCode in FrameType)) {
    throw new Error(`Unknown MessageType code: ${typeCode}`);
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const totalLength = view.getInt32(1, false);
  if (totalLength < 16 || totalLength > MAX_FRAME_LENGTH || raw.length < 5 + totalLength) {
    throw new Error(`Invalid frame totalLength: ${totalLength}`);
  }

  const payload = raw.subarray(5, 5 + totalLength);
  const pView = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  let offset = 0;

  const readInt = (): number => {
    if (offset + 4 > payload.length) throw new Error('Truncated frame integer field');
    const val = pView.getInt32(offset, false);
    offset += 4;
    return val;
  };

  const readBytes = (len: number): Uint8Array => {
    if (len < 0 || offset + len > payload.length) {
      throw new Error(`Invalid field length ${len} in frame`);
    }
    const slice = payload.subarray(offset, offset + len);
    offset += len;
    return slice;
  };

  const timeLen = readInt();
  const timeBytes = readBytes(timeLen);
  const timeMillis = timeBytes.length === 8 ? bigEndianBytesToLong(timeBytes) : 0;

  const tzLen = readInt();
  const tzBytes = readBytes(tzLen);
  const timezone = textDecoder.decode(tzBytes);

  const tokenLen = readInt();
  const tokenBytes = readBytes(tokenLen);
  const token = bytesToHex(tokenBytes);

  const bodyLen = readInt();
  const bodyBytes = readBytes(bodyLen);

  if (typeCode === FrameType.CONNECTION) {
    if (bodyBytes.length < 2) {
      throw new Error(`Malformed CONNECTION body (len=${bodyBytes.length})`);
    }
    const port = ((bodyBytes[0] & 0xff) << 8) | (bodyBytes[1] & 0xff);
    const host = textDecoder.decode(bodyBytes.subarray(2));
    return {
      type: FrameType.CONNECTION,
      token,
      targetHost: host,
      targetPort: port,
      timeMillis,
      timezone,
    };
  }

  if (typeCode === FrameType.TRANSFER_DATA) {
    return {
      type: FrameType.TRANSFER_DATA,
      token,
      data: new Uint8Array(bodyBytes),
      timeMillis,
      timezone,
    };
  }

  return {
    type: typeCode as FrameType,
    token,
    timeMillis,
    timezone,
  };
}
