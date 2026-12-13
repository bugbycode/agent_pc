export const PROTO_ICMP = 1;
export const PROTO_TCP = 6;
export const PROTO_UDP = 17;

export const TCP_FIN = 0x01;
export const TCP_SYN = 0x02;
export const TCP_RST = 0x04;
export const TCP_PSH = 0x08;
export const TCP_ACK = 0x10;
export const TCP_URG = 0x20;

export function ipIntToString(ip: number): string {
  return `${(ip >>> 24) & 0xff}.${(ip >>> 16) & 0xff}.${(ip >>> 8) & 0xff}.${ip & 0xff}`;
}

export function ipStringToInt(ip: string): number {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4 string: ${ip}`);
  }
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid IPv4 string: ${ip}`);
  }
  return (
    ((nums[0] & 0xff) << 24) |
    ((nums[1] & 0xff) << 16) |
    ((nums[2] & 0xff) << 8) |
    (nums[3] & 0xff)
  );
}

export function parseIpv4OrNull(host: string): number | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const v = Number(part);
    if (v < 0 || v > 255) return null;
    acc = (acc << 8) | v;
  }
  return acc | 0;
}

export function isPrivateOrReservedIp(ip: number): boolean {
  const b0 = (ip >>> 24) & 0xff;
  const b1 = (ip >>> 16) & 0xff;
  if (b0 === 10) return true;
  if (b0 === 127) return true;
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true;
  if (b0 === 192 && b1 === 168) return true;
  if (b0 === 169 && b1 === 254) return true;
  if (b0 >= 224 && b0 <= 255) return true;
  return false;
}

export function parseIpVersion(buffer: Uint8Array, length = buffer.length): number {
  if (length < 1) return -1;
  return (buffer[0] >>> 4) & 0x0f;
}
