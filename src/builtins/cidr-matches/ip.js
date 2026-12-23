// L083-cidr-matches helper: Go's net.ParseIP, net.ParseCIDR and (*net.IPNet).Contains, self-contained
// (L082-cidr's parseCIDR/parseIP are not landed yet, so nothing here imports them).
//
// Representations follow Go's lengths, because Contains is decided by them:
// - parseIP(text) is the 16 bytes of Go's IP (a dotted quad becomes the v4-in-v6 form ::ffff:a.b.c.d,
//   exactly as Go's ParseIP returns it), or null when Go refuses the text.
// - parseCIDR(text) is {bytes, ones}: the masked network address and the prefix length. When the
//   address is v4 or v4-mapped (ip.To4() != nil) Go requires ones in 0..32 and the network is the
//   4 masked v4 bytes, so "::ffff:1.1.1.0/24" is the v4 network 1.1.1.0/24 and "::ffff:1.1.1.0/120"
//   is invalid; otherwise ones is 0..128 and the network is 16 bytes. Host bits are masked off.
// - containsIP(cidr, ip) is Go's Contains: an ip with To4() != nil (a dotted quad or ::ffff:a.b.c.d
//   in any spelling) is first reduced to its 4 bytes, so a v4 network contains ::ffff:1.1.1.1, while
//   a 16-byte network (even ::/0) contains no v4 or v4-mapped address (the lengths differ), and a
//   v4 network contains no other IPv6 address.
// - containsSubnet(cidr, subnet): the subnet lies wholly in the cidr — its prefix is at least as
//   long and its (masked) network address is contained, with the same length rules as Contains, so
//   ::/0 does not contain 1.2.3.0/24 and 0.0.0.0/0 does not contain ::/80.
//
// Go's strictness, kept: a v4 octet is decimal, 0..255, with no leading zero ("01.2.3.4" is refused);
// an IPv6 group is hex with value at most 0xffff (xtoi, so leading zeros are free); "::" may appear
// once and, as in Go's parser, may compress zero groups when eight are already written; an embedded
// dotted quad must be the last 32 bits; a zone ("fe80::1%eth0") is refused; the prefix length is
// decimal digits only (leading zeros free, as dtoi reads them).

const V4_IN_V6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/** The 4 bytes of a dotted quad, or null: Go's parseIPv4. */
function parseIPv4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^[0-9]+$/.test(part) || part.length > 3) return null;
    if (part.length > 1 && part[0] === '0') return null;
    const value = Number(part);
    if (value > 255) return null;
    bytes.push(value);
  }
  return bytes;
}

/** One IPv6 group's value, or null: hex digits whose value fits 16 bits (Go's xtoi). */
function groupValue(group) {
  if (!/^[0-9a-fA-F]+$/.test(group)) return null;
  const significant = group.replace(/^0+/, '');
  if (significant.length > 4) return null;
  return significant === '' ? 0 : Number.parseInt(significant, 16);
}

/** The group values of one side of an IPv6 text ('' is none), or null when a group is bad. */
function groupValues(side) {
  if (side === '') return [];
  const values = [];
  for (const group of side.split(':')) {
    const value = groupValue(group);
    if (value === null) return null;
    values.push(value);
  }
  return values;
}

/** The 16 bytes of a pure-hex IPv6 text (any dotted quad already rewritten), or null. */
function parseIPv6Hex(text) {
  const sides = text.split('::');
  if (sides.length > 2) return null;
  const left = groupValues(sides[0]);
  const right = sides.length === 2 ? groupValues(sides[1]) : [];
  if (left === null || right === null) return null;
  const written = left.length + right.length;
  if (sides.length === 1 ? written !== 8 : written > 8) return null;
  const groups = [...left, ...Array(8 - written).fill(0), ...right];
  const bytes = [];
  for (const group of groups) bytes.push(group >> 8, group & 0xff);
  return bytes;
}

/** The 16 bytes of an IPv6 text, an embedded trailing dotted quad included, or null. */
function parseIPv6(text) {
  if (!text.includes('.')) return parseIPv6Hex(text);
  const colon = text.lastIndexOf(':');
  if (colon < 0) return null;
  const v4 = parseIPv4(text.slice(colon + 1));
  if (v4 === null) return null;
  const hi = ((v4[0] << 8) | v4[1]).toString(16);
  const lo = ((v4[2] << 8) | v4[3]).toString(16);
  return parseIPv6Hex(`${text.slice(0, colon + 1)}${hi}:${lo}`);
}

/** Go's net.ParseIP: the 16 bytes of `text`, or null. The first '.' or ':' picks the family, as Go's does. */
export function parseIP(text) {
  const dot = text.indexOf('.');
  const colon = text.indexOf(':');
  if (colon >= 0 && (dot < 0 || colon < dot)) return parseIPv6(text);
  if (dot >= 0) {
    const v4 = parseIPv4(text);
    return v4 === null ? null : [...V4_IN_V6, ...v4];
  }
  return null;
}

/** The 4 v4 bytes of a 16-byte address whose To4() is non-nil (v4-mapped), else null. */
function to4(bytes) {
  for (let i = 0; i < V4_IN_V6.length; i += 1) {
    if (bytes[i] !== V4_IN_V6[i]) return null;
  }
  return bytes.slice(12);
}

/** `bytes` with every bit at or after `ones` cleared. */
function masked(bytes, ones) {
  return bytes.map((byte, i) => {
    const kept = ones - i * 8;
    if (kept >= 8) return byte;
    if (kept <= 0) return 0;
    return byte & (0xff << (8 - kept));
  });
}

/** Go's net.ParseCIDR: {bytes, ones} of the masked network, or null. */
export function parseCIDR(text) {
  const slash = text.indexOf('/');
  if (slash < 0) return null;
  const ip = parseIP(text.slice(0, slash));
  const digits = text.slice(slash + 1);
  if (ip === null || !/^[0-9]+$/.test(digits)) return null;
  const significant = digits.replace(/^0+/, '');
  if (significant.length > 3) return null;
  const ones = significant === '' ? 0 : Number(significant);
  const v4 = to4(ip);
  if (v4 !== null) return ones <= 32 ? { bytes: masked(v4, ones), ones } : null;
  return ones <= 128 ? { bytes: masked(ip, ones), ones } : null;
}

/** Whether the first `ones` bits of two same-length byte arrays agree. */
function prefixAgrees(a, b, ones) {
  for (let i = 0; i < a.length; i += 1) {
    const kept = ones - i * 8;
    if (kept <= 0) return true;
    const mask = kept >= 8 ? 0xff : 0xff << (8 - kept);
    if ((a[i] & mask) !== (b[i] & mask)) return false;
  }
  return true;
}

/** Go's (*net.IPNet).Contains for a network from parseCIDR and an address from parseIP. */
export function containsIP(cidr, ip) {
  const candidate = to4(ip) ?? ip;
  return candidate.length === cidr.bytes.length && prefixAgrees(cidr.bytes, candidate, cidr.ones);
}

/** Whether the subnet (from parseCIDR) lies wholly inside the cidr (from parseCIDR). */
export function containsSubnet(cidr, subnet) {
  if (subnet.ones < cidr.ones) return false;
  const candidate = subnet.bytes.length === 4 ? subnet.bytes : to4(subnet.bytes) ?? subnet.bytes;
  return candidate.length === cidr.bytes.length && prefixAgrees(cidr.bytes, candidate, cidr.ones);
}
