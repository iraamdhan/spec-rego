// L083-cidr-matches: net.cidr_contains_matches. Its row is in DESIGN.md "Leaves".
//
// OPA's net.cidr_contains_matches(cidrs, addresses) answers the set of [cidr, address] pairs where
// the address is contained in the cidr. Either operand is a string, an array, a set or an object;
// a collection's elements (an object's values) are strings or non-empty arrays whose first element
// is the string (a tuple carrying anything after it). What a pair reports for a side is that side's
// key: the string itself for a string operand, the index for an array, the element itself (string
// or whole tuple) for a set, and the key for an object. Duplicate pairs are one set element.
//
// The first side's strings must be CIDRs (a bare address is refused: "invalid CIDR address: <s>",
// Go's net.ParseCIDR error). The second side's strings are IP addresses or CIDRs: a CIDR there
// matches when it lies wholly inside the first side's cidr. A bad element shape is OPA's
// "operand <pos>: element must be string or non-empty array"; a bad address string is
// "invalid IP address: <s>", or "invalid CIDR address: <s>" when it is written with a '/'.
// Both operands are read whole (operand 1 first) before any matching, so a bad string errors
// even when the other side is empty. Containment itself is Go's, in cidr-matches/ip.js: host bits
// in a cidr are masked off, and the v4/v6 length rules of (*net.IPNet).Contains apply.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { arrayOf, isArray, isObject, isSet, isString, setOf } from '../core/value.js';
import { containsIP, containsSubnet, parseCIDR, parseIP } from './cidr-matches/ip.js';

const NAME = 'net.cidr_contains_matches';

/** The string an element carries: itself, or a non-empty tuple's first element when that is a string. */
function elementString(pos, element) {
  if (isString(element)) return element;
  if (isArray(element) && element.length > 0 && isString(element[0])) return element[0];
  throw builtinError(NAME, `operand ${pos}: element must be string or non-empty array`);
}

/**
 * One operand as [{key, parsed}]: `parse` reads each element's string (throwing OPA's error for a
 * bad one) as the elements are walked, in array index, set, or object key order.
 */
function entriesOf(pos, value, parse) {
  operandOf(NAME, pos, value, 'string', 'array', 'object', 'set');
  if (isString(value)) return [{ key: value, parsed: parse(value) }];
  if (isArray(value)) {
    return value.map((element, i) => ({ key: num(i), parsed: parse(elementString(pos, element)) }));
  }
  if (isSet(value)) {
    return value.values().map((element) => ({ key: element, parsed: parse(elementString(pos, element)) }));
  }
  if (isObject(value)) {
    return value.entries().map(([key, element]) => ({ key, parsed: parse(elementString(pos, element)) }));
  }
  return [];
}

/** A first-side string: a CIDR, or OPA's refusal of Go's ParseCIDR error. */
function parseCidrSide(text) {
  const cidr = parseCIDR(text);
  if (cidr === null) throw builtinError(NAME, `invalid CIDR address: ${text}`);
  return cidr;
}

/** A second-side string: {ip} for a bare address, {subnet} for a CIDR, else OPA's refusal. */
function parseAddressSide(text) {
  const ip = parseIP(text);
  if (ip !== null) return { ip };
  const subnet = parseCIDR(text);
  if (subnet !== null) return { subnet };
  const kind = text.includes('/') ? 'CIDR' : 'IP';
  throw builtinError(NAME, `invalid ${kind} address: ${text}`);
}

function cidrContainsMatches([rawCidrs, rawAddresses]) {
  const cidrs = entriesOf(1, rawCidrs, parseCidrSide);
  const addresses = entriesOf(2, rawAddresses, parseAddressSide);
  const pairs = [];
  for (const cidr of cidrs) {
    for (const address of addresses) {
      const contained = address.parsed.ip !== undefined
        ? containsIP(cidr.parsed, address.parsed.ip)
        : containsSubnet(cidr.parsed, address.parsed.subnet);
      if (contained) pairs.push(arrayOf([cidr.key, address.key]));
    }
  }
  return setOf(pairs);
}

defineBuiltin(NAME, { fn: cidrContainsMatches });
