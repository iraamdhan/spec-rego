// L083-cidr-matches: net.cidr_contains_matches (DESIGN.md "Leaves").
// Expected outcomes are OPA v1.23.0's, with Go's net.ParseIP / ParseCIDR / IPNet.Contains under them.
// The result is a set of pairs, so it reads back as a sorted array; [] below is the empty set.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const rows = (arg) => JSON.parse(rego(arg)).map((row) => row.bindings ?? {});
const m = (cidrs, addresses, extra = {}) => rows({
  modules: [`package t\np := net.cidr_contains_matches(${cidrs}, ${addresses})`],
  query: 'data.t.p = x',
  ...extra,
});
const fails = (cidrs, addresses, code, contains, extra = {}) => {
  assert.throws(
    () => m(cidrs, addresses, { strict: true, ...extra }),
    (err) => err.code === code && err.message.includes(contains),
    `${cidrs} / ${addresses} should fail with ${code} containing ${contains}`,
  );
};
const builtinFails = (cidrs, addresses, contains, extra) =>
  fails(cidrs, addresses, 'eval_builtin_error', contains, extra);

test('string against string reports the strings, or the empty set', () => {
  assert.deepEqual(m('"1.1.1.0/24"', '"1.1.1.1"'), [{ x: [['1.1.1.0/24', '1.1.1.1']] }]);
  assert.deepEqual(m('"1.1.1.0/24"', '"1.1.2.1"'), [{ x: [] }]);
  // Host bits in the cidr are masked off; network and broadcast addresses are inside.
  assert.deepEqual(m('"1.1.1.77/24"', '"1.1.1.0"'), [{ x: [['1.1.1.77/24', '1.1.1.0']] }]);
  assert.deepEqual(m('"1.1.1.77/24"', '"1.1.1.255"'), [{ x: [['1.1.1.77/24', '1.1.1.255']] }]);
  assert.deepEqual(m('"0.0.0.0/0"', '"203.0.113.9"'), [{ x: [['0.0.0.0/0', '203.0.113.9']] }]);
  assert.deepEqual(m('"1.1.1.1/32"', '"1.1.1.1"'), [{ x: [['1.1.1.1/32', '1.1.1.1']] }]);
  assert.deepEqual(m('"1.1.1.1/32"', '"1.1.1.2"'), [{ x: [] }]);
  // Go's dtoi reads a prefix length with leading zeros.
  assert.deepEqual(m('"1.1.1.0/024"', '"1.1.1.1"'), [{ x: [['1.1.1.0/024', '1.1.1.1']] }]);
});

test('arrays report indexes, mixed with a string on either side', () => {
  assert.deepEqual(
    m('["1.1.2.0/24", "1.1.1.0/24"]', '["1.1.1.1", "1.1.2.1", "8.8.8.8"]'),
    [{ x: [[0, 1], [1, 0]] }],
  );
  assert.deepEqual(m('["10.0.0.0/8", "192.168.0.0/16"]', '"10.1.2.3"'), [{ x: [[0, '10.1.2.3']] }]);
  assert.deepEqual(m('"10.0.0.0/8"', '["10.1.2.3", "192.168.1.1"]'), [{ x: [['10.0.0.0/8', 0]] }]);
  // Duplicates in an array are distinct entries, told apart by index.
  assert.deepEqual(
    m('["10.0.0.0/8", "10.0.0.0/8"]', '["10.1.2.3", "10.1.2.3"]'),
    [{ x: [[0, 0], [0, 1], [1, 0], [1, 1]] }],
  );
});

test('tuples carry their string first, in arrays, sets and objects', () => {
  assert.deepEqual(
    m('[["1.1.2.0/24", 1], "1.1.1.0/24"]', '[["1.1.1.1", "a"], ["1.1.2.1", "b"]]'),
    [{ x: [[0, 1], [1, 0]] }],
  );
  assert.deepEqual(
    m('{"1.1.1.0/24", "1.1.2.0/24"}', '{"1.1.1.1", "1.1.2.1"}'),
    [{ x: [['1.1.1.0/24', '1.1.1.1'], ['1.1.2.0/24', '1.1.2.1']] }],
  );
  // A set reports the whole element, tuple and all.
  assert.deepEqual(
    m('{["1.1.1.0/24", "bar"]}', '{["1.1.1.1", "baz"], ["9.9.9.9", "qux"]}'),
    [{ x: [[['1.1.1.0/24', 'bar'], ['1.1.1.1', 'baz']]] }],
  );
  // An object reports its keys; its values may be tuples.
  assert.deepEqual(
    m('{"k1": "1.1.1.1/24", "k2": ["1.1.1.2/24", 1], "k3": "9.0.0.0/8"}', '"1.1.1.128"'),
    [{ x: [['k1', '1.1.1.128'], ['k2', '1.1.1.128']] }],
  );
  assert.deepEqual(
    m('{"net": "10.0.0.0/8"}', '{"host": "10.1.2.3", "away": "192.168.1.1"}'),
    [{ x: [['net', 'host']] }],
  );
  assert.deepEqual(m('{"net": "10.0.0.0/8"}', '["10.1.2.3"]'), [{ x: [['net', 0]] }]);
});

test('empty collections match nothing, but the other side is still read', () => {
  assert.deepEqual(m('[]', '["1.1.1.1"]'), [{ x: [] }]);
  assert.deepEqual(m('["1.1.1.0/24"]', '[]'), [{ x: [] }]);
  assert.deepEqual(m('{}', '"1.1.1.1"'), [{ x: [] }]);
  assert.deepEqual(m('set()', 'set()'), [{ x: [] }]);
  builtinFails('[]', '["not-an-ip"]', 'invalid IP address: not-an-ip');
  builtinFails('["not-a-cidr"]', '[]', 'invalid CIDR address: not-a-cidr');
});

test('a CIDR on the address side matches only when wholly contained', () => {
  assert.deepEqual(m('"10.0.0.0/8"', '"10.1.0.0/24"'), [{ x: [['10.0.0.0/8', '10.1.0.0/24']] }]);
  assert.deepEqual(m('"10.0.0.0/8"', '"10.0.0.0/8"'), [{ x: [['10.0.0.0/8', '10.0.0.0/8']] }]);
  assert.deepEqual(m('"172.17.0.0/24"', '"172.17.0.0/16"'), [{ x: [] }]);
  assert.deepEqual(m('"10.0.0.0/8"', '"192.168.1.0/24"'), [{ x: [] }]);
  // Host bits on the address side are masked before the check.
  assert.deepEqual(m('"10.1.2.0/24"', '"10.1.2.3/25"'), [{ x: [['10.1.2.0/24', '10.1.2.3/25']] }]);
  assert.deepEqual(m('["2001:db8::/32"]', '["2001:db8:1::/48", "2001:db9::/48"]'), [{ x: [[0, 0]] }]);
});

test('IPv6 containment, compression and embedded v4', () => {
  assert.deepEqual(m('"::1/128"', '"::1"'), [{ x: [['::1/128', '::1']] }]);
  assert.deepEqual(m('"2001:db8::/32"', '"2001:db8:ffff::1"'), [{ x: [['2001:db8::/32', '2001:db8:ffff::1']] }]);
  assert.deepEqual(m('"2001:db8::/32"', '"2001:db9::1"'), [{ x: [] }]);
  assert.deepEqual(m('"::/0"', '"2001:db8::1"'), [{ x: [['::/0', '2001:db8::1']] }]);
  assert.deepEqual(m('"1:2:3:4:5:6:7:0/112"', '"1:2:3:4:5:6:7:8"'), [{ x: [['1:2:3:4:5:6:7:0/112', '1:2:3:4:5:6:7:8']] }]);
  // An embedded dotted quad that is not v4-mapped is plain IPv6.
  assert.deepEqual(m('"::/96"', '"::1.1.1.1"'), [{ x: [['::/96', '::1.1.1.1']] }]);
  assert.deepEqual(m('"64:ff9b::/96"', '"64:ff9b::1.1.1.1"'), [{ x: [['64:ff9b::/96', '64:ff9b::1.1.1.1']] }]);
  // Leading zeros in a group are free (Go's xtoi reads the value).
  assert.deepEqual(m('"0001::/16"', '"1::1"'), [{ x: [['0001::/16', '1::1']] }]);
});

test('v4-mapped addresses follow Go Contains length rules', () => {
  // A v4 network contains the v4-mapped spelling of an address inside it.
  assert.deepEqual(m('"1.1.1.0/24"', '"::ffff:1.1.1.1"'), [{ x: [['1.1.1.0/24', '::ffff:1.1.1.1']] }]);
  assert.deepEqual(m('"1.1.1.0/24"', '"::ffff:101:101"'), [{ x: [['1.1.1.0/24', '::ffff:101:101']] }]);
  assert.deepEqual(m('"1.1.1.0/24"', '"::ffff:1.1.2.1"'), [{ x: [] }]);
  // A 16-byte network contains no v4 or v4-mapped address, not even ::/0.
  assert.deepEqual(m('"::/0"', '"1.1.1.1"'), [{ x: [] }]);
  assert.deepEqual(m('"::/0"', '"::ffff:1.1.1.1"'), [{ x: [] }]);
  assert.deepEqual(m('"::/96"', '"::ffff:1.1.1.1"'), [{ x: [] }]);
  assert.deepEqual(m('"0.0.0.0/0"', '"::1"'), [{ x: [] }]);
  assert.deepEqual(m('"::/0"', '"1.2.3.0/24"'), [{ x: [] }]);
  // A v4-mapped cidr is read as the v4 network (prefix at most 32).
  assert.deepEqual(m('"::ffff:1.1.1.0/24"', '"1.1.1.5"'), [{ x: [['::ffff:1.1.1.0/24', '1.1.1.5']] }]);
  assert.deepEqual(m('"1.1.1.0/24"', '"::ffff:1.1.1.128/25"'), [{ x: [['1.1.1.0/24', '::ffff:1.1.1.128/25']] }]);
  builtinFails('"::ffff:1.1.1.0/120"', '"1.1.1.5"', 'invalid CIDR address: ::ffff:1.1.1.0/120');
});

test('bad cidr and address strings are builtin errors in Go words', () => {
  builtinFails('"10.1.2.3"', '["10.1.2.3"]', 'invalid CIDR address: 10.1.2.3');
  builtinFails('"::1"', '"::1"', 'invalid CIDR address: ::1');
  builtinFails('"01.1.1.0/24"', '"1.1.1.1"', 'invalid CIDR address: 01.1.1.0/24');
  builtinFails('"256.1.1.0/24"', '"1.1.1.1"', 'invalid CIDR address: 256.1.1.0/24');
  builtinFails('"1.1.1.0/33"', '"1.1.1.1"', 'invalid CIDR address: 1.1.1.0/33');
  builtinFails('"1.1.1.0/-1"', '"1.1.1.1"', 'invalid CIDR address: 1.1.1.0/-1');
  builtinFails('"::/129"', '"::1"', 'invalid CIDR address: ::/129');
  builtinFails('"1.1.1.0/24"', '"01.1.1.1"', 'invalid IP address: 01.1.1.1');
  builtinFails('"1.1.1.0/24"', '"1.1.1"', 'invalid IP address: 1.1.1');
  builtinFails('"1.1.1.0/24"', '"1.1.1.1.1"', 'invalid IP address: 1.1.1.1.1');
  builtinFails('"1.1.1.0/24"', '"foo"', 'invalid IP address: foo');
  builtinFails('"1.1.1.0/24"', '""', 'invalid IP address: ');
  builtinFails('"1.1.1.0/24"', '"1.1.1.0/33"', 'invalid CIDR address: 1.1.1.0/33');
  builtinFails('"::/0"', '"fe80::1%eth0"', 'invalid IP address: fe80::1%eth0');
  builtinFails('"::/0"', '"1::2::3"', 'invalid IP address: 1::2::3');
  builtinFails('"::/0"', '"12345::"', 'invalid IP address: 12345::');
  builtinFails('"::/0"', '"1:2:3:4:5:6:7"', 'invalid IP address: 1:2:3:4:5:6:7');
  builtinFails('"::/0"', '"::ffff:01.1.1.1"', 'invalid IP address: ::ffff:01.1.1.1');
  // Without strict builtin errors, a bad string leaves the call undefined.
  assert.deepEqual(m('"not-a-cidr"', '"1.1.1.1"'), []);
});

test('bad element shapes are OPA element errors, naming the operand', () => {
  const element = 'element must be string or non-empty array';
  builtinFails('["1.1.1.0/24"]', '["1.1.1.1", data.a]', `operand 2: ${element}`, { data: '{"a":1}' });
  builtinFails('[data.a]', '"1.1.1.1"', `operand 1: ${element}`, { data: '{"a":1}' });
  builtinFails('["1.1.1.0/24"]', '[[]]', `operand 2: ${element}`);
  builtinFails('["1.1.1.0/24"]', '[[1, "x"]]', `operand 2: ${element}`);
  builtinFails('{["1.1.1.0/24", "bar"]}', '{[], ["1.1.1.1", "qux"]}', `operand 2: ${element}`);
  builtinFails('{"k": data.a}', '"1.1.1.1"', `operand 1: ${element}`, { data: '{"a":true}' });
  builtinFails('{"k": []}', '"1.1.1.1"', `operand 1: ${element}`);
});

test('a non-collection operand is a type error', () => {
  fails('data.a', '"1.1.1.1"', 'eval_type_error',
    'operand 1 must be one of {string, array, object, set} but got number', { data: '{"a":1}' });
  fails('"1.1.1.0/24"', 'data.a', 'eval_type_error',
    'operand 2 must be one of {string, array, object, set} but got boolean', { data: '{"a":true}' });
  fails('data.a', 'data.b', 'eval_type_error', 'operand 1', { data: '{"a":null,"b":null}' });
});
