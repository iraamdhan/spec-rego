// L021-not: negation `not expr`, undefined as true (DESIGN.md "Leaves").
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const rows = (arg) => JSON.parse(rego(arg)).map((row) => row.bindings ?? {});
const p = (body, extra = {}) => rows({
  modules: [`package t\np if { ${body} }`],
  query: 'data.t.p = x',
  ...extra,
});

test('false and undefined hold, true and defined fail', () => {
  assert.deepEqual(p('not false'), [{ x: true }]);
  assert.deepEqual(p('not true'), []);
  assert.deepEqual(p('not input.a'), [{ x: true }]);
  assert.deepEqual(p('not input.a', { input: '{"a":false}' }), [{ x: true }]);
  assert.deepEqual(p('not input.a', { input: '{"a":true}' }), []);
  assert.deepEqual(p('not true = false'), [{ x: true }]);
  assert.deepEqual(p('not true = true'), []);
});

test('a negated call holds when the call is false or undefined', () => {
  assert.deepEqual(p('not 1 in [2]'), [{ x: true }]);
  assert.deepEqual(p('not 1 in [1]'), []);
  // OPA takes `1 / 0` out of the negation and evaluates it first; undefined there, the literal is undefined.
  assert.deepEqual(p('not 1 / 0 == 1'), []);
});

test('bindings around the negation are seen, and nothing escapes it', () => {
  const modules = ['package t\np := y if { y := "v0"; not data.t.q[y] }\nq contains x if { data.b[x] = v }'];
  assert.deepEqual(rows({ modules, query: 'data.t.p = x', data: '{"b":{"v1":"hello"}}' }), [{ x: 'v0' }]);
  const hit = ['package t\np := y if { y := "v1"; not data.t.q[y] }\nq contains x if { data.b[x] = v }'];
  assert.deepEqual(rows({ modules: hit, query: 'data.t.p = x', data: '{"b":{"v1":"hello"}}' }), []);
});

test('explicit body and group under the keyword import', () => {
  const modules = ['package t\nimport future.keywords\np if { not { input.a; input.b } }\nq if { not { input.a and input.b } }\nr if { not (input.a or input.b) }'];
  assert.deepEqual(rows({ modules, query: 'data.t = x', input: '{"a":true}' }), [{ x: { p: true, q: true } }]);
  assert.deepEqual(rows({ modules, query: 'data.t = x', input: '{"a":true,"b":true}' }), [{ x: {} }]);
});

test('without the keyword import, braces and parentheses are terms', () => {
  assert.deepEqual(p('not {1, 2}'), []);
  assert.deepEqual(p('not (input.a)'), [{ x: true }]);
  assert.deepEqual(p('not (input.a)', { input: '{"a":true}' }), []);
});

test('negation under with', () => {
  assert.deepEqual(p('not input.a with input as {"a":true}'), []);
  assert.deepEqual(p('not input.a with input as {}', { input: '{"a":true}' }), [{ x: true }]);
});
