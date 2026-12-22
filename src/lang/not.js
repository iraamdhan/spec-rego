// L021-not: Negation: `not expr`, undefined as true (DESIGN.md "Leaves"). The literal holds, once, exactly when
// the expression after `not` has no solution under the bindings around it: a false or undefined expression makes
// it hold, a true or defined one makes it fail, and nothing the expression would bind is bound outside it beyond
// what OPA evaluates first, outside the negation (the refs it takes out, core/negation-lift.js). In a module
// that imports the keyword (`future.keywords.not`, all of `future.keywords`, `rego.v2`) the whole expression is
// evaluated inside the negation instead, and a standalone `not { … }` or `not (…)` there is an explicit body or
// a group, which the logic-ops leaf reads; without that import the braces are a set, object or comprehension
// term and the parentheses a parenthesised term, negated as any other expression.
//
// The evaluation itself is core/negation.js, which stands in front of the core's reduced answer for a negated
// literal; importing it here registers that intercept before the member and logic-ops intercepts that load
// after this leaf, so theirs are asked first and this one's answer is what they fall through to. Registering
// the `Not` node is what tells the `with` leaves this leaf has landed, so a negated literal under `with` is
// evaluated through the same path instead of their fallback.

import '../core/negation.js';
import { evalLiteral, intercept } from '../core/eval.js';
import { defineNode, defineSyntax, syntaxOf } from '../core/registry.js';
import { ASSIGN, UNIFY } from '../core/syntax.js';
import { makeBuiltinRef, tryCommaIn } from '../parser/expr.js';

// The `not` literal: `token` is the `not` token, already consumed. A `{` or `(` behind it is handed to the
// logic table's `not` entry, which reads an explicit body or a group where the module enables one and a plain
// negated term where it does not. Anything else is one expression literal, a term then `=` or `:=` and a second
// term, negated.
function parseNot(p, token) {
  if (p.at('{') || p.at('(')) {
    const logicNot = syntaxOf('logic', 'not');
    if (logicNot !== undefined) return logicNot(p, null, token);
  }
  let term = tryCommaIn(p, p.parseTerm(0));
  if (p.at('=') || p.at(':=')) {
    const op = p.next();
    const right = p.parseTerm(0);
    const fnName = op.value === ':=' ? ASSIGN : UNIFY;
    term = {
      kind: 'Call', text: p.text(token), fn: makeBuiltinRef(fnName), args: [term, right], target: null, infix: op.value,
    };
  }
  return { kind: 'Expr', text: p.text(token), term, negated: true, with: [] };
}

defineSyntax('literal', 'not', parseNot);

// The envs under which the negated literal holds, as evalLiteral answers them through the intercept chain.
function evalNot(literal, env) {
  return evalLiteral(literal.negated ? literal : { ...literal, negated: true }, env);
}

defineNode('Not', evalNot);

// A negated literal that no later intercept claims (a member call, an `and`/`or` group) is answered by the
// negation evaluation registered above, which this passes through to.
intercept('literal', 'Not', (literal, env, next) => next());
