# L083-cidr-matches

`net.cidr_contains_matches`.

OPA's `net.cidr_contains_matches(cidrs, addresses)` answers the set of `[cidr, address]` pairs where the
address is contained in the cidr. Either operand is a string, an array, a set or an object; a collection's
elements (an object's values) are strings or non-empty arrays whose first element is the string, a tuple
carrying anything after it. What a pair reports for a side is that side's key: the string itself for a string
operand, the index for an array, the element itself (string or whole tuple) for a set, and the key for an
object. Duplicate pairs are one set element, so the answer's order is the set's.

The first side's strings must be CIDRs: a bare address there is refused with Go's `net.ParseCIDR` error,
`invalid CIDR address: <s>`. The second side's strings are IP addresses or CIDRs; a CIDR there matches when
it lies wholly inside the first side's cidr (its prefix at least as long, its masked network address
contained). A bad element shape is OPA's `operand <pos>: element must be string or non-empty array`, an
`eval_builtin_error`; a bad address string is `invalid IP address: <s>`, or `invalid CIDR address: <s>` when
written with a `/`. Both operands are read whole, operand 1 first, before any matching, so a bad string
errors even when the other side is empty. An operand of another type is the catalogue's type error.

Containment is Go's `net.ParseIP` / `net.ParseCIDR` / `(*net.IPNet).Contains`, written out in
`src/builtins/cidr-matches/ip.js` because L082-cidr's parsers are not landed yet. Host bits in a cidr are
masked off (`1.1.1.77/24` is `1.1.1.0/24`). A v4 octet has no leading zero; an IPv6 group is hex of value at
most `0xffff`; `::` appears once; an embedded dotted quad is the last 32 bits; a zone is refused; a prefix
length is decimal digits. The length rules of `Contains` decide the families: an address with a non-nil
`To4()` — a dotted quad or `::ffff:a.b.c.d` in any spelling — is reduced to its 4 bytes first, so a v4
network contains `::ffff:1.1.1.1`, a 16-byte network (even `::/0`) contains no v4 or v4-mapped address, and
a v4-mapped cidr such as `::ffff:1.1.1.0/24` is read as the v4 network, its prefix at most 32
(`::ffff:1.1.1.0/120` is invalid).
