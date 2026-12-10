# enc() byte spelling — EXTRACTED from the paper's pre-offload text
JSON; keys sorted by Unicode code point; no whitespace; non-ASCII as
\uXXXX with lowercase hex, code points above U+FFFF as JSON's
surrogate pair; within printable ASCII escape only " and \ (never /);
control characters always \u form, never \n-style shorthands; integers
decimal, no leading zeros, no plus sign, no negative zero; no floats
anywhere in signed objects or hash chains; array order is part of the
value and never sorted; the result is pure ASCII.
