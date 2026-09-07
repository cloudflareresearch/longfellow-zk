# mdoc Parser Changes

This fork adds resource limits and malformed-input checks to the existing mdoc
CBOR parser.

## Limits

- `MAX_CREDENTIAL_BYTES` rejects credentials larger than 8 KiB before decoding.
- `MAX_CBOR_DEPTH` stops recursive parsing after 32 nested arrays, maps, or tags.

The mdoc runtime maps the credential-size error to
`MdocProverErrorCode::InvalidInput`.
The 8 KiB limit may need adjustment for applications using larger credentials.

## Malformed Input

Array and map lengths are checked before their contents are parsed, including
values that are too large to be processed safely.
Indefinite-length CBOR was already rejected upstream; this fork just gives it a
specific error message.

Tests cover both limits, array and map lengths that exceed the remaining input,
overflow, and rejection of deep nesting on a constrained stack. Additional
tests cover existing upstream behavior such as schema validation and tagged
COSE messages.
