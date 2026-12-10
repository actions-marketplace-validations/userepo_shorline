# SARIF 2.1.0 JSON schema

`sarif-schema-2.1.0.json` is an unmodified copy of the schema OASIS publishes with SARIF 2.1.0,
Errata 01:

<https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json>

It is copyright OASIS Open. The notices of the specification it belongs to give the terms for
copying it.

`tests/sarif_schema.rs` validates the SARIF file `shorline scan --sarif` writes against it. To
update, replace the file from a later errata and change the address above.
