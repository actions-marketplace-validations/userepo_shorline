# CycloneDX 1.6 JSON schema

Unmodified copies from the [CycloneDX specification](https://github.com/CycloneDX/specification)
repository, `schema/` directory, tag `1.6.2`. They are published under the Apache License 2.0.

| File | What it is |
|---|---|
| `bom-1.6.schema.json` | The CycloneDX 1.6 document schema |
| `spdx.schema.json` | The SPDX license identifiers the document schema refers to |
| `jsf-0.82.schema.json` | The JSON Signature Format schema the document schema refers to |

`tests/schema.rs` validates the writer's documents against them. To update, replace all three
files from one tag and change the tag named above.
