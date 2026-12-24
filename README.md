# Pipeline Trust Boundary Map

Founder: D. R. Dison (https://www.linkedin.com/in/d-r-dison)

Reads a machine learning pipeline definition and an environment file, lists the hops that cross a trust boundary, and flags long-lived keys and transfers without Transport Layer Security (TLS).

It is static: it reads files and never contacts anything named inside them. Version 0.1.0.

## Words used here

- **Step**: one link of a pipeline, such as "extract data" or "train model".
- **Zone**: a named place with one owner, such as one project at one cloud provider.
- **Hop**: one path along which data or a key passes.
- **Long-lived key**: a secret that stays valid until a person removes it.

## Commands

```
pipeline_trust_boundary_map map   --pipeline P --environment E
pipeline_trust_boundary_map check --pipeline P --environment E --policy Q [--as_of_date 2027-01-15]
pipeline_trust_boundary_map cost  --report R --prices S
```

All accept `--output_format json|text` and `--output LOCATION`.

| Exit code | Meaning |
|---|---|
| 0 | no flagged hop, or a cost report was produced |
| 1 | at least one flag |
| 2 | configuration or schema error, including an unsupported pipeline format |
| 3 | unreadable input or location |
| 4 | internal error |

## Try it

```
cargo build --release
target/release/pipeline_trust_boundary_map map --pipeline conformance/inputs/neutral_two_cloud.json --environment conformance/inputs/environment_two_cloud.json --output_format text
```

## Inputs

- **Pipeline**: the neutral step graph (JSON or YAML, see `schemas/neutral_step_graph.schema.json`) or a compiled Kubeflow Pipelines version two definition. Other formats are refused.
- **Environment**: zones, which step runs where, address prefixes, facts about keys, and transports (`schemas/environment_file.schema.json`). Use `amazon_web_services`, `microsoft_azure`, and `google_cloud` as provider names.
- **Policy**: forbidden zone pairs, ignored codes, extra encrypted schemes, and expiring waivers.
- **Prices**: your own price per gigabyte per zone pair. No price list is shipped.

## Flags

`unmapped_step`, `unmapped_location`, `plain_transport`, `undeclared_transport`, `long_lived_credential`, `literal_secret`, `forbidden_crossing`.

The tool fails closed: a crossing whose transport no file declares is flagged, and a key is presumed long-lived unless declared short-lived. `gs://` and `s3://` count as encrypted because vendor libraries use TLS unless switched off, which the tool cannot see.

## Limits

- Only declared references are seen. Keys injected at run time look absent.
- It is not a secret scanner. Secret values are not printed, but keep your own scanner.
- Any address in a script, even a documentation link in a comment, counts as an endpoint.
- The Kubeflow reader was written from the published protocol definitions and has not been run on output of the Kubeflow compiler.

## Cloud storage

The default build reads local files only. `cargo build --release --features cloud_storage` adds `gs://`, `s3://`, and `abfss://`, using each platform's standard credential search.

| Platform | Tested against |
|---|---|
| Local files | one Linux computer |
| Amazon Web Services | the emulator moto only (read and write) |
| Microsoft Azure | the emulator Azurite only, blob interface (read and write) |
| Google Cloud Platform | the emulator fake-gcs-server only (read); writing is untested |

No real cloud was used. When `STORAGE_EMULATOR_HOST` is set, the Google adapter sends no real credential and allows plain http; use it only for local tests.

## Tests

`cargo test` runs 18 tests and `EMULATOR_TESTS=1 cargo test --all-features` runs 22; all passed. See [docs](docs/) and [the paper](paper/pipeline_trust_boundary_map_paper_v1.txt).

License: Apache-2.0.
