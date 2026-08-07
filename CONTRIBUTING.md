# Contributing

20VeX is currently a proposed draft. Issues and pull requests should focus on interoperable semantics rather than a particular product's database or user interface.

Every normative change should include:

1. proposed specification language;
2. at least one conforming example;
3. validator coverage;
4. CycloneDX compatibility analysis;
5. FedRAMP VER mapping impact; and
6. backward-compatibility impact.

Normative keywords must follow RFC 2119 and RFC 8174. Property additions should explain why standard CycloneDX fields are insufficient.

Before submitting a change, run:

```console
python3 scripts/validate.py --cyclonedx-schema /tmp/bom-1.7.schema.json examples/*.json
```
