"""OpenAPI contract metadata must retain constraints without retaining example values."""

import hashlib
import json

from scanner.modules.APIDiscoveryModule import APIDiscoveryModule


def _hash_enum(value):
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8", "replace")
    return hashlib.sha256(encoded).hexdigest()


def test_openapi_contract_schema_keeps_validation_constraints_and_hashes_enum_values():
    module = object.__new__(APIDiscoveryModule)
    schema = {
        "type": "object",
        "required": ["recordId", "password"],
        "example": {"recordId": 7, "password": "must-not-be-retained"},
        "properties": {
            "recordId": {
                "type": "integer",
                "minimum": 3,
                "maximum": 99,
                "multipleOf": 3,
                "enum": [3, 6, 9],
            },
            "status": {
                "type": "string",
                "minLength": 3,
                "maxLength": 12,
                "pattern": "^[a-z]+$",
                "enum": ["active", "disabled"],
            },
            "password": {"type": "string", "example": "must-not-be-retained"},
        },
    }

    contract = module._contract_schema(schema, {})

    assert contract["type"] == "object"
    assert contract["required"] == ["recordId"]
    assert "example" not in contract
    assert contract["properties"]["recordId"]["minimum"] == 3
    assert contract["properties"]["recordId"]["multipleOf"] == 3
    assert contract["properties"]["recordId"]["enum_value_sha256"] == [
        _hash_enum(3), _hash_enum(6), _hash_enum(9)
    ]
    assert contract["properties"]["status"]["pattern"] == "^[a-z]+$"
    assert contract["properties"]["status"]["enum_value_sha256"] == [
        _hash_enum("active"), _hash_enum("disabled")
    ]
    serialized = repr(contract)
    assert "must-not-be-retained" not in serialized
    assert "password" not in serialized


def test_openapi_sample_builder_does_not_replay_example_default_or_enum_values():
    module = object.__new__(APIDiscoveryModule)
    schema = {
        "type": "object",
        "required": ["query"],
        "properties": {
            "query": {
                "type": "string",
                "example": "private-example-value",
                "default": "private-default-value",
                "enum": ["private-enum-value"],
                "minLength": 5,
                "maxLength": 24,
            }
        },
    }

    sample, inputs = module._build_json_schema_sample(schema, {})

    assert sample["query"].startswith("esscan-test")
    assert sample["query"] not in {
        "private-example-value",
        "private-default-value",
        "private-enum-value",
    }
    assert "private-example-value" not in repr(inputs)
    assert "private-default-value" not in repr(inputs)
    assert "private-enum-value" not in repr(inputs)
