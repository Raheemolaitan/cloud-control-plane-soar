from scripts.run_localstack_validation import _json_safe


def test_json_safe_redacts_access_key_map_keys_ids_and_secrets():
    source = {
        "access_keys": {
            "LKIAAAAAAAAAAAAAAAA1": "Inactive",
            "LKIAAAAAAAAAAAAAAAA2": "Active",
        },
        "AccessKeyId": "LKIAAAAAAAAAAAAAAAA1",
        "SecretAccessKey": "localstack-only-secret",
    }

    result = _json_safe(source)

    assert result["access_keys"] == {
        "ACCESS_KEY_1": "Inactive",
        "ACCESS_KEY_2": "Active",
    }
    assert result["AccessKeyId"] == "<redacted>"
    assert result["SecretAccessKey"] == "<redacted>"
    assert "LKIAAAAAAAAAAAAAAAA1" not in repr(result)
    assert "localstack-only-secret" not in repr(result)
