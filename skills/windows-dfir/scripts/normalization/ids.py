import uuid

NAMESPACE = uuid.UUID("5fe4aa76-b521-5c67-91ee-bc8f01a3e54d")


def source_record_id(source_sha256: str, relative_path: str, locator: dict) -> str:
    from .util import canonical_json
    return str(uuid.uuid5(NAMESPACE, f"source|{source_sha256}|{relative_path}|{canonical_json(locator)}"))


def record_id(source_id: str, record_type: str, subtype: str, subrecord_key: str = "", schema_major: str = "2") -> str:
    return str(uuid.uuid5(NAMESPACE, f"record|{source_id}|{record_type}|{subtype}|{subrecord_key}|{schema_major}"))
