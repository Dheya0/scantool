"""At-rest encryption contracts for persisted scan reports and evidence."""
from cryptography.fernet import Fernet
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, select

from scanner.crypto_fields import EncryptedText


def _table():
    engine = create_engine("sqlite:///:memory:")
    metadata = MetaData()
    table = Table(
        "evidence_store",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("value", EncryptedText(), nullable=True),
    )
    metadata.create_all(engine)
    return engine, table


def test_encrypted_text_is_ciphertext_in_storage_and_plaintext_through_sqlalchemy(monkeypatch):
    monkeypatch.setenv(
        "SCANNER_EVIDENCE_ENCRYPTION_KEY",
        Fernet.generate_key().decode("ascii"),
    )
    engine, table = _table()
    secret = '{"payload_sent":"private-probe","response_excerpt":"private-response"}'

    with engine.begin() as connection:
        connection.execute(table.insert().values(id=1, value=secret))
        stored = connection.exec_driver_sql(
            "SELECT value FROM evidence_store WHERE id = 1"
        ).scalar_one()
        restored = connection.execute(
            select(table.c.value).where(table.c.id == 1)
        ).scalar_one()

    assert stored.startswith("enc:v1:")
    assert secret not in stored
    assert "private-probe" not in stored
    assert restored == secret


def test_legacy_plaintext_rows_remain_readable_and_are_encrypted_on_next_write(monkeypatch):
    monkeypatch.setenv(
        "SCANNER_EVIDENCE_ENCRYPTION_KEY",
        Fernet.generate_key().decode("ascii"),
    )
    engine, table = _table()

    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO evidence_store (id, value) VALUES (1, 'legacy-report-json')"
        )
        legacy = connection.execute(
            select(table.c.value).where(table.c.id == 1)
        ).scalar_one()
        connection.execute(
            table.update().where(table.c.id == 1).values(value=legacy + "-updated")
        )
        stored = connection.exec_driver_sql(
            "SELECT value FROM evidence_store WHERE id = 1"
        ).scalar_one()
        restored = connection.execute(
            select(table.c.value).where(table.c.id == 1)
        ).scalar_one()

    assert legacy == "legacy-report-json"
    assert stored.startswith("enc:v1:")
    assert "legacy-report-json" not in stored
    assert restored == "legacy-report-json-updated"


def test_evidence_key_ring_supports_rotation_without_losing_old_records(monkeypatch):
    old_key = Fernet.generate_key()
    new_key = Fernet.generate_key()
    monkeypatch.setenv("SCANNER_EVIDENCE_ENCRYPTION_KEYS", old_key.decode("ascii"))
    monkeypatch.delenv("SCANNER_EVIDENCE_ENCRYPTION_KEY", raising=False)
    engine, table = _table()

    with engine.begin() as connection:
        connection.execute(table.insert().values(id=1, value="old-key-record"))

    monkeypatch.setenv(
        "SCANNER_EVIDENCE_ENCRYPTION_KEYS",
        new_key.decode("ascii") + ";" + old_key.decode("ascii"),
    )
    with engine.begin() as connection:
        old_value = connection.execute(
            select(table.c.value).where(table.c.id == 1)
        ).scalar_one()
        connection.execute(table.insert().values(id=2, value="new-key-record"))
        stored_new = connection.exec_driver_sql(
            "SELECT value FROM evidence_store WHERE id = 2"
        ).scalar_one()

    assert old_value == "old-key-record"
    assert stored_new.startswith("enc:v1:")
    assert Fernet(new_key).decrypt(stored_new[len("enc:v1:"):].encode("ascii")).decode() == "new-key-record"
