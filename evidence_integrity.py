
"""
Forensic Science Toolkit
Module: Evidence Integrity and Metadata

Creates a SHA-256 record for original evidence files.
Does not modify the original evidence.
"""

import hashlib
import json
import uuid
import argparse

from pathlib import Path
from datetime import datetime, timezone


def calculate_sha256(file_path):
    """Calculate SHA-256 without changing the original file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_evidence_record(
    file_path,
    case_id,
    evidence_id,
    camera_type,
    camera_model,
    operator_id,
    latitude=None,
    longitude=None,
    gps_accuracy=None
):
    """Create a separate evidence metadata record."""

    original = Path(file_path)

    if not original.is_file():
        raise FileNotFoundError("Evidence file not found.")

    if (latitude is None) != (longitude is None):
        raise ValueError("Latitude and longitude must be provided together.")

    if latitude is not None:
        if not -90 <= latitude <= 90:
            raise ValueError("Invalid latitude.")
        if not -180 <= longitude <= 180:
            raise ValueError("Invalid longitude.")

    record = {
        "record_id": str(uuid.uuid4()),
        "case_id": case_id,
        "evidence_id": evidence_id,
        "original_filename": original.name,
        "file_size_bytes": original.stat().st_size,
        "camera_type": camera_type,
        "camera_model": camera_model,
        "operator_id": operator_id,
        "ingestion_time_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "gps": {
            "latitude": latitude,
            "longitude": longitude,
            "accuracy_metres": gps_accuracy
        },
        "hash_algorithm": "SHA-256",
        "original_file_hash": calculate_sha256(original),
        "original_file_modified": False
    }

    output_dir = Path("manifests")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / f"{evidence_id}.json"

    if output_file.exists():
        raise FileExistsError("Evidence record already exists.")

    with open(output_file, "x", encoding="utf-8") as file:
        json.dump(record, file, indent=4)

    print("\nEvidence integrity record created.")
    print("Evidence ID:", evidence_id)
    print("SHA-256:", record["original_file_hash"])
    print("Manifest:", output_file)


def verify_evidence(file_path, manifest_path):
    """Compare current file hash with recorded hash."""

    with open(manifest_path, "r", encoding="utf-8") as file:
        record = json.load(file)

    current_hash = calculate_sha256(file_path)
    original_hash = record["original_file_hash"]

    if current_hash == original_hash:
        print("INTEGRITY CHECK: HASH MATCH")
        return True

    print("INTEGRITY CHECK: HASH MISMATCH")
    return False


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Forensic Evidence Integrity Tool"
    )

    parser.add_argument("file", help="Original evidence file")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--evidence-id", required=True)
    parser.add_argument("--camera-type", required=True)
    parser.add_argument("--camera-model", required=True)
    parser.add_argument("--operator-id", required=True)
    parser.add_argument("--latitude", type=float)
    parser.add_argument("--longitude", type=float)
    parser.add_argument("--gps-accuracy", type=float)

    args = parser.parse_args()

    create_evidence_record(
        args.file,
        args.case_id,
        args.evidence_id,
        args.camera_type,
        args.camera_model,
        args.operator_id,
        args.latitude,
        args.longitude,
        args.gps_accuracy
    )
