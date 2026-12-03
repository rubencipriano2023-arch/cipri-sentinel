import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "verify_release.py"
SPEC = importlib.util.spec_from_file_location("sentinel_verify_release", SCRIPT)
assert SPEC and SPEC.loader
verify_release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_release)


def make_project(root: Path) -> None:
    (root / "VERSION").write_text("1.0.0\n", encoding="utf-8")
    (root / "frontend").mkdir()
    (root / "frontend" / "package.json").write_text('{"version":"1.0.0"}', encoding="utf-8")
    (root / "backend" / "app").mkdir(parents=True)
    (root / "backend" / "app" / "main.py").write_text('app = FastAPI(version="1.0.0")\n', encoding="utf-8")
    (root / "README.md").write_text("sample release file\n", encoding="utf-8")
    (root / ".env.example").write_text("KEY=placeholder\n", encoding="utf-8")
    (root / ".env").write_text("KEY=secret-do-not-package\n", encoding="utf-8")


def test_release_file_filter_keeps_examples_and_excludes_secrets():
    assert verify_release.is_release_file(Path(".env.example"))
    assert not verify_release.is_release_file(Path(".env"))
    assert not verify_release.is_release_file(Path(".local-admin-credentials.txt"))
    assert not verify_release.is_release_file(Path("backend/__pycache__/module.pyc"))
    assert not verify_release.is_release_file(Path("ml-engine/artifacts/demo/metrics.json"))
    assert not verify_release.is_release_file(Path("secrets/private.pem"))


def test_manifest_round_trip_and_integrity_detection(tmp_path):
    make_project(tmp_path)
    manifest = verify_release.build_manifest(tmp_path)
    (tmp_path / verify_release.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")

    valid, errors = verify_release.verify_manifest(tmp_path)
    assert valid, errors

    (tmp_path / "README.md").write_text("tampered\n", encoding="utf-8")
    valid, errors = verify_release.verify_manifest(tmp_path)
    assert not valid
    assert any("SHA-256 mismatch: README.md" in error for error in errors)


def test_manifest_detects_unlisted_release_file(tmp_path):
    make_project(tmp_path)
    manifest = verify_release.build_manifest(tmp_path)
    (tmp_path / verify_release.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "new-file.txt").write_text("not in manifest\n", encoding="utf-8")

    valid, errors = verify_release.verify_manifest(tmp_path)
    assert not valid
    assert any("Unmanifested release file: new-file.txt" in error for error in errors)
