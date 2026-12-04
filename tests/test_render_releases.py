from pathlib import Path

from omada_release_watch import bundle
from omada_release_watch.bundle import LoadResult, Outcome
from scripts import render_releases
from scripts.render_releases import link, main, render

SHA_A = "a" * 64


def entry(version, filename, platform="linux", sha256=SHA_A, **extra):
    record = {
        "version": version,
        "platform": platform,
        "package": "deb",
        "archive": "none",
        "kind": "stable",
        "filename": filename,
        "download_url": f"https://example.invalid/{filename}",
        "sha256": sha256,
        "sha256_recorded_at": "2026-11-01T10:00:00Z",
    }
    record.update(extra)
    return record


def catalog(*records):
    return {
        "schema": 1,
        "updated": "2026-12-03T15:25:39Z",
        "entries": {f"fp{i}": record for i, record in enumerate(records)},
    }


def test_versions_newest_first_with_one_section_each():
    page = render(catalog(entry("5.15.24.18", "old.deb"), entry("6.4.0.41", "new.deb"),
                          entry("6.4.0.41", "new.zip", platform="windows")))
    assert page.index("## 6.4.0.41") < page.index("## 5.15.24.18")
    assert page.count("## 6.4.0.41") == 1
    assert "3 artifacts across 2 versions, 3 with a recorded SHA256." in page
    assert "Catalog signed: 2026-12-03T15:25:39Z" in page


def test_row_carries_hash_link_and_recorded_date():
    page = render(catalog(entry("6.4.0.41", "new.deb")))
    assert f"| stable | linux | deb | none | [new.deb](https://example.invalid/new.deb) | `{SHA_A}` | 2026-11-01 |" in page


def test_missing_hash_says_so():
    page = render(catalog(entry("6.4.0.41", "new.deb", sha256=None, sha256_recorded_at=None)))
    assert "| not recorded |" in page
    assert "0 with a recorded SHA256" in page


def test_output_ignores_catalog_order():
    a, b = entry("6.4.0.41", "a.deb"), entry("6.4.0.41", "b.deb")
    assert render(catalog(a, b)) == render(catalog(b, a))


def test_link_encodes_characters_that_would_end_it():
    rendered = link("x (1).tar.gz", "https://example.invalid/x (1).tar.gz")
    assert rendered == "[x (1).tar.gz](https://example.invalid/x%20%281%29.tar.gz)"


def test_link_drops_non_https_urls():
    assert link("x", "javascript:alert(1)") == "x"
    assert link("x", None) == "x"


def test_catalog_text_cannot_break_the_table():
    page = render(catalog(entry("6.4.0.41", "a|b<i>.deb", kind="stable\n| injected")))
    assert "a\\|b&lt;i&gt;.deb" in page
    assert "\n| injected" not in page


def test_main_writes_page_from_verified_catalog(monkeypatch, tmp_path: Path):
    data = catalog(entry("6.4.0.41", "new.deb"))
    monkeypatch.setattr(bundle, "load", lambda path: LoadResult(Outcome.VERIFIED, data=data))
    out = tmp_path / "releases.md"
    assert main(["--catalog", "unused", "--output", str(out)]) == 0
    assert out.read_text() == render(data)


def test_main_refuses_unverified_catalog(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.setattr(
        render_releases.bundle, "load",
        lambda path: LoadResult(Outcome.ALTERED, data=catalog(), detail="digest mismatch"),
    )
    out = tmp_path / "releases.md"
    assert main(["--catalog", "unused", "--output", str(out)]) == 1
    assert not out.exists()
    assert "altered" in capsys.readouterr().err
