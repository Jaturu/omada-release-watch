from pathlib import Path

from omada_release_watch import bundle
from omada_release_watch.bundle import LoadResult, Outcome
from scripts.render_releases import SUMS_URL, link, main, render, render_sums

SHA_A = "a" * 64
SHA_B = "b" * 64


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


def test_one_table_newest_version_first():
    page = render(catalog(entry("5.15.24.18", "old.deb"), entry("6.4.0.41", "new.deb")))
    assert page.count("| File | SHA256 | Recorded |") == 1
    assert page.index("new.deb") < page.index("old.deb")
    assert "2 artifacts, 2 with a recorded SHA256." in page
    assert "Catalog signed: 2026-12-03T15:25:39Z" in page
    assert f"[shasums.txt]({SUMS_URL})" in page


def test_row_carries_link_hash_and_recorded_date():
    page = render(catalog(entry("6.4.0.41", "new.deb")))
    assert f"| [new.deb](https://example.invalid/new.deb) | `{SHA_A}` | 2026-11-01 |" in page


def test_missing_hash_says_so():
    page = render(catalog(entry("6.4.0.41", "new.deb", sha256=None, sha256_recorded_at=None)))
    assert "| not recorded |" in page
    assert "0 with a recorded SHA256" in page


def test_output_ignores_catalog_order():
    a, b = entry("6.4.0.41", "a.deb"), entry("6.4.0.41", "b.deb")
    assert render(catalog(a, b)) == render(catalog(b, a))
    assert render_sums(catalog(a, b)) == render_sums(catalog(b, a))


def test_sums_use_the_format_sha256sum_reads():
    sums = render_sums(catalog(entry("5.15.24.18", "old (1).deb", sha256=SHA_B),
                               entry("6.4.0.41", "new.deb")))
    assert sums == f"{SHA_A}  new.deb\n{SHA_B}  old (1).deb\n"


def test_sums_skip_unhashed_and_unsafe_names():
    sums = render_sums(catalog(entry("6.4.0.41", "none.deb", sha256=None),
                               entry("6.4.0.41", "a\nb.deb"),
                               entry("6.4.0.41", "../x.deb"),
                               entry("6.4.0.41", "ok.deb")))
    assert sums == f"{SHA_A}  ok.deb\n"


def test_link_encodes_characters_that_would_end_it():
    rendered = link("x (1).tar.gz", "https://example.invalid/x (1).tar.gz")
    assert rendered == "[x (1).tar.gz](https://example.invalid/x%20%281%29.tar.gz)"


def test_link_drops_non_https_urls():
    assert link("x", "javascript:alert(1)") == "x"
    assert link("x", None) == "x"


def test_catalog_text_cannot_break_the_table():
    page = render(catalog(entry("6.4.0.41", "a|b<i>.deb\n| injected")))
    assert "a\\|b&lt;i&gt;.deb" in page
    assert "\n| injected" not in page


def test_main_writes_both_files_from_verified_catalog(monkeypatch, tmp_path: Path):
    data = catalog(entry("6.4.0.41", "new.deb"))
    monkeypatch.setattr(bundle, "load", lambda path: LoadResult(Outcome.VERIFIED, data=data))
    page, sums = tmp_path / "releases.md", tmp_path / "shasums.txt"
    assert main(["--catalog", "unused", "--output", str(page), "--sums", str(sums)]) == 0
    assert page.read_text() == render(data)
    assert sums.read_text() == render_sums(data)


def test_main_refuses_unverified_catalog(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.setattr(
        bundle, "load",
        lambda path: LoadResult(Outcome.ALTERED, data=catalog(), detail="digest mismatch"),
    )
    page, sums = tmp_path / "releases.md", tmp_path / "shasums.txt"
    assert main(["--catalog", "unused", "--output", str(page), "--sums", str(sums)]) == 1
    assert not page.exists() and not sums.exists()
    assert "altered" in capsys.readouterr().err
