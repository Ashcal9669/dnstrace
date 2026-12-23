from __future__ import annotations

import pytest
from typer.testing import CliRunner

from dnstrace.cli import IPV6_DOMAIN_FILE, app
from dnstrace.engine import TraceEngine


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ([], ["A"]),
        (["--qtype", "a", "--qtype", "aaaa", "--qtype", "A"], ["A", "AAAA"]),
    ],
)
def test_qtype_option_is_repeatable(
    monkeypatch: pytest.MonkeyPatch, tmp_path, options: list[str], expected: list[str]
) -> None:
    captured: list[list[str]] = []

    async def fake_run(self, domains, qtypes, transport_names, *, fresh=False):
        captured.append(list(qtypes))
        return []

    monkeypatch.setattr(TraceEngine, "run", fake_run)
    domain_file = tmp_path / "domains.txt"
    domain_file.write_text("example.com\n", encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["--server", "192.0.2.53", "--random", "1", "--domain-file", str(domain_file), *options],
    )

    assert result.exit_code == 0, result.output
    assert captured == [expected]


@pytest.mark.parametrize(
    ("options", "expected_file"),
    [
        (["--qtype", "A"], None),
        (["--qtype", "AAAA"], IPV6_DOMAIN_FILE),
        (["--qtype", "A", "--qtype", "aaaa"], IPV6_DOMAIN_FILE),
        (["--qtype", "AAAA", "--domain-file", "custom"], "custom"),
    ],
)
@pytest.mark.parametrize("independent", [False, True])
def test_domain_source_follows_record_type(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    options: list[str],
    expected_file,
    independent: bool,
) -> None:
    captured: list[object] = []

    def fake_build(*args, domain_file=None, **kwargs):
        captured.append(domain_file)
        raise SystemExit(0)

    monkeypatch.setattr("dnstrace.cli.build_workload", fake_build)
    monkeypatch.setattr("dnstrace.cli.build_independent_workloads", fake_build)
    custom = tmp_path / "custom.txt"
    custom.write_text("example.com\n", encoding="utf-8")
    options = [str(custom) if value == "custom" else value for value in options]
    if independent:
        options.append("--independent")

    result = CliRunner().invoke(app, ["--server", "192.0.2.53", *options])

    assert result.exit_code == 0, result.output
    assert captured == [custom if expected_file == "custom" else expected_file]


def test_bundled_ipv6_domain_file_is_usable() -> None:
    assert len(IPV6_DOMAIN_FILE.read_text(encoding="utf-8").split()) >= 120
