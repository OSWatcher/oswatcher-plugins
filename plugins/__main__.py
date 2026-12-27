# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

import logging
import sys
from functools import wraps

import click
from neogit.service import Neogit

from plugins.migrate import migrate as migrate_graph
from plugins.plugins import EXTRACTORS, MANIFESTS


def post_mortem(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except Exception:
            logging.exception("Post Mortem: An unhandled exception occurred.")
            import ipdb

            _, _, tb = sys.exc_info()
            ipdb.post_mortem(tb)
            sys.exit(1)

    return wrapper


def silence_libraries():
    logging.getLogger("volatility3.framework.symbols.windows.pdbconv").setLevel(logging.WARNING)
    logging.getLogger("volatility3.framework.layers.resources").setLevel(logging.WARNING)


@click.group()
def runner():
    """Extracts resources from the files of the commits"""
    silence_libraries()


@runner.command()
@click.option("--debug", "-d", is_flag=True, help="Toggle debug output")
@click.option("--force", "-f", is_flag=True, help="Extract again what is already extracted")
@click.option("--retry-unavailable", is_flag=True, help="Extract again what was recorded as unavailable")
@click.argument("commit_hash")
@click.argument("extractors", nargs=-1, type=click.Choice([m.name for m in MANIFESTS], case_sensitive=False))
@post_mortem
def extract(debug: bool, force: bool, retry_unavailable: bool, commit_hash: str, extractors):
    """Run extractors on a commit. All of them by default

    The exit status is 1 if a file failed. The next run tries it again.
    """
    selected = [e for e in EXTRACTORS if not extractors or e.manifest.name in extractors]
    reports = Neogit(debug=debug).extract(commit_hash, selected, force, retry_unavailable)
    for name, report in reports.items():
        click.echo(
            f"{name}: {report.extracted} extracted, {report.skipped} already done, "
            f"{report.unavailable} unavailable, {len(report.failed)} failed"
        )
        for path, error in report.failed.items():
            click.echo(f"  {path}: {error!r}")
    if any(report.failed for report in reports.values()):
        sys.exit(1)


@runner.command()
@click.option("--debug", "-d", is_flag=True, help="Toggle debug output")
@post_mortem
def migrate(debug: bool):
    """Bring a graph written before the resource manifests up to date. It can be interrupted, and run again"""
    for step, count in migrate_graph(Neogit(debug=debug).db.driver, MANIFESTS).items():
        click.echo(f"{step}: {count}")


if __name__ == "__main__":
    runner()
