from pathlib import Path

import typer

from pii_anonymizer import core

app = typer.Typer(add_completion=False, help="Detect, anonymize and restore PII in text files.")


def _read_existing(path: Path) -> str:
    if not path.exists():
        typer.echo(f"Error: file not found: {path}", err=True)
        raise typer.Exit(1)
    return path.read_text(encoding="utf-8")


@app.command()
def anonymize(input_file: Path = typer.Argument(..., help="Text file to anonymize")) -> None:
    """Anonymize a file. Prints a document id you need to restore it later."""
    text = _read_existing(input_file)
    anonymized_text, doc_id = core.anonymize_text(text, source_name=str(input_file))
    output_path = core.build_output_path(input_file)
    output_path.write_text(anonymized_text, encoding="utf-8")
    typer.echo(f"Wrote anonymized output to {output_path}")
    typer.echo(f"Document id (keep this to restore the original): {doc_id}")


@app.command()
def deanonymize(
    input_file: Path = typer.Argument(..., help="Anonymized text file"),
    doc_id: str = typer.Option(..., "--doc-id", help="Document id printed by 'anonymize'"),
) -> None:
    """Restore original values in an anonymized file. Requires the encryption key."""
    text = _read_existing(input_file)
    try:
        restored = core.deanonymize_text(text, doc_id)
    except KeyError as error:
        typer.echo(f"Error: {error.args[0]}", err=True)
        raise typer.Exit(1) from error
    output_path = core.build_restored_path(input_file)
    output_path.write_text(restored, encoding="utf-8")
    typer.echo(f"Wrote restored output to {output_path}")


@app.command()
def demo() -> None:
    """Run the built-in demo sentences."""
    core.run_demo()
