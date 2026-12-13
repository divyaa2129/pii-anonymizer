from pathlib import Path
from typing import Optional

import typer

from pii_anonymizer import core

app = typer.Typer(add_completion=False, help="Detect and anonymize PII in a text file.")


@app.command()
def run(
    input_file: Optional[Path] = typer.Argument(None, help="Text file to anonymize"),
    demo: bool = typer.Option(False, "--demo", help="Run the built-in demo sentences"),
) -> None:
    if demo:
        core.run_demo()
        raise typer.Exit()
    if input_file is None:
        typer.echo("Error: provide a file path or use --demo.", err=True)
        raise typer.Exit(1)
    if not input_file.exists():
        typer.echo(f"Error: file not found: {input_file}", err=True)
        raise typer.Exit(1)

    text = input_file.read_text(encoding="utf-8")
    output_path = core.build_output_path(input_file)
    output_path.write_text(core.process_text(text, source_name=str(input_file)), encoding="utf-8")
    typer.echo(f"Wrote anonymized output to {output_path}")
