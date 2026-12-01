# Contributing

Thanks for helping improve aixwalk. Mapping corrections are the most valuable contribution.

## Proposing a mapping change
1. Edit `src/aixwalk/data/crosswalk.json`.
2. Every identifier must exist in the matching file under `src/aixwalk/data/frameworks/`.
   To track a new framework release, update that file in the same pull request.
3. Regenerate the exports:
   ```sh
   PYTHONPATH=src python -m aixwalk export --format md -o CROSSWALK.md
   PYTHONPATH=src python -m aixwalk export --format csv -o crosswalk.csv
   ```
4. In the PR description, explain *why* the mapping holds (link the framework text).

## Development
No dependencies are needed to run or test:
```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```
CI also runs `ruff check .` and `pytest`.

## Ground rules
- Do not paste copyrighted standard text (ISO in particular). Identifiers and short titles only.
- Keep the runtime dependency-free.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
