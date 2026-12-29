---
name: py-env-setup
description: Set up the Python environment for a data science project with uv. Use on a new machine or when imports fail.
---
# Python environment setup

1. Check for uv: `uv --version`.
2. If it is missing, prefer a package manager: `brew install uv` or `pipx install uv`.
3. If neither is available, use the vendor's installer. Download it, let the user read it, then run it:

       curl -LsSf https://astral.sh/uv/install.sh -o uv-install.sh
       less uv-install.sh
       sh uv-install.sh

4. In the project run `uv sync --frozen`. This installs exactly what `uv.lock` lists.
5. Register the kernel: `uv run python -m ipykernel install --user --name churn`.

## Problems
- **Wheel build fails on macOS**: run `xcode-select --install`.
- **Company package index**: the user sets `UV_INDEX_URL` themselves. Do not write an index address or password into the repository.
- **Broken environment**: remove `.venv` in this project and run step 4 again. Do not use `sudo pip`.
