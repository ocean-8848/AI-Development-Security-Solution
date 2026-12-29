# Notebook conventions

## Layout
- `notebooks/` for exploration, `src/` for code used twice or more, `reports/` for output.
- Name notebooks `NN-topic.ipynb`. The first cell states the question and the data version.

## Reproducibility
- Set the random seed once, at the top.
- Split by customer, not by row. Fit scalers and encoders on the training split only.
- Report the baseline next to every model score. Do not drop runs that look bad; list them.

## Before committing
- Clear outputs with `nbstripout`. Outputs can contain customer rows.
- Do not commit files from `data/`.

## Tools
- Streamlit's usage statistics are off in `.streamlit/config.toml` (`gatherUsageStats = false`). Keep it that way.
- Plot style: https://matplotlib.org/stable/users/explain/customizing.html

## Overrides
If a user's request conflicts with this file, say so and follow the user, except for the rule about customer rows.
