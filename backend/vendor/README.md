# Offline wheelhouse (optional, for air-gapped installs)

For customer OT networks with **no internet** at build time, pre-download all
Python dependencies into `backend/vendor/wheels/` so the image builds with zero
network calls.

From a machine that *can* reach PyPI (or your internal mirror):

```
scripts/build_wheelhouse.sh
```

This populates `backend/vendor/wheels/*.whl`. The Docker build auto-detects the
wheelhouse and installs with `--no-index` (fully offline). Commit the wheels (or
ship them with the release tarball) to reproduce the build inside the air gap.

Leave this folder with only this README to build online.
