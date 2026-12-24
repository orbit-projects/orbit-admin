# Copyright 2026-present Orbit Contributors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Keep optional Orbit dependencies bound to Orbit-owned distributions."""

import tomllib
from pathlib import Path


def test_encrypted_audit_uses_orbit_storage_distribution() -> None:
    """The encrypted audit extra must resolve Orbit's storage contract."""
    manifest = tomllib.loads(
        (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )

    assert manifest["project"]["optional-dependencies"]["encrypted-audit"] == [
        "cryptography>=50,<51",
        "orbit-projects-storage>=0.1.0a1,<0.2",
    ]
