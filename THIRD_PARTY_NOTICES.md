# Third-party notices

The repository-level BUSL-1.1 license applies to first-party work. It does not replace licenses
of third-party source files or pinned dependencies, and does not change licenses previously
granted for earlier releases.

| Component | Origin | License |
| --- | --- | --- |
| `src/Batch.sol`, `src/interfaces/IBatch.sol` | [Sablier v2-core batch implementation](https://github.com/sablier-labs/v2-core/blob/b88ead3d7dd483f7107d56320ca01e4122e00d92/src/abstracts/Batch.sol) | GPL-3.0-or-later |
| `script/ICreateX.sol` | [CreateX](https://github.com/pcaversaccio/createx) | AGPL-3.0-only |
| `test/utils/CanonicalCreateX.sol` (runtime bytecode) | [CreateX v1.0.0 corresponding source](https://github.com/pcaversaccio/createx/tree/v1.0.0) | [AGPL-3.0-only](https://github.com/pcaversaccio/createx/blob/v1.0.0/LICENSE) |
| `lib/**` | Public upstream repositories pinned by Git submodules | Each dependency's own license and file notices |

Retain these notices when redistributing the sources. The npm package includes the GPL batch
sources with their upstream SPDX identifiers and the [GPLv3 license text](licenses/GPL-3.0-or-later.txt).
The license text is reproduced from the [SPDX license list](https://spdx.org/licenses/GPL-3.0-or-later.html).
The utility container also includes the AGPL
CreateX interface and dependency sources, each retaining its license.
