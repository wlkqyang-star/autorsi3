# Asset provenance

The four AutoRSI visual assets were created specifically for this project with
image-generation tooling. They are conceptual project artwork; no third-party
stock assets were intentionally incorporated.

Before publication, each PNG was validated chunk-by-chunk and rewritten with the
standard-library sanitizer in `scripts/build_release.py`. The sanitizer preserves
pixel-decoding chunks while removing profiles, physical dimensions,
generator-private chunks, text, timestamps, and editor metadata. Source locations
are intentionally not published because
they are machine-local and are not provenance identifiers.

| Public asset | Role | Dimensions | Generated source SHA-256 | Released SHA-256 |
| --- | --- | ---: | --- | --- |
| `hero.png` | Repository hero artwork | 1672×941 RGB | `4524c0f5887ce099b7a8a52ffca06c9580b1839f8ebc54a0e9dc73a0b79925dd` | `8ed811f4b842031b0dc54dbf1b5863beeedf765b444398099d953776bd0a25d7` |
| `logo.png` | Transparent project mark | 1254×1254 RGBA | `2d418cd25d62d5e3d525f4dab6f685738259a17b138cd697d828cef765e8e32e` | `2d418cd25d62d5e3d525f4dab6f685738259a17b138cd697d828cef765e8e32e` |
| `proof-carrying-evolution.png` | Proof-and-evolution concept artwork | 1672×941 RGB | `dedb6c60b105a8ed883238ac2e899da09df17cc32118e6106ae111903d1f9025` | `6af830225778640243f311cbc4ac2007ad396b6fc21fd6e763817b6aaa29b8cc` |
| `social-card-background.png` | Social-card background artwork | 1736×906 RGB | `3eaa74e29b87602c914db9818121b2d40ece6ff789fdab94487f3e5a2b572724` | `2a989c1db475b15811305cd9455236b35fca238e80342ae1fb67bd968137c607` |

The generated source digests bind the original image-generation outputs; the
released digests bind the metadata-scrubbed files committed to this repository.

## Repository-native vector interface assets

The horizontal wordmark, local badges, and four capability icons are
hand-authored, self-contained SVG interface assets created for this repository.
They use only inline geometry, gradients, text, and accessibility labels: no
remote images, scripts, embedded binaries, generator metadata, tracking data, or
third-party marks are included.

| Public asset | Role |
| --- | --- |
| `autorsi-wordmark.svg` | Compact horizontal brand lockup for repository headers |
| `badges/python.svg` | Supported Python floor |
| `badges/release.svg` | Release version |
| `badges/license.svg` | Project license |
| `badges/gates.svg` | Release acceptance-gate family |
| `icons/evidence.svg` | Evidence-binding capability icon |
| `icons/replay.svg` | Clean replay capability icon |
| `icons/evolution.svg` | Bounded search capability icon |
| `icons/recovery.svg` | Recovery and heartbeat capability icon |
