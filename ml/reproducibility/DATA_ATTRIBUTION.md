# Qualification data attribution

Selected replacement: **Superviz26-SQL: Cross-domain SQL Attack Detection Dataset**,
Grégor Quétel, Pierre-François Gimenez, Laurent Pautet and Thomas Robert (2026).
[Versioned publisher record / DOI](https://doi.org/10.5281/zenodo.19627322).
The archived Zenodo API identifies **CC BY 4.0**:
<https://creativecommons.org/licenses/by/4.0/>. The narrative also mentions MIT;
this qualification retains attribution and follows the explicit API license.

`superviz26_source_manifest.json` binds the downloaded `d-d.csv` to the publisher's
full-file checksum and our SHA-256. Changes: canonical duplicate removal, invalid
and oversized row exclusion, deterministic sampling capped per template/class,
contradictory-label exclusion, and a derived supervised family-disjoint split.
Publisher labels are retained. This is not the publisher's unsupervised split or
an endorsement by the authors. No claim of production-population accuracy.

Earlier trial only: OWASP Core Rule Set v4.25.2, commit
`b9818c3718bc75b99403aed6c4b23773004c5412`, Apache-2.0.
Original LICENSE/NOTICE and verified YAML source manifest remain under `crs/`.
Generated benign fixtures in `train_replacement.py` are dedicated to CC0.
That trial is distinct from the selected Superviz26 replacement; its generated
fixtures are **not** included in the selected corpus.

The failed/truncated Superviz25 download and inaccessible/unknown-license sources
were not used for selected training. Local historical artifacts were preserved
and never deserialized. Their provenance is not inferred from this new export.
