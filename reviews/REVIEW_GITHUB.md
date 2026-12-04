# GitHub publication review — 4 December 2026

- PASS: owner explicitly requested deletion of old local commit history, no
  backup, updated ignore rules and upload to sajan-pb/SecureX. Old .git removed;
  source and local result files were not deleted. Fresh main branch has one root
  commit; no force push or old-history rewrite on GitHub is needed.
- PASS: `.gitignore` excludes environments, caches, private runtime, database/
  private-key files, bulky raw run directories and large global inventories.
  Required small test fixtures, final statistics and public evidence remain.
- PASS: selected files scanned for private PEM headers and common token patterns;
  no hits. Every selected file is below 50 MiB. Public verification keys retained.
- PASS: fresh local Git clone passed **395 tests, one warning in 16.57s**;
  `results/phase7/github-publication-20261204/pytest-clone.txt`. Dependencies reused,
  source import location confirmed inside clone. This is not a fresh pip install.
- PASS: public package and native Windows audits pass from that clone, with
  saved outputs and source hashes in the publication cohort.
- PASS: initial folder-only check's missing Git/HEAD caused one provenance test
  to fail; original output preserved. Testing a real committed checkout fixed
  the validation setup; no source/test logic was changed to suppress failure.
- PASS: README is current; docs/DATA_AVAILABILITY.md discloses omitted raw data,
  historical references and lack of an externally published complete archive.
  No measurements, expectations, private materials or human values were invented.
- PASS: publication changes after clone validation only save outputs and update
  documentation; source/test digests remain those checked by the passing clone.

Push completion is established by Git's successful upload and matching local/
remote main revisions. No backup, extra experiment or history preservation is
required by this owner-authorized publication workflow.
